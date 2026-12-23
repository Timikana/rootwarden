"""
Fiabilite du scheduler — audit 2026-11-24 (BUG-PY-6, 13, 14, 15, 16, 17).

Le vrai module `scheduler` est importe (conftest.py le remplace par une
doublure) ; la base est un faux minimal qui repond selon la requete.
"""
import importlib
import importlib.util
import pathlib
import sys
import types
from datetime import date

import pytest

import routes.cve
import routes.ssh_audit  # noqa: F401 (charge avant que _Parc ne simule ssh_utils)

_BACKEND = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def sched():
    saved = sys.modules.pop('scheduler', None)
    try:
        real = importlib.import_module('scheduler')
        real._leader_conn = None
        yield real
    finally:
        sys.modules['scheduler'] = saved if saved is not None else real


class _Base:
    """Faux MySQL : `repond(sql, params)` decide de ce que rend la requete."""

    def __init__(self, repond):
        self.repond, self.requetes, self.commits = repond, [], 0

    def __call__(self):          # remplace _get_db
        return self

    def cursor(self, *a, **k):
        base = self

        class _Cur:
            rowcount = 0

            def execute(self, sql, params=None):
                sql = ' '.join(sql.split())
                base.requetes.append((sql, params))
                self._rendu = base.repond(sql, params) or []
                self.rowcount = len(self._rendu) if isinstance(self._rendu, list) else 0

            def fetchall(self):
                return self._rendu if isinstance(self._rendu, list) else []

            def fetchone(self):
                r = self.fetchall()
                return r[0] if r else None
        return _Cur()

    def commit(self):
        self.commits += 1

    def close(self):
        pass


# ── BUG-PY-6 : courriel d'expiration de mot de passe ────────────────────────

def _vrai_mail_utils():
    spec = importlib.util.spec_from_file_location('mail_utils', _BACKEND / 'mail_utils.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_courriel_d_expiration_envoye_une_fois_par_jour(sched, monkeypatch):
    mu = _vrai_mail_utils()
    envoyes = []
    monkeypatch.setattr(mu, '_envoie_smtp', lambda dest, msg: envoyes.append((dest, msg['Subject'])))
    for k, v in {'MAIL_ENABLED': True, 'MAIL_FROM': 'noreply@example.com',
                 'MAIL_SMTP_HOST': 'smtp.example.com'}.items():
        monkeypatch.setattr(mu.Config, k, v, raising=False)
    monkeypatch.setitem(sys.modules, 'mail_utils', mu)
    monkeypatch.setenv('MAIL_ENABLED', 'true')

    notifiees = set()   # (user_id, jour) : la table notifications du faux
    faux_notify = types.ModuleType('notify')
    faux_notify.notify = lambda user_id, type, title, message, link=None: \
        notifiees.add((user_id, date.today()))
    monkeypatch.setitem(sys.modules, 'notify', faux_notify)

    def repond(sql, params):
        if 'FROM users u' in sql and 'password_expires_at' in sql:
            return [{'id': 5, 'name': 'alice', 'email': 'alice@example.com',
                     'password_expires_at': '2026-12-20', 'days_left': 3}]
        if 'FROM notifications' in sql:
            return [(1,)] if (params[0], date.today()) in notifiees else []
        return []
    monkeypatch.setattr(sched, '_get_db', _Base(repond))

    # Une journee de passages horaires. Le bloc horaire appelait AUSSI
    # `_check_password_expiry_notifications` (le courriel) : on l'appelle s'il
    # existe encore, pour mesurer le comportement d'avant comme celui d'apres.
    for _ in range(24):
        for nom in ('_check_password_expiry_notifications', '_check_password_expiry_in_app'):
            if hasattr(sched, nom):
                getattr(sched, nom)()

    assert [d for d, _ in envoyes] == [['alice@example.com']], envoyes
    assert 'expire dans 3 jour' in envoyes[0][1]


# ── BUG-PY-13 / 14 / 15 : le scan CVE planifie ──────────────────────────────

class _Parc:
    """Doublures de ssh_utils, cve_scanner, encryption et webhooks."""

    def __init__(self, monkeypatch, machines, evenements):
        import contextlib
        self.sessions, self.seuils, self.notifs, self.tentatives = [], [], [], []
        parc = self

        @contextlib.contextmanager
        def ssh_session(ip, port, user, pwd, logger=None, service_account=False, **k):
            parc.sessions.append(ip)
            if ip == 'panne':
                raise OSError('connexion refusee')
            yield object()

        def scan_server(client, mid, name, min_cvss, scan_source='hybrid', ip='', nouvelles_seulement=False):
            parc.seuils.append(min_cvss)
            yield from evenements.get(name, [{'type': 'done', 'total_findings': 0}])

        class Encryption:
            def decrypt_password(self, v):
                return 'mdp' if v else ''

        for nom, attrs in {
            'ssh_utils': {'ssh_session': ssh_session, 'db_config': {}, 'connect_ssh': None},
            'cve_scanner': {'scan_server': scan_server,
                            'enregistre_tentative_echouee': lambda mid, s: parc.tentatives.append(mid)},
            'encryption': {'Encryption': Encryption},
            'webhooks': {'notify_cve_scan': lambda *a, **k: parc.notifs.append(a),
                         'send_webhook': lambda *a, **k: parc.notifs.append(a)},
        }.items():
            mod = types.ModuleType(nom)
            for k, v in attrs.items():
                setattr(mod, k, v)
            monkeypatch.setitem(sys.modules, nom, mod)

        def repond(sql, params):
            if 'FROM machines' in sql:
                return machines
            return []
        self.base = _Base(repond)
        # Le verrou de scan : pris, puis rendu (`self.verrou` finit a 0).
        self.verrou = 0

        def attend_verrou_scan():
            parc.verrou += 1

            def libere():
                parc.verrou -= 1
            return libere
        monkeypatch.setattr(routes.cve, 'attend_verrou_scan', attend_verrou_scan)


def _planif(**k):
    p = {'id': 1, 'name': 'nuit', 'target_type': 'all', 'target_value': None,
         'min_cvss': 7.0, 'scan_source': 'fast'}
    p.update(k)
    return p


def _machine(nom, ip=None, **k):
    m = {'id': hash(nom) % 1000, 'name': nom, 'ip': ip or nom, 'port': 22, 'user': 'u',
         'password': 'chiffre', 'root_password': None, 'service_account_deployed': 0,
         'platform_key_deployed': 0}
    m.update(k)
    return m


def test_seuil_zero_reste_zero(sched, monkeypatch):
    """BUG-PY-13 : `float(0 or 7.0)` valait 7.0."""
    parc = _Parc(monkeypatch, [_machine('a')], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    sched._run_scheduled_scan(_planif(min_cvss=0))
    assert parc.seuils == [0.0]


def test_seuil_absent_prend_le_defaut(sched, monkeypatch):
    parc = _Parc(monkeypatch, [_machine('a')], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    sched._run_scheduled_scan(_planif(min_cvss=None))
    assert parc.seuils == [7.0]


def test_machine_a_cle_de_plateforme_seule_est_scannee(sched, monkeypatch):
    """BUG-PY-14 : ni mot de passe ni compte de service, mais la cle de plateforme."""
    parc = _Parc(monkeypatch, [_machine('cle', password=None, platform_key_deployed=1)], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    sched._run_scheduled_scan(_planif())
    assert parc.sessions == ['cle']
    sql = next(s for s, _ in parc.base.requetes if 'FROM machines' in s)
    assert 'platform_key_deployed' in sql


def test_machine_sans_aucun_moyen_reste_ignoree_et_la_tache_le_dit(sched, monkeypatch):
    """Audit n°3, P4-16 : ignoree avec un simple avertissement au journal, tache verte."""
    parc = _Parc(monkeypatch, [_machine('ok'), _machine('rien', password=None)], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    with pytest.raises(RuntimeError, match=r"1/2 .*ignoree.*rien"):
        sched._run_scheduled_scan(_planif())
    assert parc.sessions == ['ok'], 'les autres machines sont scannees quand meme'
    assert parc.verrou == 0, 'le verrou est rendu meme en echec'


@pytest.mark.parametrize('portee,dit', [
    ({'target_type': 'tag', 'target_value': 'inconnu'}, 'inconnu'),
    ({'target_type': 'machines', 'target_value': 'pas du json'}, 'serveurs designes'),
    ({'target_type': '', 'target_value': None}, 'illisible'),
])
def test_P4_16_une_planification_qui_ne_vise_rien_echoue(sched, monkeypatch, portee, dit):
    parc = _Parc(monkeypatch, [], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    for joue in (sched._run_scheduled_scan, sched._run_scheduled_ssh_audit):
        with pytest.raises(RuntimeError, match='aucune machine') as exc:
            joue(_planif(**portee))
        assert dit in str(exc.value)


def test_P5_04_une_portee_enregistree_en_nombre_seul_est_lue(sched):
    """L'ecran d'audit SSH enregistrait `3` : TypeError attrapee, `WHERE 1=0`."""
    assert sched._ids_de_portee('3') == [3]
    assert sched._ids_de_portee('"3"') == [3]
    assert sched._ids_de_portee('[3, "7"]') == [3, 7]
    for illisible in ('', 'pas du json', '{}', 'null', 'true', '[]', '[true]', '["²"]', None):
        assert sched._ids_de_portee(illisible) == [], illisible


def test_echec_par_machine_fait_echouer_la_tache(sched, monkeypatch):
    """BUG-PY-15 : 1/2 en echec -> la tache ne doit pas finir `success`."""
    parc = _Parc(monkeypatch, [_machine('ok'), _machine('ko', ip='panne')], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    with pytest.raises(RuntimeError, match=r'1/2 .*ko'):
        sched._run_scheduled_scan(_planif())
    assert len(parc.tentatives) == 1, 'audit n°3, P4-03 : la tentative echouee est gardee'


def test_scan_incomplet_ou_en_erreur_fait_echouer_la_tache(sched, monkeypatch):
    evts = {'inc': [{'type': 'done', 'total_findings': 3, 'incomplete': True}],
            'err': [{'type': 'error', 'message': 'dpkg-query a echoue'}]}
    parc = _Parc(monkeypatch, [_machine('inc'), _machine('err')], evts)
    monkeypatch.setattr(sched, '_get_db', parc.base)
    with pytest.raises(RuntimeError) as exc:
        sched._run_scheduled_scan(_planif())
    assert '0/2' in str(exc.value) and 'inc' in str(exc.value) and 'dpkg' in str(exc.value)


def test_pas_de_notification_agregee(sched, monkeypatch):
    """BUG-PY-15 : notify_cve_scan(..., 0, 0, 0, ...) partait toujours en
    cve_medium et doublait les notifications de scan_server."""
    evts = {'a': [{'type': 'done', 'total_findings': 12}]}
    parc = _Parc(monkeypatch, [_machine('a')], evts)
    monkeypatch.setattr(sched, '_get_db', parc.base)
    sched._run_scheduled_scan(_planif())
    assert parc.notifs == []


# ── BUG-PY-16 : la permission temporaire expiree est notifiee ───────────────

def test_permission_temporaire_expiree_notifiee_meme_avec_retention(sched, monkeypatch):
    """Ordre REEL du passage horaire : _purge_old_logs PUIS
    _purge_expired_temp_permissions. Avec LOG_RETENTION_DAYS > 0, la premiere
    supprimait la ligne avant que la seconde ne la lise pour notifier."""
    monkeypatch.setenv('LOG_RETENTION_DAYS', '30')
    perms = [{'user_id': 5, 'permission': 'can_deploy_keys', 'name': 'alice'}]

    def repond(sql, params):
        if sql.startswith('DELETE FROM temporary_permissions'):
            supprimees = list(perms)
            perms.clear()
            return supprimees
        if 'FROM temporary_permissions' in sql:
            return list(perms)
        return []
    monkeypatch.setattr(sched, '_get_db', _Base(repond))
    notifiees = []
    faux_notify = types.ModuleType('notify')
    faux_notify.notify = lambda **k: notifiees.append((k['user_id'], k['type']))
    monkeypatch.setitem(sys.modules, 'notify', faux_notify)

    sched._purge_old_logs()
    sched._purge_expired_temp_permissions()

    assert notifiees == [(5, 'perm_expired')]
    assert perms == [], 'la permission expiree est bien supprimee'


# ── BUG-PY-17 : scan hebdomadaire des cles SSH ──────────────────────────────

from datetime import datetime as _dt  # noqa: E402


def _base_taches(deja_depuis=None):
    """Faux MySQL : une tache weekly_user_scan commencee a `deja_depuis`."""
    def repond(sql, params):
        if 'FROM tasks' in sql:
            return [(1,)] if deja_depuis is not None and deja_depuis >= params[1] else []
        return []
    return _Base(repond)


@pytest.mark.parametrize('instant,attendu', [
    (_dt(2026, 12, 20, 2, 30), True),     # dimanche 2 h 30
    (_dt(2026, 12, 20, 1, 59), False),    # dimanche avant 2 h
    (_dt(2026, 12, 20, 15, 0), True),     # dimanche apres-midi : rattrapage
    (_dt(2026, 12, 21, 2, 30), False),    # lundi
])
def test_creneau_selon_l_heure_reelle(sched, monkeypatch, instant, attendu):
    monkeypatch.setattr(sched, '_dernier_creneau_hebdo', None)
    monkeypatch.setattr(sched, '_get_db', _base_taches())
    assert sched._scan_hebdo_du(instant) is attendu


def test_une_seule_fois_par_semaine_meme_apres_redemarrage(sched, monkeypatch):
    """Le passage est memorise EN BASE : une tache deja commencee ce dimanche
    apres 2 h suffit, meme si la memoire du processus est vide."""
    monkeypatch.setattr(sched, '_dernier_creneau_hebdo', None)
    monkeypatch.setattr(sched, '_get_db', _base_taches(deja_depuis=_dt(2026, 12, 20, 2, 5)))
    assert sched._scan_hebdo_du(_dt(2026, 12, 20, 3, 0)) is False
    # La semaine suivante, la tache du 20 ne compte plus.
    monkeypatch.setattr(sched, '_dernier_creneau_hebdo', None)
    assert sched._scan_hebdo_du(_dt(2026, 12, 27, 2, 1)) is True


def test_la_boucle_ne_rate_plus_le_creneau(sched, monkeypatch):
    """Un passage a 3 h 05 le dimanche (le bloc horaire a derive) lance le scan."""
    monkeypatch.setattr(sched, '_dernier_creneau_hebdo', None)
    monkeypatch.setattr(sched, '_get_db', _base_taches())
    lances = []
    monkeypatch.setattr(sched, '_weekly_user_scan', lambda: lances.append(1))
    import contextlib
    faux_tt = types.ModuleType('task_tracker')
    faux_tt.track = lambda *a, **k: contextlib.nullcontext()
    monkeypatch.setitem(sys.modules, 'task_tracker', faux_tt)
    assert sched._lance_scan_hebdo_si_du(_dt(2026, 12, 20, 3, 5)) is True
    # Iteration suivante, meme dimanche : memorise, pas de second scan.
    assert sched._lance_scan_hebdo_si_du(_dt(2026, 12, 20, 3, 6)) is False
    assert lances == [1]


def test_webhook_hebdomadaire_appele_avec_la_bonne_signature(sched, monkeypatch):
    import contextlib

    class _Flux:
        def __init__(self, t):
            self.t = t

        def read(self):
            return self.t.encode()

    class _Client:
        def exec_command(self, cmd, timeout=None):
            if cmd.startswith('awk'):
                return None, _Flux('alice:/home/alice\nroot:/root\n'), _Flux('')
            return None, _Flux('12\n'), _Flux('')

    @contextlib.contextmanager
    def ssh_session(*a, **k):
        yield _Client()
    monkeypatch.setattr(sched, 'ssh_session', ssh_session)
    for nom, attrs in {
        'encryption': {'Encryption': type('E', (), {'decrypt_password': lambda self, v: 'x'})},
        'ssh_key_manager': {'get_platform_public_key': lambda: 'ssh-ed25519 AAAA plateforme'},
    }.items():
        mod = types.ModuleType(nom)
        for k, v in attrs.items():
            setattr(mod, k, v)
        monkeypatch.setitem(sys.modules, nom, mod)
    appels = []
    wh = types.ModuleType('webhooks')
    wh.send_webhook = lambda *a, **k: appels.append((a, k))
    monkeypatch.setitem(sys.modules, 'webhooks', wh)
    monkeypatch.setattr(sched, '_get_db', _Base(lambda sql, p: [
        {'id': 1, 'name': 'm', 'ip': 'm', 'port': 22, 'user': 'u', 'password': 'c'}]
        if 'FROM machines' in sql else []))

    sched._weekly_user_scan()

    assert len(appels) == 1
    args, kwargs = appels[0]
    assert all(isinstance(x, str) for x in args), args
    titre, message = args[0], args[1]
    assert titre != 'server_offline'
    assert '12' in message and 'orphelin' not in (titre + message).lower()


# ── Audit n°3, P4-09 : la derniere mise a jour de securite est relue par SSH ─

def _releve(sched, monkeypatch, etats, deja=False, heure=7):
    import contextlib

    import routes.updates
    lues, taches = [], []

    def lit(mid):
        lues.append(mid)
        r = etats[mid]
        if isinstance(r, Exception):
            raise r
        return r
    monkeypatch.setattr(routes.updates, 'releve_maj_secu', lit)

    @contextlib.contextmanager
    def track(type_, libelle, **k):
        taches.append(type_)
        yield
    monkeypatch.setitem(sys.modules, 'task_tracker', types.SimpleNamespace(track=track))
    monkeypatch.setattr(sched, '_get_db', _Base(
        lambda sql, p: [(1,)] if 'FROM tasks' in sql and deja else
        [(m, f'srv-{m}') for m in etats] if 'FROM machines' in sql else []))
    try:
        return sched._releve_maj_secu_si_du(_dt(2026, 12, 23, heure, 30)), lues, taches, None
    except RuntimeError as e:
        return None, lues, taches, str(e)


def test_le_releve_des_mises_a_jour_lit_chaque_serveur_planifie(sched, monkeypatch):
    fait, lues, taches, erreur = _releve(sched, monkeypatch, {1: {'epoque': 1, 'code': 0}, 2: None})
    assert (fait, lues, taches, erreur) == (True, [1, 2], ['releve_maj_secu'], None)


def test_P4_19_un_echec_de_mise_a_jour_s_annonce_une_seule_fois(sched, monkeypatch):
    import notify
    notes = []
    monkeypatch.setattr(notify, 'notify_subscribed', lambda **k: notes.append((k['event_type'], k['machine_id'])))
    ce_matin = int(_dt(2026, 12, 23, 3, 0).timestamp())
    _releve(sched, monkeypatch, {1: {'epoque': ce_matin, 'code': 100},
                                 2: {'epoque': ce_matin - 7 * 86400, 'code': 100},
                                 3: {'epoque': ce_matin, 'code': 0}})
    assert notes == [('update_status', 1)]


@pytest.mark.parametrize('reussit', [True, False])
def test_P4_19_une_sauvegarde_ratee_fait_echouer_la_tache_et_previent(sched, monkeypatch, reussit):
    """`run_backup` inscrit son echec sans lever : la tache finissait en succes, et la
    preference « Sauvegarde » ne declenchait rien. Le vrai `run_backup` tourne."""
    import contextlib

    import db_backup
    import notify
    notes, issues = [], []

    @contextlib.contextmanager
    def track(*a, **k):
        try:
            yield
            issues.append('success')
        except Exception as e:
            issues.append(str(e))
            raise
    monkeypatch.setitem(sys.modules, 'task_tracker', types.SimpleNamespace(track=track))
    monkeypatch.setattr(notify, 'notify_subscribed', lambda **k: notes.append(k))
    monkeypatch.setenv('BACKUP_ENABLED', 'true')

    def cree():
        if not reussit:
            raise OSError('No space left on device')
        f = db_backup.BACKUP_DIR / 'rootwarden_backup_20261223_030000.sql.gz'
        f.write_bytes(b'x')
        return str(f)
    db_backup.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(db_backup, 'create_backup', cree)
    sched._tache('sauvegarde', sched._sauvegarde_si_due)
    if reussit:
        assert issues == ['success'] and notes == []
    else:
        assert 'No space left' in issues[0]
        assert [n['event_type'] for n in notes] == ['backup_status'] and 'No space left' in notes[0]['message']


def test_le_releve_dit_les_echecs_et_lit_les_autres(sched, monkeypatch):
    _, lues, _, erreur = _releve(sched, monkeypatch, {
        1: OSError('injoignable'), 2: {'epoque': 1, 'code': 100}, 3: {'epoque': 1, 'code': 0}})
    assert lues == [1, 2, 3]
    assert '1/3' in erreur and 'srv-1 (non lue' in erreur and 'srv-2 (mise a jour en echec, code 100)' in erreur


@pytest.mark.parametrize('cas', [{'deja': True}, {'heure': 5}])
def test_le_releve_n_a_lieu_qu_une_fois_par_jour_apres_6_h(sched, monkeypatch, cas):
    fait, lues, taches, _ = _releve(sched, monkeypatch, {1: None}, **cas)
    assert (fait, lues, taches) == (False, [], [])


def test_sans_serveur_planifie_aucune_tache_n_est_creee(sched, monkeypatch):
    assert _releve(sched, monkeypatch, {})[:3] == (False, [], [])


def test_la_boucle_horaire_appelle_le_releve(sched, monkeypatch):
    appels = []
    for nom in ('_expire_stale_tasks', '_purge_old_logs', '_purge_taches_terminees', '_sauvegarde_si_due',
                '_purge_cve_bornee', '_check_password_expiry_in_app', '_purge_expired_temp_permissions',
                '_drift_scan_all', '_purge_audits_ssh'):
        monkeypatch.setattr(sched, nom, lambda *a, **k: None)
    monkeypatch.setattr(sched, '_releve_maj_secu_si_du', lambda: appels.append(1))
    monkeypatch.setattr(sched, '_get_db', _Base(lambda s, p: []))
    sched._taches_horaires()
    assert appels == [1]


# ── Audit n°3, P4-17 : ce qui n'etait jamais purge ──────────────────────────

def test_les_vieilles_diffusions_sont_purgees_pas_les_individuelles_non_lues(monkeypatch):
    import notify
    from tests.base_sqlite import BaseSqlite
    base = BaseSqlite('CREATE TABLE notifications (id INTEGER, user_id INT, read_at TEXT, created_at TEXT);')
    vieux, neuf = '2020-01-01 00:00:00', _dt.now()
    for i, u, lue, cree in [(1, 0, None, vieux), (2, 0, None, neuf), (3, 7, vieux, vieux),
                            (4, 7, None, vieux), (5, 7, neuf, neuf)]:
        base.ecrit('INSERT INTO notifications VALUES (?,?,?,?)', (i, u, lue, cree))
    monkeypatch.setattr(notify, 'get_db_connection', base.connexion)
    notify.cleanup_old_notifications(days=90)
    assert [r['id'] for r in base.lit('SELECT id FROM notifications')] == [2, 4, 5]


@pytest.mark.parametrize('jours,restants', [('365', 21), ('0', 41), ('abc', 21), (None, 21)])
def test_les_audits_ssh_sont_bornes_et_les_derniers_gardes(sched, monkeypatch, jours, restants):
    """Serveur 1 : 30 vieux audits. Serveur 2 : un seul, vieux. Serveur 3 : 10 vieux."""
    from tests.base_sqlite import BaseSqlite
    base = BaseSqlite('CREATE TABLE ssh_audit_results (id INTEGER PRIMARY KEY, machine_id INT, audited_at TEXT);')
    for machine, nombre in ((1, 30), (2, 1), (3, 10)):
        for _ in range(nombre):
            base.ecrit("INSERT INTO ssh_audit_results (machine_id, audited_at) VALUES (?, '2020-01-01 00:00:00')", (machine,))
    if jours is None:
        monkeypatch.delenv('SSH_AUDIT_RETENTION_DAYS', raising=False)
    else:
        monkeypatch.setenv('SSH_AUDIT_RETENTION_DAYS', jours)
    monkeypatch.setattr(sched, '_get_db', base.connexion)
    monkeypatch.setattr(sched, '_LOT_AUDITS_SSH', 7)          # plusieurs lots
    sched._purge_audits_ssh()
    par_machine = {r['machine_id']: r['n'] for r in base.lit(
        'SELECT machine_id, COUNT(*) AS n, MAX(id) AS dernier FROM ssh_audit_results GROUP BY machine_id')}
    assert sum(par_machine.values()) == restants
    assert par_machine[2] == 1, 'le seul audit d un serveur reste'
    assert base.lit('SELECT MAX(id) AS m FROM ssh_audit_results WHERE machine_id = 1')[0]['m'] == 30


def test_un_audit_recent_n_est_jamais_purge(sched, monkeypatch):
    from tests.base_sqlite import BaseSqlite
    base = BaseSqlite('CREATE TABLE ssh_audit_results (id INTEGER PRIMARY KEY, machine_id INT, audited_at TEXT);')
    for _ in range(30):
        base.ecrit('INSERT INTO ssh_audit_results (machine_id, audited_at) VALUES (1, ?)', (_dt.now(),))
    monkeypatch.setattr(sched, '_get_db', base.connexion)
    assert sched._purge_audits_ssh() == 0
