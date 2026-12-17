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
        self.sessions, self.seuils, self.notifs = [], [], []
        parc = self

        @contextlib.contextmanager
        def ssh_session(ip, port, user, pwd, logger=None, service_account=False, **k):
            parc.sessions.append(ip)
            if ip == 'panne':
                raise OSError('connexion refusee')
            yield object()

        def scan_server(client, mid, name, min_cvss, scan_source='hybrid'):
            parc.seuils.append(min_cvss)
            yield from evenements.get(name, [{'type': 'done', 'total_findings': 0}])

        class Encryption:
            def decrypt_password(self, v):
                return 'mdp' if v else ''

        for nom, attrs in {
            'ssh_utils': {'ssh_session': ssh_session, 'db_config': {}, 'connect_ssh': None},
            'cve_scanner': {'scan_server': scan_server, 'get_opencve_client': None},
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


def test_machine_sans_aucun_moyen_reste_ignoree(sched, monkeypatch):
    parc = _Parc(monkeypatch, [_machine('rien', password=None)], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    sched._run_scheduled_scan(_planif())
    assert parc.sessions == []


def test_echec_par_machine_fait_echouer_la_tache(sched, monkeypatch):
    """BUG-PY-15 : 1/2 en echec -> la tache ne doit pas finir `success`."""
    parc = _Parc(monkeypatch, [_machine('ok'), _machine('ko', ip='panne')], {})
    monkeypatch.setattr(sched, '_get_db', parc.base)
    with pytest.raises(RuntimeError, match=r'1/2 .*ko'):
        sched._run_scheduled_scan(_planif())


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
