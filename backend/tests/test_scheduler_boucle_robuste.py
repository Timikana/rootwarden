"""
Planificateur : la boucle REELLE (audit n°2, L3-03, L3-17, mutations S01, S03, S04).

- L3-03 : une variable d'environnement mal formee tuait le thread et le verrou
  leader restait tenu. On fait tourner la vraie boucle, deux iterations.
- S01 : `next_run` est persiste AVANT l'execution, mesure DANS la boucle (et non
  sur `_advance_schedule` seule).
- S03/S04 : portee illisible et machines archivees, mesurees sur une base SQLite
  qui EVALUE les requetes du scan planifie (un faux qui rendrait tout ne
  distinguerait pas un filtre d'une absence de filtre).
- L3-17 : un audit SSH planifie a 1/2 ne finit plus « success ».
"""
import contextlib
import importlib
import sqlite3
import sys
import types

import pytest

from tests.test_scheduler_fiabilite import _Base, _Parc, _planif


@pytest.fixture
def sched(monkeypatch):
    saved = sys.modules.pop('scheduler', None)
    try:
        real = importlib.import_module('scheduler')
        real._leader_conn = None
        faux_tt = types.ModuleType('task_tracker')
        faux_tt.track = lambda *a, **k: contextlib.nullcontext()
        faux_tt.purge_old_tasks = lambda *a, **k: 0
        monkeypatch.setitem(sys.modules, 'task_tracker', faux_tt)
        yield real
    finally:
        sys.modules['scheduler'] = saved if saved is not None else real


class _Arret(BaseException):
    pass


def _fait_tourner(sched, monkeypatch, iterations=2):
    """La vraie boucle, `iterations` passages, puis arret par l'attente."""
    tours = []

    def dors(_):
        tours.append(1)
        if len(tours) >= iterations:
            raise _Arret()
    monkeypatch.setattr(sched, '_dors', dors, raising=False)
    monkeypatch.setattr(sched.time, 'sleep', dors)
    with pytest.raises(_Arret):
        sched._scheduler_loop_with_purge()
    return len(tours)


def _sans_effets(sched, monkeypatch):
    for nom in ('_expire_stale_tasks', '_lance_scan_hebdo_si_du', '_check_password_expiry_in_app',
                '_purge_expired_temp_permissions', '_drift_scan_all', '_purge_cve_bornee'):
        monkeypatch.setattr(sched, nom, lambda *a, **k: None)
    monkeypatch.setattr(sched, '_ensure_leader', lambda: True)


# ── L3-03 ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('valeur', ['', '30j', 'abc'])
def test_une_retention_mal_formee_ne_tue_pas_la_boucle(sched, monkeypatch, valeur):
    _sans_effets(sched, monkeypatch)
    monkeypatch.setattr(sched, '_get_db', lambda: (_ for _ in ()).throw(RuntimeError('pas de base')))
    monkeypatch.setattr(sched, '_purge_counter', sched._PURGE_INTERVAL - 1)
    monkeypatch.setenv('LOG_RETENTION_DAYS', valeur)

    assert _fait_tourner(sched, monkeypatch, iterations=2) == 2


def test_TEMOIN_retention_valide(sched, monkeypatch):
    _sans_effets(sched, monkeypatch)
    monkeypatch.setattr(sched, '_get_db', lambda: (_ for _ in ()).throw(RuntimeError('pas de base')))
    monkeypatch.setattr(sched, '_purge_counter', sched._PURGE_INTERVAL - 1)
    monkeypatch.setenv('LOG_RETENTION_DAYS', '0')
    assert _fait_tourner(sched, monkeypatch, iterations=2) == 2


def test_une_tache_horaire_qui_casse_n_empeche_pas_les_suivantes(sched, monkeypatch):
    _sans_effets(sched, monkeypatch)
    monkeypatch.setattr(sched, '_get_db', lambda: (_ for _ in ()).throw(RuntimeError('pas de base')))
    monkeypatch.setattr(sched, '_purge_counter', sched._PURGE_INTERVAL - 1)
    faites = []
    monkeypatch.setattr(sched, '_purge_old_logs', lambda: (_ for _ in ()).throw(ValueError('casse')))
    monkeypatch.setattr(sched, '_purge_cve_bornee', lambda: faites.append('retention'))
    monkeypatch.setattr(sched, '_drift_scan_all', lambda: faites.append('derive'))
    _fait_tourner(sched, monkeypatch, iterations=2)
    assert faites == ['retention', 'derive']


def test_la_boucle_arretee_rend_le_verrou_leader(sched, monkeypatch):
    _sans_effets(sched, monkeypatch)
    monkeypatch.setattr(sched, '_get_db', lambda: (_ for _ in ()).throw(RuntimeError('pas de base')))
    fermee = []

    class _ConnVerrou:
        def close(self):
            fermee.append(True)
    sched._leader_conn = _ConnVerrou()

    _fait_tourner(sched, monkeypatch, iterations=1)

    assert fermee == [True] and sched._leader_conn is None


def test_la_retention_mal_formee_est_lue_comme_le_defaut(sched, monkeypatch):
    monkeypatch.setenv('LOG_RETENTION_DAYS', '30j')
    assert sched._entier_env('LOG_RETENTION_DAYS', 0) == 0
    monkeypatch.setenv('LOG_RETENTION_DAYS', ' 45 ')
    assert sched._entier_env('LOG_RETENTION_DAYS', 0) == 45


# ── S01 : next_run persiste AVANT l'execution, dans la boucle ───────────────

def test_S01_next_run_est_persiste_avant_le_scan_dans_la_boucle(sched, monkeypatch):
    _sans_effets(sched, monkeypatch)
    planif = {'id': 7, 'name': 'nuit', 'cron_expression': '0 3 * * *'}

    def repond(sql, params):
        if 'FROM cve_scan_schedules' in sql:
            return [planif]
        return []
    base = _Base(repond)
    monkeypatch.setattr(sched, '_get_db', base)
    vu_au_lancement = []
    monkeypatch.setattr(sched, '_run_scheduled_scan', lambda s: vu_au_lancement.append(
        any(q.startswith('UPDATE cve_scan_schedules') for q, _ in base.requetes)))

    _fait_tourner(sched, monkeypatch, iterations=1)

    assert vu_au_lancement == [True], "le scan a demarre avant que next_run soit persiste"


# ── S03 / S04 : base SQLite qui evalue les requetes ─────────────────────────

class _BaseSqlite:
    def __init__(self, machines, tags=()):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.db.execute(
            "CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, port INT, "
            "user TEXT, password TEXT, root_password TEXT, platform_key_deployed INT, "
            "service_account_deployed INT, lifecycle_status TEXT, environment TEXT)")
        self.db.execute("CREATE TABLE machine_tags (machine_id INT, tag TEXT)")
        for i, (nom, statut) in enumerate(machines, start=1):
            self.db.execute("INSERT INTO machines VALUES (?,?,?,22,'u','chiffre',NULL,0,0,?,NULL)",
                            (i, nom, nom, statut))
        for mid, tag in tags:
            self.db.execute("INSERT INTO machine_tags VALUES (?,?)", (mid, tag))

    def __call__(self):
        return self

    def cursor(self, *a, **k):
        base = self

        class _Cur:
            def execute(self, sql, params=None):
                self._rows = [dict(r) for r in base.db.execute(sql.replace('%s', '?'), params or ())]

            def fetchall(self):
                return self._rows
        return _Cur()

    def commit(self):
        pass

    def close(self):
        pass


_PARC = [('actif', None), ('archive', 'archived'), ('retire', 'retiring')]


@pytest.mark.parametrize('portee', [
    {'target_type': 'tag', 'target_value': ''},
    {'target_type': 'tag', 'target_value': None},
    {'target_type': 'machines', 'target_value': ''},
    {'target_type': 'machines', 'target_value': '[]'},
    {'target_type': 'environment', 'target_value': 'prod'},
    {'target_type': '', 'target_value': None},
], ids=['tag-vide', 'tag-nul', 'machines-vide', 'machines-liste-vide', 'type-inconnu', 'type-vide'])
def test_S03_une_portee_illisible_ne_scanne_aucune_machine(sched, monkeypatch, portee):
    parc = _Parc(monkeypatch, [], {})
    monkeypatch.setattr(sched, '_get_db', _BaseSqlite(_PARC, tags=[(1, 'web')]))
    with pytest.raises(RuntimeError, match='aucune machine'):   # audit n°3, P4-16
        sched._run_scheduled_scan(_planif(**portee))
    assert parc.sessions == []


def test_TEMOIN_une_portee_lisible_scanne(sched, monkeypatch):
    parc = _Parc(monkeypatch, [], {})
    monkeypatch.setattr(sched, '_get_db', _BaseSqlite(_PARC, tags=[(1, 'web')]))
    sched._run_scheduled_scan(_planif(target_type='tag', target_value='web'))
    assert parc.sessions == ['actif']


@pytest.mark.parametrize('portee', [
    {'target_type': 'all', 'target_value': None},
    {'target_type': 'machines', 'target_value': '[1, 2, 3]'},
    {'target_type': 'tag', 'target_value': 'web'},
], ids=['all', 'machines', 'tag'])
def test_S04_les_machines_archivees_ne_sont_pas_scannees(sched, monkeypatch, portee):
    parc = _Parc(monkeypatch, [], {})
    monkeypatch.setattr(sched, '_get_db', _BaseSqlite(_PARC, tags=[(1, 'web'), (2, 'web'), (3, 'web')]))
    sched._run_scheduled_scan(_planif(**portee))
    assert sorted(parc.sessions) == ['actif', 'retire']


# ── L3-17 : l'audit SSH planifie compte ses echecs ──────────────────────────

def _audit_ssh(sched, monkeypatch, machines, rendu=None, politiques=()):
    sessions = []

    @contextlib.contextmanager
    def ssh_session(ip, *a, **k):
        sessions.append(ip)
        if ip == 'panne':
            raise OSError('connexion refusee')
        yield object()
    monkeypatch.setattr(sched, 'ssh_session', ssh_session)
    # Les VRAIES lecture et notation ; seule la machine est simulee, par ce que
    # rend `execute_as_root` : (sortie, erreur, code).
    import ssh_audit
    monkeypatch.setattr(ssh_audit, 'execute_as_root',
                        lambda c, cmd, *a, **k: rendu(cmd) if rendu else ('PermitRootLogin no\n', '', 0))
    faux_enc = types.ModuleType('encryption')

    class Encryption:
        def decrypt_password(self, v):
            return 'mdp' if v else ''
    faux_enc.Encryption = Encryption
    monkeypatch.setitem(sys.modules, 'encryption', faux_enc)

    def repond(sql, params):
        if 'FROM ssh_audit_policies WHERE machine_id IS NULL' in sql:
            return list(politiques)
        return machines if 'FROM machines' in sql else []
    base = _Base(repond)
    monkeypatch.setattr(sched, '_get_db', base)
    import routes.ssh_audit
    monkeypatch.setattr(routes.ssh_audit, 'get_db_connection', base)
    sessions_et_base = _Sessions(sessions, base)
    return sessions_et_base


class _Sessions:
    def __init__(self, sessions, base):
        self.sessions, self.base = sessions, base

    def notes(self):
        """(machine, score, note) de chaque audit enregistre."""
        return [p[:3] for q, p in self.base.requetes if q.startswith('INSERT INTO ssh_audit_results')]


def _m(nom, ip):
    return {'id': hash(nom) % 1000, 'name': nom, 'ip': ip, 'port': 22, 'user': 'u',
            'password': 'c', 'root_password': 'c', 'service_account_deployed': 0}


def test_L3_17_un_audit_ssh_a_1_sur_2_echoue(sched, monkeypatch):
    _audit_ssh(sched, monkeypatch, [_m('ok', 'ok'), _m('ko', 'panne')])
    with pytest.raises(RuntimeError, match=r'1/2 .*ko'):
        sched._run_scheduled_ssh_audit(_planif(target_type='all'))


def test_TEMOIN_un_audit_ssh_complet_reussit(sched, monkeypatch):
    parc = _audit_ssh(sched, monkeypatch, [_m('a', 'a'), _m('b', 'b')])
    sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert parc.sessions == ['a', 'b']
    assert len(parc.notes()) == 2


def test_P4_01_un_sshd_config_illisible_n_est_jamais_note(sched, monkeypatch):
    """Audit n°3 : l'elevation root echoue, `get_sshd_config` rend '' ; la chaine
    vide valait 90/100, grade A, et la machine etait comptee auditee."""
    parc = _audit_ssh(sched, monkeypatch, [_m('muette', 'muette')],
                      rendu=lambda cmd: ('', 'sudo: a password is required', 1))
    with pytest.raises(RuntimeError, match=r'0/1 .*muette .*sshd_config'):
        sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert parc.notes() == [], 'aucune note sur une configuration non lue'


def test_P4_01_l_audit_planifie_applique_les_politiques(sched, monkeypatch):
    """La meme machine ne peut pas avoir deux scores selon le chemin."""
    config = lambda cmd: ('PermitRootLogin yes\nClientAliveInterval 300\nBanner /etc/issue.net\n', '', 0)  # noqa: E731
    parc = _audit_ssh(sched, monkeypatch, [_m('a', 'a')], rendu=config)
    sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert parc.notes()[0][1] == 75, 'temoin : la directive est comptee'
    parc = _audit_ssh(sched, monkeypatch, [_m('a', 'a')], rendu=config,
                      politiques=[{'directive': 'PermitRootLogin', 'policy': 'ignore'}])
    sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert parc.notes()[0][1] == 100


def test_P4_06_l_audit_ssh_planifie_previent_les_abonnes(sched, monkeypatch):
    """Audit n°3 : seul l'audit a la demande notifiait."""
    import notify
    notes = []
    monkeypatch.setattr(notify, 'notify_subscribed', lambda **k: notes.append(k))
    _audit_ssh(sched, monkeypatch, [_m('a', 'a')],
               rendu=lambda cmd: ('PermitRootLogin yes\nPermitEmptyPasswords yes\nPasswordAuthentication yes\n', '', 0))
    sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert [n['event_type'] for n in notes] == ['ssh_audit', 'security_alert']
