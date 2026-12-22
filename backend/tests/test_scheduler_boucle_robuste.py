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

def _audit_ssh(sched, monkeypatch, machines):
    sessions = []

    @contextlib.contextmanager
    def ssh_session(ip, *a, **k):
        sessions.append(ip)
        if ip == 'panne':
            raise OSError('connexion refusee')
        yield object()
    monkeypatch.setattr(sched, 'ssh_session', ssh_session)
    faux_audit = types.ModuleType('ssh_audit')
    faux_audit.get_sshd_config = lambda c, r: 'PermitRootLogin no'
    faux_audit.get_ssh_version = lambda c, r: 'OpenSSH_9'
    faux_audit.audit_sshd_config = lambda cfg: {
        'score': 90, 'grade': 'A', 'counts': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0},
        'findings': []}
    monkeypatch.setitem(sys.modules, 'ssh_audit', faux_audit)
    faux_enc = types.ModuleType('encryption')

    class Encryption:
        def decrypt_password(self, v):
            return 'mdp' if v else ''
    faux_enc.Encryption = Encryption
    monkeypatch.setitem(sys.modules, 'encryption', faux_enc)

    def repond(sql, params):
        return machines if 'FROM machines' in sql else []
    monkeypatch.setattr(sched, '_get_db', _Base(repond))
    return sessions


def _m(nom, ip):
    return {'id': hash(nom) % 1000, 'name': nom, 'ip': ip, 'port': 22, 'user': 'u',
            'password': 'c', 'root_password': 'c', 'service_account_deployed': 0}


def test_L3_17_un_audit_ssh_a_1_sur_2_echoue(sched, monkeypatch):
    _audit_ssh(sched, monkeypatch, [_m('ok', 'ok'), _m('ko', 'panne')])
    with pytest.raises(RuntimeError, match=r'1/2 .*ko'):
        sched._run_scheduled_ssh_audit(_planif(target_type='all'))


def test_TEMOIN_un_audit_ssh_complet_reussit(sched, monkeypatch):
    sessions = _audit_ssh(sched, monkeypatch, [_m('a', 'a'), _m('b', 'b')])
    sched._run_scheduled_ssh_audit(_planif(target_type='all'))
    assert sessions == ['a', 'b']
