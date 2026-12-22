"""
test_audit2_divers.py - Audit n°2 : groupes, maintenance, recherche, tickets, Docker.

L2-32 : les actions de masse d'un groupe partaient aussi sur les machines
        archivees.
L2-33 : `%` et `_` du terme de recherche etaient des jokers involontaires.
L2-23 : `float(min_cvss)`, `.strip()` / `_clean_days` sur un non-texte, `ref`
        de ticket non bornee : 500 HTML.
L2-30 : `docker/scan_all` relayait `str(e)` de n'importe quelle exception.
RAPPORT-L2 §4 : D27, D29, D30, D31, D32, D34 (gardes), L53 (`_TIME_RE`), et le
test de recherche « injection » qui mesurait la base simulee, pas la requete.
Les requetes sont executees sur SQLite (`base_sqlite`).
"""
import json
import threading

import pytest

import routes.docker as rd
import routes.groups as rg
import routes.maintenance as rm
import routes.search as rs
import routes.tickets as rt
from tests.base_sqlite import BaseSqlite
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_admin_portal'),
              pytest.mark.accorde('can_admin_portal', a=UTILISATEUR_ID)]


SECRET = "1045 (28000): Access denied for user 'rootwarden'@'db-interne'"


def _gardes(mock_db, *permissions_retirees, acces=True):
    """Seule la variable nommee change : permission retiree, ou perimetre."""
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,) if acces else None
        ligne = original()
        if permissions_retirees and 'from permissions' in curseur._last_query \
                and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions_retirees}}
        return ligne
    curseur.fetchone = fetchone


# ═════════════════════════════════════════════════════════════════════════════
# 1. Groupes — L2-32, L2-23, D29
# ═════════════════════════════════════════════════════════════════════════════

DDL_GROUPES = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, environment TEXT, criticality TEXT,
    network_type TEXT, lifecycle_status TEXT);
CREATE TABLE machine_tags (machine_id INTEGER, tag TEXT);
CREATE TABLE machine_groups (id INTEGER PRIMARY KEY, name TEXT, group_type TEXT, filters TEXT);
CREATE TABLE machine_group_members (group_id INTEGER, machine_id INTEGER);
INSERT INTO machines VALUES (1, 'srv-prod-a', 'PROD', 'CRITIQUE', 'INTERNE', NULL);
INSERT INTO machines VALUES (2, 'srv-dev', 'DEV', 'NON CRITIQUE', 'INTERNE', 'active');
INSERT INTO machines VALUES (3, 'srv-archive', 'PROD', 'CRITIQUE', 'INTERNE', 'archived');
INSERT INTO machine_groups VALUES (1, 'statique', 'static', NULL);
INSERT INTO machine_groups VALUES (2, 'prod', 'dynamic', '{"environment": ["PROD"]}');
INSERT INTO machine_groups VALUES (3, 'archives', 'static', NULL);
INSERT INTO machine_group_members VALUES (1, 1);
INSERT INTO machine_group_members VALUES (1, 2);
INSERT INTO machine_group_members VALUES (1, 3);
INSERT INTO machine_group_members VALUES (3, 3);
"""


class TestGroupes:
    @pytest.fixture
    def banc(self, monkeypatch):
        base = BaseSqlite(DDL_GROUPES)
        monkeypatch.setattr(rg, 'get_db_connection', base.connexion)
        lances, fini = [], threading.Event()

        def run_bulk(action, ids, min_cvss, user_id):
            lances.append((action, list(ids), min_cvss))
            fini.set()
        monkeypatch.setattr(rg, '_run_bulk', run_bulk)
        return {'lances': lances, 'fini': fini}

    def _lance(self, client, headers, groupe, **corps):
        return client.post(f'/groups/{groupe}/run', headers=headers,
                           json={'action': 'drift_scan', **corps})

    @pytest.mark.parametrize('groupe, attendu', [(1, [1, 2]), (2, [1])])
    def test_les_archivees_sont_ecartees_de_l_action(self, groupe, attendu, client,
                                                     admin_headers, mock_db, banc):
        r = self._lance(client, admin_headers, groupe)
        assert r.status_code == 200 and r.get_json()['queued'] == len(attendu)
        assert banc['fini'].wait(5)
        assert banc['lances'][0][1] == attendu

    def test_groupe_d_archivees_seules(self, client, admin_headers, mock_db, banc):
        assert self._lance(client, admin_headers, 3).status_code == 400
        assert banc['lances'] == []

    @pytest.mark.parametrize('corps', [{'min_cvss': 'abc'}, {'min_cvss': [1]},
                                       {'action': ['drift_scan']}])
    def test_entree_invalide_rend_400(self, corps, client, admin_headers, mock_db, banc):
        assert self._lance(client, admin_headers, 1, **corps).status_code == 400
        assert banc['lances'] == []

    def test_d29_role_1_refuse(self, client, user_headers, mock_db, banc):
        _gardes(mock_db)
        assert self._lance(client, user_headers, 1).status_code == 403
        assert banc['lances'] == []


# ═════════════════════════════════════════════════════════════════════════════
# 2. Maintenance — L2-23, L53, D30, D31
# ═════════════════════════════════════════════════════════════════════════════

DDL_FENETRES = """
CREATE TABLE maintenance_windows (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, scope TEXT,
    machine_id INTEGER, days TEXT, start_time TEXT, end_time TEXT, enabled INTEGER,
    created_by INTEGER);
"""
FENETRE = {'name': 'nuit', 'days': [1, 2], 'start_time': '02:00', 'end_time': '04:00'}


class TestMaintenance:
    @pytest.fixture
    def base(self, monkeypatch):
        b = BaseSqlite(DDL_FENETRES)
        monkeypatch.setattr(rm, 'get_db_connection', b.connexion)
        return b

    def _cree(self, client, headers, **corps):
        return client.post('/maintenance/windows', headers=headers, json={**FENETRE, **corps})

    @pytest.mark.parametrize('debut, fin', [('25:00', '04:00'), ('02:60', '04:00'),
                                            ('0200', '04:00'), ('02:00', '4h'),
                                            ('02:00:00', '04:00'), ('2:0', '04:00'), ('', '04:00')])
    def test_l53_heure_invalide(self, debut, fin, client, admin_headers, mock_db, base):
        r = self._cree(client, admin_headers, start_time=debut, end_time=fin)
        assert r.status_code == 400
        assert base.lit('SELECT * FROM maintenance_windows') == []

    def test_temoin_fenetre_ecrite(self, client, admin_headers, mock_db, base):
        assert self._cree(client, admin_headers).status_code == 200
        ligne, = base.lit('SELECT days, start_time, end_time FROM maintenance_windows')
        assert ligne == {'days': '1,2', 'start_time': '02:00:00', 'end_time': '04:00:00'}

    @pytest.mark.parametrize('corps', [
        {'name': 5}, {'start_time': 200}, {'days': 5}, {'days': ['²', '1']},
        {'days': {'1': 1}},
    ])
    def test_l2_23_types(self, corps, client, admin_headers, mock_db, base):
        r = self._cree(client, admin_headers, **corps)
        assert r.status_code in (200, 400)       # jamais un 500
        if corps.get('days') == ['²', '1']:
            assert base.lit('SELECT days FROM maintenance_windows') == [{'days': '1'}]

    @pytest.mark.parametrize('corps', [{'name': 5}, {'start_time': 200}, {'days': 7}])
    def test_l2_23_mise_a_jour(self, corps, client, admin_headers, mock_db, base):
        base.ecrit("INSERT INTO maintenance_windows (name, days, start_time, end_time) "
                   "VALUES ('nuit', '1', '02:00:00', '04:00:00')")
        r = client.put('/maintenance/windows/1', headers=admin_headers, json=corps)
        assert r.status_code in (200, 400)
        assert base.lit('SELECT name, days FROM maintenance_windows') == [
            {'name': 'nuit', 'days': '1'}]

    def test_d30_role_1_refuse(self, client, user_headers, mock_db, base):
        _gardes(mock_db)
        assert self._cree(client, user_headers).status_code == 403
        assert base.lit('SELECT * FROM maintenance_windows') == []

    @pytest.mark.parametrize('acces, attendu', [(False, 403), (True, 200)])
    def test_d31_check_window_perimetre(self, acces, attendu, client, user_headers,
                                        mock_db, monkeypatch):
        _gardes(mock_db, acces=acces)
        monkeypatch.setattr(rm.mw, 'is_allowed', lambda mid, role=None: (True, 'no-window'))
        r = client.get('/maintenance/check?machine_id=5', headers=user_headers)
        assert r.status_code == attendu


# ═════════════════════════════════════════════════════════════════════════════
# 3. Recherche — L2-33, D34
# ═════════════════════════════════════════════════════════════════════════════

DDL_RECHERCHE = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, environment TEXT);
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT, role_id INTEGER);
CREATE TABLE cve_findings (cve_id TEXT, package_name TEXT, severity TEXT);
CREATE TABLE tickets (id INTEGER PRIMARY KEY, summary TEXT, source TEXT, ref TEXT);
CREATE TABLE user_logs (id INTEGER PRIMARY KEY, action TEXT, created_at TEXT, user_id INTEGER);
INSERT INTO machines VALUES (1, 'srv_prod', '192.0.2.1', 'PROD');
INSERT INTO machines VALUES (2, 'srvXprod', '192.0.2.2', 'PROD');
INSERT INTO machines VALUES (3, 'web-100%', '192.0.2.3', 'PROD');
INSERT INTO machines VALUES (4, 'web-1000', '192.0.2.4', 'PROD');
INSERT INTO machines VALUES (5, 'a|b', '192.0.2.5', 'PROD');
"""


class TestRecherche:
    @pytest.fixture
    def base(self, monkeypatch):
        b = BaseSqlite(DDL_RECHERCHE)
        monkeypatch.setattr(rs, 'get_db_connection', b.connexion)
        return b

    def _machines(self, client, headers, terme):
        r = client.get('/search', headers=headers, query_string={'q': terme})
        return sorted(m['label'] for m in r.get_json()['results']['machines'])

    @pytest.mark.parametrize('terme, attendu', [
        ('srv_prod', ['srv_prod']),          # `_` n'est plus un joker
        ('100%', ['web-100%']),              # `%` n'est plus un joker
        ('%%', []),
        ('a|b', ['a|b']),                    # le caractere d'echappement lui-meme
        ('srv', ['srvXprod', 'srv_prod']),   # temoin : la recherche trouve
    ])
    def test_jokers_litteraux(self, terme, attendu, client, admin_headers, mock_db, base):
        assert self._machines(client, admin_headers, terme) == sorted(attendu)

    def test_terme_borne(self, client, admin_headers, mock_db, base):
        r = client.get('/search', headers=admin_headers, query_string={'q': 'x' * 500})
        assert len(r.get_json()['query']) == rs._TERME_MAX

    def test_d34_role_2_sans_permission(self, client, admin_headers, mock_db, base):
        _gardes(mock_db, 'can_admin_portal')
        assert client.get('/search?q=srv', headers=admin_headers).status_code == 403

    def test_d34_temoin(self, client, admin_headers, mock_db, base):
        _gardes(mock_db)
        assert client.get('/search?q=srv', headers=admin_headers).status_code == 200


# ═════════════════════════════════════════════════════════════════════════════
# 4. Tickets — L2-23, D32
# ═════════════════════════════════════════════════════════════════════════════

DDL_TICKETS = """
CREATE TABLE tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, ref TEXT,
    machine_id INTEGER, provider TEXT, external_id TEXT, external_url TEXT, summary TEXT,
    created_by INTEGER);
"""


class TestTickets:
    @pytest.fixture
    def base(self, monkeypatch):
        b = BaseSqlite(DDL_TICKETS)
        monkeypatch.setattr(rt, 'get_db_connection', b.connexion)
        monkeypatch.setattr(rt.ticketing, 'is_enabled', lambda: False)
        return b

    def _cree(self, client, headers, **corps):
        return client.post('/tickets', headers=headers,
                           json={'source': 'cve', 'ref': 'CVE-2026-0001', **corps})

    @pytest.mark.parametrize('corps', [{'ref': 'C' * 65}, {'ref': 5}, {'source': 5},
                                       {'summary': ['x']}, {'description': {'a': 1}}])
    def test_entree_invalide_rend_400(self, corps, client, admin_headers, mock_db, base):
        assert self._cree(client, admin_headers, **corps).status_code == 400
        assert base.lit('SELECT * FROM tickets') == []

    def test_temoin_ref_a_la_borne_et_dedup(self, client, admin_headers, mock_db, base):
        ref = 'C' * 64
        premier = self._cree(client, admin_headers, ref=ref).get_json()
        second = self._cree(client, admin_headers, ref=ref).get_json()
        assert premier['deduped'] is False and second['deduped'] is True
        assert len(base.lit('SELECT * FROM tickets')) == 1

    def test_d32_role_2_sans_permission(self, client, admin_headers, mock_db, base):
        _gardes(mock_db, 'can_admin_portal')
        assert self._cree(client, admin_headers).status_code == 403
        assert base.lit('SELECT * FROM tickets') == []


# ═════════════════════════════════════════════════════════════════════════════
# 5. Docker — L2-30, D27
# ═════════════════════════════════════════════════════════════════════════════

class TestDockerScanAll:
    @pytest.fixture
    def parc(self, mock_db, monkeypatch):
        import docker_monitor
        mock_db._cursor._results = [{'id': 1, 'name': 'srv-a'}, {'id': 2, 'name': 'srv-b'},
                                    {'id': 3, 'name': 'srv-c'}]
        scannees = []

        def scan(m):
            scannees.append(m['id'])
            if m['id'] == 1:
                raise RuntimeError(SECRET)
            if m['id'] == 2:
                raise docker_monitor.ScanDockerEchoue('docker ps : permission denied')
            return {'containers': 0}
        monkeypatch.setattr(rd, '_scan_machine', scan)
        return scannees

    def _flux(self, client, headers):
        r = client.post('/docker/scan_all', headers=headers)
        return r, [json.loads(l) for l in r.get_data(as_text=True).splitlines() if l]

    def test_l2_30_la_cause_interne_reste_au_journal(self, client, admin_headers, parc):
        _, lignes = self._flux(client, admin_headers)
        par_machine = {l.get('machine_id'): l for l in lignes if l['type'] == 'error'}
        assert 'Access denied' not in par_machine[1]['message']
        assert par_machine[2]['message'] == 'docker ps : permission denied', \
            "temoin : l'echec du scan lui-meme reste dit"
        assert [l['type'] for l in lignes] == ['error', 'error', 'done']

    def test_d27_role_1_refuse(self, client, user_headers, mock_db, parc):
        _gardes(mock_db)
        r, _ = self._flux(client, user_headers)
        assert r.status_code == 403
        assert parc == []
