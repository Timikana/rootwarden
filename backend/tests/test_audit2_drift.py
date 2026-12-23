"""
test_audit2_drift.py - Audit n°2, L2-27 : le calcul de derive, execute sur SQLite.

La derive sudo comparait des NOMBRES (desire contre deploye) : deux comptes
differents en meme nombre donnaient « ok ». `machines_with_drift` additionnait
des categories, pas des machines. Aucun test ne couvrait le calcul (mutations
L51, L54) et le refus de `drift_scan` etait obtenu par le ROLE, jamais par la
permission (D28).
"""
import pytest

import routes.drift as dr
from tests.base_sqlite import BaseSqlite

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module au compte role 2 (ADMIN_ID).
pytestmark = pytest.mark.accorde('can_view_compliance')


DDL = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, lifecycle_status TEXT);
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, active INTEGER DEFAULT 1);
CREATE TABLE user_machine_access (user_id INTEGER, machine_id INTEGER, sudo_preset TEXT);
CREATE TABLE server_user_inventory (id INTEGER PRIMARY KEY, machine_id INTEGER, username TEXT);
CREATE TABLE server_user_sudo_policies (machine_id INTEGER, server_user_id INTEGER,
    enabled INTEGER, preset TEXT DEFAULT 'apt_only', origine TEXT DEFAULT 'deploiement');
CREATE TABLE ssh_audit_results (machine_id INTEGER, grade TEXT, created_at TEXT);
CREATE TABLE fail2ban_status (server_id INTEGER, installed INTEGER, running INTEGER);
CREATE TABLE config_drift (machine_id INTEGER, category TEXT, status TEXT, detail TEXT,
    checked_at TEXT, UNIQUE (machine_id, category));
INSERT INTO machines VALUES (1, 'srv-prod-a', NULL);
INSERT INTO machines VALUES (2, 'srv-prod-b', NULL);
INSERT INTO machines VALUES (3, 'srv-archive', 'archived');
INSERT INTO users (id, name) VALUES (20, 'alice');
INSERT INTO users (id, name) VALUES (21, 'bob');
INSERT INTO server_user_inventory VALUES (7, 1, 'alice');
INSERT INTO server_user_inventory VALUES (8, 1, 'bob');
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(dr, 'get_db_connection', b.connexion)
    return b


def _sudo(base, desires=(), deployes=(), machine=1):
    ids = {'alice': (20, 7), 'bob': (21, 8)}
    for nom in desires:
        base.ecrit("INSERT INTO user_machine_access VALUES (?, ?, 'apt_only')",
                   (ids[nom][0], machine))
    for nom in deployes:
        base.ecrit("INSERT INTO server_user_sudo_policies (machine_id, server_user_id, enabled) VALUES (?, ?, 1)",
                   (machine, ids[nom][1]))


def _statut(base, categorie, machine=1):
    curseur = base.connexion().cursor(dictionary=True)
    constat, = [f for f in dr._compute_machine_drift(curseur, machine)
                if f['category'] == categorie]
    return constat


class TestDeriveSudo:
    def test_memes_nombres_comptes_differents_est_une_derive(self, base):
        """LE DEFAUT : 1 desire (alice), 1 deploye (bob) -> « ok » auparavant."""
        _sudo(base, desires=['alice'], deployes=['bob'])
        constat = _statut(base, 'sudo')
        assert constat['status'] == 'drift'
        assert 'alice' in constat['detail'] and 'bob' in constat['detail']

    def test_temoin_memes_comptes(self, base):
        _sudo(base, desires=['alice', 'bob'], deployes=['bob', 'alice'])
        assert _statut(base, 'sudo')['status'] == 'ok'

    def test_un_preset_none_n_est_pas_desire(self, base):
        base.ecrit("INSERT INTO user_machine_access VALUES (20, 1, 'none')")
        assert _statut(base, 'sudo')['status'] == 'ok'

    def test_une_politique_desactivee_n_est_pas_deployee(self, base):
        _sudo(base, desires=['alice'])
        base.ecrit("INSERT INTO server_user_sudo_policies (machine_id, server_user_id, enabled) VALUES (1, 7, 0)")
        assert _statut(base, 'sudo')['status'] == 'drift'

    # ── Audit n°3, P2-10 : deux ecrans, un seul fichier (`magasin_sudo`)

    def test_une_politique_de_l_ecran_politiques_n_est_pas_une_derive(self, base):
        _sudo(base, deployes=['alice'])
        assert _statut(base, 'sudo')['status'] == 'drift'      # temoin : origine deploiement
        base.ecrit("UPDATE server_user_sudo_policies SET origine = 'politiques', preset = 'custom'")
        assert _statut(base, 'sudo')['status'] == 'ok'
        _sudo(base, desires=['alice'])                          # Permissions demande autre chose
        assert _statut(base, 'sudo')['status'] == 'ok'

    def test_un_prereglage_change_depuis_le_deploiement_est_une_derive(self, base):
        _sudo(base, desires=['alice'], deployes=['alice'])
        base.ecrit("UPDATE user_machine_access SET sudo_preset = 'read_logs'")
        constat = _statut(base, 'sudo')
        assert constat['status'] == 'drift' and 'prereglage modifie depuis : alice' in constat['detail']

    @pytest.mark.parametrize('origine', ['politiques', 'deploiement'])
    def test_un_compte_desactive(self, base, origine):
        """Rien n'est voulu pour lui : seule une politique encore en place est une derive."""
        _sudo(base, desires=['alice'])
        base.ecrit("UPDATE users SET active = 0 WHERE name = 'alice'")
        assert _statut(base, 'sudo')['status'] == 'ok'
        _sudo(base, deployes=['alice'])
        base.ecrit("UPDATE server_user_sudo_policies SET origine = ?", (origine,))
        assert 'non desiree(s) : alice' in _statut(base, 'sudo')['detail']

    def test_l_autre_machine_ne_compte_pas(self, base):
        _sudo(base, desires=['alice'], deployes=['alice'], machine=2)
        assert _statut(base, 'sudo', machine=1)['status'] == 'ok'
        _sudo(base, desires=['bob'], machine=1)
        assert _statut(base, 'sudo', machine=1)['status'] == 'drift'


class TestDeriveSshdEtFail2ban:
    @pytest.mark.parametrize('grade, attendu', [('C', 'drift'), ('D', 'drift'), ('F', 'drift'),
                                                ('A', 'ok'), ('B', 'ok')])
    def test_grade(self, grade, attendu, base):
        base.ecrit("INSERT INTO ssh_audit_results VALUES (1, ?, '2026-01-01 00:00:00')", (grade,))
        assert _statut(base, 'sshd')['status'] == attendu

    def test_le_dernier_audit_fait_foi(self, base):
        base.ecrit("INSERT INTO ssh_audit_results VALUES (1, 'F', '2026-01-01 00:00:00')")
        base.ecrit("INSERT INTO ssh_audit_results VALUES (1, 'A', '2026-02-01 00:00:00')")
        assert _statut(base, 'sshd')['status'] == 'ok'

    def test_jamais_audite(self, base):
        assert _statut(base, 'sshd')['status'] == 'unknown'

    @pytest.mark.parametrize('installe, actif, attendu', [(None, None, 'drift'), (0, 0, 'drift'),
                                                          (1, 0, 'drift'), (1, 1, 'ok')])
    def test_fail2ban(self, installe, actif, attendu, base):
        if installe is not None:
            base.ecrit("INSERT INTO fail2ban_status VALUES (1, ?, ?)", (installe, actif))
        assert _statut(base, 'fail2ban')['status'] == attendu


class TestScanDuParc:
    def test_machines_with_drift_compte_des_machines(self, client, admin_headers, mock_db,
                                                     base):
        # machine 1 : trois categories en derive ; machine 2 : aucune.
        _sudo(base, desires=['alice'])
        base.ecrit("INSERT INTO ssh_audit_results VALUES (1, 'F', '2026-01-01 00:00:00')")
        base.ecrit("INSERT INTO ssh_audit_results VALUES (2, 'A', '2026-01-01 00:00:00')")
        base.ecrit("INSERT INTO fail2ban_status VALUES (2, 1, 1)")

        corps = client.post('/drift/scan_all', headers=admin_headers).get_json()

        assert corps['scanned'] == 2, "la machine archivee n'est pas scannee"
        assert corps['machines_with_drift'] == 1
        assert corps['categories_in_drift'] == 3
        persistes = base.lit("SELECT machine_id, status FROM config_drift "
                             "WHERE status = 'drift' ORDER BY machine_id")
        assert [p['machine_id'] for p in persistes] == [1, 1, 1]


def _sans_permission(mock_db, *permissions):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        ligne = original()
        if permissions and 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions}}
        return ligne
    curseur.fetchone = fetchone


class TestGardeDuScan:
    """D28 : une variable a la fois — la permission, le role restant 2."""

    def test_role_2_sans_permission_refuse(self, client, admin_headers, mock_db, base):
        _sans_permission(mock_db, 'can_view_compliance')
        r = client.post('/drift/scan', headers=admin_headers, json={'machine_id': 1})
        assert r.status_code == 403
        assert base.lit('SELECT * FROM config_drift') == []

    def test_temoin_role_2_porteur(self, client, admin_headers, mock_db, base):
        _sans_permission(mock_db)
        r = client.post('/drift/scan', headers=admin_headers, json={'machine_id': 1})
        assert r.status_code == 200
        assert len(base.lit('SELECT * FROM config_drift')) == 3
