"""
test_audit3_contrat_ecran_audit_ssh.py - Audit n°3, P5-03.

L'ecran d'audit SSH lisait `fleet`, `audit` et `scan_date`, trois champs que ces
routes ne rendent pas ; ses bancs d'essai les fabriquaient. Ce test tient le
contrat cote PRODUCTEUR : les champs que `audit-ssh.js` lit sont bien rendus.
"""
import pytest

from tests.base_sqlite import BaseSqlite

pytestmark = pytest.mark.accorde('can_audit_ssh')

DDL = """
CREATE TABLE machines (id INTEGER, name TEXT, ip TEXT, lifecycle_status TEXT);
CREATE TABLE ssh_audit_results (id INTEGER, machine_id INT, score INT, grade TEXT, critical_count INT,
    high_count INT, medium_count INT, low_count INT, findings_json TEXT, ssh_version TEXT,
    audited_at TEXT, audited_by TEXT);
CREATE TABLE ssh_audit_policies (id INTEGER, machine_id INT, directive TEXT, policy TEXT, reason TEXT,
    updated_by TEXT, updated_at TEXT);
INSERT INTO machines VALUES (1, 'srv-prod', '192.0.2.1', NULL);
INSERT INTO ssh_audit_results VALUES (5, 1, 65, 'C', 1, 0, 1, 0, '[]', 'OpenSSH_9.2p1', NULL, '1');
INSERT INTO ssh_audit_policies VALUES (1, NULL, 'PermitRootLogin', 'audit', NULL, '1', NULL);
"""


@pytest.mark.parametrize('route,liste,champs', [
    ('/ssh-audit/fleet', 'results', ('name', 'ip', 'score', 'grade', 'critical_count', 'last_scan')),
    ('/ssh-audit/results?machine_id=1', 'results', ('score', 'grade', 'audited_at', 'low_count')),
    ('/ssh-audit/policies?machine_id=1', 'policies', ('directive', 'policy', 'reason')),
])
def test_les_champs_lus_par_l_ecran_sont_rendus(client, admin_headers, monkeypatch, mock_db, route, liste, champs):
    import routes.ssh_audit as ra
    base = BaseSqlite(DDL)
    monkeypatch.setattr(ra, 'get_db_connection', base.connexion)
    r = client.get(route, headers=admin_headers)
    assert r.status_code == 200, r.get_json()
    ligne = r.get_json()[liste][0]
    assert set(champs) <= set(ligne), sorted(ligne)
    assert ligne.get('policy', 'audit') in ('audit', 'ignore')

