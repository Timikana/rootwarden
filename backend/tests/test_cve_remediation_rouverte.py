"""
test_cve_remediation_rouverte.py - Audit n°3, P4-04.

Une remediation « resolue par un scan » dont la CVE reapparait restait resolue :
le scanner ne relisait que `open` et `in_progress`. La ligne CRITICAL gardait un
badge vert, sans suivi ni ticket. Les requetes REELLES sont executees sur SQLite.
"""
import pytest

import cve_scanner as cs
from tests.base_sqlite import BaseSqlite

DDL = """
CREATE TABLE cve_remediation (id INTEGER PRIMARY KEY, cve_id TEXT, machine_id INT,
    status TEXT, resolution_note TEXT, resolved_at TEXT);
CREATE TABLE cve_findings (cve_id TEXT, machine_id INT, cvss_score REAL);
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    # CONCAT/DATE_FORMAT n'existent pas partout en SQLite. Le format est recu tel
    # quel : le connecteur MySQL ne remplace que `%s`, il ne rend PAS `%%` en `%`.
    # Avec `%%d`, MySQL ecrivait « scan du %d/%m/%Y » dans la note.
    b.sqlite.create_function('CONCAT', -1, lambda *a: ''.join(str(x) for x in a))
    b.sqlite.create_function('DATE_FORMAT', 2, lambda d, f: '28/12/2026' if f == '%d/%m/%Y' else f'FORMAT {f}')
    for i, (cve, machine, statut) in enumerate([
            ('CVE-2024-0001', 7, 'resolved'), ('CVE-2024-0002', 7, 'resolved'),
            ('CVE-2024-0003', 7, 'open'), ('CVE-2024-0004', 7, 'accepted'),
            ('CVE-2024-0001', 8, 'resolved')], start=1):
        b.ecrit("INSERT INTO cve_remediation VALUES (?,?,?,?,'note','2026-12-01')",
                (i, cve, machine, statut))
    b.ecrit("INSERT INTO cve_findings VALUES ('CVE-2024-0003', 7, 9.8)")
    monkeypatch.setattr(cs.mysql.connector, 'connect', b.connexion)
    return b


def _statuts(base):
    return {r['id']: r['status'] for r in base.lit('SELECT id, status FROM cve_remediation')}


def test_une_cve_resolue_et_redetectee_est_rouverte(base):
    cs._suit_remediations(7, 'srv-prod', {'CVE-2024-0001', 'CVE-2024-0003', 'CVE-2024-0004'},
                          7.0, complet=True)
    assert _statuts(base) == {1: 'open', 2: 'resolved', 3: 'open', 4: 'accepted', 5: 'resolved'}
    ligne = base.lit('SELECT * FROM cve_remediation WHERE id = 1')[0]
    assert ligne['resolved_at'] is None
    assert 'note' in ligne['resolution_note'] and 'Rouverte' in ligne['resolution_note']
    assert 'au scan du 28/12/2026]' in ligne['resolution_note']


def test_un_scan_incomplet_rouvre_mais_ne_resout_rien(base):
    cs._suit_remediations(7, 'srv-prod', {'CVE-2024-0002'}, 7.0, complet=False)
    assert _statuts(base)[2] == 'open'
    assert _statuts(base)[3] == 'open', 'absente d un scan incomplet : on ne sait pas'


def test_temoin_un_scan_complet_resout_toujours_ce_qui_a_disparu(base):
    cs._suit_remediations(7, 'srv-prod', set(), 7.0, complet=True)
    assert _statuts(base) == {1: 'resolved', 2: 'resolved', 3: 'resolved', 4: 'accepted', 5: 'resolved'}
    assert 'au scan du 28/12/2026]' in base.lit('SELECT * FROM cve_remediation WHERE id = 3')[0]['resolution_note']
