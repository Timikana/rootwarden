"""
test_audit3_reactivation_planif.py - Audit n°3.

P4-11 : reactiver une planification suspendue la lancait dans la minute, parce que
        `next_run` datait d'avant la suspension.
P4-15 : l'audit SSH ne comparait que les DEUX prochaines occurrences.
Les requetes REELLES sont executees sur SQLite.
"""
from datetime import datetime, timedelta

import pytest

from tests.base_sqlite import BaseSqlite

pytestmark = pytest.mark.accorde('can_audit_ssh', 'can_scan_cve')

DDL = """
CREATE TABLE ssh_audit_schedules (id INTEGER PRIMARY KEY, name TEXT, cron_expression TEXT,
    target_type TEXT, target_value TEXT, enabled INT DEFAULT 1, last_run TEXT, next_run TEXT, created_by INT);
CREATE TABLE cve_scan_schedules (id INTEGER PRIMARY KEY, name TEXT, cron_expression TEXT, min_cvss REAL,
    scan_source TEXT, target_type TEXT, target_value TEXT, enabled INT DEFAULT 1, last_run TEXT, next_run TEXT);
"""


@pytest.fixture
def base(monkeypatch, mock_db):
    import routes.cve
    import routes.ssh_audit
    b = BaseSqlite(DDL)
    monkeypatch.setattr(routes.ssh_audit, 'get_db_connection', b.connexion)
    monkeypatch.setattr(routes.cve, 'get_db_connection', b.connexion)
    return b


def _pose(base, table, actif, echeance, cron='0 3 * * *'):
    base.ecrit(f"INSERT INTO {table} (id, name, cron_expression, target_type, target_value, enabled, next_run) "
               "VALUES (1, 'nuit', ?, 'tag', 'web', ?, ?)", (cron, actif, echeance))


def _etat(base, table):
    return base.lit(f'SELECT enabled, next_run FROM {table}')[0]


def _due(base, table):
    """Le predicat du planificateur (`_scans_planifies`)."""
    return base.lit(f"SELECT 1 FROM {table} WHERE enabled = 1 AND (next_run IS NULL OR next_run <= ?)",
                    (datetime.now(),)) != []


BASCULES = pytest.mark.parametrize('table,bascule', [
    ('ssh_audit_schedules', lambda c, h, actif: c.post('/ssh-audit/schedules/1/toggle', headers=h)),
    ('cve_scan_schedules', lambda c, h, actif: c.put('/cve_schedules/1', headers=h, json={'enabled': actif})),
], ids=['audit-ssh', 'cve'])


@BASCULES
def test_reactiver_ne_lance_rien_tout_de_suite(client, admin_headers, base, table, bascule):
    _pose(base, table, 0, datetime.now() - timedelta(days=14))
    r = bascule(client, admin_headers, True)
    assert r.status_code == 200, r.get_json()
    assert _etat(base, table)['enabled'] == 1
    assert not _due(base, table), _etat(base, table)
    assert _etat(base, table)['next_run'][11:16] == '03:00', 'l echeance suit l expression'


@BASCULES
def test_suspendre_ne_touche_pas_l_echeance(client, admin_headers, base, table, bascule):
    _pose(base, table, 1, '2026-12-24 03:00:00')
    assert bascule(client, admin_headers, False).status_code == 200
    assert _etat(base, table) == {'enabled': 0, 'next_run': '2026-12-24 03:00:00'}


def test_temoin_une_ligne_deja_active_garde_son_echeance(client, admin_headers, base):
    """Recalculer ici sauterait une echeance due que le planificateur va prendre."""
    _pose(base, 'cve_scan_schedules', 1, '2026-12-01 03:00:00')
    assert client.put('/cve_schedules/1', headers=admin_headers, json={'enabled': True}).status_code == 200
    assert _etat(base, 'cve_scan_schedules')['next_run'] == '2026-12-01 03:00:00'


@BASCULES
def test_une_expression_illisible_ne_se_reactive_pas(client, admin_headers, base, table, bascule):
    _pose(base, table, 0, None, cron='pas un cron')
    assert bascule(client, admin_headers, True).status_code == 400
    assert _etat(base, table)['enabled'] == 0, 'une ligne active sans echeance partirait dans la minute'


def test_P4_15_deux_minutes_voisines_sont_refusees_a_toute_heure(client, admin_headers, base):
    """L'expression est choisie pour que le GRAND ecart vienne en premier."""
    n = datetime.now()
    if n.minute == 59:
        n -= timedelta(minutes=1)
    corps = {'name': 'x', 'target_type': 'tag', 'target_value': 'web',
             'cron_expression': f'{n.minute},{n.minute + 1} {n.hour} * * *'}
    r = client.post('/ssh-audit/schedules', headers=admin_headers, json=corps)
    assert r.status_code == 400 and '10 minutes' in r.get_json()['message']
    corps['cron_expression'] = '0,30 3 * * *'
    assert client.post('/ssh-audit/schedules', headers=admin_headers, json=corps).status_code == 200, 'temoin'
