"""
Audit n°3 : une politique d'audit SSH enregistree est celle qui s'applique.

La table a la forme des migrations 021 et 082 : `machine_id` NULL y vaut « tout le
parc », et un index UNIQUE ne compare pas deux NULL.
"""
import pytest

import routes.ssh_audit as sa
from tests.base_sqlite import BaseSqlite

pytestmark = pytest.mark.accorde('can_audit_ssh')

DDL = """
CREATE TABLE ssh_audit_policies (id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id INTEGER,
    directive TEXT NOT NULL, policy TEXT NOT NULL DEFAULT 'audit', reason TEXT, updated_by TEXT,
    updated_at TEXT, UNIQUE (machine_id, directive));
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(sa, 'get_db_connection', b.connexion)
    monkeypatch.setattr(sa, '_log_audit_action', lambda *a, **k: None)
    monkeypatch.setattr(sa, '_auteur', lambda: 'chef')
    return b


def _pose(client, entetes, politique, machine=None):
    corps = {'directive': 'X11Forwarding', 'policy': politique}
    if machine:
        corps['machine_id'] = machine
    r = client.post('/ssh-audit/policies', headers=entetes, json=corps)
    assert r.status_code == 200 and r.get_json()['success'] is True, r.get_json()


def test_changer_une_politique_globale_remplace_l_ancienne(client, admin_headers, mock_db, base):
    for politique in ('ignore', 'audit', 'ignore'):
        _pose(client, admin_headers, politique)
        assert base.lit('SELECT policy FROM ssh_audit_policies') == [{'policy': politique}]
        assert sa._load_policies(7) == {'X11Forwarding': politique}


def test_celle_d_une_machine_l_emporte_et_laisse_la_globale(client, admin_headers, mock_db, base):
    _pose(client, admin_headers, 'ignore')
    _pose(client, admin_headers, 'audit', machine=7)
    assert sa._load_policies(7) == {'X11Forwarding': 'audit'}
    assert sa._load_policies(8) == {'X11Forwarding': 'ignore'}


def test_une_lecture_impossible_se_voit_au_journal(monkeypatch, caplog):
    def panne():
        raise RuntimeError('colonne inconnue')
    monkeypatch.setattr(sa, 'get_db_connection', panne)
    with caplog.at_level('WARNING'):
        assert sa._load_policies(7) == {}
    assert "Politiques d'audit SSH illisibles" in caplog.text
