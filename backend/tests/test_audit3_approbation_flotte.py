"""
Audit n°3 : un geste de FLOTTE se fait approuver.

La rotation de la cle de plateforme ne vise aucune machine. Sa demande partait avec
`machine_id = 0`, que la cle etrangere d'`approval_requests` refuse : la route
rendait 500 des qu'un second administrateur existait. Les tests ne le voyaient pas,
leur table n'avait pas la cle etrangere ; celle-ci l'a.
"""
from datetime import datetime

import pytest

import approvals
from config import Config
from tests.base_sqlite import BaseSqlite

DDL = """
PRAGMA foreign_keys = ON;
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role_id INTEGER, active INTEGER);
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT);
CREATE TABLE permissions (user_id INTEGER PRIMARY KEY, can_admin_portal INTEGER DEFAULT 0);
CREATE TABLE temporary_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
    permission TEXT, expires_at TEXT);
CREATE TABLE approval_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, action_type TEXT,
    machine_id INTEGER REFERENCES machines(id), target TEXT, payload TEXT,
    status TEXT DEFAULT 'pending', requested_by INTEGER, approved_by INTEGER,
    decision_reason TEXT, created_at TEXT, decided_at TEXT, expires_at TEXT);
INSERT INTO users VALUES (1, 'chef', 3, 1), (2, 'second', 2, 1);
INSERT INTO permissions VALUES (2, 1);
INSERT INTO machines VALUES (7, 'srv-prod');
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(approvals, '_conn', b.connexion)
    monkeypatch.setattr(Config, 'APPROVAL_ENABLED', True, raising=False)
    monkeypatch.setattr('notify.notify_subscribed', lambda **_k: None)
    return b


def _rotation():
    return approvals.gate('regenerate_platform_key', 0, 'flotte', {'portee': 'flotte entiere'}, 1, role=3)


def test_la_rotation_se_demande_s_approuve_puis_passe_une_fois(base):
    demande = _rotation()
    assert demande['status'] == 'created'
    assert base.lit('SELECT machine_id FROM approval_requests') == [{'machine_id': None}]
    assert _rotation() == {'status': 'pending', 'id': demande['id']}

    base.ecrit("UPDATE approval_requests SET status='approved', approved_by=2, decided_at=?",
               (datetime.now(),))
    assert _rotation() is None
    assert _rotation()['status'] == 'created', 'une approbation ne sert qu une fois'


def test_un_geste_sur_une_machine_garde_sa_machine(base):
    approvals.gate('revoke_service_account', 7, 'compte de service', {}, 1, role=3)
    assert base.lit('SELECT machine_id FROM approval_requests') == [{'machine_id': 7}]
