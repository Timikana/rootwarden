"""
test_audit2_iptables_rollback.py - Audit n°2, RAPPORT-L2 §3/§4, mutation L27.

`/iptables-rollback` ne porte que `history_id` : `@require_machine_access` n'y
trouve aucune machine et laisse passer. Le controle est fait DANS la route, sur
la machine que la version designe (`check_machine_access(row['server_id'])`).
Mutation L27 (`if False:`) : SURVIT — aucun test ne le mesurait.

Le test ne modifie pas la route (lot E) : il l'eprouve. Une seule variable
change entre le refus et son temoin : le perimetre du compte de role 1. Le
temoin s'arrete sur la version vide (409), AVANT toute session SSH.
"""
import pytest

import routes.iptables as ri
from tests.base_sqlite import BaseSqlite


DDL = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, ip TEXT, port INTEGER, user TEXT,
    password TEXT, root_password TEXT, service_account_deployed INTEGER,
    platform_key_deployed INTEGER);
CREATE TABLE iptables_history (id INTEGER PRIMARY KEY, server_id INTEGER, rules_v4 TEXT,
    rules_v6 TEXT);
INSERT INTO machines VALUES (9, '192.0.2.9', 22, 'u', 'p', 'r', 0, 0);
INSERT INTO iptables_history VALUES (1, 9, '', '');
"""


def _perimetre(mock_db, dedans, sans_permission=False):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,) if dedans else None
        ligne = original()
        if sans_permission and 'from permissions' in curseur._last_query \
                and isinstance(ligne, dict):
            ligne = {**ligne, 'can_manage_iptables': 0}
        return ligne
    curseur.fetchone = fetchone


@pytest.fixture
def banc(monkeypatch):
    base = BaseSqlite(DDL)
    monkeypatch.setattr(ri, 'get_db_connection', base.connexion)
    sessions = []

    def session(*a, **k):
        sessions.append(a)
        raise AssertionError("aucune session SSH ne doit partir")
    monkeypatch.setattr(ri, 'ssh_session', session, raising=False)
    return sessions


@pytest.mark.parametrize('dedans, attendu', [(False, 403), (True, 409)])
def test_le_perimetre_porte_sur_la_machine_de_la_version(dedans, attendu, client,
                                                         user_headers, mock_db, banc):
    _perimetre(mock_db, dedans)
    r = client.post('/iptables-rollback', headers=user_headers, json={'history_id': 1})
    assert r.status_code == attendu
    assert banc == []


def test_sans_la_permission_refuse_meme_dans_le_perimetre(client, user_headers, mock_db, banc):
    """Le temoin est le cas (True, 409) ci-dessus : seule la permission change."""
    _perimetre(mock_db, True, sans_permission=True)
    r = client.post('/iptables-rollback', headers=user_headers, json={'history_id': 1})
    assert r.status_code == 403
    assert banc == []
