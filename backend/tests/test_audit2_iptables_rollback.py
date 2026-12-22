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
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_iptables'),
              pytest.mark.accorde('can_manage_iptables', a=UTILISATEUR_ID)]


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


# ═════════════════════════════════════════════════════════════════════════════
# Mutations D08 et D09 (RAPPORT-L2 §4) : les decorateurs de `/iptables-apply`
# et `/iptables-logs`. La route n'est pas modifiee (lot E) : elle est eprouvee.
# ═════════════════════════════════════════════════════════════════════════════

CREDS = ('192.0.2.9', 22, 'u', 'p', 'r', False, 9, None)


@pytest.mark.parametrize('dedans, attendu', [(False, 403), (True, 400)])
def test_apply_borne_au_perimetre_du_compte(dedans, attendu, client, user_headers, mock_db,
                                            banc, monkeypatch):
    """D08 : sans `@require_machine_access`, un role 1 hors perimetre atteignait la
    route. Le temoin (dans le perimetre) s'arrete sur « Action manquante » (400),
    avant toute session SSH : seule l'appartenance au perimetre change."""
    monkeypatch.setattr(ri, '_resolve_ssh_creds', lambda data: CREDS)
    _perimetre(mock_db, dedans)
    r = client.post('/iptables-apply', headers=user_headers, json={'machine_id': 9})
    assert r.status_code == attendu
    assert banc == []


@pytest.mark.parametrize('role, attendu', [('user', 403), ('admin', 200)])
def test_flux_des_journaux_reserve_au_role_2(role, attendu, client, user_headers,
                                             admin_headers, mock_db, monkeypatch):
    """D09 : le compte de role 1 PORTE la permission (banc : toutes a 1) ; seul le
    role le refuse. Le temoin est un role 2. Le fichier de journal est rendu
    introuvable : le flux emet une ligne et se ferme, au lieu d'attendre le
    premier battement (10 s) sur un fichier present dans l'image."""
    def introuvable(*a, **k):
        raise FileNotFoundError(a[0] if a else '')
    monkeypatch.setattr(ri, 'open', introuvable, raising=False)
    entetes = user_headers if role == 'user' else admin_headers
    r = client.get('/iptables-logs', headers=entetes)
    try:
        assert r.status_code == attendu
    finally:
        r.close()
