"""
test_attribution_identite_resolue.py - FRT-8 / SEC-PY-11 (audit 2026-11-24).

Depuis l'audit 2026-10-13 (B-1), `get_current_user` fait agir une cle d'API
d'ecran au nom de son CREATEUR et ignore l'en-tete `X-User-ID`. Mais une
quinzaine de routes relisaient encore l'en-tete BRUT pour ATTRIBUER leurs
gestes — dont `policies._actor_id`, qui alimente le journal CHAINE. La porteuse
d'une cle pouvait donc faire signer ses gestes par un autre compte.

Le scenario de l'audit : une cle creee par A (ici le compte 2), envoyant
`X-User-ID: B` (ici 1). Le geste doit etre journalise au nom de A.
"""
from unittest.mock import patch

import pytest
from flask import g

CREATEUR = 2       # A : le createur de la cle (role 3 dans le MockCursor)
ANNONCE = 1        # B : l'identite que l'appelant annonce dans l'en-tete


def _cle_d_ecran(raw_key, route_path):
    """Comme `_validate_api_key_from_db` pour une cle d'ecran au createur connu."""
    g._rw_cle_api = {'id': 9, 'created_by': CREATEUR, 'interne': False}
    return True, 9


@pytest.fixture
def cle_de_A():
    with patch('routes.helpers._validate_api_key_from_db', _cle_d_ecran):
        yield


def _entetes():
    return {'X-API-KEY': 'cle-d-ecran', 'Content-Type': 'application/json',
            'X-User-ID': str(ANNONCE)}


def test_la_route_journalise_le_createur_de_la_cle(client, mock_db, mock_cursor, cle_de_A):
    reponse = client.post('/admin/user_inventory/classify', headers=_entetes(),
                          json={'machine_id': 999, 'username': 'alice', 'status': 'managed'})

    assert reponse.status_code == 200
    assert 'update server_user_inventory' in mock_cursor._last_query
    reviewed_by = mock_cursor._last_params[3]
    assert reviewed_by == CREATEUR, (
        f"geste attribue a {reviewed_by} (en-tete) au lieu du createur de la cle {CREATEUR}")


@pytest.mark.parametrize('module, fonction, attendu', [
    ('routes.policies', '_actor_id', CREATEUR),
    ('routes.fail2ban', '_auteur', str(CREATEUR)),
    ('routes.services', '_auteur', str(CREATEUR)),
    ('routes.ssh_audit', '_auteur', str(CREATEUR)),
])
def test_chaque_attribution_suit_l_identite_resolue(module, fonction, attendu, app, mock_db):
    import importlib
    mod = importlib.import_module(module)
    with app.test_request_context('/', headers=_entetes()):
        g._rw_cle_api = {'id': 9, 'created_by': CREATEUR, 'interne': False}
        assert getattr(mod, fonction)() == attendu


@pytest.mark.parametrize('module, fonction, attendu', [
    ('routes.policies', '_actor_id', ANNONCE),
    ('routes.services', '_auteur', str(ANNONCE)),
])
def test_temoin_la_cle_INTERNE_du_portail_relaie_l_en_tete(module, fonction, attendu, app,
                                                          mock_db):
    """L'autre moitie : la cle du portail relaie l'identite de chaque
    utilisateur. Un correctif qui ignorerait toujours l'en-tete ferait signer
    tous les gestes du portail par personne."""
    import importlib
    mod = importlib.import_module(module)
    with app.test_request_context('/', headers=_entetes()):
        g._rw_cle_api = {'id': 1, 'created_by': None, 'interne': True}
        assert getattr(mod, fonction)() == attendu


def test_aucun_en_tete_brut_ne_sert_plus_a_attribuer():
    """L'inventaire de l'audit, par CONSTRUCTION : hors `get_current_user`,
    aucune route ne lit plus `X-User-ID`. Le temoin prouve que la recherche
    voit bien les fichiers."""
    import pathlib
    routes = pathlib.Path(__file__).resolve().parent.parent / 'routes'
    lecteurs = []
    vus = 0
    for f in sorted(routes.glob('*.py')):
        vus += 1
        for n, ligne in enumerate(f.read_text(encoding='utf-8').splitlines(), 1):
            if "headers.get('X-User-ID'" in ligne or 'headers.get("X-User-ID"' in ligne:
                lecteurs.append(f'{f.name}:{n}')
    assert vus > 10
    # Le seul lecteur legitime : `get_current_user`, qui le soumet a la cle.
    assert len(lecteurs) == 1 and lecteurs[0].startswith('helpers.py:'), lecteurs


def test_la_cle_de_A_n_approuve_pas_la_demande_de_A_en_se_disant_B(client, mock_db, cle_de_A):
    """La consequence la plus lourde, dans une route `@threaded_route` : le thread
    recevait un `g` neuf, `get_current_user` y retombait sur l'en-tete, et la
    regle « on n'approuve pas sa propre demande » comparait au compte ANNONCE."""
    from datetime import datetime, timedelta
    demande = {'id': 12, 'status': 'pending', 'requested_by': CREATEUR, 'payload': '{}',
               'expires_at': datetime.now() + timedelta(hours=1)}
    ecrites = []

    class _Cur:
        rowcount = 1

        def execute(self, sql, params=None):
            ecrites.append(' '.join(sql.split()))

        def fetchone(self):
            return demande

    class _Conn:
        def cursor(self, dictionary=False):
            return _Cur()

        def commit(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    with patch('routes.approvals.get_db_connection', return_value=_Conn()):
        reponse = client.post('/approvals/12/approve', headers=_entetes(), json={})

    assert reponse.status_code == 403
    assert not [s for s in ecrites if s.startswith('UPDATE') and 'approved_by' in s]
