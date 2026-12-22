"""
test_cve_perimetre_et_opencve.py - Audit 2026-11-24, FRT-5.

`/cve_trends` sommait les scans CVE de TOUT le parc pour n'importe quel compte
connecte ; `/cve_test_connection` rendait l'adresse interne d'OpenCVE. La garde
de role et de permission de la seconde est eprouvee par la table FRT_5 de
test_gardes_alignees_sur_les_pages.py ; ce fichier mesure le reste :

  - `/cve_trends` : sous le role 2, la requete ne compte que les machines de
    `user_machine_access` de l'appelant ; des le role 2, tout le parc ;
  - `/cve_test_connection` : l'adresse ne sort ni en champ, ni dans le message.

Le simulacre de base ne sait pas EXECUTER du SQL : la borne se lit donc dans la
requete emise ET dans les parametres qui l'accompagnent. Retirer la borne de la
requete, ou passer un autre compte que l'appelant, fait rougir ces tests.
"""

from unittest.mock import MagicMock

import pytest

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_scan_cve` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_scan_cve')

# Comparee espaces normalises : une remise en page de la requete ne doit pas
# faire rougir le test, un predicat retire ou deplace si.
BORNE = 'machine_id in ( select machine_id from user_machine_access where user_id = %s)'


def _tendances(client, mock_db, entetes):
    mock_db._cursor._results = []
    resp = client.get('/cve_trends', headers=entetes)
    assert resp.status_code == 200, resp.get_json()
    return ' '.join(mock_db._cursor._last_query.split()), mock_db._cursor._last_params


class TestTendancesBorneesAuPerimetre:

    def test_un_role_1_ne_compte_que_ses_machines(self, client, mock_db, user_headers):
        requete, parametres = _tendances(client, mock_db, user_headers)
        assert BORNE in requete
        # (role, utilisateur) : role 1, et l'identifiant RELU de l'appelant (10).
        assert parametres == (1, 10)

    def test_la_borne_filtre_avant_la_deduplication(self, client, mock_db, user_headers):
        """La borne est DANS la sous-requete : un scan d'une machine d'autrui
        ne doit ni compter, ni masquer le scan du jour d'une machine permise."""
        requete, _ = _tendances(client, mock_db, user_headers)
        assert requete.index(BORNE) < requete.index(') latest_per_day')

    def test_un_role_2_voit_tout_le_parc(self, client, mock_db, admin_headers):
        _, parametres = _tendances(client, mock_db, admin_headers)
        assert parametres == (2, 1)

    def test_sans_compte_rien_n_est_compte(self, client, mock_db, api_headers):
        """Role 0 : la sous-requete vise l'utilisateur 0, qui n'a aucune machine."""
        _, parametres = _tendances(client, mock_db, api_headers)
        assert parametres == (0, 0)


URL = 'https://cve.interne.example:8443/'


@pytest.fixture
def client_opencve(monkeypatch):
    import config
    import routes.cve
    monkeypatch.setattr(config.Config, 'OPENCVE_URL', URL, raising=False)
    faux = MagicMock()
    # `routes.cve` a importe `get_opencve_client` par son nom : c'est la qu'on le
    # remplace (le vrai `cve_scanner` est charge, il n'est plus un simulacre).
    monkeypatch.setattr(routes.cve, 'get_opencve_client', lambda: faux)
    return faux


class TestTestConnexionSansAdresse:

    @pytest.mark.parametrize('ok, message', [
        (True, 'Connexion OK (https://cve.interne.example:8443, auth=bearer)'),
        (False, 'Impossible de joindre https://cve.interne.example:8443'),
        (False, "HTTPSConnectionPool(host='cve.interne.example', port=8443): Max retries"),
        (False, 'Erreur sur cve.interne.example:8443/api/cve'),
    ])
    def test_l_adresse_ne_sort_pas(self, client, admin_headers, mock_db, client_opencve, ok, message):
        client_opencve.test_connection.return_value = (ok, message)
        resp = client.get('/cve_test_connection', headers=admin_headers)
        assert resp.status_code == 200
        corps = resp.get_json()
        assert corps['success'] is ok
        assert 'url' not in corps
        assert 'cve.interne.example' not in resp.get_data(as_text=True)
        assert '<OpenCVE>' in corps['message']

    def test_un_message_sans_adresse_est_rendu_tel_quel(self, client, admin_headers, mock_db, client_opencve):
        client_opencve.test_connection.return_value = (False, 'Erreur HTTP 500')
        resp = client.get('/cve_test_connection', headers=admin_headers)
        assert resp.get_json() == {'success': False, 'message': 'Erreur HTTP 500'}
