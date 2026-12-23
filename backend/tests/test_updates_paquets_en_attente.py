"""
test_updates_paquets_en_attente.py - Une liste illisible n'est pas une liste
vide (Audit 2026-11-24, BUG-PY-19, partie routes/updates.py).

Avant : `/pending_packages` joignait le flux et comptait ce qui ressemblait a
`nom/...`. Une elevation refusee ou un `apt list` en echec rendait un flux sans
ligne de paquet, donc `success: true, count: 0`, que le portail affiche
« aucun paquet en attente ».

Le flux simule ici reproduit `execute_as_root_stream` : des FRAGMENTS (pas des
lignes), puis « Exécution terminée (code N). », et le code en valeur de retour.
"""

from unittest.mock import MagicMock, patch

import pytest

import routes.updates as updates

MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}

LISTE = (
    "Listing... Done\n"
    "libssl3/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.11-1~deb12u2]\n"
    "tzdata/stable-updates 2024b-0+deb12u1 all [upgradable from: 2024a-0+deb12u1]\n"
    "libc6/noble-updates,noble-security 2.39-0ubuntu8.3 amd64 [upgradable from: 2.39-0ubuntu8.2]\n"
)


def _flux(fragments, code):
    def generateur(*a, **k):
        for f in fragments:
            yield f
        yield f"\nExécution terminée (code {code}).\n"
        return code
    return generateur


def _appelle(client, headers, mock_cursor, fragments, code=0):
    mock_cursor._results = [MACHINE]
    ssh = MagicMock()
    ssh.__enter__ = MagicMock(return_value=ssh)
    ssh.__exit__ = MagicMock(return_value=False)
    with patch('routes.updates.ssh_session', return_value=ssh), \
         patch('routes.updates.execute_as_root_stream', side_effect=_flux(fragments, code)):
        return client.post('/pending_packages', headers=headers, json={'machine_id': 5})


def _sortie(maj=0, liste=0, corps=LISTE, echo=False):
    texte = ''
    if echo:
        # Mode legacy : la commande revient d'abord en ECHO.
        texte += updates._LISTE_UPGRADABLES + '\r\n'
    texte += f"__RW_MAJ_RC={maj}\r\n" + corps.replace('\n', '\r\n') + f"__RW_LISTE_RC={liste}\r\n"
    return [texte]   # un seul fragment : E-461


class TestLecture:
    def test_temoin_trois_paquets_dans_un_seul_fragment(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor, _sortie(echo=True))
        assert resp.status_code == 200
        corps = resp.get_json()
        assert corps['count'] == 3
        assert [p['name'] for p in corps['packages']] == ['libssl3', 'tzdata', 'libc6']
        assert corps['packages'][0] == {'name': 'libssl3', 'current': '3.0.11-1~deb12u2',
                                        'available': '3.0.15-1~deb12u1'}
        assert 'avertissement' not in corps

    def test_rien_d_autre_que_le_format_d_apt_list_n_est_compte(self, client, superadmin_headers, mock_cursor):
        bruit = ("WARNING: apt does not have a stable CLI interface.\n"
                 "E: Could not open lock file /var/lib/dpkg/lock-frontend\n"
                 "sudo/a: mot de passe\n")
        resp = _appelle(client, superadmin_headers, mock_cursor, _sortie(corps=bruit + LISTE))
        assert resp.get_json()['count'] == 3


class TestEchecs:
    def test_elevation_refusee_n_est_pas_une_liste_vide(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor,
                        ['sudo: 1 incorrect password attempt\n'], code=1)
        assert resp.status_code == 500
        assert resp.get_json()['success'] is False

    def test_flux_interrompu_code_inconnu(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor, ['ERROR: canal ferme\n'], code=None)
        assert resp.status_code == 500

    def test_l_echo_seul_ne_vaut_pas_marqueur(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor,
                        [updates._LISTE_UPGRADABLES + '\r\n'], code=0)
        assert resp.status_code == 500
        assert 'marqueur absent' in resp.get_json()['message']

    def test_apt_list_en_echec(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor, _sortie(liste=100, corps=''))
        assert resp.status_code == 500
        assert 'apt list code 100' in resp.get_json()['message']

    def test_apt_get_update_en_echec_est_signale(self, client, superadmin_headers, mock_cursor):
        resp = _appelle(client, superadmin_headers, mock_cursor, _sortie(maj=100))
        assert resp.status_code == 200
        corps = resp.get_json()
        assert corps['count'] == 3
        assert 'peut être périmée' in corps['avertissement']


@pytest.mark.parametrize('marque', ['__RW_MAJ_RC=', '__RW_LISTE_RC='])
def test_la_commande_ne_porte_aucun_marqueur_en_clair(marque):
    assert marque not in updates._LISTE_UPGRADABLES
