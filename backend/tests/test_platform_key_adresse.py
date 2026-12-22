"""
`/test_platform_key` refuse les adresses locales AVANT toute connexion.

Audit 2026-11-24 (Info). C'etait la seule route qui ouvrait une connexion
paramiko sans passer par `connect_ssh`, donc sans `_is_safe_ssh_host` : une
machine enregistree sur 127.0.0.1 ou 169.254.169.254 faisait sonder par le
backend ses propres services locaux.

`conftest.py` remplace `ssh_utils` par un MagicMock, dont le garde repond
toujours « oui » : on installe le VRAI garde, charge depuis le fichier.
"""
import importlib.util
from pathlib import Path
from unittest.mock import patch

import pytest

import routes.ssh as routes_ssh

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_manage_platform_key` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_manage_platform_key')

_spec = importlib.util.spec_from_file_location(
    'ssh_utils_reel_garde_hote', Path(__file__).resolve().parents[1] / 'ssh_utils.py')
_ssh_utils = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_ssh_utils)


class _ClientParamiko:
    crees = []

    def __init__(self):
        self.connexions = []
        _ClientParamiko.crees.append(self)

    def set_missing_host_key_policy(self, _p):
        pass

    def connect(self, **kw):
        self.connexions.append(kw)

    def close(self):
        pass


@pytest.fixture
def banc(mock_cursor):
    _ClientParamiko.crees = []

    def appelle(client, admin_headers, ip):
        mock_cursor._results = [{'ip': ip, 'port': 22, 'user': 'exploitant',
                                 'name': 'machine-banc', 'platform_key_deployed': 1}]
        with patch.object(routes_ssh, '_is_safe_ssh_host', _ssh_utils._is_safe_ssh_host), \
             patch.object(routes_ssh.paramiko, 'SSHClient', _ClientParamiko):
            return client.post('/test_platform_key', headers=admin_headers,
                               json={'machine_id': 7})

    return appelle


@pytest.mark.parametrize('ip', ['127.0.0.1', '169.254.169.254', '::1', 'localhost', '0.0.0.0'])
def test_une_adresse_locale_est_refusee_sans_connexion(client, admin_headers, banc, ip):
    reponse = banc(client, admin_headers, ip)
    assert reponse.status_code == 400
    assert reponse.get_json()['success'] is False
    assert _ClientParamiko.crees == [], 'un client paramiko a ete cree pour une adresse refusee'


def test_temoin_une_adresse_du_parc_est_testee(client, admin_headers, banc):
    reponse = banc(client, admin_headers, '192.0.2.10')
    assert reponse.status_code == 200
    assert reponse.get_json()['success'] is True
    assert [c.connexions[0]['hostname'] for c in _ClientParamiko.crees] == ['192.0.2.10']
