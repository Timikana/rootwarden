"""
test_audit3_wazuh.py - Audit n°3, P5-14 : l'agent releve porte son identifiant,
et ce qui n'a pas ete lu ne s'ecrit pas.

Les commandes emises tournent dans un vrai `sh`, sur un vrai `/var/ossec`
reconstitue : la commande d'avant rendait une chaine vide sur un `client.keys`
reel, ce qu'une doublure qui rend `007` ne pouvait pas montrer.
"""
import os
import subprocess

import pytest

import routes.wazuh as wz
from tests.test_wazuh_verdicts import banc, client_wazuh, entetes  # noqa: F401

pytestmark = pytest.mark.accorde('can_manage_wazuh')

CLIENT_KEYS = '004 srv-prod any 6b1f0c9e2d4a\n'


@pytest.fixture
def ossec(tmp_path, banc):  # noqa: F811
    racine = tmp_path / 'ossec'
    (racine / 'bin').mkdir(parents=True)
    (racine / 'etc').mkdir()
    controle = racine / 'bin' / 'wazuh-control'
    controle.write_text('#!/bin/sh\necho \'WAZUH_VERSION="v4.14.5"\'\necho \'WAZUH_TYPE="agent"\'\n')
    controle.chmod(0o755)
    (racine / 'etc' / 'client.keys').write_text(CLIENT_KEYS)
    (racine / 'etc' / 'ossec.conf').write_text('<enrollment><groups>web</groups></enrollment>\n')
    outils = tmp_path / 'outils'
    outils.mkdir()
    banc['systemctl'] = outils / 'systemctl'
    _systemctl(banc, 'echo active')

    def execute(cmd):
        if 'os-release' in cmd:
            return '', '', 0        # l'installation ne se joue pas ici
        r = subprocess.run(['sh', '-c', cmd.replace('/var/ossec', str(racine))],
                           capture_output=True, text=True,
                           env={'PATH': f"{outils}:{os.environ['PATH']}"})
        return r.stdout, r.stderr, r.returncode

    banc['root'].regle = execute
    banc['racine'] = racine
    return banc


def _systemctl(banc, corps):  # noqa: F811
    banc['systemctl'].write_text(f'#!/bin/sh\n{corps}\n')
    banc['systemctl'].chmod(0o755)


def _detecte(client, admin_headers):
    return client.post('/wazuh/detect', json={'machine_id': 2}, headers=entetes(admin_headers))


def test_la_detection_lit_l_identifiant(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    r = _detecte(client_wazuh, admin_headers)
    assert r.status_code == 200
    assert ossec['inventaire'].ecritures == [{'machine_id': 2, 'agent_id': '004', 'version': 'v4.14.5',
                                              'group_name': 'web', 'status': 'active'}]


@pytest.mark.parametrize('chemin, corps', [('/wazuh/install', {'machine_id': 2}),
                                           ('/wazuh/install_all', {'machine_ids': [2]})])
def test_les_installations_aussi(chemin, corps, ossec, client_wazuh, admin_headers, mock_db,  # noqa: F811
                                 mock_cursor):
    mock_cursor._results = [{'id': 2, 'name': 'srv-prod'}]
    client_wazuh.post(chemin, json=corps, headers=entetes(admin_headers))
    ecriture, = ossec['inventaire'].ecritures
    assert ecriture['agent_id'] == '004'


def test_un_agent_pas_encore_inscrit_n_a_pas_d_identifiant(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    (ossec['racine'] / 'etc' / 'client.keys').write_text('')
    assert _detecte(client_wazuh, admin_headers).get_json()['detected'] is True
    assert ossec['inventaire'].ecritures[0]['agent_id'] is None


def test_ce_qui_n_a_pas_ete_lu_ne_s_ecrit_pas(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    """`group_name` est NOT NULL, et un identifiant connu ne s'efface pas."""
    (ossec['racine'] / 'etc' / 'client.keys').unlink()
    (ossec['racine'] / 'etc' / 'ossec.conf').write_text('<ossec_config/>\n')
    assert _detecte(client_wazuh, admin_headers).status_code == 200
    ecriture, = ossec['inventaire'].ecritures
    assert set(ecriture) == {'machine_id', 'version', 'status'}


def test_un_agent_arrete_est_deconnecte(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    _systemctl(ossec, 'echo inactive; exit 3')
    _detecte(client_wazuh, admin_headers)
    assert ossec['inventaire'].ecritures[0]['status'] == 'disconnected'


def test_une_sonde_en_echec_n_est_pas_une_absence(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    ossec['root'].regle = lambda cmd: ('', 'sudo: refuse', 1)
    r = _detecte(client_wazuh, admin_headers)
    assert (r.status_code, r.get_json()['detected']) == (502, None)
    assert ossec['inventaire'].ecritures == []


def test_temoin_un_serveur_sans_agent(ossec, client_wazuh, admin_headers, mock_db):  # noqa: F811
    (ossec['racine'] / 'bin' / 'wazuh-control').unlink()
    r = _detecte(client_wazuh, admin_headers)
    assert (r.status_code, r.get_json()['detected']) == (200, False)
    assert ossec['inventaire'].ecritures == []
