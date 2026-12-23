"""
test_deploy_identifiants_stricts.py - `POST /deploy` : permission de la page, et
argv que le client ne peut pas etendre.

Audit 2026-11-24, FRT-2.

  1. La route ne gardait que le ROLE. La page qui declenche le deploiement
     (`POST /cles-ssh/deployer`) exige `role:2` ET `can_deploy_keys` : un compte
     role 2 sans la permission atteignait le geste par une requete directe.
  2. `machine_ids = [str(m) for m in data['machines']]` partait dans
     `Popen(["python3", "/app/configure_servers.py"] + machine_ids)`. Au role 2,
     `check_machine_access` rend vrai sans lire la valeur : `["5", "--log",
     "/app/x"]` etait lu par argparse comme une OPTION du script.

Le thread de deploiement est intercepte en remplacant le nom `threading` DANS
`routes.ssh` seulement — jamais `threading.Thread` globalement : le pool de
`@threaded_route` en depend (piege connu, v1.37.13). La cible capturee est
ensuite jouee en synchrone, `Popen` remplace : aucune commande ne part.
"""
from unittest.mock import MagicMock, patch

import pytest

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_deploy_keys` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_deploy_keys')


def _sans(mock_db, permission):
    """Le compte garde son role, et perd UNE permission."""
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        ligne = original()
        if 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, permission: 0}
        return ligne
    curseur.fetchone = fetchone


def _deploie(client, headers, machines):
    """Appelle /deploy et rend (reponse, argv) — argv vaut None si rien n'est parti."""
    capture = {}

    class ThreadSynchrone:
        def __init__(self, target=None, **_):
            capture['cible'] = target

        def start(self):
            pass

    faux_threading = MagicMock()
    faux_threading.Thread = ThreadSynchrone
    with patch('routes.ssh.threading', faux_threading), \
         patch('routes.ssh.rotate_logs_deployment'):
        reponse = client.post('/deploy', headers=headers, json={'machines': machines})

    argv = None
    if 'cible' in capture:
        processus = MagicMock()
        processus.wait.return_value = 0
        with patch('routes.ssh.subprocess.Popen', return_value=processus) as popen, \
             patch('builtins.open', MagicMock()):
            capture['cible']()
        argv = popen.call_args.args[0]
    return reponse, argv


class TestPermissionDeLaPage:

    def test_role_2_sans_can_deploy_keys_est_refuse(self, client, admin_headers, mock_db):
        _sans(mock_db, 'can_deploy_keys')
        reponse, argv = _deploie(client, admin_headers, [1])
        assert reponse.status_code == 403
        assert argv is None, 'le deploiement est parti malgre le refus'

    def test_role_2_avec_can_deploy_keys_passe(self, client, admin_headers, mock_db):
        reponse, argv = _deploie(client, admin_headers, [1])
        assert reponse.status_code == 200
        assert argv is not None


class TestArgvFerme:

    @pytest.mark.parametrize('machines', [
        ['5', '--log', '/app/x'],
        ['--workers', '64', '5'],
        [5, '-h'],
        ['5 '],
        ['0x5'],
        ['-5'],
        [0],
        [True],
        [1.0],
        [None],
        [],
        '5',
    ])
    def test_une_valeur_qui_n_est_pas_un_entier_positif_refuse_tout(
            self, client, admin_headers, mock_db, machines):
        reponse, argv = _deploie(client, admin_headers, machines)
        assert reponse.status_code == 400
        assert argv is None, f'argv parti pour {machines!r} : {argv}'

    def test_les_identifiants_suivent_un_double_tiret(self, client, admin_headers, mock_db):
        reponse, argv = _deploie(client, admin_headers, [3, '12'])
        assert reponse.status_code == 200
        # `--bilan` est pose par la route, avant le `--` qui ferme les options.
        assert argv[:3] == ['python3', '/app/configure_servers.py', '--bilan']
        assert argv[3].endswith('deployment.log.bilan')
        assert argv[4:] == ['--', '3', '12']

    def test_le_controle_machine_porte_sur_l_entier_converti(self, client, admin_headers, mock_db):
        """Le controle machine par machine reste en place, sur l'entier converti."""
        with patch('routes.ssh.check_machine_access', return_value=False) as controle:
            reponse, argv = _deploie(client, admin_headers, ['7'])
        controle.assert_called_with(7)
        assert reponse.status_code == 403
        assert argv is None
