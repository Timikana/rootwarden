"""
test_config_cle_exemple.py - FRT-6 (audit 2026-11-24).

`API_KEY` n'etait exigee que NON VIDE : la valeur d'exemple publique de
`srv-docker.env.example` (prefixe CHANGEZ_MOI) demarrait le backend, alors que
le mot de passe de base par defaut est refuse. La configuration est evaluee A
L'IMPORT : chaque cas tourne dans un processus neuf.
"""
import os
import pathlib
import subprocess
import sys

import pytest

BACKEND = pathlib.Path(__file__).resolve().parent.parent


def _demarre(api_key, debug='false'):
    env = dict(os.environ, API_KEY=api_key, DEBUG_MODE=debug, DB_PASSWORD='pas-le-defaut')
    return subprocess.run([sys.executable, '-c', 'import config'], cwd=BACKEND, env=env,
                          capture_output=True, text=True, timeout=60)


def _valeur_d_exemple():
    """Lue dans le fichier d'exemple lui-meme : c'est ELLE qui est publique."""
    exemple = BACKEND.parent / 'srv-docker.env.example'
    if not exemple.exists():
        return 'CHANGEZ_MOI_openssl_rand_hex_32'
    for ligne in exemple.read_text(encoding='utf-8').splitlines():
        if ligne.startswith('API_KEY='):
            return ligne.split('=', 1)[1].strip()
    raise AssertionError("API_KEY absente de srv-docker.env.example")


@pytest.mark.parametrize('valeur', [None, 'changez_moi_autre', '  CHANGEZ_MOI'])
def test_la_valeur_d_exemple_est_refusee(valeur):
    rendu = _demarre(valeur if valeur is not None else _valeur_d_exemple())

    assert rendu.returncode != 0
    assert 'API_KEY' in rendu.stderr and 'exemple' in rendu.stderr


def test_temoin_une_vraie_cle_demarre():
    rendu = _demarre('3f9a1c0e7b' * 6)

    assert rendu.returncode == 0, rendu.stderr[-500:]


def test_temoin_la_cle_de_la_ci_demarre():
    """La CI pose `API_KEY=test-api-key-for-ci` : elle ne doit pas rougir."""
    assert _demarre('test-api-key-for-ci').returncode == 0
