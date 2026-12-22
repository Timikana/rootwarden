"""
SECRET_KEY controlee au demarrage (audit n°2, L3-02), et deux defauts de config (C02, C04).

La configuration est evaluee A L'IMPORT : chaque cas tourne dans un processus neuf,
comme `test_config_cle_exemple.py` pour API_KEY.
"""
import os
import pathlib
import subprocess
import sys

import pytest

BACKEND = pathlib.Path(__file__).resolve().parent.parent
BONNE = '3f9a1c0e7b' * 6 + 'abcd'          # 64 caracteres hexadecimaux


def _demarre(secret_key, debug='false', code='import config', **env_sup):
    env = dict(os.environ, SECRET_KEY=secret_key, DEBUG_MODE=debug,
               DB_PASSWORD='pas-le-defaut', API_KEY='3f9a1c0e7b' * 6)
    env.update(env_sup)
    return subprocess.run([sys.executable, '-c', code], cwd=BACKEND, env=env,
                          capture_output=True, text=True, timeout=60)


def _valeur_d_exemple():
    exemple = BACKEND.parent / 'srv-docker.env.example'
    if exemple.exists():
        for ligne in exemple.read_text(encoding='utf-8').splitlines():
            if ligne.startswith('SECRET_KEY='):
                return ligne.split('=', 1)[1].strip()
    return 'CHANGEZ_MOI_openssl_rand_hex_32'


@pytest.mark.parametrize('valeur', [None, 'x', 'changez_moi' + 'z' * 40, 'a' * 31],
                         ids=['exemple-du-depot', 'un-caractere', 'exemple-casse', '31-caracteres'])
def test_une_secret_key_d_exemple_ou_courte_est_refusee(valeur):
    rendu = _demarre(valeur if valeur is not None else _valeur_d_exemple())
    assert rendu.returncode != 0
    assert 'SECRET_KEY' in rendu.stderr


def test_TEMOIN_une_vraie_cle_demarre_sans_alerte():
    rendu = _demarre(BONNE)
    assert rendu.returncode == 0, rendu.stderr[-500:]
    assert 'ALERTE' not in rendu.stderr


def test_TEMOIN_la_cle_de_la_ci_demarre():
    assert _demarre('a' * 64).returncode == 0


@pytest.mark.parametrize('valeur', ['phrase-longue-non-hexa-deja-en-service-42', 'ab' * 16],
                         ids=['longue-non-hex', 'hex-32'])
def test_une_cle_en_service_non_conforme_demarre_avec_une_alerte(valeur):
    """Retrocompatibilite : un parc chiffre avec elle ne doit pas tomber au redemarrage."""
    rendu = _demarre(valeur)
    assert rendu.returncode == 0, rendu.stderr[-500:]
    assert '[ALERTE SECURITE] SECRET_KEY' in rendu.stderr


def test_le_mode_debug_tolere_mais_signale():
    rendu = _demarre('x', debug='true')
    assert rendu.returncode == 0, rendu.stderr[-500:]
    assert 'ALERTE SECURITE' in rendu.stderr


def test_C02_le_mot_de_passe_de_base_par_defaut_est_refuse():
    rendu = _demarre(BONNE, DB_PASSWORD='rootwarden_password')
    assert rendu.returncode != 0 and 'DB_PASSWORD' in rendu.stderr


def test_C04_l_approbation_a_quatre_yeux_est_active_par_defaut():
    env = {k: v for k, v in os.environ.items() if k != 'APPROVAL_ENABLED'}
    env.update(SECRET_KEY=BONNE, DEBUG_MODE='false', DB_PASSWORD='x', API_KEY='3f9a1c0e7b' * 6)
    rendu = subprocess.run([sys.executable, '-c', 'import config;print(config.Config.APPROVAL_ENABLED)'],
                           cwd=BACKEND, env=env, capture_output=True, text=True, timeout=60)
    assert rendu.stdout.strip() == 'True', rendu.stderr[-300:]
