"""
test_server_audit2.py - server.py (audit n°2).

Z01 / L3-25 (b) : l'en-tete Allow-Origin n'est pose que pour une origine
       admise, et toute reponse porte `Vary: Origin`.
L8-12 : chaque gestionnaire de journal pose par server.py neutralise CR/LF.

`import server` suit la methode de test_journaux_racine.py : conftest a remplace
scheduler, db_migrate et ssh_key_manager ; les fichiers de journal vont dans
tmp_path et la racine du journal est restauree a la fin.
"""
import importlib
import logging
import pathlib
import sys

import pytest


@pytest.fixture(scope='module')
def serveur(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('journaux')
    mp = pytest.MonkeyPatch()
    vrai_fh = logging.FileHandler

    class _FH(vrai_fh):
        def __init__(self, chemin, *a, **k):
            super().__init__(str(tmp / pathlib.Path(chemin).name), *a, **k)
    mp.setattr(logging, 'FileHandler', _FH)
    mp.setenv('LOG_DIR', str(tmp))
    mp.setenv('URL_HTTPS', 'https://portail.example.com')
    racine = logging.getLogger()
    avant_h, avant_n = racine.handlers[:], racine.level
    ancien = sys.modules.pop('server', None)
    try:
        racine.handlers = []
        mod = importlib.import_module('server')
        nouveaux = [h for h in racine.handlers if h not in avant_h]
        yield mod, nouveaux
    finally:
        for h in racine.handlers:
            if h not in avant_h:
                try:
                    h.close()
                except Exception:
                    pass
        racine.handlers = avant_h
        racine.setLevel(avant_n)
        if ancien is not None:
            sys.modules['server'] = ancien
        else:
            sys.modules.pop('server', None)
        mp.undo()


def test_Z01_une_origine_etrangere_ne_recoit_pas_allow_origin(serveur):
    mod, _ = serveur
    r = mod.app.test_client().get('/introuvable', headers={'Origin': 'https://tiers.example.org'})
    assert 'Access-Control-Allow-Origin' not in r.headers
    assert 'Origin' in r.headers.get('Vary', '')


def test_Z01_temoin_l_origine_admise_recoit_allow_origin(serveur):
    mod, _ = serveur
    r = mod.app.test_client().get('/introuvable', headers={'Origin': 'https://portail.example.com'})
    assert r.headers.get('Access-Control-Allow-Origin') == 'https://portail.example.com'
    assert 'Origin' in r.headers.get('Vary', '')


def test_L3_25b_le_preflight_porte_vary_origin(serveur):
    mod, _ = serveur
    r = mod.app.test_client().open('/cve_scan', method='OPTIONS',
                                   headers={'Origin': 'https://tiers.example.org'})
    assert 'Origin' in r.headers.get('Vary', '')
    assert 'Access-Control-Allow-Origin' not in r.headers


def test_L8_12_chaque_gestionnaire_neutralise_cr_lf(serveur):
    _, gestionnaires = serveur
    assert gestionnaires, 'server.py n a pose aucun gestionnaire'
    for h in gestionnaires:
        rec = logging.LogRecord('autre.module', logging.WARNING, __file__, 1,
                                'chemin %s', ('/x\n2026-01-01 [INFO] faux',), None)
        for f in h.filters:
            f.filter(rec) if hasattr(f, 'filter') else f(rec)
        assert '\n' not in rec.getMessage(), h
