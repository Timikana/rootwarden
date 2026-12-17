"""
Un identifiant ne suit pas une redirection hors de son origine.

Audit 2026-11-24, SEC-PY-14. `_safe_get` (cve_scanner) suit les redirections A
LA MAIN pour revalider chaque saut contre la SSRF. Ce faisant il perdait le
garde de `requests` qui retire `Authorization` quand l'hote change : le jeton
d'un registre Docker (`DOCKER_REGISTRY_TOKENS`) ou d'OpenCVE (Bearer ou Basic)
repartait vers n'importe quel hote designe par un `Location`.

`conftest.py` remplace `cve_scanner` par un MagicMock : on charge le VRAI
fichier. Le reseau est remplace par une suite de reponses scriptees.
"""
import importlib.util
from pathlib import Path

import pytest

_CHEMIN = Path(__file__).resolve().parents[1] / 'cve_scanner.py'
_spec = importlib.util.spec_from_file_location('cve_scanner_reel_identifiants', _CHEMIN)
cve = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cve)

JETON = 'Bearer jeton-de-test-0123456789'


class _Reponse:
    def __init__(self, code, location=None):
        self.status_code = code
        self.headers = {'Location': location} if location else {}


class _Reseau:
    """Rend les reponses dans l'ordre et retient chaque requete emise."""

    def __init__(self, *reponses):
        self.reponses = list(reponses)
        self.requetes = []

    def __call__(self, url, **kwargs):
        self.requetes.append((url, kwargs))
        return self.reponses.pop(0)

    def identifiants(self, rang):
        url, kw = self.requetes[rang]
        entetes = {k.lower(): v for k, v in (kw.get('headers') or {}).items()}
        return {k: entetes[k] for k in ('authorization', 'proxy-authorization', 'cookie')
                if k in entetes}, kw.get('auth')


@pytest.fixture
def reseau(monkeypatch):
    monkeypatch.setattr(cve, '_url_is_safe_external', lambda url: True)

    def installe(*reponses):
        r = _Reseau(*reponses)
        monkeypatch.setattr(cve.requests, 'get', r)
        return r

    return installe


ENTETES = {'Authorization': JETON, 'Cookie': 'session=abc', 'Accept': 'application/json'}


@pytest.mark.parametrize('cible', [
    'https://ailleurs.example.net/v2/blob',      # autre hote
    'http://registre.example.org/v2/blob',       # meme hote, schema degrade
    'https://registre.example.org:8443/v2/blob', # meme hote, autre port
    '//ailleurs.example.net/v2/blob',            # relative au schema
])
def test_hors_de_l_origine_les_identifiants_tombent(reseau, cible):
    r = reseau(_Reponse(302, cible), _Reponse(200))
    entetes = dict(ENTETES)

    cve._safe_get('https://registre.example.org/v2/repo/manifests/1', headers=entetes,
                  auth=('compte', 'secret'), timeout=5)

    assert r.identifiants(0) == ({'authorization': JETON, 'cookie': 'session=abc'},
                                 ('compte', 'secret'))
    assert r.identifiants(1) == ({}, None), r.requetes[1]
    # le reste des entetes suit, et le dict de l'appelant n'est pas touche
    assert r.requetes[1][1]['headers'] == {'Accept': 'application/json'}
    assert entetes == ENTETES


def test_la_casse_de_l_entete_ne_le_sauve_pas(reseau):
    r = reseau(_Reponse(307, 'https://ailleurs.example.net/x'), _Reponse(200))
    cve._safe_get('https://registre.example.org/x',
                  headers={'AUTHORIZATION': JETON, 'proxy-Authorization': 'Basic eA=='})
    assert r.identifiants(1) == ({}, None)


def test_un_retour_vers_l_origine_ne_rend_pas_l_identifiant(reseau):
    r = reseau(_Reponse(302, 'https://ailleurs.example.net/a'),
               _Reponse(302, 'https://registre.example.org/b'),
               _Reponse(200))
    cve._safe_get('https://registre.example.org/x', headers={'Authorization': JETON})
    assert [r.identifiants(i)[0] for i in range(3)] == [{'authorization': JETON}, {}, {}]


def test_temoin_une_redirection_sur_la_meme_origine_garde_l_identifiant(reseau):
    """Sans ce temoin, un correctif qui retirerait TOUJOURS l'entete passerait
    les tests precedents — et casserait les registres qui redirigent en interne."""
    r = reseau(_Reponse(301, '/v2/repo/manifests/sha256:abc'),
               _Reponse(302, 'https://REGISTRE.example.org:443/v2/fin'),
               _Reponse(200))
    cve._safe_get('https://registre.example.org/v2/repo/manifests/1',
                  headers={'Authorization': JETON}, auth=('compte', 'secret'))
    assert [r.identifiants(i) for i in range(3)] == [({'authorization': JETON}, ('compte', 'secret'))] * 3


def test_temoin_sans_redirection_rien_ne_change(reseau):
    r = reseau(_Reponse(200))
    reponse = cve._safe_get('https://registre.example.org/x', headers={'Authorization': JETON})
    assert reponse.status_code == 200
    assert r.identifiants(0) == ({'authorization': JETON}, None)
    assert r.requetes[0][1]['allow_redirects'] is False
