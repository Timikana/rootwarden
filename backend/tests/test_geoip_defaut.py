"""
La geolocalisation des IP bannies est ETEINTE par defaut.

Audit 2026-11-24, SEC-PY-15. `GEOIP_ENABLED` valait `true` quand la variable
etait absente : chaque IP bannie publique partait vers `ip-api.com`, en HTTP
clair, sans decision de l'exploitant. Le defaut est desormais `false` ; allumee
explicitement, la fonction est inchangee.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

import fail2ban_manager as f2b

_RACINE = Path(__file__).resolve().parents[1]


def _config_avec(monkeypatch, valeur):
    if valeur is None:
        monkeypatch.delenv('GEOIP_ENABLED', raising=False)
    else:
        monkeypatch.setenv('GEOIP_ENABLED', valeur)
    spec = importlib.util.spec_from_file_location('config_banc_geoip', _RACINE / 'config.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.Config.GEOIP_ENABLED


@pytest.mark.parametrize('valeur, attendu', [
    (None, False), ('', False), ('false', False), ('true', True), ('TRUE', True),
])
def test_le_defaut_est_eteint(monkeypatch, valeur, attendu):
    assert _config_avec(monkeypatch, valeur) is attendu


def test_l_exemple_d_environnement_dit_la_meme_chose():
    chemin = _RACINE.parent / 'srv-docker.env.example'
    if not chemin.is_file():
        # Un banc qui ne copie que backend/ ; la CI, elle, a tout le depot.
        pytest.skip(f'{chemin.name} absent de ce banc (seul backend/ est copie)')
    exemple = chemin.read_text()
    lignes = [x for x in exemple.splitlines() if x.startswith('GEOIP_ENABLED=')]
    assert lignes == ['GEOIP_ENABLED=false']


class _Reponse:
    # Audit n°2, L2-36 : service HTTPS (ipwho.is), forme de sa reponse.
    status_code = 200

    def json(self):
        return {'success': True, 'country': 'Pays', 'country_code': 'PY'}


@pytest.fixture
def appels(monkeypatch):
    faits = []

    def get(url, **kw):
        faits.append(url)
        assert kw.get('allow_redirects') is False, 'une redirection serait suivie'
        return _Reponse()

    monkeypatch.setattr(f2b._requests, 'get', get)
    monkeypatch.setattr(f2b, '_geoip_cache', {})
    return faits


def test_eteinte_aucun_appel_sortant(monkeypatch, appels):
    monkeypatch.setattr(sys.modules['config'].Config, 'GEOIP_ENABLED', False)
    assert f2b.geoip_lookup('8.8.8.8')['countryCode'] == 'OFF'
    assert appels == []


def test_allumee_la_fonction_marche_comme_avant(monkeypatch, appels):
    monkeypatch.setattr(sys.modules['config'].Config, 'GEOIP_ENABLED', True)
    assert f2b.geoip_lookup('8.8.8.8') == {'country': 'Pays', 'countryCode': 'PY', 'ip': '8.8.8.8'}
    assert appels == ['https://ipwho.is/8.8.8.8']
