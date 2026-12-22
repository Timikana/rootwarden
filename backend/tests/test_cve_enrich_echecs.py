"""
Les echecs d'enrichissement EPSS / CISA KEV REMONTENT — audit 2026-11-24, BUG-PY-2.

`EPSSClient.get_scores` et `KEVCatalog.get_map` avalaient leurs erreurs reseau
(en DEBUG) et rendaient un dict vide. `enrich_findings` ne levait donc jamais
`epss_echoue` / `kev_echoue`, et `/cve_reprioritize` ecrivait kev = 0 et
epss_score = NULL sur tout le dernier scan en repondant success. Les tests de
test_cve.py simulaient le drapeau en remplacant `enrich_findings` : ils
mesuraient la route sur un etat que le code ne produisait pas.

Ici, les VRAIS clients tournent ; seule la reponse HTTP est simulee, au niveau
de `_safe_get`.
"""
import pytest
import requests

import cve_enrich

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_scan_cve` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_scan_cve')


class _Reponse:
    def __init__(self, status, corps=None):
        self.status_code, self._corps = status, corps or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Server Error")

    def json(self):
        return self._corps


_KEV_OK = {'vulnerabilities': [{'cveID': 'CVE-2024-0001', 'dateAdded': '2024-05-01'}]}


def _epss_ok(url, params=None, **k):
    ids = params['cve'].split(',')
    return _Reponse(200, {'data': [{'cve': c, 'epss': '0.5', 'percentile': '0.9'} for c in ids]})


def _serveur(epss=None, kev=None):
    """Un faux `_safe_get` qui aiguille sur l'URL : EPSS ou catalogue KEV."""
    def get(url, params=None, **k):
        if params is not None:   # seul EPSS passe des parametres
            r = epss(url, params=params, **k) if callable(epss) else epss
        else:
            r = kev(url, **k) if callable(kev) else kev
        if isinstance(r, Exception):
            raise r
        return r
    return get


@pytest.fixture
def clients_neufs(monkeypatch):
    """Singletons remis a zero : aucun cache d'un test a l'autre."""
    monkeypatch.setattr(cve_enrich, '_epss', None)
    monkeypatch.setattr(cve_enrich, '_kev', None)
    monkeypatch.setattr(cve_enrich, '_url_is_safe_external', lambda u: True)
    yield


def _findings():
    return [{'cve_id': 'CVE-2024-0001', 'cvss': 9.8}, {'cve_id': 'CVE-2024-0002', 'cvss': 5.0}]


class TestEnrichFindingsSignaleLEchec:

    def test_kev_injoignable_jamais_charge_est_un_echec(self, clients_neufs, monkeypatch):
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(
            epss=_epss_ok, kev=requests.ConnectionError('injoignable')))
        stats = cve_enrich.enrich_findings(_findings())
        assert stats['kev_echoue'] is True
        assert stats['epss_echoue'] is False

    def test_kev_en_erreur_http_est_un_echec(self, clients_neufs, monkeypatch):
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(epss=_epss_ok, kev=_Reponse(503)))
        assert cve_enrich.enrich_findings(_findings())['kev_echoue'] is True

    def test_kev_recu_vide_n_est_pas_un_catalogue(self, clients_neufs, monkeypatch):
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(
            epss=_epss_ok, kev=_Reponse(200, {'vulnerabilities': []})))
        assert cve_enrich.enrich_findings(_findings())['kev_echoue'] is True

    def test_kev_deja_charge_puis_injoignable_reste_servi(self, clients_neufs, monkeypatch):
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(epss=_epss_ok, kev=_Reponse(200, _KEV_OK)))
        cve_enrich.enrich_findings(_findings())
        cve_enrich.get_kev_catalog()._ts = 0   # cache expire
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(
            epss=_epss_ok, kev=requests.ConnectionError('coupure')))
        f = _findings()
        stats = cve_enrich.enrich_findings(f)
        assert stats['kev_echoue'] is False
        assert f[0]['kev'] == 1

    def test_lot_epss_en_erreur_est_un_echec_partiel(self, clients_neufs, monkeypatch):
        appels = []

        def epss(url, params=None, **k):
            appels.append(params['cve'])
            if len(appels) == 1:
                return _epss_ok(url, params=params)
            return _Reponse(500)
        monkeypatch.setattr(cve_enrich.EPSSClient, '_BATCH', 1)
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(epss=epss, kev=_Reponse(200, _KEV_OK)))
        f = _findings()
        stats = cve_enrich.enrich_findings(f)
        assert len(appels) == 2
        assert stats['epss_echoue'] is True
        # Le lot reussi est garde : un scan peut l'ecrire sur des findings neufs.
        assert stats['epss'] == 1

    def test_tout_repond_aucun_echec(self, clients_neufs, monkeypatch):
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(epss=_epss_ok, kev=_Reponse(200, _KEV_OK)))
        f = _findings()
        stats = cve_enrich.enrich_findings(f)
        assert stats == {'epss': 2, 'kev': 1, 'epss_echoue': False, 'kev_echoue': False}
        assert f[0]['kev'] == 1 and f[0]['priority_label'] == 'URGENT'


class TestReprioritizeAvecLesVraisClients:
    """La route, de bout en bout, avec le vrai `enrich_findings`."""

    def _prepare(self, mock_cursor):
        # Meme astuce que test_cve.py : une ligne lue comme scan ET comme finding.
        mock_cursor._results = [{'id': 42, 'cve_id': 'CVE-2024-0001', 'cvss_score': 9.8}]

    def test_kev_injoignable_refuse_d_ecrire(self, client, admin_headers, mock_cursor,
                                            clients_neufs, monkeypatch):
        self._prepare(mock_cursor)
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(
            epss=_epss_ok, kev=requests.ConnectionError('injoignable')))
        resp = client.post('/cve_reprioritize', headers=admin_headers, json={'machine_id': 1})
        assert resp.status_code == 503
        assert 'KEV' in resp.get_json()['message']
        assert 'update cve_findings' not in mock_cursor._last_query

    def test_epss_en_erreur_refuse_d_ecrire(self, client, admin_headers, mock_cursor,
                                           clients_neufs, monkeypatch):
        self._prepare(mock_cursor)
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(
            epss=_Reponse(502), kev=_Reponse(200, _KEV_OK)))
        resp = client.post('/cve_reprioritize', headers=admin_headers, json={'machine_id': 1})
        assert resp.status_code == 503
        assert 'EPSS' in resp.get_json()['message']
        assert 'update cve_findings' not in mock_cursor._last_query

    def test_tout_repond_la_route_ecrit(self, client, admin_headers, mock_cursor,
                                       clients_neufs, monkeypatch):
        self._prepare(mock_cursor)
        monkeypatch.setattr(cve_enrich, '_safe_get', _serveur(epss=_epss_ok, kev=_Reponse(200, _KEV_OK)))
        resp = client.post('/cve_reprioritize', headers=admin_headers, json={'machine_id': 1})
        assert resp.status_code == 200, resp.get_json()
        assert resp.get_json()['kev'] == 1
        assert 'update cve_findings' in mock_cursor._last_query
