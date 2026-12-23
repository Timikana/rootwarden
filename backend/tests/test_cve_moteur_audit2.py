"""
test_cve_moteur_audit2.py - Moteur CVE (audit n°2). Les VRAIS modules sont
charges depuis leur fichier (conftest remplace `cve_scanner`).

V01 V02 V19 : garde SSRF `_url_is_safe_external` (litteral, resolution, DNS muet).
V04   : `_safe_get` revalide chaque redirection.
V10   : la liste blanche est appliquee par `scan_server`.
L3-19 : version amont du noyau ; 404 en recherche = source indisponible ;
        forme des reponses OpenCVE et NVD verifiee.
L3-20 : cache EPSS borne ; catalogue KEV de taille bornee.
L3-23 : plancher de retention >= 1, parametres illisibles toleres, le dernier
        scan REUSSI garde malgre une serie d'echecs (selection EXECUTEE sur SQLite).
"""
import importlib
import importlib.util
import pathlib
import socket
import sqlite3
import sys
from unittest.mock import MagicMock, patch

import pytest
import requests

_RACINE = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(scope='module')
def cs():
    spec = importlib.util.spec_from_file_location('cve_scanner_reel_audit2', _RACINE / 'cve_scanner.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resout(adresse):
    return lambda host, *a, **k: [(socket.AF_INET, None, None, None, (adresse, 0))]


# ── Garde SSRF ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize('url', ['http://127.0.0.1/x', 'http://[::1]/x', 'http://169.254.169.254/latest'])
def test_V01_un_litteral_interne_est_refuse(cs, url):
    assert cs._url_is_safe_external(url) is False


@pytest.mark.parametrize('url', ['http://[64:ff9b::a9fe:a9fe]/latest', 'http://[64:ff9b::7f00:1]/x'])
def test_L3_22_une_adresse_nat64_vers_l_interne_est_refusee(cs, url):
    assert cs._url_is_safe_external(url) is False


def test_L3_22_une_resolution_nat64_vers_l_interne_est_refusee(cs):
    with patch.object(cs.socket, 'getaddrinfo',
                      lambda *a, **k: [(socket.AF_INET6, None, None, None, ('64:ff9b::a9fe:a9fe', 0, 0, 0))]):
        assert cs._url_is_safe_external('https://piege.example.com/x') is False


def test_L3_22_temoin_une_nat64_publique_passe(cs):
    assert cs._url_is_safe_external('http://[64:ff9b::cb00:7105]/x') is True   # 203.0.113.5


def test_V01_temoin_un_litteral_public_passe(cs):
    assert cs._url_is_safe_external('https://203.0.113.5/x') is True


@pytest.mark.parametrize('adresse', ['127.0.0.1', '169.254.169.254', '0.0.0.0'])
def test_V02_un_nom_qui_resout_vers_l_interne_est_refuse(cs, adresse):
    with patch.object(cs.socket, 'getaddrinfo', _resout(adresse)):
        assert cs._url_is_safe_external('https://piege.example.com/x') is False


def test_V02_temoin_un_nom_public_passe(cs):
    with patch.object(cs.socket, 'getaddrinfo', _resout('203.0.113.9')):
        assert cs._url_is_safe_external('https://opencve.example.com/x') is True


def test_V19_un_nom_non_resolu_reste_admis_comportement_documente(cs):
    """Echec OUVERT documente (L3-22) : la requete echouera d'elle-meme. Le test
    fige ce choix ; le changer doit etre une decision, pas un accident."""
    def muet(*a, **k):
        raise socket.gaierror('inconnu')
    with patch.object(cs.socket, 'getaddrinfo', muet):
        assert cs._url_is_safe_external('https://inconnu.example.com/x') is True


def test_V04_une_redirection_vers_l_interne_est_refusee(cs):
    redir = MagicMock(status_code=302, headers={'Location': 'http://127.0.0.1/admin'})
    with patch.object(cs.socket, 'getaddrinfo', _resout('203.0.113.9')), \
            patch.object(cs.requests, 'get', return_value=redir) as get:
        with pytest.raises(ValueError, match='SSRF'):
            cs._safe_get('https://opencve.example.com/api')
    assert get.call_count == 1


# ── V13 / V14 : plages de versions NVD ──────────────────────────────────────

def test_V13_la_borne_basse_incluse_est_vulnerable(cs):
    m = {'vulnerable': True, 'criteria': 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*',
         'versionStartIncluding': '9.2', 'versionEndExcluding': '9.8'}
    assert cs._version_matches_cpe_range('9.2', m) is True
    assert cs._version_matches_cpe_range('9.1', m) is False, 'temoin'


def test_V14_nvd_muet_garde_la_cve(cs):
    nvd = MagicMock(get_configurations=MagicMock(return_value=None))
    assert cs.cve_applies_to_version('CVE-2024-1', 'openssh', '9.2', nvd=nvd) is True


def test_V14_temoin_nvd_hors_plage_ecarte_la_cve(cs):
    cfg = [{'nodes': [{'cpeMatch': [{'vulnerable': True,
                                     'criteria': 'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*',
                                     'versionEndExcluding': '9.0'}]}]}]
    nvd = MagicMock(get_configurations=MagicMock(return_value=cfg))
    assert cs.cve_applies_to_version('CVE-2024-1', 'openssh', '9.2', nvd=nvd) is False


# ── Liste blanche appliquee par le scan (V10) ───────────────────────────────

class _Flux:
    def __init__(self, texte, code=0):
        self.texte = texte
        self.channel = MagicMock(recv_exit_status=MagicMock(return_value=code))

    def read(self):
        return self.texte.encode()


class _Ssh:
    def __init__(self, reponses):
        self.reponses = reponses

    def exec_command(self, cmd, timeout=None):
        for debut, texte in self.reponses.items():
            if cmd.startswith(debut) or debut in cmd:
                return None, _Flux(texte), _Flux('')
        return None, _Flux(''), _Flux('')


def _scan(cs, blanchies):
    ssh = _Ssh({'dpkg-query': 'openssl\t3.0.11\tinstalled\n', "grep -i '^ID='": 'debian\n'})
    opencve = MagicMock()
    opencve.get_cves_for_package.side_effect = lambda nom, v: (
        [{'id': 'CVE-2024-1111', 'summary': '', 'cvss': {'v3': 9.8}}] if nom == 'openssl' else [])
    enregistres = []

    def save(machine_id, findings, total, seuil, status='completed'):
        enregistres.append([dict(f) for f in findings])
        return 99
    base = MagicMock()
    base.cursor.return_value.fetchall.return_value = []
    with patch.object(cs, 'get_opencve_client', return_value=opencve), \
            patch.object(cs, '_save_scan', side_effect=save), \
            patch.object(cs.Config, 'NVD_ENRICHMENT_ENABLED', False), \
            patch.object(cs.Config, 'CVE_ENRICH_ENABLED', False), \
            patch('liste_blanche_cve.cves_blanchies', return_value=set(blanchies)), \
            patch.object(cs.mysql.connector, 'connect', return_value=base):
        list(cs.scan_server(ssh, 7, 'srv-prod', 7.0, scan_source='fast'))
    return enregistres[0]


def test_V10_une_cve_blanchie_est_marquee_par_le_scan(cs):
    findings = _scan(cs, {'CVE-2024-1111'})
    assert [f.get('blanchie') for f in findings if f['cve_id'] == 'CVE-2024-1111'] == [True]


def test_V10_temoin_sans_liste_blanche_rien_n_est_marque(cs):
    findings = _scan(cs, set())
    assert [f.get('blanchie') for f in findings if f['cve_id'] == 'CVE-2024-1111'] == [False]


# ── L3-19 ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('reponses,attendu', [
    ({'uname -r': '6.1.0-18-amd64\n', 'uname -v': '#1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 (2024-02-01)\n'},
     '6.1.76'),
    ({'uname -r': '5.15.0-91-generic\n', 'version_signature': 'Ubuntu 5.15.0-91.101-generic 5.15.131\n'},
     '5.15.131'),
    ({'uname -r': '6.8.12-custom\n'}, '6.8.12'),
])
def test_L3_19_la_version_amont_du_noyau_est_gardee(cs, reponses, attendu):
    composants = cs.get_system_components(_Ssh(reponses))
    noyau = [c for c in composants if c['component_type'] == 'kernel']
    assert noyau and noyau[0]['clean_version'] == attendu


class _Rep:
    def __init__(self, code, corps=None):
        self.status_code, self.corps = code, corps if corps is not None else {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code), response=self)

    def json(self):
        return self.corps


def test_L3_19_un_404_de_la_recherche_en_page_1_est_une_source_indisponible(cs):
    client = cs.OpenCVEClient()
    with patch.object(cs, '_safe_get', return_value=_Rep(404)):
        with pytest.raises(cs.SourceCveIndisponible):
            client.get_cves_for_package('zlib', 'debian')


def test_L3_19_temoin_un_404_au_dela_de_la_page_1_est_la_fin(cs):
    client = cs.OpenCVEClient()
    pages = [_Rep(404), _Rep(200, {'results': [{'cve_id': 'CVE-2024-2', 'cvss': {}}], 'next': 'p2'}),
             _Rep(404)]
    with patch.object(cs, '_safe_get', side_effect=pages):
        assert [c['id'] for c in client.get_cves_for_package('zlib', 'debian')] == ['CVE-2024-2']


@pytest.mark.parametrize('corps', [['pas', 'un', 'objet'], {'results': 'texte'}])
def test_L3_19_une_reponse_opencve_de_forme_inattendue_est_une_panne(cs, corps):
    client = cs.OpenCVEClient()
    with patch.object(cs, '_safe_get', return_value=_Rep(200, corps)):
        with pytest.raises(cs.SourceCveIndisponible):
            client.get_cves_for_package('zlib', 'debian')


def test_L3_19_une_reponse_nvd_de_forme_inattendue_est_une_panne(cs):
    nvd = cs.NVDClient()
    nvd._min_interval = 0
    with patch.object(cs, '_url_is_safe_external', return_value=True), \
            patch.object(cs, '_safe_get', return_value=_Rep(200, ['x'])):
        with pytest.raises(cs.SourceCveIndisponible):
            cs.scan_component_via_nvd('openssh', '9.2', nvd=nvd)


# ── L3-20 ───────────────────────────────────────────────────────────────────

@pytest.fixture
def ce():
    import cve_enrich
    return cve_enrich


def test_L3_20_le_cache_epss_est_borne(ce, monkeypatch):
    monkeypatch.setattr(ce, '_CACHE_EPSS_MAX', 3)
    monkeypatch.setattr(ce, '_url_is_safe_external', lambda u: True)
    client = ce.EPSSClient()
    rep = MagicMock(status_code=200)
    rep.json.return_value = {'data': []}
    with patch.object(ce, '_safe_get', return_value=rep):
        client.get_scores([f'CVE-2024-{i}' for i in range(10)])
    assert len(client._cache) == 3


def test_L3_20_un_catalogue_kev_demesure_est_refuse(ce, monkeypatch):
    monkeypatch.setattr(ce, '_KEV_MAX_OCTETS', 100)
    monkeypatch.setattr(ce, '_url_is_safe_external', lambda u: True)
    rep = MagicMock(status_code=200, headers={})
    rep.iter_content.return_value = iter([b'{"vulnerabilities": [' + b' ' * 200 + b']}'])
    with patch.object(ce, '_safe_get', return_value=rep):
        cause = ce.KEVCatalog()._refresh()
    assert cause and 'refusee' in cause


def test_L3_20_temoin_un_catalogue_kev_normal_est_lu(ce, monkeypatch):
    monkeypatch.setattr(ce, '_url_is_safe_external', lambda u: True)
    rep = MagicMock(status_code=200, headers={})
    rep.iter_content.return_value = iter([b'{"vulnerabilities": [{"cveID": "CVE-2024-1", ',
                                          b'"dateAdded": "2024-05-01"}]}'])
    kev = ce.KEVCatalog()
    with patch.object(ce, '_safe_get', return_value=rep):
        assert kev._refresh() is None
    assert kev._map == {'CVE-2024-1': '2024-05-01'}


# ── L3-23 : retention ───────────────────────────────────────────────────────

@pytest.fixture
def rc(monkeypatch):
    for v in ('CVE_SCAN_RETENTION', 'CVE_SCAN_RETENTION_DAYS', 'CVE_FINDINGS_RETENTION'):
        monkeypatch.delenv(v, raising=False)
    saved = sys.modules.pop('retention_cve', None)
    try:
        yield importlib.import_module('retention_cve')
    finally:
        if saved is not None:
            sys.modules['retention_cve'] = saved


class _Base:
    def __init__(self):
        self.db = sqlite3.connect(':memory:')
        self.db.executescript("""
            CREATE TABLE cve_scans (id INTEGER PRIMARY KEY, machine_id INT, scan_date TEXT, status TEXT);
            CREATE TABLE cve_findings (id INTEGER PRIMARY KEY, scan_id INT);
        """)

    def scan(self, sid, machine, jour, status='completed'):
        self.db.execute("INSERT INTO cve_scans VALUES (?,?,?,?)",
                        (sid, machine, f'2025-01-{jour:02d} 03:00:00', status))

    def scans(self):
        return sorted(r[0] for r in self.db.execute("SELECT id FROM cve_scans"))

    def cursor(self):
        base = self

        class _C:
            def __init__(self):
                self.c = base.db.cursor()

            def execute(self, sql, params=()):
                sql = sql.replace('DATE_SUB(NOW(), INTERVAL %s DAY)', "datetime('now', '-' || ? || ' days')")
                self.c.execute(sql.replace('%s', '?'), tuple(params))

            def fetchall(self):
                return self.c.fetchall()

            def fetchone(self):
                return self.c.fetchone()
        return _C()

    def commit(self):
        self.db.commit()


def test_L3_23_le_dernier_scan_reussi_survit_a_une_serie_d_echecs(rc, monkeypatch):
    monkeypatch.setenv('CVE_SCAN_RETENTION', '3')
    monkeypatch.setenv('CVE_SCAN_RETENTION_DAYS', '30')
    base = _Base()
    base.scan(1, 1, 1)                       # le seul scan reussi, le plus vieux
    for sid in range(2, 7):
        base.scan(sid, 1, sid, status='failed')
    rc.purge(base)
    assert 1 in base.scans(), 'le dernier scan REUSSI a ete purge par des echecs'
    assert base.scans() == [1, 4, 5, 6]


def test_L3_23_temoin_les_scans_reussis_hors_plancher_partent(rc, monkeypatch):
    monkeypatch.setenv('CVE_SCAN_RETENTION', '3')
    monkeypatch.setenv('CVE_SCAN_RETENTION_DAYS', '30')
    base = _Base()
    for sid in range(1, 7):
        base.scan(sid, 1, sid)
    rc.purge(base)
    assert base.scans() == [4, 5, 6]


def test_L3_23_un_plancher_nul_garde_le_dernier_scan(rc, monkeypatch):
    monkeypatch.setenv('CVE_SCAN_RETENTION', '0')
    monkeypatch.setenv('CVE_SCAN_RETENTION_DAYS', '30')
    base = _Base()
    for sid in range(1, 4):
        base.scan(sid, 1, sid)
    rc.purge(base)
    assert base.scans() == [3]


@pytest.mark.parametrize('nom,valeur,attendu', [
    ('CVE_SCAN_RETENTION', '10j', (10, 90)),
    ('CVE_SCAN_RETENTION_DAYS', 'abc', (10, 90)),
    ('CVE_SCAN_RETENTION', '-4', (1, 90)),
])
def test_L3_23_parametres_illisibles_ou_hors_bornes(rc, monkeypatch, nom, valeur, attendu):
    monkeypatch.setenv(nom, valeur)
    assert rc.parametres() == attendu


# ── L3-05 : l'evenement d'erreur du scan ne relaie pas la cause brute ───────

class _SshQuiCasse:
    def __init__(self, exc):
        self.exc = exc

    def exec_command(self, cmd, timeout=None):
        raise self.exc


def _erreur_du_scan(cs, exc):
    with patch.object(cs, 'get_opencve_client', return_value=MagicMock()), \
            patch.object(cs, 'detect_os_vendor', side_effect=exc):
        evenements = list(cs.scan_server(_SshQuiCasse(exc), 7, 'srv-prod', 7.0, scan_source='fast'))
    return evenements[-1]


def test_L3_05_une_cause_interne_n_est_pas_relayee(cs):
    ev = _erreur_du_scan(cs, KeyError("colonne secrete /opt/rootwarden/cle"))
    assert ev['type'] == 'error' and 'secrete' not in ev['message']


def test_L3_05_temoin_l_echec_de_dpkg_est_dit(cs):
    ev = _erreur_du_scan(cs, RuntimeError('dpkg-query a echoue (code 2) : base dpkg verrouillee'))
    assert 'dpkg-query a echoue' in ev['message']
