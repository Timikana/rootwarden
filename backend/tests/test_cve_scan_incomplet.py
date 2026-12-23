"""
Un scan CVE qui n'a pas pu tout verifier est INCOMPLET — audit 2026-11-24, BUG-PY-3.

Avant : `get_cves_for_package` faisait `break` puis `return results` sur toute
erreur HTTP non-404 ou de connexion, NVD `except Exception: break`, et le code
de sortie de dpkg-query etait ignore. Le scan etait enregistre `completed`, puis
TOUTE remediation open/in_progress dont la CVE n'etait pas dans les findings
passait `resolved`. Une panne d'OpenCVE pendant le scan planifie de 3 h donnait
donc 0 CVE partout et toutes les remediations auto-resolues.

Le VRAI module est charge depuis son fichier : conftest.py remplace
`cve_scanner` par une doublure.
"""
import importlib.util
import pathlib
from unittest.mock import patch

import pytest
import requests


@pytest.fixture
def cs():
    spec = importlib.util.spec_from_file_location(
        'cve_scanner_reel_incomplet',
        pathlib.Path(__file__).resolve().parent.parent / 'cve_scanner.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── Doublures SSH ───────────────────────────────────────────────────────────

class _Canal:
    def __init__(self, code):
        self.code = code

    def recv_exit_status(self):
        return self.code


class _Flux:
    def __init__(self, texte, code=0):
        self.texte, self.channel = texte, _Canal(code)

    def read(self):
        return self.texte.encode()


class _Ssh:
    """dpkg-query rend `paquets` avec `code_dpkg` ; le reste ne trouve rien."""

    def __init__(self, paquets, code_dpkg=0):
        self.paquets, self.code_dpkg = paquets, code_dpkg

    def exec_command(self, cmd, timeout=None):
        if cmd.startswith('dpkg-query'):
            sortie = ''.join(f"{n}\t{v}\tinstalled\n" for n, v in self.paquets)
            return None, _Flux(sortie, self.code_dpkg), _Flux('dpkg: erreur')
        if '/etc/os-release' in cmd and 'grep' in cmd:
            return None, _Flux('debian\n'), _Flux('')
        return None, _Flux(''), _Flux('')


# ── Doublures base ──────────────────────────────────────────────────────────

class _Cur:
    def __init__(self, base):
        self.base, self._rendu = base, []

    def execute(self, sql, params=None):
        sql = ' '.join(sql.split())
        self.base.requetes.append((sql, params))
        if sql.startswith('SELECT id, cve_id, status FROM cve_remediation'):
            self._rendu = [{'status': 'open', **r} for r in self.base.remediations]
        elif sql.startswith('SELECT cve_id, MAX(cvss_score)'):
            demandees = set(params[1:])
            self._rendu = [{'cve_id': c, 'cvss': s} for c, s in self.base.scores.items()
                           if c in demandees]
        else:
            self._rendu = []

    def fetchall(self):
        return self._rendu


class _Base:
    def __init__(self, remediations=(), scores=None):
        self.remediations, self.scores = list(remediations), dict(scores or {})
        self.requetes = []

    def cursor(self, *a, **k):
        return _Cur(self)

    def commit(self):
        pass

    def close(self):
        pass

    def resolues(self):
        return [p[0] for s, p in self.requetes
                if s.startswith("UPDATE cve_remediation SET status = 'resolved'")]


class _OpenCVE:
    def __init__(self, reponses):
        self.reponses, self.appels = reponses, []

    def get_cves_for_package(self, nom, vendor):
        self.appels.append(nom)
        r = self.reponses.get(nom, [])
        if isinstance(r, Exception):
            raise r
        return r


def _scan(cs, ssh, opencve, base, min_cvss=7.0):
    enregistres = []

    def save(machine_id, findings, total, seuil, status='completed'):
        enregistres.append({'findings': list(findings), 'status': status})
        return 99
    with patch.object(cs, 'get_opencve_client', return_value=opencve), \
         patch.object(cs, '_save_scan', side_effect=save), \
         patch.object(cs.Config, 'NVD_ENRICHMENT_ENABLED', False), \
         patch.object(cs.Config, 'CVE_ENRICH_ENABLED', False), \
         patch('liste_blanche_cve.cves_blanchies', return_value=set()), \
         patch.object(cs.mysql.connector, 'connect', return_value=base):
        evenements = list(cs.scan_server(ssh, 7, 'srv-test', min_cvss, scan_source='fast'))
    return evenements, enregistres


def _cve(cid, score):
    return {'id': cid, 'summary': '', 'cvss': {'v3': score}}


# ── La source CVE ───────────────────────────────────────────────────────────

class _Rep:
    def __init__(self, code, corps=None):
        self.status_code, self.corps = code, corps or {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f'{self.status_code}', response=self)

    def json(self):
        return self.corps


def test_opencve_en_erreur_leve_au_lieu_de_rendre_zero_cve(cs):
    client = cs.OpenCVEClient()
    with patch.object(cs, '_safe_get', return_value=_Rep(500)):
        with pytest.raises(cs.SourceCveIndisponible):
            client.get_cves_for_package('openssl', 'debian')
    with patch.object(cs, '_safe_get', side_effect=requests.ConnectionError('muet')):
        with pytest.raises(cs.SourceCveIndisponible):
            client.get_cves_for_package('curl', 'debian')


def test_opencve_404_en_page_1_de_la_recherche_n_est_plus_zero_cve(cs):
    """Audit n°2, L3-19 : le 404 vendor/product bascule en recherche ; un 404
    de la recherche en PAGE 1 est l'API absente (une recherche sans resultat
    rend 200 et une liste vide), pas « paquet sans CVE »."""
    client = cs.OpenCVEClient()
    with patch.object(cs, '_safe_get', return_value=_Rep(404)):
        with pytest.raises(cs.SourceCveIndisponible):
            client.get_cves_for_package('zlib', 'debian')


def test_opencve_recherche_vide_reste_un_paquet_sans_cve(cs):
    client = cs.OpenCVEClient()
    with patch.object(cs, '_safe_get', side_effect=[_Rep(404), _Rep(200, {'results': []})]):
        assert client.get_cves_for_package('zlib', 'debian') == []


def test_nvd_en_erreur_leve(cs):
    nvd = cs.NVDClient()
    nvd._min_interval = 0
    with patch.object(cs, '_url_is_safe_external', return_value=True), \
         patch.object(cs, '_safe_get', side_effect=requests.ConnectionError('muet')):
        with pytest.raises(cs.SourceCveIndisponible):
            cs.scan_component_via_nvd('openssh', '9.2', nvd=nvd)


def test_dpkg_en_echec_fait_echouer_la_lecture_des_paquets(cs):
    with pytest.raises(RuntimeError, match='dpkg-query'):
        cs.get_installed_packages(_Ssh([('bash', '5.2')], code_dpkg=2))
    assert cs.get_installed_packages(_Ssh([('bash', '5.2')]))[0]['name'] == 'bash'


# ── Le scan ─────────────────────────────────────────────────────────────────

def test_dpkg_en_echec_la_tentative_est_gardee_en_echec_aucune_resolution(cs):
    base = _Base(remediations=[{'id': 1, 'cve_id': 'CVE-1'}], scores={'CVE-1': 9.0})
    ev, enr = _scan(cs, _Ssh([('bash', '5.2')], code_dpkg=2), _OpenCVE({}), base)
    assert ev[-1]['type'] == 'error'
    # Audit n°3, P4-03 : la tentative laisse une ligne `failed`, sans constat.
    assert [(e['status'], e['findings']) for e in enr] == [('failed', [])]
    assert base.resolues() == []


def test_l_evenement_final_nomme_la_source_muette(cs):
    """Audit n°3, P4-03 : l'ecran doit dire QUELLE source a manque."""
    ev, _ = _scan(cs, _Ssh([('a', '1'), ('b', '1')]),
                  _OpenCVE({'b': cs.SourceCveIndisponible('muet')}), _Base())
    assert ev[-1]['sources_failed'] == ['OpenCVE'] and ev[-1]['timed_out'] is False
    ev, _ = _scan(cs, _Ssh([('a', '1')]), _OpenCVE({}), _Base())
    assert ev[-1]['sources_failed'] == [] and ev[-1]['status'] == 'completed', 'temoin'


def test_panne_opencve_scan_incomplet_et_aucune_remediation_resolue(cs):
    paquets = [(f'p{i}', '1.0') for i in range(40)]
    panne = cs.SourceCveIndisponible('OpenCVE muet')
    opencve = _OpenCVE({n: panne for n, _ in paquets})
    base = _Base(remediations=[{'id': 1, 'cve_id': 'CVE-1'}], scores={'CVE-1': 9.0})

    ev, enr = _scan(cs, _Ssh(paquets), opencve, base)

    assert enr[0]['status'] == 'failed', 'un scan incomplet ne doit pas etre completed'
    assert base.resolues() == [], 'AUCUNE auto-resolution sur un scan incomplet'
    fin = ev[-1]
    assert fin['type'] == 'done' and fin['incomplete'] is True
    # Coupe-circuit : la source muette n'est pas interrogee 40 fois.
    assert len(opencve.appels) == cs._ERREURS_SOURCE_CONSECUTIVES_MAX


def test_une_seule_erreur_suffit_a_rendre_le_scan_incomplet(cs):
    paquets = [('a', '1'), ('b', '1'), ('c', '1')]
    opencve = _OpenCVE({'b': cs.SourceCveIndisponible('timeout')})
    base = _Base(remediations=[{'id': 1, 'cve_id': 'CVE-1'}], scores={'CVE-1': 9.0})
    ev, enr = _scan(cs, _Ssh(paquets), opencve, base)
    assert opencve.appels == ['a', 'b', 'c']
    assert enr[0]['status'] == 'failed'
    assert ev[-1]['source_errors'] == 1
    assert base.resolues() == []


def test_scan_complet_ne_resout_que_ce_qu_il_pouvait_voir(cs):
    """Seuil 7.0 : une CVE a 5.0 n'est pas visible, une CVE inconnue non plus."""
    paquets = [('a', '1')]
    opencve = _OpenCVE({'a': [_cve('CVE-PRESENTE', 9.8)]})
    base = _Base(
        remediations=[
            {'id': 1, 'cve_id': 'CVE-PRESENTE'},    # encore la : reste ouverte
            {'id': 2, 'cve_id': 'CVE-CORRIGEE'},    # 8.1, absente : resolue
            {'id': 3, 'cve_id': 'CVE-SOUS-SEUIL'},  # 5.0 < 7.0 : invisible, reste ouverte
            {'id': 4, 'cve_id': 'CVE-INCONNUE'},    # aucun score connu : reste ouverte
        ],
        scores={'CVE-PRESENTE': 9.8, 'CVE-CORRIGEE': 8.1, 'CVE-SOUS-SEUIL': 5.0})
    ev, enr = _scan(cs, _Ssh(paquets), opencve, base, min_cvss=7.0)
    assert enr[0]['status'] == 'completed'
    assert ev[-1]['incomplete'] is False
    assert base.resolues() == [2]


def test_plafond_de_duree_rend_le_scan_incomplet(cs):
    paquets = [(f'p{i}', '1.0') for i in range(10)]
    opencve = _OpenCVE({})
    base = _Base(remediations=[{'id': 1, 'cve_id': 'CVE-1'}], scores={'CVE-1': 9.0})
    horloge = iter(range(0, 10_000, 100))
    with patch.object(cs.Config, 'CVE_SCAN_MAX_SECONDS', 250), \
         patch.object(cs.time, 'monotonic', side_effect=lambda: next(horloge)):
        ev, enr = _scan(cs, _Ssh(paquets), opencve, base)
    assert len(opencve.appels) < len(paquets)
    assert ev[-1]['timed_out'] is True
    assert enr[0]['status'] == 'failed'
    assert base.resolues() == []


# ── BUG-PY-21 : caches bornes ───────────────────────────────────────────────

def test_les_caches_opencve_et_nvd_sont_bornes(cs):
    for client, maximum in ((cs.OpenCVEClient(), cs._CACHE_OPENCVE_MAX),
                            (cs.NVDClient(), cs._CACHE_NVD_MAX)):
        for i in range(maximum + 50):
            client._cache[f'k{i}'] = (0.0, i)
        assert len(client._cache) == maximum


def test_cache_borne_retire_le_moins_recemment_utilise(cs):
    c = cs._CacheBorne(2)
    c['a'] = 1
    c['b'] = 2
    assert c.get('a') == 1        # 'a' devient le plus recent
    c['c'] = 3
    assert 'b' not in c and c['a'] == 1 and c['c'] == 3
    with pytest.raises(KeyError):
        c['b']
