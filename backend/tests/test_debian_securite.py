"""
Une faille deja corrigee par Debian n'est plus signalee.

Debian corrige sans changer la version amont : curl 7.88.1-10+deb12u5 contient
des correctifs que curl 7.88.1 n'a pas. Le scan ne comparait que l'amont, donc
une machine a jour restait couverte de CVE corrigees.

L'exces inverse (faire taire une vraie faille) est le risque de ce module : la
moitie des cas ci-dessous verifient qu'il se TAIT quand Debian ne permet pas de
conclure (depot tiers, Ubuntu, CVE inconnue, donnees absentes).
"""
import json
import shutil
import subprocess
import time
from unittest.mock import MagicMock, patch

import pytest

import cve_scanner as cs
import debian_securite as ds


# ── Donnees, a la forme du vrai fichier ─────────────────────────────────────

def _fiche(**versions):
    """bookworm=('resolved', '1.2-3') ; un 3e element donne l'urgence."""
    depots = {'bookworm': {'bookworm': '7.88.1-10+deb12u8', 'bookworm-security': '7.88.1-10+deb12u5'},
              'trixie': {'trixie': '8.14.1-2+deb13u7'}, 'sid': {'sid': '8.24.0-1'}}
    fiche = {'description': 'accents é et "guillemets" } ] ,', 'scope': 'local', 'releases': {}}
    for nom, (statut, corrige, *urgence) in versions.items():
        fiche['releases'][nom] = {'status': statut, 'repositories': depots[nom],
                                  'urgency': (urgence or ['not yet assigned'])[0]}
        if corrige is not None:
            fiche['releases'][nom]['fixed_version'] = corrige
    return fiche


SUIVI = {
    'curl': {
        'CVE-CORRIGEE': _fiche(bookworm=('resolved', '7.88.1-10+deb12u4'), sid=('resolved', '8.5.0-1')),
        'CVE-RECENTE': _fiche(bookworm=('resolved', '7.88.1-10+deb12u8'), sid=('resolved', '8.9.0-1')),
        'CVE-OUVERTE': _fiche(bookworm=('open', None), sid=('resolved', '8.10.0-1')),
        'CVE-SANS-IMPORTANCE': _fiche(bookworm=('open', None, 'unimportant'), sid=('open', None)),
        'CVE-INDECISE': _fiche(bookworm=('undetermined', None), sid=('undetermined', None)),
        'CVE-JAMAIS': _fiche(bookworm=('resolved', '0'), sid=('resolved', '0')),
        'CVE-SID': _fiche(sid=('resolved', '7.80.0-1')),
    },
    'autre': {'CVE-AILLEURS': _fiche(bookworm=('open', None), sid=('open', None))},
}
DEBIAN = 'Debian Curl <x@tracker.debian.org>'


def _juge(suivi=SUIVI, version='bookworm', numero='12'):
    reduit = {s: ds.reduit(f.items()) for s, f in suivi.items()}
    connues = {c for f in suivi.values() for c in f}
    return ds.Juge(version, numero, reduit, connues)


# ── Comparaison de versions ─────────────────────────────────────────────────

VERSIONS = ['1.0-1', '1.0-1+deb12u1', '1.0-1~deb12u1', '1.0-1~bpo12+1', '1.0', '1.0~rc1-1', '1:0.9-1',
            '1.0-10', '1.0-9', '1.0a-1', '1.0+dfsg-1', '1.0.1-1', '01.0-1', '1.0-1+b1', '2-1-1', '1.0-0',
            '7.88.1-10+deb12u5', '7.88.1-10+deb12u12', '6.12.9-1~bpo12+1', '6.12.9-1', '1.0~~-1', '1.0~-1']


@pytest.mark.skipif(not shutil.which('dpkg'), reason='dpkg absent')
def test_la_comparaison_est_celle_de_dpkg():
    def dpkg(a, op, b):
        return subprocess.run(['dpkg', '--compare-versions', a, op, b]).returncode == 0
    ecarts = [(a, b) for a in VERSIONS for b in VERSIONS
              if ds.compare_versions(a, b) != (-1 if dpkg(a, 'lt', b) else 1 if dpkg(a, 'gt', b) else 0)]
    assert ecarts == []


@pytest.mark.parametrize('a,b', [
    ('7.88.1-10+deb12u5', '7.88.1-10+deb12u12'), ('1.0~rc1-1', '1.0-1'), ('9.0-1', '1:0.1-1'),
    ('6.12.9-1~bpo12+1', '6.12.9-1'), ('1.0-1', '1.0-1+deb12u1'), ('1.0-9', '1.0-10')])
def test_ordre_des_versions(a, b):
    assert ds.compare_versions(a, b) == -1 and ds.compare_versions(b, a) == 1
    assert ds.compare_versions(a, a) == 0


# ── Le jugement ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize('version,cve,attendu', [
    ('7.88.1-10+deb12u5', 'CVE-CORRIGEE', 'corrigee'),
    ('7.88.1-10+deb12u4', 'CVE-CORRIGEE', 'corrigee'),     # la version qui corrige
    ('7.88.1-10+deb12u3', 'CVE-CORRIGEE', 'vulnerable'),   # machine en retard d'une mise a jour
    ('7.88.1-10+deb12u5', 'CVE-RECENTE', 'vulnerable'),
    ('7.88.1-10+deb12u9', 'CVE-RECENTE', 'corrigee'),      # plus recente que nos donnees
    ('7.88.1-10+deb12u8', 'CVE-OUVERTE', 'vulnerable'),
    ('7.88.1-10+deb12u8', 'CVE-SANS-IMPORTANCE', None),
    ('7.88.1-10+deb12u8', 'CVE-INDECISE', None),
    ('7.88.1-10+deb12u8', 'CVE-JAMAIS', 'corrigee'),
    ('7.88.1-10+deb12u8', 'CVE-INCONNUE', None),
    ('7.88.1-10+deb12u8', 'CVE-AILLEURS', None),           # connue pour un AUTRE paquet
    # retroportages : la correction de la version stable (deb12u4) ne dit rien d'eux
    ('8.4.0-1~bpo12+1', 'CVE-CORRIGEE', None),
    ('8.5.0-1~bpo12+1', 'CVE-CORRIGEE', 'corrigee'),       # exactement celle de sid
    ('8.9.0-2~bpo12+1', 'CVE-OUVERTE', None),
    ('8.10.0-1~bpo12+1', 'CVE-OUVERTE', 'corrigee'),
    ('8.24.0-1~bpo12+1', 'CVE-JAMAIS', None),
    ('7.88.1-9~bpo12+1', 'CVE-CORRIGEE', None),            # meme plus vieux que la stable
    ('7.88.1-9~bpo12+1', 'CVE-JAMAIS', None),
    # paquet de testing pose sur la stable
    ('8.24.0-1', 'CVE-OUVERTE', 'corrigee'),
    # reste d'une version precedente de Debian : en retard n'est pas prouve
    ('7.74.0-1.3+deb11u9', 'CVE-CORRIGEE', None),
])
def test_verdict_d_un_paquet_debian(version, cve, attendu):
    assert _juge().paquet('curl', version, DEBIAN, cve) == attendu


@pytest.mark.parametrize('version', [
    '8.24.0-1~bookworm', '7.88.1-10+ubuntu1', '7.88.1-10+0~20250313.85+debian12~1', '7.88.1-1.pgdg120+1',
    '7.88.1-1nodesource1', '1:7.88.1+maria~deb12', '7.88.1-10+pve1', '7.88.1-10+rpt1', '1:7.88.1-1+debian12'])
@pytest.mark.parametrize('cve', ['CVE-CORRIGEE', 'CVE-OUVERTE', 'CVE-JAMAIS', 'CVE-SID'])
def test_un_paquet_d_un_depot_tiers_n_est_jamais_juge(version, cve):
    """Meme avec un mainteneur en debian.org : des depots tiers le reprennent."""
    assert _juge().paquet('curl', version, DEBIAN, cve) is None


def test_sans_marque_ni_mainteneur_debian_seule_une_version_publiee_compte():
    assert _juge().paquet('curl', '7.88.1-9', 'Editeur <x@example.com>', 'CVE-JAMAIS') is None
    assert _juge().paquet('curl', '7.88.1-9', DEBIAN, 'CVE-JAMAIS') == 'corrigee', 'temoin'
    assert _juge().paquet('curl', '8.24.0-1', 'Personne <x@example.com>', 'CVE-SID') == 'corrigee'


def test_debian_dont_le_suivi_est_termine():
    """Debian 11 a quitte le suivi : seule la correction de sid peut ecarter."""
    juge = _juge(version='bullseye', numero='11')
    assert juge.suivie() is False and _juge().suivie() is True
    assert juge.paquet('curl', '7.88.1-10+deb11u1', DEBIAN, 'CVE-SID') == 'corrigee'
    for cve in ('CVE-CORRIGEE', 'CVE-OUVERTE', 'CVE-JAMAIS'):
        assert juge.paquet('curl', '7.74.0-1.3+deb11u9', DEBIAN, cve) is None


def test_une_cve_signalee_contre_debian_entiere():
    """`cpe:...:debian_linux:12` : elle ne vaut que par un paquet installe."""
    juge = _juge()

    def avec(version, source='curl'):
        juge.installes([{'source': source, 'source_version': version, 'mainteneur': DEBIAN}])
        return juge.distribution
    assert avec('7.88.1-10+deb12u8')('CVE-CORRIGEE') == 'corrigee'
    assert avec('7.88.1-10+deb12u3')('CVE-CORRIGEE') == 'vulnerable'
    assert avec('7.88.1-10+deb12u8')('CVE-AILLEURS') == 'corrigee', 'le paquet touche est absent'
    assert avec('7.88.1-10+deb12u8')('CVE-INCONNUE') is None
    assert avec('8.0-1~bookworm')('CVE-CORRIGEE') is None, 'paquet tiers : on ne sait pas'


# ── Le lien avec la machine ─────────────────────────────────────────────────

@pytest.mark.parametrize('source,version,attendu', [
    ('linux-signed-amd64', '6.12.122+1', ('linux', '6.12.122-1')),
    ('linux-signed-6.12-amd64', '6.12.9+1~deb12u1', ('linux-6.12', '6.12.9-1~deb12u1')),
    ('linux', '6.12.122-1', ('linux', '6.12.122-1')),
    ('curl', '7.88.1-10+deb12u5', ('curl', '7.88.1-10+deb12u5')),
])
def test_le_noyau_signe_retrouve_son_nom(source, version, attendu):
    assert ds.source_debian(source, version) == attendu


def _p(nom, source, version, mainteneur=DEBIAN):
    return {'name': nom, 'source': source, 'source_version': version, 'mainteneur': mainteneur}


def test_les_composants_sont_rattaches_a_leur_paquet():
    paquets = [_p('linux-image-6.12.101+deb13-amd64', 'linux', '6.12.101-1'),
               _p('linux-image-amd64', 'linux', '6.12.122-1'),
               _p('openssh-client', 'openssh', '1:9.2p1-2+deb12u3'),
               _p('nginx', 'nginx', '1.22.1-9+deb12u1')]
    noyau = {'name': 'linux_kernel', 'clean_version': '6.12.101'}
    ssh = {'name': 'openssh', 'clean_version': '9.2'}
    nginx_maison = {'name': 'nginx', 'clean_version': '1.27.0'}
    ds.rattache_composants([noyau, ssh, nginx_maison], paquets, '6.12.101+deb13-amd64',
                           '#1 SMP PREEMPT_DYNAMIC Debian 6.12.101-1 (2026-08-01)')
    assert (noyau['source'], noyau['source_version']) == ('linux', '6.12.101-1'), 'celui qui TOURNE'
    assert ssh['source_version'] == '1:9.2p1-2+deb12u3'
    assert 'source' not in nginx_maison, 'compile a la main : pas la version du paquet'


@pytest.mark.parametrize('uname_r,uname_v', [
    ('6.99.0-maison', '#1 SMP Debian 6.99.0-1'), ('6.12.101+deb13-amd64', '#1 SMP maison'), ('', '')])
def test_un_noyau_non_reconnu_n_est_pas_juge(uname_r, uname_v):
    noyau = {'name': 'linux_kernel', 'clean_version': '6.99.0'}
    ds.rattache_composants([noyau], [_p('linux-image-6.12.101+deb13-amd64', 'linux', '6.12.101-1')],
                           uname_r, uname_v)
    assert 'source' not in noyau


# ── Lecture en flux ─────────────────────────────────────────────────────────

def _morceaux(octets, taille):
    return [octets[i:i + taille] for i in range(0, len(octets), taille)]


def _lis(octets, taille=64):
    return {s: dict(f) for s, f in ds._Lecteur(_morceaux(octets, taille)).sources()}


@pytest.mark.parametrize('taille', [1, 3, 64, 10**6])
@pytest.mark.parametrize('indent', [None, 2])
def test_la_lecture_en_flux_rend_le_meme_document(taille, indent):
    octets = json.dumps({**SUIVI, 'vide': {}}, ensure_ascii=False, indent=indent).encode()
    assert _lis(octets, taille) == {**SUIVI, 'vide': {}}
    assert _lis(b'{}') == {}


def test_un_document_abime_est_refuse():
    octets = json.dumps(SUIVI).encode()
    for coupe in (1, 40, len(octets) // 2, len(octets) - 1):
        with pytest.raises(ValueError):
            _lis(octets[:coupe])
    for mauvais in (b'', b'<html>', b'[]', b'{"a": 1}', b'{"a": {"CVE-1": 3}}', octets + b'{}'):
        with pytest.raises(ValueError):
            _lis(mauvais)


def test_la_lecture_est_bornee(monkeypatch):
    octets = json.dumps(SUIVI).encode()
    monkeypatch.setattr(ds, '_OCTETS_MAX', len(octets) - 1)
    with pytest.raises(ValueError, match='octets'):
        _lis(octets)
    monkeypatch.setattr(ds, '_OCTETS_MAX', 10**9)
    monkeypatch.setattr(ds, '_OBJET_MAX', 200)
    with pytest.raises(ValueError, match='demesure'):
        _lis(b'{"a": {"CVE-1": {"description": "' + b'x' * 5000)


# ── Stockage et panne ───────────────────────────────────────────────────────

class _Base:
    """La table `debian_securite`, le verrou, et les transactions utiles ici."""

    def __init__(self, verrou=1):
        self.lignes, self.verrou, self.rendus = {}, verrou, 0

    def cursor(self, *a, **k):
        return self

    def execute(self, sql, params=None):
        if sql.startswith('SELECT source'):
            self.rendu = [(s, self.lignes[s]) for s in params if s in self.lignes]
        elif sql.startswith('DELETE'):
            self.avant, self.lignes = self.lignes, {}
        elif sql.startswith('INSERT'):
            self.lignes[params[0]] = params[1]
        elif 'GET_LOCK' in sql:
            self.rendu = [(self.verrou,)]
        else:
            self.rendus += 1
            self.rendu = [(1,)]

    def fetchone(self):
        return self.rendu[0]

    def fetchall(self):
        return self.rendu

    def commit(self):
        pass

    def rollback(self):
        self.lignes = self.avant

    def close(self):
        pass


def _reponse(corps, code=200):
    r = MagicMock(iter_content=lambda n: iter([corps]))
    if code != 200:
        r.raise_for_status.side_effect = RuntimeError(f'HTTP {code}')
    return r


@pytest.fixture
def base(monkeypatch):
    b = _Base()
    monkeypatch.setattr(ds.mysql.connector, 'connect', lambda **k: b)
    monkeypatch.setattr(ds, '_prochain_essai', 0.0)
    return b


def _vieillit(base, secondes):
    meta = ds._deballe(base.lignes[''])
    base.lignes[''] = ds._emballe({**meta, 'charge_a': time.time() - secondes})


def test_un_seul_telechargement_sert_aux_scans_suivants(base):
    with patch.object(cs, '_safe_get', return_value=_reponse(json.dumps(SUIVI).encode())) as get:
        lu, cves = ds.charge(['curl', 'absent'])
        ds.charge(['curl'])
    assert get.call_count == 1 and set(lu) == {'curl'} and 'CVE-AILLEURS' in cves
    assert lu['curl']['bookworm']['cve']['CVE-CORRIGEE'] == '7.88.1-10+deb12u4'
    assert base.rendus == 1, 'le verrou est rendu'


@pytest.mark.parametrize('panne', [_reponse(b'', 503), _reponse(b'{}'), _reponse(b'{"curl": {"CVE-1"')])
def test_une_panne_garde_les_donnees_deja_la(base, panne):
    with patch.object(cs, '_safe_get', return_value=_reponse(json.dumps(SUIVI).encode())):
        ds.charge(['curl'])
    _vieillit(base, 10**6)
    with patch.object(cs, '_safe_get', return_value=panne) as get:
        assert ds.charge(['curl'])[0]['curl']
        ds.charge(['curl'])
    assert get.call_count == 1, 'pas de nouvel essai a chaque machine du parc'


def test_jamais_chargees_se_dit(base):
    with patch.object(cs, '_safe_get', side_effect=OSError('muet')):
        with pytest.raises(ds.DonneesDebianIndisponibles):
            ds.charge(['curl'])


def test_un_autre_worker_telecharge_deja(base):
    with patch.object(cs, '_safe_get', return_value=_reponse(json.dumps(SUIVI).encode())):
        ds.charge(['curl'])
    _vieillit(base, 10**6)
    base.verrou = 0
    with patch.object(cs, '_safe_get') as get:
        assert ds.charge(['curl'])[0]['curl']
    assert get.call_count == 0


# ── Le scan entier ──────────────────────────────────────────────────────────

class _Flux:
    def __init__(self, texte):
        self.texte, self.channel = texte, MagicMock(recv_exit_status=lambda: 0)

    def read(self):
        return self.texte.encode()


class _Ssh:
    def __init__(self, version='7.88.1-10+deb12u5', os_id='debian'):
        self.version, self.os_id = version, os_id

    def exec_command(self, cmd, timeout=None):
        if cmd.startswith('dpkg-query'):
            assert '${source:Package}' in cmd and '${source:Version}' in cmd
            return None, _Flux(f'libcurl4\t{self.version}\tinstalled\tcurl\t{self.version}\t{DEBIAN}\n'), _Flux('')
        if cmd.startswith('cat /etc/os-release'):
            return None, _Flux(f'ID={self.os_id}\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n'), _Flux('')
        return None, _Flux(''), _Flux('')


def _scan(ssh, cves, charge=None, actif=True, nvd_dit=True):
    reduit = ({s: ds.reduit(f.items()) for s, f in SUIVI.items()}, {c for f in SUIVI.values() for c in f})
    opencve = MagicMock(get_cves_for_package=lambda nom, v: [
        {'id': c, 'summary': '', 'cvss': {'v3': 8.0}} for c in cves] if nom == 'libcurl4' else [])
    with patch.object(cs, 'get_opencve_client', return_value=opencve), \
         patch.object(cs, '_save_scan', return_value=1), \
         patch.object(cs, '_suit_remediations'), \
         patch.object(cs, 'scan_component_via_nvd', return_value=[]), \
         patch.object(cs, 'cve_applies_to_version', return_value=nvd_dit) as nvd, \
         patch.object(cs.Config, 'CVE_ENRICH_ENABLED', False), \
         patch.object(cs.Config, 'DEBIAN_TRACKER_ENABLED', actif), \
         patch('liste_blanche_cve.cves_blanchies', return_value=set()), \
         patch.object(ds, 'charge', charge or (lambda sources: reduit)):
        ev = list(cs.scan_server(ssh, 7, 'srv-test', 7.0))
    return ev, {e['cve_id'] for e in ev if e['type'] == 'finding'}, [a.args[0] for a in nvd.call_args_list]


TOUTES = ['CVE-CORRIGEE', 'CVE-RECENTE', 'CVE-OUVERTE', 'CVE-INDECISE', 'CVE-JAMAIS', 'CVE-INCONNUE']


def test_le_scan_ne_signale_plus_ce_que_debian_a_corrige():
    ev, vues, nvd = _scan(_Ssh(), TOUTES)
    assert vues == {'CVE-RECENTE', 'CVE-OUVERTE', 'CVE-INDECISE', 'CVE-INCONNUE'}
    assert ev[-1]['status'] == 'completed' and ev[-1]['debian_fixed'] == 2
    assert ev[-1]['debian_status'] == 'ok'
    assert any('déjà corrigés par Debian' in e.get('message', '') for e in ev)
    assert set(nvd) == {'CVE-INDECISE', 'CVE-INCONNUE'}, "Debian a repondu : pas d'appel a NVD"


def test_nvd_ne_fait_pas_taire_une_cve_ouverte_chez_debian():
    _, vues, _ = _scan(_Ssh(), TOUTES, nvd_dit=False)
    assert vues == {'CVE-RECENTE', 'CVE-OUVERTE'}


def _muet(sources):
    raise ds.DonneesDebianIndisponibles('muet')


@pytest.mark.parametrize('cas', [
    {'ssh': _Ssh(os_id='ubuntu')}, {'ssh': _Ssh(os_id='raspbian')},
    {'ssh': _Ssh(), 'actif': False}, {'ssh': _Ssh(), 'charge': _muet}])
def test_sans_donnees_debian_le_scan_se_fait_comme_avant(cas):
    ev, vues, _ = _scan(cves=TOUTES, **cas)
    assert vues == set(TOUTES)
    assert ev[-1]['status'] == 'completed' and ev[-1]['debian_fixed'] == 0
    dit = any('Correctifs Debian indisponibles' in e.get('message', '') for e in ev)
    assert dit is ('charge' in cas)
    assert ev[-1]['debian_status'] == ('indisponible' if 'charge' in cas else None)


def test_un_vieux_dpkg_sans_paquet_source_ne_perd_rien():
    p = cs.get_installed_packages(MagicMock(exec_command=lambda c, timeout: (
        None, _Flux('curl\t7.88.1-10\tinstalled\n'), _Flux(''))))[0]
    assert p['name'] == 'curl' and p['source'] == ''
    assert _juge().verdict(p, 'CVE-CORRIGEE') is None
