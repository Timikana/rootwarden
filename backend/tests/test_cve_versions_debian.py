"""
test_cve_versions_debian.py - Audit n°3, P4-02 : la version comparee a NVD.

NVD ne connait que la version AMONT. La revision Debian (`-2`) restait dans la
version comparee : `8.5.0-2` > `8.5.0`, donc une CVE « jusqu'a 8.5.0 inclus » ou
donnee pour 8.5.0 exactement etait ECARTEE. Seule la borne « exclue » marchait.

Le tableau passe par la vraie chaine : ligne de dpkg-query -> lecture des
paquets -> filtre NVD. Chaque colonne « ecartee » garde contre l'exces inverse
(tout signaler).
"""
from unittest.mock import MagicMock

import pytest

import cve_scanner as cs


class _Flux:
    def __init__(self, texte):
        self.texte = texte
        self.channel = MagicMock(recv_exit_status=MagicMock(return_value=0))

    def read(self):
        return self.texte.encode()


class _Ssh:
    def __init__(self, sortie):
        self.sortie = sortie

    def exec_command(self, cmd, timeout=None):
        return None, _Flux(self.sortie), _Flux('')


def _paquet(version, nom='curl'):
    """Le paquet tel que le lit le scanner."""
    return cs.get_installed_packages(_Ssh(f'{nom}\t{version}\tinstalled\n'))[0]


def _nvd(produit, **match):
    exacte = match.pop('exacte', '*')
    maj = match.pop('maj', '*')
    m = {'vulnerable': True,
         'criteria': f'cpe:2.3:a:editeur:{produit}:{exacte}:{maj}:*:*:*:*:*:*'}
    m.update(match)
    return MagicMock(get_configurations=MagicMock(return_value=[{'nodes': [{'cpeMatch': [m]}]}]))


def _concernee(version, **match):
    p = _paquet(version)
    return cs.cve_applies_to_version('CVE-2024-1', 'curl', p['clean_version'], nvd=_nvd('curl', **match))


@pytest.mark.parametrize('debian,amont', [
    ('8.5.0-2', '8.5.0'),
    ('7.88.1-10+deb12u5', '7.88.1'),
    ('1:9.2p1-2+deb12u3', '9.2p1'),
    ('3.0.11-1~deb12u2', '3.0.11'),
    ('1.1.1n-0+deb11u5', '1.1.1n'),
    ('2.39-0ubuntu8.3', '2.39'),
    ('1:1.2.13.dfsg-1', '1.2.13'),
    ('1:4.13+dfsg1-1+b1', '4.13'),
    ('8:6.9.11.60+dfsg-1.6+deb12u1', '6.9.11.60'),
    ('4.17.21+dfsg+~cs8.31.198-9', '4.17.21'),
    ('2.0.0~rc1-1', '2.0.0~rc1'),
    ('1:2.7.0+really2.6.1-1', '2.6.1'),
    ('12.4+deb12u5', '12.4'),            # paquet natif : pas de revision
    ('1.2~deb12u1', '1.2'),              # natif reconstruit
    ('2023-1.2-1', '2023-1.2'),          # seul le DERNIER tiret porte la revision
    ('5.2.15', '5.2.15'),
])
def test_version_amont(debian, amont):
    p = _paquet(debian)
    assert p['clean_version'] == amont
    assert p['version'] == debian, 'la version affichee reste celle de la machine'


@pytest.mark.parametrize('installee,match,concernee', [
    # borne INCLUSE : le defaut
    ('8.5.0-2', {'versionEndIncluding': '8.5.0'}, True),
    ('8.5.1-1', {'versionEndIncluding': '8.5.0'}, False),
    ('7.88.1-10+deb12u3', {'versionEndIncluding': '7.88.1'}, True),
    ('1.9.5p2-3', {'versionEndIncluding': '1.9.5p2'}, True),
    ('1.9.5p3-1', {'versionEndIncluding': '1.9.5p2'}, False),
    # borne EXCLUE : la version corrigee n'est jamais signalee
    ('8.6.0-1', {'versionEndExcluding': '8.6.0'}, False),
    ('8.6.0-1+deb12u3', {'versionEndExcluding': '8.6.0'}, False),
    ('8.5.0-2', {'versionEndExcluding': '8.6.0'}, True),
    ('1.1.1n-0+deb11u5', {'versionEndExcluding': '1.1.1o'}, True),
    ('1.1.1n-0+deb11u5', {'versionEndExcluding': '1.1.1n'}, False),
    # borne basse
    ('8.5.0-2', {'versionStartIncluding': '8.5.0', 'versionEndExcluding': '8.6.0'}, True),
    ('8.5.0-2', {'versionStartExcluding': '8.5.0', 'versionEndExcluding': '8.6.0'}, False),
    ('8.4.0-9', {'versionStartIncluding': '8.5.0'}, False),
    # version EXACTE
    ('8.5.0-2', {'exacte': '8.5.0'}, True),
    ('8.5.1-1', {'exacte': '8.5.0'}, False),
    ('8.5.0-2', {'exacte': '8.5'}, True),
    ('8.5.2-1', {'exacte': '8.5'}, False),
    # epoque : elle ne change pas la version amont
    ('1:9.2p1-2+deb12u3', {'versionEndIncluding': '9.2p1'}, True),
    ('1:9.2p1-2+deb12u3', {'versionEndExcluding': '9.2p1'}, False),
    ('1:9.2p1-2', {'exacte': '9.2', 'maj': 'p1'}, True),
    ('1:9.2p1-2', {'exacte': '9.2', 'maj': 'p2'}, False),
    # +dfsg
    ('1:1.2.13.dfsg-1', {'versionEndIncluding': '1.2.13'}, True),
    ('1:1.2.13.dfsg-1', {'versionEndExcluding': '1.2.13'}, False),
    ('6.9.11.60+dfsg-1', {'exacte': '6.9.11-60'}, True),
    # ~ : une preversion precede la version finale
    ('2.0.0~rc1-1', {'versionEndExcluding': '2.0.0'}, True),
    ('2.0.0-1', {'versionEndExcluding': '2.0.0'}, False),
    ('2.0.0~rc1-1', {'exacte': '2.0.0', 'maj': 'rc1'}, True),
    ('2.0.0-1', {'exacte': '2.0.0', 'maj': 'rc1'}, False),
    # +really : c'est la version reelle qui compte
    ('1:2.7.0+really2.6.1-1', {'versionEndExcluding': '2.7.0'}, True),
])
def test_tableau_des_bornes(installee, match, concernee):
    assert _concernee(installee, **match) is concernee


def test_la_version_d_une_distribution_se_complete_par_des_zeros():
    """VERSION_ID=12 contre le CPE `debian_linux:12.0`."""
    nvd = _nvd('debian_linux', exacte='12.0')
    assert cs.cve_applies_to_version('CVE-2024-1', 'debian_linux', '12', nvd=nvd) is True
    assert cs.cve_applies_to_version('CVE-2024-1', 'debian_linux', '11', nvd=nvd) is False
    assert cs.cve_applies_to_version('CVE-2024-1', 'debian_linux', '120', nvd=nvd) is False


def test_un_parc_a_jour_ne_se_couvre_pas_de_faux_positifs():
    """Chaque paquet est a la version qui corrige : aucune CVE ne doit rester."""
    corrigees = {'8.6.0-1+deb12u3': '8.6.0', '1:9.8p1-3~deb12u1': '9.8p1',
                 '3.0.15-1~deb12u1': '3.0.15', '1.1.1w-0+deb11u1': '1.1.1w',
                 '1:1.3.1.dfsg-1': '1.3.1', '2.41-12': '2.41'}
    assert [v for v, borne in corrigees.items()
            if _concernee(v, versionEndExcluding=borne)] == []


def test_la_lettre_d_openssl_fait_partie_de_la_version():
    class S:
        def exec_command(self, cmd, timeout=None):
            return None, _Flux('OpenSSL 1.1.1n  15 Mar 2022\n' if cmd.startswith('openssl') else ''), _Flux('')
    c = [x for x in cs.get_system_components(S()) if x['name'] == 'openssl']
    assert c[0]['clean_version'] == '1.1.1n'


def test_un_paquet_desinstalle_non_purge_n_est_pas_scanne():
    """P4-12 : `dpkg-query -W` liste aussi l'etat `config-files`."""
    sortie = ('apache2\t2.4.57-2\tconfig-files\n'
              'curl\t8.5.0-2\tinstalled\n'
              'man-db\t2.11.2-2\ttriggers-pending\n'
              'vieux\t1.0-1\t\n')          # dpkg sans ce champ : rien ne disparait
    noms = [p['name'] for p in cs.get_installed_packages(_Ssh(sortie))]
    assert noms == ['curl', 'man-db', 'vieux']
