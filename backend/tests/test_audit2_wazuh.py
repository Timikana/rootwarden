"""
test_audit2_wazuh.py - Audit n°2 : module Wazuh.

L2-09 : dix reponses relayaient `str(e)` au navigateur (message mysql.connector,
chemin, erreur paramiko). test_fuites_relayees.py ne couvrait pas wazuh.
L2-24 : `_validate_xml` laissait passer quand `xmllint` etait absent.
L2-25 : le nombre de `machine_ids` d'`install_all` n'etait pas borne.
L2-23 : valeurs non textuelles -> 500 HTML.
D12 / D13 / L35 (RAPPORT-L2 §4) : role et permission d'`install_all` et de
`save_rule`, motif `_IP_OR_FQDN_RE`, eprouves une variable a la fois.

(L2-10, `set_group`, est eprouve dans test_wazuh_verdicts.py.)
"""
import subprocess

import pytest

import routes.wazuh as wz
from tests.test_wazuh_verdicts import banc, client_wazuh, entetes  # noqa: F401
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_wazuh'),
              pytest.mark.accorde('can_manage_wazuh', a=UTILISATEUR_ID)]


SECRET = "1045 (28000): Access denied for user 'rootwarden'@'db-interne' (using password: YES)"


class _ConnexionQuiLeve:
    def __call__(self, *a, **k):
        raise RuntimeError(SECRET)


def _sans_permission(mock_db, *permissions, dedans=True):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,) if dedans else None
        ligne = original()
        if permissions and 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions}}
        return ligne
    curseur.fetchone = fetchone


# ═════════════════════════════════════════════════════════════════════════════
# 1. L2-09 — aucune route ne relaie le texte d'une exception interne
# ═════════════════════════════════════════════════════════════════════════════

ROUTES_SSH = [
    ('post', '/wazuh/install', {'machine_id': 2}),
    ('post', '/wazuh/detect', {'machine_id': 2}),
    ('post', '/wazuh/uninstall', {'machine_id': 2}),
    ('post', '/wazuh/restart', {'machine_id': 2}),
]
ROUTES_BASE = [
    ('post', '/wazuh/config', {'manager_ip': 'wazuh.example'}),
    ('post', '/wazuh/options', {'machine_id': 2}),
    ('post', '/wazuh/rules', {'name': 'local_rules', 'rule_type': 'cdb', 'content': 'a:b'}),
    ('delete', '/wazuh/rules/local_rules', None),
]


@pytest.mark.parametrize('methode, chemin, corps', ROUTES_SSH + ROUTES_BASE)
def test_la_cause_interne_reste_au_journal(methode, chemin, corps, monkeypatch, client_wazuh,
                                           admin_headers, mock_db, banc):
    monkeypatch.setattr(wz, 'ssh_session', _ConnexionQuiLeve())
    monkeypatch.setattr(wz, 'get_db_connection', _ConnexionQuiLeve())

    r = getattr(client_wazuh, methode)(chemin, json=corps, headers=entetes(admin_headers))

    # Le statut 500 prouve que l'exception a bien ete ATTEINTE : un refus de
    # validation (400) rendrait ce test vert pour une autre raison.
    assert r.status_code == 500
    texte = r.get_data(as_text=True)
    assert 'Access denied' not in texte and 'db-interne' not in texte


class MachineInjoignable(Exception):
    """Meme NOM que l'exception de connexion : c'est le nom que la regle lit."""


def test_temoin_une_cause_de_connexion_est_dite(monkeypatch, client_wazuh, admin_headers,
                                               mock_db, banc):
    def session(*a, **k):
        raise MachineInjoignable('192.0.2.10:22 injoignable : No route to host')
    monkeypatch.setattr(wz, 'ssh_session', session)

    r = client_wazuh.post('/wazuh/restart', json={'machine_id': 2},
                          headers=entetes(admin_headers))

    assert 'No route to host' in r.get_json()['message']


def test_install_all_ne_relaie_pas_la_cause_par_machine(monkeypatch, client_wazuh,
                                                        admin_headers, mock_db, banc):
    mock_db._cursor._results = [{'id': 2, 'name': 'srv-dev'}]
    monkeypatch.setattr(wz, 'ssh_session', _ConnexionQuiLeve())

    r = client_wazuh.post('/wazuh/install_all', json={'machine_ids': [2]},
                          headers=entetes(admin_headers))

    detail, = r.get_json()['details']
    assert detail['success'] is False
    assert 'Access denied' not in detail['message']


# ═════════════════════════════════════════════════════════════════════════════
# 2. L2-24 — la validation XML echoue fermee sans xmllint
# ═════════════════════════════════════════════════════════════════════════════

class TestValidationXmlSansXmllint:
    @pytest.fixture
    def sans_xmllint(self, monkeypatch):
        def absent(*a, **k):
            raise FileNotFoundError('xmllint')
        monkeypatch.setattr(subprocess, 'run', absent)

    @pytest.mark.parametrize('contenu', [
        '<group name="local,"><rule id="100001" level="5"></group>',
        '<rule id="1"><match>x</match>',
        '<!DOCTYPE r [<!ENTITY a "aaaa">]><rule>&a;</rule>',
        '<!ENTITY x SYSTEM "file:///etc/shadow">',
    ])
    def test_refuse(self, contenu, sans_xmllint):
        ok, message = wz._validate_xml(contenu)
        assert ok is False and message

    @pytest.mark.parametrize('contenu', [
        '<!DOCTYPE r [<!ENTITY a "aaaa">]><rule>&a;</rule>',
        '<! entity x SYSTEM "file:///etc/shadow">',
    ])
    def test_declaration_refusee_avant_l_analyse(self, contenu, sans_xmllint):
        """La surete ne repose plus sur la seule enveloppe <root>."""
        assert wz._validate_xml(contenu) == (False, 'XML invalide : déclaration DOCTYPE ou ENTITY refusée')

    @pytest.mark.parametrize('contenu', [
        '<group name="local,"><rule id="100001" level="5"><match>x</match></rule></group>',
        '<decoder name="a"><prematch>^b</prematch></decoder>\n<decoder name="c"/>',
    ])
    def test_temoin_accepte(self, contenu, sans_xmllint):
        assert wz._validate_xml(contenu) == (True, '')

    def test_la_route_refuse_le_contenu(self, sans_xmllint, monkeypatch, client_wazuh,
                                       admin_headers, mock_db, banc):
        ecrit = []
        monkeypatch.setattr(wz, 'get_db_connection', lambda: ecrit.append(1))
        r = client_wazuh.post('/wazuh/rules', headers=entetes(admin_headers),
                              json={'name': 'local_rules', 'rule_type': 'rules',
                                    'content': '<rule id="1">'})
        assert r.status_code == 400
        assert ecrit == []


# ═════════════════════════════════════════════════════════════════════════════
# 3. L2-25 / L2-23 — bornes et types
# ═════════════════════════════════════════════════════════════════════════════

class TestBornesEtTypes:
    def test_install_all_borne(self, client_wazuh, admin_headers, mock_db, banc):
        ids = list(range(1, wz.INSTALL_ALL_MAX + 2))
        r = client_wazuh.post('/wazuh/install_all', json={'machine_ids': ids},
                              headers=entetes(admin_headers))
        assert r.status_code == 400
        assert banc['session'].ouvertures == []

    def test_install_all_temoin_a_la_borne(self, client_wazuh, admin_headers, mock_db, banc):
        mock_db._cursor._results = []
        ids = list(range(1, wz.INSTALL_ALL_MAX + 1))
        r = client_wazuh.post('/wazuh/install_all', json={'machine_ids': ids},
                              headers=entetes(admin_headers))
        assert r.status_code == 200

    @pytest.mark.parametrize('chemin, corps', [
        ('/wazuh/config', {'manager_ip': 5}),
        ('/wazuh/config', {'manager_ip': 'wazuh.example', 'default_group': ['a']}),
        ('/wazuh/install', {'machine_id': 2, 'group': 5}),
        ('/wazuh/install_all', {'machine_ids': [2], 'group': {'a': 1}}),
        ('/wazuh/rules', {'name': 5, 'content': ''}),
        ('/wazuh/rules', {'name': 'local_rules', 'rule_type': 5, 'content': ''}),
        ('/wazuh/group', {'machine_id': 2, 'group': 5}),
    ])
    def test_valeur_non_textuelle_rend_400(self, chemin, corps, client_wazuh, admin_headers,
                                           mock_db, banc):
        r = client_wazuh.post(chemin, json=corps, headers=entetes(admin_headers))
        assert r.status_code == 400
        assert banc['session'].ouvertures == []


# ═════════════════════════════════════════════════════════════════════════════
# 4. D12 / D13 / L35 — gardes, une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

ROLE_1 = {'X-User-ID': '10', 'X-User-Role': '1'}


class TestGardes:
    @pytest.mark.parametrize('chemin, corps', [
        ('/wazuh/install_all', {'machine_ids': [2]}),
        ('/wazuh/rules', {'name': 'local_rules', 'rule_type': 'cdb', 'content': 'a:b'}),
    ])
    def test_role_1_refuse(self, chemin, corps, client_wazuh, api_headers, mock_db, banc,
                           monkeypatch):
        _sans_permission(mock_db)
        ecrit = []
        monkeypatch.setattr(wz, 'get_db_connection', lambda: ecrit.append(1))
        r = client_wazuh.post(chemin, json=corps, headers={**api_headers, **ROLE_1})
        assert r.status_code == 403
        assert ecrit == []

    @pytest.mark.parametrize('chemin, corps', [
        ('/wazuh/install_all', {'machine_ids': [2]}),
        ('/wazuh/rules', {'name': 'local_rules', 'rule_type': 'cdb', 'content': 'a:b'}),
    ])
    def test_role_2_sans_permission_refuse(self, chemin, corps, client_wazuh, admin_headers,
                                           mock_db, banc, monkeypatch):
        _sans_permission(mock_db, 'can_manage_wazuh')
        ecrit = []
        monkeypatch.setattr(wz, 'get_db_connection', lambda: ecrit.append(1))
        r = client_wazuh.post(chemin, json=corps, headers=admin_headers)
        assert r.status_code == 403
        assert ecrit == []

    def test_temoin_role_2_porteur(self, client_wazuh, admin_headers, mock_db, banc):
        _sans_permission(mock_db)
        r = client_wazuh.post('/wazuh/rules', headers=admin_headers,
                              json={'name': 'local_rules', 'rule_type': 'cdb', 'content': 'a:b'})
        assert r.status_code == 200

    @pytest.mark.parametrize('hote', ['wazuh.example\nX', 'a b', "w$(id)", 'w;id', ''])
    def test_ip_ou_fqdn_refuse(self, hote):
        """L35 : le motif `^.+$` laissait tout passer vers `WAZUH_MANAGER`."""
        assert not wz._IP_OR_FQDN_RE.fullmatch(hote)

    @pytest.mark.parametrize('hote', ['wazuh.example', '192.0.2.99', 'wazuh-mgr_01'])
    def test_ip_ou_fqdn_temoin(self, hote):
        assert wz._IP_OR_FQDN_RE.fullmatch(hote)
