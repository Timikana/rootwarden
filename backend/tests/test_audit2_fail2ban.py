"""
test_audit2_fail2ban.py - Audit n°2 : fail2ban (L2-02, L2-14 a L2-18, L2-23,
L2-36) et les gardes que la suite ne prouvait pas (L22, D04 a D07).

Les commandes `sed` de la liste blanche sont EXECUTEES, sur un `jail.local`
temporaire : c'est leur effet sur un vrai fichier qui est mesure, pas leur texte.
Aucune machine n'est jointe : les sessions SSH sont des doubles, et le client
« paramiko » de la garde anti-coupure rend les adresses que le test lui donne.
"""
import contextlib
import logging
import subprocess

import pytest

import fail2ban_manager as f2b
import routes.fail2ban as rf
from tests.base_sqlite import BaseSqlite
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_fail2ban'),
              pytest.mark.accorde('can_manage_fail2ban', a=UTILISATEUR_ID)]


ROLE_1 = {'X-User-ID': '10', 'X-User-Role': '1'}
ROLE_2 = {'X-User-ID': '1', 'X-User-Role': '2'}


class ClientVu:
    """Un client SSH dont on choisit ce que la machine voit de RootWarden."""

    def __init__(self, ssh_connection=None, socket_local=None):
        self._ssh = ssh_connection
        self._local = socket_local

    def exec_command(self, commande, timeout=None):
        if self._ssh is None:
            raise OSError('canal refuse')

        class _Sortie:
            def __init__(self, texte):
                self._t = texte

            def read(self):
                return self._t.encode()
        return None, _Sortie(self._ssh), None

    def get_transport(self):
        if self._local is None:
            raise OSError('pas de transport')
        local = self._local

        class _Sock:
            def getsockname(self):
                return (local, 40022)

        class _Transport:
            sock = _Sock()
        return _Transport()


# ═════════════════════════════════════════════════════════════════════════════
# L2-02 : la garde anti-coupure
# ═════════════════════════════════════════════════════════════════════════════

VU = ClientVu(ssh_connection='198.51.100.7 51234 192.0.2.10 22', socket_local='203.0.113.50')


@pytest.mark.parametrize('adresse', ['198.51.100.7', '::ffff:198.51.100.7', '203.0.113.50',
                                     '127.0.0.1', '::1', '0.0.0.0'])
def test_bannir_l_adresse_de_rootwarden_est_refuse(adresse):
    assert f2b.motif_refus_ban(VU, adresse)


def test_temoin_une_autre_adresse_se_bannit():
    assert f2b.motif_refus_ban(VU, '203.0.113.9') is None


def test_une_seule_source_suffit_a_proteger():
    nat = ClientVu(ssh_connection='198.51.100.7 51234 192.0.2.10 22', socket_local=None)
    assert f2b.motif_refus_ban(nat, '198.51.100.7')
    assert f2b.motif_refus_ban(nat, '203.0.113.9') is None


def test_echec_ferme_si_aucune_adresse_n_est_lisible():
    assert f2b.motif_refus_ban(ClientVu(), '203.0.113.9')


@pytest.fixture
def appli():
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rf.bp)
    return a.test_client()


@pytest.fixture
def banc(monkeypatch):
    etat = {'client': VU, 'sessions': [], 'bans': [], 'journal': []}

    @contextlib.contextmanager
    def session(*a, **k):
        etat['sessions'].append(a)
        yield etat['client']

    monkeypatch.setattr(rf, 'ssh_session', session)
    monkeypatch.setattr(rf, '_resolve_ssh_creds',
                        lambda data: ('192.0.2.10', 22, 'u', 'p', 'r', False, 5, None))
    monkeypatch.setattr(rf, 'ban_ip',
                        lambda c, rp, jail, ip: etat['bans'].append(ip) or ('', '', 0))
    monkeypatch.setattr(rf, '_log_ban_action', lambda *a, **k: etat['journal'].append(a))
    return etat


def test_route_ban_refuse_l_adresse_de_rootwarden(appli, api_headers, mock_db, banc):
    r = appli.post('/fail2ban/ban', json={'machine_id': 5, 'ip': '198.51.100.7'},
                   headers={**api_headers, **ROLE_2})
    assert r.status_code == 409
    assert banc['bans'] == [] and banc['journal'] == []


def test_route_ban_temoin(appli, api_headers, mock_db, banc):
    r = appli.post('/fail2ban/ban', json={'machine_id': 5, 'ip': '203.0.113.9'},
                   headers={**api_headers, **ROLE_2})
    assert r.status_code == 200 and banc['bans'] == ['203.0.113.9']


def test_ban_de_parc_garde_machine_par_machine(appli, api_headers, mock_db, banc, monkeypatch):
    """La meme adresse est RootWarden pour une machine, pas pour l'autre."""
    clients = iter([VU, ClientVu(ssh_connection='198.51.100.99 1 192.0.2.11 22')])

    @contextlib.contextmanager
    def session(*a, **k):
        yield next(clients)

    monkeypatch.setattr(rf, 'ssh_session', session)
    mock_db._cursor._results = [
        {'id': 1, 'name': 'srv-a', 'ip': '192.0.2.10', 'port': 22, 'user': 'u',
         'password': '', 'root_password': '', 'service_account_deployed': 1},
        {'id': 2, 'name': 'srv-b', 'ip': '192.0.2.11', 'port': 22, 'user': 'u',
         'password': '', 'root_password': '', 'service_account_deployed': 1}]

    r = appli.post('/fail2ban/ban_all_servers', json={'ip': '198.51.100.7'},
                   headers={**api_headers, **ROLE_2})

    d = r.get_json()
    assert [x['success'] for x in d['results']] == [False, True]
    assert d['results'][0].get('garde') == 'anti-coupure'
    assert banc['bans'] == ['198.51.100.7']


# ═════════════════════════════════════════════════════════════════════════════
# L2-23 : une entree non textuelle est une faute de la requete
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('chemin, corps', [
    ('/fail2ban/ban', {'machine_id': 5, 'ip': 123}),
    ('/fail2ban/unban', {'machine_id': 5, 'ip': ['x']}),
    ('/fail2ban/ban', {'machine_id': 5, 'ip': '203.0.113.9', 'jail': 7}),
    ('/fail2ban/whitelist', {'machine_id': 5, 'action': 'add', 'ip': 5}),
    ('/fail2ban/enable_jail', {'machine_id': 5, 'jail': {'a': 1}}),
    ('/fail2ban/ban_all_servers', {'ip': 42}),
    ('/fail2ban/geoip', {'ip': 42}),
])
def test_entree_non_textuelle_400(chemin, corps, appli, api_headers, mock_db, banc):
    r = appli.post(chemin, json=corps, headers={**api_headers, **ROLE_2})
    assert r.status_code == 400 and r.is_json
    assert banc['sessions'] == []


# ═════════════════════════════════════════════════════════════════════════════
# L2-14 : chaque etape est decisive
# ═════════════════════════════════════════════════════════════════════════════

class Distant:
    """execute_as_root scripte par rang ; restart scripte a part."""

    def __init__(self, codes, rc_restart=0):
        self.codes = list(codes)
        self.rc_restart = rc_restart
        self.commandes = []

    def execute(self, client, cmd, rp, timeout=None, **k):
        rang = len(self.commandes)
        self.commandes.append(cmd)
        rc = self.codes[rang] if rang < len(self.codes) else 0
        return ('ignoreip = 127.0.0.1/8' if cmd.startswith(('grep', 'sed -n')) else '', '', rc)


@pytest.mark.parametrize('codes, rc_restart', [([1, 0], 0), ([0, 1], 0), ([0, 0], 1)],
                         ids=['retrait', 'ajout', 'redemarrage'])
@pytest.mark.parametrize('fonction', ['enable_jail', 'disable_jail'])
def test_une_etape_ratee_leve(fonction, codes, rc_restart, monkeypatch):
    d = Distant(codes)
    monkeypatch.setattr(f2b, 'execute_as_root', d.execute)
    monkeypatch.setattr(f2b, 'restart_fail2ban', lambda c, rp: ('', '', rc_restart))
    with pytest.raises(f2b.Fail2banEchec):
        getattr(f2b, fonction)(object(), 'pw', 'sshd')


@pytest.mark.parametrize('fonction', ['enable_jail', 'disable_jail'])
def test_temoin_toutes_etapes_a_zero(fonction, monkeypatch):
    monkeypatch.setattr(f2b, 'execute_as_root', Distant([0, 0]).execute)
    monkeypatch.setattr(f2b, 'restart_fail2ban', lambda c, rp: ('', '', 0))
    assert 'sshd' in getattr(f2b, fonction)(object(), 'pw', 'sshd')


@pytest.mark.parametrize('codes, rc_restart', [([0, 1, 0], 0), ([0, 0, 1], 0), ([0, 0, 0], 1)],
                         ids=['retrait', 'ecriture', 'redemarrage'])
def test_liste_blanche_une_etape_ratee_leve(codes, rc_restart, monkeypatch):
    monkeypatch.setattr(f2b, 'execute_as_root', Distant(codes).execute)
    monkeypatch.setattr(f2b, 'restart_fail2ban', lambda c, rp: ('', '', rc_restart))
    with pytest.raises(f2b.Fail2banEchec):
        f2b.manage_whitelist(object(), 'pw', 'add', '192.0.2.7')


def test_route_enable_jail_dit_l_echec(appli, api_headers, mock_db, banc, monkeypatch):
    monkeypatch.setattr(rf, 'enable_jail', lambda *a, **k: (_ for _ in ()).throw(
        f2b.Fail2banEchec('redemarrage de fail2ban : echec (code 1)')))
    r = appli.post('/fail2ban/enable_jail', json={'machine_id': 5, 'jail': 'sshd'},
                   headers={**api_headers, **ROLE_2})
    assert r.status_code == 502 and r.get_json()['success'] is False


# Un echec rend un statut NON-200 : un appelant qui ne lit que `reponse.ok`
# ne doit pas le prendre pour une reussite (famille du « 200 menteur »).
@pytest.mark.parametrize('route,fonction,corps', [
    ('/fail2ban/enable_jail', 'enable_jail', {'machine_id': 5, 'jail': 'sshd'}),
    ('/fail2ban/disable_jail', 'disable_jail', {'machine_id': 5, 'jail': 'sshd'}),
    ('/fail2ban/whitelist', 'manage_whitelist',
     {'machine_id': 5, 'action': 'add', 'ip': '192.0.2.7'}),
    ('/fail2ban/status', 'get_status', {'machine_id': 5}),
], ids=['enable', 'disable', 'whitelist', 'status'])
def test_route_echec_rend_502(route, fonction, corps, appli, api_headers, mock_db, banc,
                              monkeypatch):
    monkeypatch.setattr(rf, fonction, lambda *a, **k: (_ for _ in ()).throw(
        f2b.Fail2banEchec('etape : echec (code 1)')))
    monkeypatch.setattr(rf, '_update_status_cache', lambda *a: None)
    r = appli.post(route, json=corps, headers={**api_headers, **ROLE_2})
    assert r.status_code == 502, r.get_json()
    assert r.get_json()['success'] is False


# ═════════════════════════════════════════════════════════════════════════════
# L2-15 : la liste blanche ne touche que [DEFAULT] — commandes EXECUTEES
# ═════════════════════════════════════════════════════════════════════════════

JAIL_LOCAL = """# un commentaire qui cite [DEFAULT]
[sshd]
enabled = true
ignoreip = 198.51.100.4

[DEFAULT]
bantime = 600
ignoreip = 127.0.0.1/8 ::1

[nginx-http-auth]
ignoreip = 198.51.100.5
"""


@pytest.fixture
def fichier(tmp_path, monkeypatch):
    jail = tmp_path / 'jail.local'
    jail.write_text(JAIL_LOCAL)

    def execute(client, cmd, rp, timeout=None, **k):
        reelle = cmd.replace('/etc/fail2ban/', f'{tmp_path}/')
        p = subprocess.run(['sh', '-c', reelle], capture_output=True, text=True, timeout=10)
        return p.stdout, p.stderr, p.returncode

    monkeypatch.setattr(f2b, 'execute_as_root', execute)
    monkeypatch.setattr(f2b, 'restart_fail2ban', lambda c, rp: ('', '', 0))
    return jail


def test_la_liste_lue_est_celle_de_default(fichier):
    assert f2b.manage_whitelist(object(), 'pw', 'list')['ips'] == ['127.0.0.1/8', '::1']


def test_l_ajout_ne_touche_pas_les_jails(fichier):
    f2b.manage_whitelist(object(), 'pw', 'add', '192.0.2.7')
    texte = fichier.read_text()
    assert 'ignoreip = 198.51.100.4' in texte
    assert 'ignoreip = 198.51.100.5' in texte
    assert texte.count('ignoreip = 127.0.0.1/8 ::1 192.0.2.7') == 1
    assert texte.count('[DEFAULT]') == 2   # l'en-tete et le commentaire, rien de plus
    lignes = texte.splitlines()
    assert lignes[lignes.index('[DEFAULT]') + 1] == 'ignoreip = 127.0.0.1/8 ::1 192.0.2.7'


def test_temoin_sans_section_default_l_en_tete_est_pose(fichier):
    fichier.write_text('[sshd]\nenabled = true\n')
    f2b.manage_whitelist(object(), 'pw', 'add', '192.0.2.7')
    assert fichier.read_text().startswith('[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 192.0.2.7\n')


# ═════════════════════════════════════════════════════════════════════════════
# L2-18 : un etat illisible ne s'ecrit pas « installe »
# ═════════════════════════════════════════════════════════════════════════════

def test_un_sudo_refuse_ne_donne_pas_installe(monkeypatch):
    monkeypatch.setattr(f2b, 'execute_as_root', lambda *a, **k: ('sudo: refuse', '', 1))
    with pytest.raises(f2b.Fail2banEchec):
        f2b.get_status(object(), 'pw')


def test_temoin_absent_reste_absent(monkeypatch):
    monkeypatch.setattr(f2b, 'execute_as_root', lambda *a, **k: ('__NOT_INSTALLED__', '', 0))
    assert f2b.get_status(object(), 'pw')['installed'] is False


def test_route_statut_illisible_n_ecrit_pas_le_cache(appli, api_headers, mock_db, banc,
                                                     monkeypatch):
    ecrits = []
    monkeypatch.setattr(rf, 'get_status', lambda *a: (_ for _ in ()).throw(
        f2b.Fail2banEchec('etat indetermine')))
    monkeypatch.setattr(rf, '_update_status_cache', lambda *a: ecrits.append(a))
    r = appli.post('/fail2ban/status', json={'machine_id': 5}, headers={**api_headers, **ROLE_2})
    assert r.status_code == 502
    assert r.get_json()['success'] is False and ecrits == []


# ═════════════════════════════════════════════════════════════════════════════
# L2-16 : les gestes de parc n'atteignent pas une machine archivee
# ═════════════════════════════════════════════════════════════════════════════

DDL_PARC = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, port INTEGER, user TEXT,
    password TEXT, root_password TEXT, service_account_deployed INTEGER, lifecycle_status TEXT);
CREATE TABLE fail2ban_status (server_id INTEGER PRIMARY KEY, installed INTEGER, running INTEGER);
INSERT INTO machines VALUES (1, 'srv-a', '192.0.2.1', 22, 'u', '', '', 1, NULL);
INSERT INTO machines VALUES (2, 'srv-archive', '192.0.2.2', 22, 'u', '', '', 1, 'archived');
INSERT INTO machines VALUES (3, 'srv-c', '192.0.2.3', 22, 'u', '', '', 1, 'active');
INSERT INTO fail2ban_status VALUES (1, 1, 1);
INSERT INTO fail2ban_status VALUES (2, 1, 1);
"""


@pytest.fixture
def parc(monkeypatch, banc):
    b = BaseSqlite(DDL_PARC)
    monkeypatch.setattr(rf, 'get_db_connection', b.connexion)
    monkeypatch.setattr(rf, 'motif_refus_ban', lambda c, ip: None)
    installes = []
    monkeypatch.setattr(rf, 'install_fail2ban',
                        lambda c, rp: installes.append(1) or ('', '', 0))
    banc['installes'] = installes
    return banc


def test_ban_de_parc_sans_les_archives(appli, api_headers, mock_db, parc):
    r = appli.post('/fail2ban/ban_all_servers', json={'ip': '203.0.113.9'},
                   headers={**api_headers, **ROLE_2})
    assert [x['server'] for x in r.get_json()['results']] == ['srv-a']


def test_installation_de_parc_sans_les_archives(appli, api_headers, mock_db, parc):
    r = appli.post('/fail2ban/install_all', json={}, headers={**api_headers, **ROLE_2})
    assert [x['server'] for x in r.get_json()['results']] == ['srv-c']


def test_installation_bornee_aux_machines_designees(appli, api_headers, mock_db, parc):
    r = appli.post('/fail2ban/install_all', json={'machine_ids': [1, 2]},
                   headers={**api_headers, **ROLE_2})
    assert r.get_json()['results'] == [] and parc['installes'] == []


@pytest.mark.parametrize('ids', [[], 'tout', ['x']])
def test_installation_machine_ids_invalide(ids, appli, api_headers, mock_db, parc):
    r = appli.post('/fail2ban/install_all', json={'machine_ids': ids},
                   headers={**api_headers, **ROLE_2})
    assert r.status_code == 400 and parc['installes'] == []


# ═════════════════════════════════════════════════════════════════════════════
# L2-17 : le geste entre dans la chaine d'audit ; un echec ne se tait pas
# ═════════════════════════════════════════════════════════════════════════════

def test_le_ban_est_journalise_dans_la_chaine(monkeypatch, caplog):
    chaine = []
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, txt: chaine.append((uid, txt)))

    def panne():
        raise RuntimeError('base injoignable')
    monkeypatch.setattr(rf, 'get_db_connection', panne)

    with caplog.at_level(logging.WARNING):
        rf._log_ban_action(5, 'sshd', '203.0.113.9', 'ban', '1')

    assert chaine == [(1, '[fail2ban] ban ip=203.0.113.9 jail=sshd machine_id=5')]
    assert any('history insert failed' in m for m in caplog.messages)


# ═════════════════════════════════════════════════════════════════════════════
# L2-36 : GeoIP borne en memoire
# ═════════════════════════════════════════════════════════════════════════════

def test_le_cache_geoip_est_borne(monkeypatch):
    import sys

    class _R:
        status_code = 200

        def json(self):
            return {'success': True, 'country': 'Pays', 'country_code': 'PY'}

    monkeypatch.setattr(sys.modules['config'].Config, 'GEOIP_ENABLED', True)
    monkeypatch.setattr(f2b._requests, 'get', lambda url, **k: _R())
    monkeypatch.setattr(f2b, '_geoip_cache', {})
    for i in range(f2b._GEOIP_CACHE_MAX + 50):
        f2b.geoip_lookup(f'8.8.{i // 256}.{i % 256}')
    assert len(f2b._geoip_cache) <= f2b._GEOIP_CACHE_MAX


@pytest.mark.parametrize('reponse', [
    (301, {'success': True, 'country': 'X', 'country_code': 'XX'}),
    (200, {'success': False, 'message': 'reserved range'}),
    (200, {'success': True, 'country': None, 'country_code': 'XX'}),
])
def test_une_reponse_non_conforme_n_est_pas_retenue(reponse, monkeypatch):
    import sys
    code, corps = reponse

    class _R:
        status_code = code

        def json(self):
            return corps

    monkeypatch.setattr(sys.modules['config'].Config, 'GEOIP_ENABLED', True)
    monkeypatch.setattr(f2b._requests, 'get', lambda url, **k: _R())
    monkeypatch.setattr(f2b, '_geoip_cache', {})
    assert f2b.geoip_lookup('8.8.8.8')['countryCode'] == '??'


# ═════════════════════════════════════════════════════════════════════════════
# L22 : `_JAIL_RE` est la seule barriere devant `sed -i` en root
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('jail', ["sshd]/d;e", 'a b', "x'y", '$(id)', 'sshd\nid', '', '../x',
                                  'sshd;id'])
def test_un_nom_de_jail_hostile_est_refuse_avant_toute_commande(jail, monkeypatch):
    appels = []
    monkeypatch.setattr(f2b, 'execute_as_root', lambda *a, **k: appels.append(a) or ('', '', 0))
    for fonction in (f2b.enable_jail, f2b.disable_jail):
        with pytest.raises(ValueError):
            fonction(object(), 'pw', jail)
    assert appels == []


@pytest.mark.parametrize('jail', ['sshd', 'nginx-http-auth', 'postfix_sasl'])
def test_temoin_un_nom_de_jail_legitime_passe(jail):
    assert f2b._validate_jail(jail) == jail


# ═════════════════════════════════════════════════════════════════════════════
# D04 a D07 : une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

def _regle(mock_db, dedans=True, sans=()):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,) if dedans else None
        ligne = original()
        if sans and 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in sans}}
        return ligne
    curseur.fetchone = fetchone


def _ban(appli, api_headers):
    r = appli.post('/fail2ban/ban', json={'machine_id': 5, 'ip': '203.0.113.9'},
                   headers={**api_headers, **ROLE_1})
    return r.status_code


def test_ban_role_1_machine_hors_perimetre(appli, api_headers, mock_db, banc):
    _regle(mock_db, dedans=False)
    assert _ban(appli, api_headers) == 403 and banc['sessions'] == []


def test_ban_role_1_temoin_machine_dans_le_perimetre(appli, api_headers, mock_db, banc):
    _regle(mock_db, dedans=True)
    assert _ban(appli, api_headers) == 200 and banc['bans'] == ['203.0.113.9']


def test_ban_role_1_sans_la_permission(appli, api_headers, mock_db, banc):
    _regle(mock_db, dedans=True, sans=('can_manage_fail2ban',))
    assert _ban(appli, api_headers) == 403 and banc['sessions'] == []


@pytest.mark.parametrize('chemin', ['/fail2ban/ban_all_servers', '/fail2ban/install_all'])
def test_geste_de_parc_role_1_porteur_refuse(chemin, appli, api_headers, mock_db, banc):
    r = appli.post(chemin, json={'ip': '203.0.113.9'}, headers={**api_headers, **ROLE_1})
    assert r.status_code == 403 and banc['sessions'] == []


@pytest.mark.parametrize('chemin', ['/fail2ban/ban_all_servers', '/fail2ban/install_all'])
def test_geste_de_parc_role_2_sans_permission_refuse(chemin, appli, api_headers, mock_db, banc):
    _regle(mock_db, sans=('can_manage_fail2ban',))
    r = appli.post(chemin, json={'ip': '203.0.113.9'}, headers={**api_headers, **ROLE_2})
    assert r.status_code == 403
