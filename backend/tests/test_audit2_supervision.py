"""
test_audit2_supervision.py - Audit n°2 (L2-06, L2-12, L2-21 a L2-23, L2-26,
L2-34) et n°8 (L8-02) : supervision.

L8-02 : `from packaging import version` dans le deploiement Zabbix. `packaging`
n'est dans aucun requirements ; conftest le remplace par un MagicMock et le banc
du deploiement lui substitue un parse maison : la suite ne pouvait pas voir
qu'en production l'import levait. Ici le module est rendu INTROUVABLE.

L2-06 : le releve de parc (`scan-all`) jetait le code retour de la sonde et
effacait l'inventaire sur une sortie vide. L18 : un code non nul avec une
sortie non vide n'etait pas teste.

L2-12 : les flux relayaient `Exception: {e}` a l'ecran.
L2-21 / L2-22 / L2-23 : valeurs generees non validees, TLS Centreon en dur,
types et ports non bornes.
L2-26 / L2-34 : drapeau apt dangereux, cle de depot en `|| true`.
D18 / D20 (RAPPORT-L2 §4) : role et permission de `save_platform_config` et de
`zabbix_deploy`, eprouves une variable a la fois.
"""
import os
import stat
import subprocess
import sys

import pytest

import routes.supervision as sup
from tests.base_sqlite import BaseSqlite
# Banc du deploiement Zabbix (E-90) : fixtures reutilisees telles quelles.
from tests.test_supervision_deploiement import banc, deploie, entetes  # noqa: F401
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_supervision'),
              pytest.mark.accorde('can_manage_supervision', a=UTILISATEUR_ID)]


MACHINE = {'id': 2, 'name': 'srv-prod', 'ip': '192.0.2.2', 'port': 22}


def _sans_permission(mock_db, *permissions):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,)      # machine DANS le perimetre : seul le role ou la permission varie
        ligne = original()
        if 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions}}
        return ligne
    curseur.fetchone = fetchone


# ═════════════════════════════════════════════════════════════════════════════
# 1. L8-02 — le deploiement Zabbix sans `packaging`
# ═════════════════════════════════════════════════════════════════════════════

class TestSansPackaging:
    @pytest.mark.parametrize('version, segment', [('7.0', False), ('7.2', True),
                                                  ('7.4', True), ('6.4', False)])
    def test_le_deploiement_aboutit_sans_le_module(self, version, segment, monkeypatch,
                                                   client, admin_headers, mock_db, banc):
        # `None` dans sys.modules : `import packaging` leve ImportError, comme en
        # production ou le paquet n'est pas installe.
        monkeypatch.setitem(sys.modules, 'packaging', None)
        monkeypatch.setitem(sys.modules, 'packaging.version', None)
        monkeypatch.setattr(sup, '_get_global_config',
                            lambda *a, **k: {'agent_type': 'zabbix-agent2',
                                             'agent_version': version,
                                             'server_ip': '192.0.2.1'})

        _, flux = deploie(client, admin_headers)

        assert 'SUCCESS_MACHINE::2::' in flux
        depot = banc['scripte'].commandes_flux[0]
        assert (f'/zabbix/{version}/release/debian/' in depot) is segment
        assert f'zabbix-release_latest_{version}+debian13_all.deb' in depot

    def test_le_paquet_n_autorise_plus_a_retirer_un_essentiel(self, client, admin_headers,
                                                              mock_db, banc):
        """L2-26 : la commande ENVOYEE a la machine."""
        deploie(client, admin_headers)
        paquet = banc['scripte'].commandes_flux[1]
        assert 'apt-get install' in paquet
        assert '--allow-remove-essential' not in paquet

    @pytest.mark.parametrize('texte, attendu', [
        ('7.2', (7, 2)), ('7.0.1rc1', (7, 0, 1)), ('7', (7,)), ('7.x', (7,)),
        ('', ()), (None, ()), ('abc', ()), (' 10.4 ', (10, 4)),
    ])
    def test_version_tuple(self, texte, attendu):
        assert sup._version_tuple(texte) == attendu

    def test_version_tuple_ordre(self):
        assert sup._version_tuple('7') < (7, 2) <= sup._version_tuple('7.2.0')
        assert sup._version_tuple('10.0') >= (7, 2)


# ═════════════════════════════════════════════════════════════════════════════
# 2. L2-06 / L18 — une sonde non concluante n'efface rien
# ═════════════════════════════════════════════════════════════════════════════

class _Session:
    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return object()

    def __exit__(self, *a):
        return False


@pytest.fixture
def sonde(monkeypatch):
    reponse = {'rc': 0, 'out': 'NOT_INSTALLED'}
    monkeypatch.setattr(sup, 'ssh_session', _Session)
    monkeypatch.setattr(sup, '_get_ssh_creds',
                        lambda row: ('192.0.2.2', 22, 'u', 'p', 'r', False))
    monkeypatch.setattr(sup, 'execute_as_root',
                        lambda c, cmd, rp, timeout=15: (reponse['out'], '', reponse['rc']))
    return reponse


class TestSondeDuReleveDeParc:
    @pytest.mark.parametrize('rc, sortie, attendu', [
        (1, '', 'indetermine'),
        (1, 'sudo: a password is required', 'indetermine'),     # L18
        (124, 'zabbix_agent2 7.0.1', 'indetermine'),           # delai depasse
        (0, '', 'indetermine'),
        (0, 'NOT_INSTALLED', None),
        (0, 'zabbix_agent2 (Zabbix) 7.0.1', '7.0.1'),
    ])
    def test_releve(self, rc, sortie, attendu, sonde):
        sonde.update(rc=rc, out=sortie)
        trouve = sup._releve_agents_machine(MACHINE, ['zabbix'])
        if attendu == 'indetermine':
            assert trouve['zabbix'] is sup.SONDE_INDETERMINEE
        else:
            assert trouve['zabbix'] == attendu

    @pytest.mark.parametrize('rc, sortie', [(1, 'sudo: refuse'), (0, 'erreur')])
    def test_sonde_concluante_exige_les_deux(self, rc, sortie):
        """L18 : retirer `rc == 0 and` laissait passer un code non nul avec une
        sortie. Le cas (0, 'erreur') est le temoin : concluant."""
        assert sup._sonde_concluante(rc, sortie) is (rc == 0)

    @pytest.fixture
    def inventaire(self, monkeypatch):
        traces = {'poses': [], 'retires': [], 'taches': []}
        monkeypatch.setattr(sup, '_upsert_agent',
                            lambda mid, plat, v=None, **k: traces['poses'].append((mid, plat)))
        monkeypatch.setattr(sup, '_remove_agent',
                            lambda mid, plat: traces['retires'].append((mid, plat)))
        import task_tracker
        monkeypatch.setattr(task_tracker, 'update_task',
                            lambda *a, **k: traces['taches'].append(k))
        return traces

    def test_une_sonde_en_echec_n_efface_pas_l_inventaire(self, sonde, inventaire):
        sonde.update(rc=1, out='')
        sup._run_scan_all_background([MACHINE], ['zabbix'], 7)
        assert inventaire['retires'] == []
        assert inventaire['poses'] == []
        assert '1 erreur(s)' in inventaire['taches'][-1]['detail']
        assert inventaire['taches'][-1]['status'] == 'error'

    def test_temoin_une_absence_constatee_efface(self, sonde, inventaire):
        sonde.update(rc=0, out='NOT_INSTALLED')
        sup._run_scan_all_background([MACHINE], ['zabbix'], 7)
        assert inventaire['retires'] == [(2, 'zabbix')]
        assert inventaire['taches'][-1]['status'] == 'success'


# ═════════════════════════════════════════════════════════════════════════════
# 3. L2-12 — ce qu'un flux montre d'une exception
# ═════════════════════════════════════════════════════════════════════════════

class MachineInjoignable(Exception):
    """Meme NOM que l'exception de connexion : c'est le nom que la regle lit."""


class TestFluxNeRelaiePasLException:
    @pytest.fixture
    def machine(self, monkeypatch):
        monkeypatch.setattr(sup, '_resolve_machine', lambda mid: (dict(MACHINE), None))
        monkeypatch.setattr(sup, '_get_ssh_creds',
                            lambda row: ('192.0.2.2', 22, 'u', 'p', 'r', False))

    @pytest.mark.parametrize('chemin', ['/supervision/zabbix/uninstall',
                                        '/supervision/telegraf/uninstall'])
    def test_une_erreur_interne_reste_au_journal(self, chemin, monkeypatch, machine,
                                                 client, admin_headers, mock_db):
        def session(*a, **k):
            raise RuntimeError("1146 (42S02): Table 'rootwarden.secret_schema' doesn't exist")
        monkeypatch.setattr(sup, 'ssh_session', session)

        flux = client.post(chemin, headers=admin_headers,
                           json={'machine_id': 2}).get_data(as_text=True)

        assert 'ERROR_MACHINE::2::Exception:' in flux
        assert 'secret_schema' not in flux and '42S02' not in flux

    def test_temoin_une_cause_de_connexion_est_dite(self, monkeypatch, machine, client,
                                                    admin_headers, mock_db):
        def session(*a, **k):
            raise MachineInjoignable('192.0.2.2:22 injoignable : No route to host')
        monkeypatch.setattr(sup, 'ssh_session', session)

        flux = client.post('/supervision/zabbix/uninstall', headers=admin_headers,
                           json={'machine_id': 2}).get_data(as_text=True)

        assert 'No route to host' in flux

    def test_write_config_stream(self):
        class Client:
            def exec_command(self, *a, **k):
                raise RuntimeError('chemin /srv/interne/secret')

        flux = ''.join(x for x in sup._write_config_stream(Client(), 'r', '/etc/x.conf',
                                                           {'Server': '192.0.2.1'})
                       if isinstance(x, str))
        assert 'secret' not in flux


# ═════════════════════════════════════════════════════════════════════════════
# 4. L2-21 / L2-22 — ce qui entre dans un fichier d'agent
# ═════════════════════════════════════════════════════════════════════════════

class TestValeursGenerees:
    @pytest.mark.parametrize('plateforme, cfg', [
        ('centreon', {'centreon_host': 'poller.example\nlog_level: trace'}),
        ('centreon', {'centreon_host': 'poller" injected: "x'}),
        ('centreon', {'centreon_host': 'poller.example', 'hostname_pattern': 'a\nb'}),
        ('prometheus', {'prometheus_listen': ':9100 --web.config.file=/tmp/x'}),
        ('prometheus', {'prometheus_collectors': 'cpu\nARGS=--evil'}),
        ('prometheus', {'prometheus_collectors': 'cpu --web.enable-admin-api'}),
        ('telegraf', {'telegraf_output_url': 'https://influx.example',
                      'telegraf_output_org': 'org"\n[[outputs.file]]'}),
        ('telegraf', {'telegraf_inputs': 'cpu]]\n[[inputs.exec'}),
    ])
    def test_refuse_une_valeur_multiligne_ou_hors_forme(self, plateforme, cfg):
        with pytest.raises(sup.ConfigurationInvalide):
            sup._build_agent_config_content(plateforme, cfg, MACHINE)

    @pytest.mark.parametrize('plateforme, cfg, extrait', [
        ('centreon', {'centreon_host': 'poller.example', 'centreon_port': 4317},
         'host: "poller.example"'),
        ('prometheus', {'prometheus_listen': '[::1]:9100',
                        'prometheus_collectors': 'systemd, processes'},
         '--collector.processes'),
        ('telegraf', {'telegraf_output_url': 'https://influx.example:8086',
                      'telegraf_output_org': 'Mon organisation',
                      'telegraf_inputs': 'cpu,mem,net_response'},
         '[[inputs.net_response]]'),
    ])
    def test_temoin_une_valeur_saine_est_ecrite(self, plateforme, cfg, extrait):
        assert extrait in sup._build_agent_config_content(plateforme, cfg, MACHINE)

    def test_un_override_est_garde_aussi(self):
        with pytest.raises(sup.ConfigurationInvalide):
            sup._build_agent_config_content(
                'centreon', {'centreon_host': 'poller.example'}, MACHINE,
                {'log_level': 'info"\nhost: "203.0.113.9'})

    @pytest.mark.parametrize('valeur, attendu', [
        (1, 'insecure: true'), ('1', 'insecure: true'),
        (0, 'insecure: false'), (None, 'insecure: false'),
    ])
    def test_tls_centreon_suit_la_configuration(self, valeur, attendu):
        cfg = {'centreon_host': 'poller.example', 'centreon_tls_insecure': valeur}
        contenu = sup._build_agent_config_content('centreon', cfg, MACHINE)
        assert attendu in contenu

    def test_le_message_de_refus_est_montre(self):
        """Le message ne nomme que des champs : il passe a l'ecran."""
        e = sup.ConfigurationInvalide('configuration centreon invalide, champ(s) : centreon_host')
        assert 'centreon_host' in sup._cause_affichable(e, 'test')

    def test_le_deploiement_s_arrete_avant_l_installation(self, monkeypatch, client,
                                                          admin_headers, mock_db):
        """Une valeur refusee arrete la machine AVANT la premiere commande."""
        sessions = []
        monkeypatch.setattr(sup, '_get_global_config',
                            lambda *a, **k: {'centreon_host': 'a\nb'})
        monkeypatch.setattr(sup, '_get_overrides', lambda mid: {})
        monkeypatch.setattr(sup, '_get_ssh_creds',
                            lambda row: ('192.0.2.2', 22, 'u', 'p', 'r', False))
        mock_db._cursor._results = [{**MACHINE, 'linux_version': 'Debian 12',
                                     'user': 'u', 'password': 'p', 'root_password': 'r',
                                     'service_account_deployed': 0}]
        monkeypatch.setattr(sup, 'ssh_session',
                            lambda *a, **k: sessions.append(a) or _Session())

        flux = client.post('/supervision/centreon/deploy', headers=admin_headers,
                           json={'machine_ids': [2]}).get_data(as_text=True)

        assert 'centreon_host' in flux
        assert 'SUCCESS_MACHINE' not in flux
        assert sessions == []


# Les contraintes des migrations 022, 023 et 073 : une colonne `NOT NULL` le reste.
DDL_CONFIG = """
CREATE TABLE supervision_config (id INTEGER PRIMARY KEY AUTOINCREMENT,
    platform TEXT NOT NULL DEFAULT 'zabbix',
    agent_type TEXT NOT NULL DEFAULT 'zabbix-agent2', agent_version TEXT NOT NULL DEFAULT '7.0',
    zabbix_server TEXT, zabbix_server_active TEXT, listen_port INTEGER NOT NULL DEFAULT 10050,
    hostname_pattern TEXT NOT NULL DEFAULT '{machine.name}',
    tls_connect TEXT NOT NULL DEFAULT 'unencrypted', tls_accept TEXT NOT NULL DEFAULT 'unencrypted',
    tls_psk_identity TEXT, tls_psk_value TEXT, host_metadata_template TEXT,
    extra_config TEXT, centreon_host TEXT, centreon_port INTEGER DEFAULT 4317,
    centreon_tls_insecure INTEGER NOT NULL DEFAULT 0, prometheus_listen TEXT DEFAULT ':9100',
    prometheus_collectors TEXT, telegraf_output_url TEXT, telegraf_output_token TEXT,
    telegraf_output_org TEXT, telegraf_output_bucket TEXT, telegraf_inputs TEXT,
    updated_by INTEGER);
"""


class TestEnregistrementPlateforme:
    @pytest.fixture
    def base(self, monkeypatch):
        b = BaseSqlite(DDL_CONFIG)
        monkeypatch.setattr(sup, 'get_db_connection', b.connexion)
        return b

    def _poste(self, client, headers, plateforme='centreon', **corps):
        return client.post(f'/supervision/config/{plateforme}', headers=headers, json=corps)

    @pytest.mark.parametrize('corps', [
        {'centreon_host': 'poller.example\nlog_level: trace'},
        {'centreon_host': 'poller.example', 'centreon_port': 'abc'},
        {'centreon_host': 'poller.example', 'centreon_port': 70000},
        {'centreon_host': 'poller.example', 'centreon_tls_insecure': 'oui'},
        {'prometheus_listen': ':9100 --web.config.file=/x'},
        {'telegraf_inputs': ['cpu']},
        {'hostname_pattern': '{machine.name}\nAllowKey=system.run[*]'},
    ])
    def test_refuse_et_n_ecrit_rien(self, corps, client, admin_headers, mock_db, base):
        r = self._poste(client, admin_headers, **corps)
        assert r.status_code == 400
        assert base.lit('SELECT * FROM supervision_config') == []

    def test_temoin_une_configuration_saine_est_ecrite_et_verifie_par_defaut(
            self, client, admin_headers, mock_db, base):
        r = self._poste(client, admin_headers, centreon_host='poller.example',
                        centreon_port=4317)
        assert r.status_code == 200
        ligne, = base.lit('SELECT * FROM supervision_config')
        assert ligne['centreon_host'] == 'poller.example'
        assert ligne['centreon_tls_insecure'] == 0

    def test_le_choix_tls_absent_conserve_la_valeur_en_base(self, client, admin_headers,
                                                             mock_db, base):
        base.ecrit("INSERT INTO supervision_config (platform, centreon_tls_insecure) "
                   "VALUES ('centreon', 1)")
        assert self._poste(client, admin_headers, centreon_host='p.example').status_code == 200
        assert base.lit('SELECT centreon_tls_insecure AS v FROM supervision_config') == [{'v': 1}]
        assert self._poste(client, admin_headers, centreon_host='p.example',
                           centreon_tls_insecure=False).status_code == 200
        assert base.lit('SELECT centreon_tls_insecure AS v FROM supervision_config') == [{'v': 0}]

    # D18 / D20 : une variable a la fois.
    def test_role_1_refuse(self, client, user_headers, mock_db, base):
        assert self._poste(client, user_headers, centreon_host='p.example').status_code == 403
        assert base.lit('SELECT * FROM supervision_config') == []

    def test_role_2_sans_permission_refuse(self, client, admin_headers, mock_db, base):
        _sans_permission(mock_db, 'can_manage_supervision')
        assert self._poste(client, admin_headers, centreon_host='p.example').status_code == 403
        assert base.lit('SELECT * FROM supervision_config') == []


class TestGardesDuDeploiementZabbix:
    """D18 / D20 sur `zabbix_deploy` : le temoin est le deploiement qui aboutit."""

    def test_role_1_refuse(self, client, user_headers, mock_db, banc):
        _sans_permission(mock_db)          # perimetre accorde, toutes permissions
        r = client.post('/supervision/zabbix/deploy', json={'machine_ids': [2]},
                        headers=entetes(user_headers))
        assert r.status_code == 403
        assert banc['scripte'].commandes_flux == []

    def test_role_2_sans_permission_refuse(self, client, admin_headers, mock_db, banc):
        _sans_permission(mock_db, 'can_manage_supervision')
        r = client.post('/supervision/zabbix/deploy', json={'machine_ids': [2]},
                        headers=admin_headers)
        assert r.status_code == 403
        assert banc['scripte'].commandes_flux == []

    def test_temoin(self, client, admin_headers, mock_db, banc):
        _, flux = deploie(client, admin_headers)
        assert 'SUCCESS_MACHINE::2::' in flux


# ═════════════════════════════════════════════════════════════════════════════
# 5. L2-23 — types et bornes
# ═════════════════════════════════════════════════════════════════════════════

class TestTypesEtBornes:
    @pytest.fixture
    def machine(self, monkeypatch):
        monkeypatch.setattr(sup, '_resolve_machine', lambda mid: (dict(MACHINE), None))

    @pytest.mark.parametrize('corps', [
        {'zabbix_server': 5},
        {'zabbix_server': '192.0.2.1', 'agent_version': 7.0},
        {'zabbix_server': '192.0.2.1', 'listen_port': 'abc'},
        {'zabbix_server': '192.0.2.1', 'listen_port': 70000},
        {'zabbix_server': '192.0.2.1', 'listen_port': 0},
    ])
    def test_configuration_zabbix(self, corps, client, admin_headers, mock_db):
        assert client.post('/supervision/config', headers=admin_headers,
                           json=corps).status_code == 400

    @pytest.mark.parametrize('chemin', ['/supervision/zabbix/config/save',
                                        '/supervision/telegraf/config/save'])
    @pytest.mark.parametrize('config', [5, ['a'], {'a': 1}])
    def test_config_non_textuelle(self, chemin, config, machine, client, admin_headers,
                                  mock_db):
        r = client.post(chemin, headers=admin_headers, json={'machine_id': 2, 'config': config})
        assert r.status_code == 400

    @pytest.mark.parametrize('chemin', ['/supervision/zabbix/restore',
                                        '/supervision/telegraf/restore'])
    def test_nom_de_sauvegarde_non_textuel(self, chemin, machine, client, admin_headers,
                                           mock_db):
        r = client.post(chemin, headers=admin_headers, json={'machine_id': 2, 'backup_name': 5})
        assert r.status_code == 400

    @pytest.mark.parametrize('corps', [
        {'name': 5}, {'name': 'web', 'listen_port': 'abc'}, {'name': 'web', 'listen_port': 99999},
        {'name': 'web', 'platform': ['zabbix']},
    ])
    def test_profil(self, corps, client, admin_headers, mock_db):
        assert client.post('/supervision/profiles', headers=admin_headers,
                           json=corps).status_code == 400

    @pytest.mark.parametrize('brut, attendu', [(None, None), ('', None), (0, None),
                                               (10050, 10050), ('10051', 10051)])
    def test_profil_temoin_port(self, brut, attendu):
        champs, err = sup._profile_fields({'name': 'web', 'listen_port': brut})
        assert err is None and champs['listen_port'] == attendu


# ═════════════════════════════════════════════════════════════════════════════
# 6. L2-34 — la cle de depot est decisive (commande EXECUTEE par sh)
# ═════════════════════════════════════════════════════════════════════════════

def _outil(dossier, nom, corps):
    chemin = os.path.join(dossier, nom)
    with open(chemin, 'w') as f:
        f.write('#!/bin/sh\n' + corps + '\n')
    os.chmod(chemin, os.stat(chemin).st_mode | stat.S_IEXEC)


@pytest.mark.parametrize('plateforme', ['centreon', 'telegraf'])
@pytest.mark.parametrize('curl_rc, gpg_rc, apt_appele', [
    (22, 0, False),     # curl -f : erreur HTTP
    (0, 2, False),      # gpg en echec
    (0, 0, True),       # temoin
])
def test_cle_de_depot_decisive(plateforme, curl_rc, gpg_rc, apt_appele, tmp_path):
    outils = tmp_path / 'bin'
    outils.mkdir()
    trace = tmp_path / 'apt.trace'
    _outil(str(outils), 'curl', f'exit {curl_rc}')
    _outil(str(outils), 'gpg', f'exit {gpg_rc}')
    _outil(str(outils), 'apt-get', f'echo "$@" >> {trace}')
    cmd, = sup._get_install_commands(plateforme, {}, 'Debian 12')
    cmd = (cmd.replace('/usr/share/keyrings/', f'{tmp_path}/')
              .replace('/etc/apt/sources.list.d/', f'{tmp_path}/'))

    rc = subprocess.run(['sh', '-c', cmd], env={**os.environ,
                                                'PATH': f"{outils}:{os.environ['PATH']}"},
                        capture_output=True).returncode

    assert (rc == 0) is apt_appele
    assert trace.exists() is apt_appele
