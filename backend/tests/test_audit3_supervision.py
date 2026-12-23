"""
test_audit3_supervision.py - Audit n°3 (P5-02, P5-11, P5-12, P5-13) : ce que le
module supervision ecrit en base et dans le fichier de l'agent, et la sonde
de version Prometheus.
"""
import base64
import contextlib
import os
import stat
import subprocess

import pytest

import routes.supervision as sup
from tests.base_sqlite import BaseSqlite
from tests.test_audit2_supervision import DDL_CONFIG

pytestmark = pytest.mark.accorde('can_manage_supervision')


class TestPremiereConfigurationParLAPI:
    """P5-02 : un champ vide prend son defaut, il n'ecrit pas NULL."""

    @pytest.fixture
    def base(self, monkeypatch):
        b = BaseSqlite(DDL_CONFIG)
        monkeypatch.setattr(sup, 'get_db_connection', b.connexion)
        return b

    @pytest.mark.parametrize('vide', [None, ''])
    @pytest.mark.parametrize('plateforme, saisi, attendu', [
        ('zabbix', {'zabbix_server': '192.0.2.10'},
         {'listen_port': 10050, 'agent_type': 'zabbix-agent2', 'tls_connect': 'unencrypted',
          'tls_accept': 'unencrypted'}),
        ('centreon', {'centreon_host': '192.0.2.11'}, {'centreon_port': 4317}),
        ('prometheus', {}, {'prometheus_listen': ':9100'}),
        ('telegraf', {}, {}),
    ])
    def test_champs_vides(self, plateforme, saisi, attendu, vide, client, admin_headers,
                          mock_db, base):
        champs = ('hostname_pattern', 'listen_port', 'agent_type', 'tls_connect', 'tls_accept',
                  'centreon_port', 'prometheus_listen', 'extra_config')
        for _ in range(2):      # la creation, puis la mise a jour
            r = client.post(f'/supervision/config/{plateforme}', headers=admin_headers,
                            json={**{c: vide for c in champs}, **saisi})
            assert r.status_code == 200, r.get_json()
        ligne, = base.lit('SELECT * FROM supervision_config')
        for colonne, valeur in {'platform': plateforme, 'hostname_pattern': '{machine.name}',
                                **attendu}.items():
            assert ligne[colonne] == valeur, colonne

    def test_zabbix_n_ecrase_pas_la_ligne_d_une_autre_plateforme(self, client, admin_headers,
                                                                 mock_db, base):
        base.ecrit("INSERT INTO supervision_config (platform, centreon_host) "
                   "VALUES ('centreon', '192.0.2.11')")
        r = client.post('/supervision/config', headers=admin_headers,
                        json={'zabbix_server': '192.0.2.10'})
        assert r.status_code == 200
        lignes = base.lit('SELECT platform, zabbix_server, centreon_host FROM supervision_config '
                          'ORDER BY id')
        assert lignes == [
            {'platform': 'centreon', 'zabbix_server': None, 'centreon_host': '192.0.2.11'},
            {'platform': 'zabbix', 'zabbix_server': '192.0.2.10', 'centreon_host': None}]

    @pytest.mark.parametrize('port', [0, 'abc', 70000, True])
    def test_un_port_hors_plage_reste_refuse(self, port, client, admin_headers, mock_db, base):
        r = client.post('/supervision/config/centreon', headers=admin_headers,
                        json={'centreon_host': '192.0.2.11', 'centreon_port': port})
        assert r.status_code == 400
        assert base.lit('SELECT * FROM supervision_config') == []


# ═════════════════════════════════════════════════════════════════════════════
# Les gestes rejoues sur un VRAI fichier : les commandes emises tournent dans un
# `sh` local, le fichier obtenu est lu.
# ═════════════════════════════════════════════════════════════════════════════

ZABBIX = {'platform': 'zabbix', 'agent_type': 'zabbix-agent2', 'agent_version': '7.0',
          'zabbix_server': '192.0.2.10', 'hostname_pattern': '{machine.name}',
          'listen_port': 10050, 'tls_connect': 'unencrypted', 'tls_accept': 'unencrypted'}
CENTREON = {'platform': 'centreon', 'centreon_host': '192.0.2.11', 'centreon_port': 4317,
            'hostname_pattern': '{machine.name}'}
DU_PAQUET = '# Configuration du paquet\nLogFile=/var/log/zabbix/zabbix_agent2.log\nServer=127.0.0.1\n'


class Machine:
    """Le serveur, reduit a un dossier : ses commandes sont de vraies commandes."""

    def __init__(self, dossier, monkeypatch):
        self.fichier = dossier / 'agent.conf'
        self.fichier.write_text(DU_PAQUET)
        self.cle = dossier / 'conf.d' / 'server.key'
        self.outils = dossier / 'bin'
        self.outils.mkdir()
        self.config = {}
        self.inventaire = []
        self.commandes = []
        self.sessions = 0
        monkeypatch.setattr(sup, '_FICHIER_PSK', str(self.cle), raising=False)
        monkeypatch.setattr(sup, '_config_file_path', lambda *a, **k: str(self.fichier))
        for p in ('centreon', 'prometheus', 'telegraf'):
            monkeypatch.setitem(sup.AGENT_REGISTRY, p,
                                {**sup.AGENT_REGISTRY[p], 'config_path': str(self.fichier)})
        monkeypatch.setattr(sup, '_get_global_config', lambda *a, **k: self.config)
        monkeypatch.setattr(sup, '_get_overrides', lambda mid: {})
        monkeypatch.setattr(sup, '_get_machine_profile', lambda *a, **k: None)
        monkeypatch.setattr(sup, '_get_ssh_creds', lambda row: ('192.0.2.2', 22, 'u', 'p', 'r', False))
        monkeypatch.setattr(sup, '_resolve_machine', lambda mid: (
            {'id': 2, 'name': 'srv-prod', 'ip': '192.0.2.2', 'linux_version': 'Debian 13'}, None))
        monkeypatch.setattr(sup, '_upsert_agent', lambda *a, **k: self.inventaire.append(a))
        monkeypatch.setattr(sup, 'ssh_session', self._session)
        monkeypatch.setattr(sup, 'execute_as_root', self._execute)
        monkeypatch.setattr(sup, 'execute_as_root_stream', self._flux)

    @contextlib.contextmanager
    def _session(self, *a, **k):
        self.sessions += 1
        yield object()

    def _execute(self, client, commande, *a, **k):
        self.commandes.append((commande, k.get('sensible', False)))
        r = subprocess.run(['sh', '-c', commande], capture_output=True, text=True,
                           env={'PATH': f"{self.outils}:{os.environ['PATH']}"})
        return r.stdout, r.stderr, r.returncode

    def _flux(self, client, commande, *a, **k):
        """L'installation et le service ne se jouent pas ici : code 0."""
        if False:  # pragma: no cover
            yield
        return 0

    def outil(self, nom, corps):
        f = self.outils / nom
        f.write_text('#!/bin/sh\n' + corps + '\n')
        f.chmod(0o755)

    def geste(self, client, headers, geste, plateforme='zabbix'):
        r = client.post(f'/supervision/{plateforme}/{geste}', headers=headers,
                        json={'machine_ids': [2]})
        return r.get_data(as_text=True)

    def lignes(self):
        return self.fichier.read_text().splitlines()


@pytest.fixture
def machine(tmp_path, monkeypatch, mock_db):
    return Machine(tmp_path, monkeypatch)


class TestConfigurationSupplementaire:
    """P5-11."""

    def test_zabbix_reconfigurer_pousse_les_lignes_supplementaires(self, machine, client, admin_headers):
        machine.config = {**ZABBIX, 'extra_config': 'Timeout=10\r\nUserParameter=a,echo 1'}
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, 'reconfigure')
        assert machine.lignes().count('Timeout=10') == 1
        assert machine.lignes().count('UserParameter=a,echo 1') == 1
        assert 'LogFile=/var/log/zabbix/zabbix_agent2.log' in machine.lignes()
        assert 'Server=192.0.2.10' in machine.lignes()

    def test_zabbix_rejouer_ne_double_rien_et_suit_les_changements(self, machine, client, admin_headers):
        machine.config = {**ZABBIX, 'extra_config': 'Timeout=10\nUserParameter=a,echo 1'}
        machine.geste(client, admin_headers, 'deploy')
        for _ in range(2):
            machine.geste(client, admin_headers, 'reconfigure')
        assert machine.lignes().count('Timeout=10') == 1
        assert machine.lignes().count('UserParameter=a,echo 1') == 1

        machine.config = {**ZABBIX, 'extra_config': 'Timeout=20'}
        machine.geste(client, admin_headers, 'reconfigure')
        assert [l for l in machine.lignes() if l.startswith(('Timeout', 'User'))] == ['Timeout=20']

        machine.config = {**ZABBIX, 'extra_config': None}
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, 'reconfigure')
        assert not [l for l in machine.lignes() if l.startswith('Timeout') or 'supplementaire' in l]
        assert 'LogFile=/var/log/zabbix/zabbix_agent2.log' in machine.lignes()

    def test_zabbix_les_lignes_posees_hors_bloc_avant_ce_correctif_ne_sont_pas_doublees(
            self, machine, client, admin_headers):
        machine.fichier.write_text(DU_PAQUET + 'UserParameter=a,echo 1\r\nUserParameter=main,uptime\n')
        machine.config = {**ZABBIX, 'extra_config': 'UserParameter=a,echo 1'}
        machine.geste(client, admin_headers, 'reconfigure')
        assert [l for l in machine.lignes() if l.startswith('UserParameter')] == [
            'UserParameter=main,uptime', 'UserParameter=a,echo 1']

    def test_un_bloc_sans_fin_ne_fait_perdre_aucune_ligne(self, machine, client, admin_headers):
        machine.fichier.write_text(f'{DU_PAQUET}{sup._DEBUT_SUPPLEMENT}\nTimeout=5\nDebugLevel=3\n')
        machine.config = dict(ZABBIX)
        machine.geste(client, admin_headers, 'reconfigure')
        assert 'DebugLevel=3' in machine.lignes()

    def test_un_fichier_non_reecrit_est_un_echec(self, machine, client, admin_headers):
        machine.outil('awk', 'exit 2')
        machine.config = {**ZABBIX, 'extra_config': 'Timeout=10'}
        avant = 'LogFile=/var/log/zabbix/zabbix_agent2.log'
        flux = machine.geste(client, admin_headers, 'reconfigure')
        assert 'ERROR_MACHINE::2::' in flux and 'SUCCESS_MACHINE' not in flux
        assert avant in machine.lignes(), 'le fichier en place est garde'

    @pytest.mark.parametrize('geste', ['deploy', 'reconfigure'])
    @pytest.mark.parametrize('plateforme, config, ligne', [
        ('centreon', CENTREON, 'reverse_connection: true'),
        ('prometheus', {'platform': 'prometheus', 'prometheus_listen': ':9100'}, 'GOMAXPROCS=1'),
        ('telegraf', {'platform': 'telegraf'}, '[[inputs.docker]]'),
    ])
    def test_ecrites_une_seule_fois(self, geste, plateforme, config, ligne, machine, client, admin_headers):
        machine.config = {**config, 'extra_config': ligne}
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, geste, plateforme)
        assert machine.lignes().count(ligne) == 1


class TestClePsk:
    """P5-12 : une cle illisible arrete le geste AVANT la machine."""

    PSK = {**ZABBIX, 'tls_connect': 'psk', 'tls_accept': 'psk', 'tls_psk_identity': 'id'}

    @pytest.mark.parametrize('geste', ['deploy', 'reconfigure'])
    def test_cle_illisible(self, geste, machine, client, admin_headers):
        machine.config = {**self.PSK, 'tls_psk_value': 'gcm:illisible'}
        flux = machine.geste(client, admin_headers, geste)
        assert 'dechiffrement de la cle PSK (code illisible)' in flux
        assert 'SUCCESS_MACHINE' not in flux
        assert (machine.sessions, machine.inventaire) == (0, [])
        assert machine.fichier.read_text() == DU_PAQUET

    @pytest.mark.parametrize('geste', ['deploy', 'reconfigure'])
    def test_temoin_cle_lisible(self, geste, machine, client, admin_headers):
        from encryption import Encryption
        machine.config = {**self.PSK, 'tls_psk_value': Encryption().encrypt_password('a1b2c3')}
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, geste)
        assert machine.cle.read_text() == 'a1b2c3'
        assert stat.S_IMODE(machine.cle.stat().st_mode) == 0o640
        assert f'TLSPSKFile={machine.cle}' in machine.lignes()

    @pytest.mark.parametrize('geste', ['deploy', 'reconfigure'])
    def test_une_cle_illisible_dont_personne_ne_se_sert_n_arrete_rien(self, geste, machine, client,
                                                                      admin_headers):
        machine.config = {**ZABBIX, 'tls_psk_value': 'gcm:illisible'}
        flux = machine.geste(client, admin_headers, geste)
        assert 'SUCCESS_MACHINE::2::' in flux and 'WARN: Cle PSK' in flux
        assert not machine.cle.exists()

    @pytest.mark.parametrize('deja_la, issue', [(False, 'ERROR_MACHINE::2::'), (True, 'SUCCESS_MACHINE::2::')])
    def test_psk_exigee_sans_cle_au_portail(self, deja_la, issue, machine, client, admin_headers):
        """Sans cle au portail, il faut qu'elle soit DEJA sur le serveur."""
        if deja_la:
            machine.cle.parent.mkdir()
            machine.cle.write_text('posee a la main')
        machine.config = dict(self.PSK)
        assert issue in machine.geste(client, admin_headers, 'deploy')

    @pytest.mark.parametrize('groupe, attendu', [(0, ['zabbix']), (2, [])])
    def test_la_cle_est_lisible_par_l_agent(self, groupe, attendu, machine, client, admin_headers, tmp_path):
        """Le service tourne sous `zabbix` ; le groupe n'est pose que s'il existe."""
        from encryption import Encryption
        trace = tmp_path / 'chgrp.txt'
        machine.outil('getent', f'exit {groupe}')
        machine.outil('chgrp', f'echo "$1" >> {trace}')
        machine.config = {**self.PSK, 'tls_psk_value': Encryption().encrypt_password('a1b2c3')}
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, 'deploy')
        assert (trace.read_text().split() if trace.exists() else []) == attendu

    def test_la_commande_qui_porte_la_cle_est_masquee_des_journaux(self, machine, client, admin_headers):
        from encryption import Encryption
        machine.config = {**self.PSK, 'tls_psk_value': Encryption().encrypt_password('a1b2c3')}
        machine.geste(client, admin_headers, 'reconfigure')
        b64 = base64.b64encode(b'a1b2c3').decode()
        assert [sensible for commande, sensible in machine.commandes if b64 in commande] == [True]


class TestChampsVides:
    """P5-13 : une colonne NULL ne devient pas `None` dans le fichier de l'agent."""

    @pytest.mark.parametrize('plateforme, config, attendu', [
        ('centreon', {**CENTREON, 'centreon_port': None, 'hostname_pattern': None}, 'port: 4317'),
        ('prometheus', {'platform': 'prometheus', 'prometheus_listen': None}, 'ARGS="--web.listen-address=:9100"'),
        ('telegraf', {'platform': 'telegraf', 'hostname_pattern': None}, '  hostname = "srv-prod"'),
        ('zabbix', {**ZABBIX, 'listen_port': None, 'hostname_pattern': None, 'tls_connect': None,
                    'tls_accept': None}, 'ListenPort=10050'),
    ])
    @pytest.mark.parametrize('geste', ['deploy', 'reconfigure'])
    def test_le_defaut_est_ecrit(self, geste, plateforme, config, attendu, machine, client, admin_headers):
        machine.config = config
        assert 'SUCCESS_MACHINE::2::' in machine.geste(client, admin_headers, geste, plateforme)
        assert attendu in machine.lignes()
        assert 'None' not in machine.fichier.read_text()

    def test_temoin_une_valeur_saisie_reste_ecrite(self, machine, client, admin_headers):
        machine.config = {**CENTREON, 'centreon_port': 5317}
        machine.geste(client, admin_headers, 'deploy', 'centreon')
        assert 'port: 5317' in machine.lignes()


class TestSondeNodeExporter:
    """La sonde rejouee avec de vrais binaires, sous l'un ou l'autre nom."""

    @pytest.mark.parametrize('binaires, attendu', [
        (['prometheus-node-exporter'], '1.9.0'), (['node_exporter'], '1.9.0'),
        (['prometheus-node-exporter', 'node_exporter'], '1.9.0'), ([], None),
    ])
    def test_version(self, binaires, attendu, machine):
        for b in binaires:
            machine.outil(b, 'echo "node_exporter, version 1.9.0 (branch: debian/sid)" >&2')
        assert sup._releve_agents_machine({'id': 2}, ['prometheus']) == {'prometheus': attendu}
