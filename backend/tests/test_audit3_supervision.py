"""
test_audit3_supervision.py - Audit n°3 (P5-02, P5-11, P5-12, P5-13) : ce que le
module supervision ecrit en base et dans le fichier de l'agent.
"""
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
