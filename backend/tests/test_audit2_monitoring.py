"""
test_audit2_monitoring.py - Audit n°2 : routes de surveillance du parc.

L2-05 : `reboot_server` jetait le code retour d'`execute_as_root` et rangeait
toute exception sous « connexion coupee (attendu) ». Un `shutdown -r +N`
differe refuse par sudo etait annonce reussi et journalise `success=True`.
L2-23 : `delay_minutes` non numerique et `last_reboot` sans corps JSON levaient
hors de tout `try` (500 HTML).

RAPPORT-L2 §3/§4 : le refus HORS fenetre (423, mutation L42) n'etait pas teste,
et les filtres de perimetre de `list_machines`, `filter_servers` et `cve_trends`
(L43 a L45) etaient « testes » sur un curseur qui rend la meme ligne quelle que
soit la requete. Ici la requete REELLE est executee sur SQLite.

Aucun geste distant : `ssh_session` est un double, `execute_as_root` rend le
code que le test impose.
"""
import contextlib
from datetime import datetime, timedelta

import pytest

import approvals
import maintenance
import routes.monitoring as mon
from tests.base_sqlite import BaseSqlite
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_update_linux'),
              pytest.mark.accorde('can_update_linux', a=UTILISATEUR_ID)]


DDL = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, port INTEGER, user TEXT,
    password TEXT, root_password TEXT, service_account_deployed INTEGER, online_status TEXT,
    linux_version TEXT, last_checked TEXT, zabbix_agent_version TEXT, environment TEXT,
    criticality TEXT, network_type TEXT, maj_secu_date TEXT, maj_secu_last_exec_date TEXT,
    last_reboot TEXT, lifecycle_status TEXT);
CREATE TABLE user_machine_access (user_id INTEGER, machine_id INTEGER);
CREATE TABLE machine_tags (machine_id INTEGER, tag TEXT);
CREATE TABLE cve_scans (id INTEGER PRIMARY KEY, machine_id INTEGER, scan_date TEXT,
    status TEXT, cve_count INTEGER, critical_count INTEGER, high_count INTEGER,
    medium_count INTEGER);
INSERT INTO machines (id, name, ip, port, user, password, root_password,
    service_account_deployed, environment, criticality, network_type, lifecycle_status)
    VALUES (1, 'srv-prod-a', '192.0.2.1', 22, 'u', 'p', 'r', 0, 'PROD', 'HAUTE', 'LAN', NULL);
INSERT INTO machines (id, name, ip, port, user, password, root_password,
    service_account_deployed, environment, criticality, network_type, lifecycle_status)
    VALUES (2, 'srv-prod-b', '192.0.2.2', 22, 'u', 'p', 'r', 0, 'PROD', 'HAUTE', 'LAN', 'active');
INSERT INTO machines (id, name, ip, port, user, password, root_password,
    service_account_deployed, environment, criticality, network_type, lifecycle_status)
    VALUES (3, 'srv-archive', '192.0.2.3', 22, 'u', 'p', 'r', 0, 'PROD', 'HAUTE', 'LAN',
            'archived');
INSERT INTO user_machine_access VALUES (10, 1);
INSERT INTO user_machine_access VALUES (10, 3);
INSERT INTO machine_tags VALUES (1, 'web');
INSERT INTO machine_tags VALUES (2, 'web');
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(mon, 'get_db_connection', b.connexion)
    return b


# ═════════════════════════════════════════════════════════════════════════════
# 1. L2-05 — le code retour decide du verdict du redemarrage
# ═════════════════════════════════════════════════════════════════════════════

@pytest.fixture
def banc_reboot(monkeypatch, base, mock_db):
    """Gardes saines, machine 1 en base, SSH simule. Rend les traces."""
    traces = {'sessions': 0, 'log': [], 'audit': [], 'webhooks': 0, 'rc': 0, 'exc': None}

    @contextlib.contextmanager
    def session(*a, **k):
        traces['sessions'] += 1
        yield object()

    def execute_as_root(client, cmd, rp, **k):
        traces['cmd'] = cmd
        if traces['exc'] is not None:
            raise traces['exc']
        return '', '', traces['rc']

    import ssh_utils
    import command_logger
    import audit_chain
    import webhooks
    monkeypatch.setattr(maintenance, 'is_allowed', lambda *a, **k: (True, 'no-window'))
    monkeypatch.setattr(approvals, 'gate', lambda *a, **k: None)
    monkeypatch.setattr(mon, 'ssh_session', session)
    monkeypatch.setattr(mon, 'server_decrypt_password', lambda v, **k: v)
    monkeypatch.setattr(ssh_utils, 'execute_as_root', execute_as_root)
    monkeypatch.setattr(command_logger, 'log_command',
                        lambda *a, **k: traces['log'].append(k.get('success')))
    monkeypatch.setattr(audit_chain, 'journalise',
                        lambda uid, msg: traces['audit'].append(msg))
    monkeypatch.setattr(webhooks, 'send_webhook',
                        lambda *a, **k: traces.__setitem__('webhooks', traces['webhooks'] + 1))
    return traces


def _reboot(client, headers, **corps):
    return client.post('/reboot_server', headers=headers, json={'machine_id': 1, **corps})


class TestRebootCodeRetour:
    def test_differe_refuse_par_sudo_est_un_echec(self, client, admin_headers, banc_reboot):
        banc_reboot['rc'] = 1
        r = _reboot(client, admin_headers, delay_minutes=10)
        assert r.status_code == 502
        assert r.get_json()['success'] is False
        assert banc_reboot['log'] == [False]
        assert any('ECHEC' in m for m in banc_reboot['audit'])
        assert banc_reboot['webhooks'] == 0

    def test_differe_temoin_code_zero_reussit(self, client, admin_headers, banc_reboot):
        banc_reboot['rc'] = 0
        r = _reboot(client, admin_headers, delay_minutes=10)
        assert r.status_code == 200
        assert r.get_json()['success'] is True
        assert banc_reboot['log'] == [True]
        assert 'shutdown -r +10' in banc_reboot['cmd']

    def test_differe_connexion_perdue_est_un_echec(self, client, admin_headers, banc_reboot):
        """Aucune coupure n'est ATTENDUE sur un redemarrage differe."""
        banc_reboot['exc'] = EOFError('canal ferme')
        r = _reboot(client, admin_headers, delay_minutes=10)
        assert r.status_code == 502
        assert banc_reboot['log'] == [False]

    def test_immediat_code_positif_est_un_echec(self, client, admin_headers, banc_reboot):
        banc_reboot['rc'] = 1
        r = _reboot(client, admin_headers)
        assert r.status_code == 502
        assert banc_reboot['log'] == [False]

    @pytest.mark.parametrize('rc, exc', [(-1, None), (0, None), (None, EOFError('coupe'))])
    def test_immediat_temoin_la_coupure_attendue_reussit(self, rc, exc, client,
                                                         admin_headers, banc_reboot):
        banc_reboot['rc'], banc_reboot['exc'] = rc, exc
        r = _reboot(client, admin_headers)
        assert r.status_code == 200
        assert banc_reboot['log'] == [True]
        assert 'systemctl reboot' in banc_reboot['cmd']

    @pytest.mark.parametrize('delai', ['abc', [1], {'a': 1}])
    def test_delai_non_numerique_rend_400(self, delai, client, admin_headers, banc_reboot):
        r = _reboot(client, admin_headers, delay_minutes=delai)
        assert r.status_code == 400
        assert banc_reboot['sessions'] == 0


class TestRebootHorsFenetre:
    """Mutation L42 : `if not allowed` -> `if False`. Une seule variable change :
    le verdict de la fenetre."""

    @pytest.mark.parametrize('verdict, attendu', [
        ((False, 'outside-window'), 423),
        ((True, 'no-window'), 200),
    ])
    def test_verdict_de_la_fenetre(self, verdict, attendu, monkeypatch, client,
                                   admin_headers, banc_reboot):
        monkeypatch.setattr(maintenance, 'is_allowed', lambda *a, **k: verdict)
        r = _reboot(client, admin_headers, delay_minutes=5)
        assert r.status_code == attendu
        assert banc_reboot['sessions'] == (0 if attendu == 423 else 1)


class TestLastRebootSansCorps:
    def test_sans_json_rend_400_et_pas_500(self, client, admin_headers, mock_db):
        r = client.post('/last_reboot', headers={k: v for k, v in admin_headers.items()
                                                 if k != 'Content-Type'},
                        data='pas du json')
        assert r.status_code == 400


# ═════════════════════════════════════════════════════════════════════════════
# 2. L43-L45 — le perimetre, mesure sur la requete REELLE
# ═════════════════════════════════════════════════════════════════════════════

def _ids(reponse, cle='machines'):
    return sorted(m['id'] for m in reponse.get_json()[cle])


class TestListMachinesPerimetre:
    def test_role_1_ne_voit_que_ses_machines_non_archivees(self, client, user_headers,
                                                           mock_db, base):
        assert _ids(client.get('/list_machines', headers=user_headers)) == [1]

    def test_temoin_role_2_voit_le_parc_non_archive(self, client, admin_headers,
                                                    mock_db, base):
        assert _ids(client.get('/list_machines', headers=admin_headers)) == [1, 2]


class TestFilterServersPerimetre:
    def test_role_1_borne_a_ses_machines(self, client, user_headers, mock_db, base):
        r = client.get('/filter_servers?environment=PROD', headers=user_headers)
        assert _ids(r) == [1]

    def test_temoin_role_2(self, client, admin_headers, mock_db, base):
        r = client.get('/filter_servers?environment=PROD', headers=admin_headers)
        assert _ids(r) == [1, 2]

    def test_filtre_par_etiquette_et_perimetre(self, client, user_headers, mock_db, base):
        r = client.get('/filter_servers?tag=web', headers=user_headers)
        assert _ids(r) == [1]

    def test_filtre_sans_correspondance(self, client, admin_headers, mock_db, base):
        r = client.get('/filter_servers?environment=DEV', headers=admin_headers)
        assert _ids(r) == []


class TestCveTrendsPerimetre:
    @pytest.fixture
    def scans(self, base):
        hier = (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d 10:00:00')
        vieux = (datetime.now() - timedelta(days=60)).strftime('%Y-%m-%d 10:00:00')
        # machine 1 (perimetre du role 1) : 3 ; machine 2 (hors perimetre) : 100
        base.ecrit("INSERT INTO cve_scans (machine_id, scan_date, status, cve_count, "
                   "critical_count, high_count, medium_count) VALUES (1, ?, 'completed', "
                   "3, 1, 1, 1)", (hier,))
        base.ecrit("INSERT INTO cve_scans (machine_id, scan_date, status, cve_count, "
                   "critical_count, high_count, medium_count) VALUES (2, ?, 'completed', "
                   "100, 10, 20, 30)", (hier,))
        base.ecrit("INSERT INTO cve_scans (machine_id, scan_date, status, cve_count, "
                   "critical_count, high_count, medium_count) VALUES (1, ?, 'completed', "
                   "999, 9, 9, 9)", (vieux,))
        return base

    def test_role_1_ne_somme_que_son_perimetre(self, client, user_headers, mock_db, scans):
        tendances = client.get('/cve_trends', headers=user_headers).get_json()['trends']
        assert [t['total'] for t in tendances] == [3]

    def test_temoin_role_2_somme_le_parc(self, client, admin_headers, mock_db, scans):
        tendances = client.get('/cve_trends', headers=admin_headers).get_json()['trends']
        assert [t['total'] for t in tendances] == [103]
