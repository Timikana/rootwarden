"""
test_cve_routes_audit2.py - Routes CVE (audit n°2).

L3-09 : verrou de scan et anti-rafale PARTAGES par les workers (base), repli
        journalise sur la memoire du processus.
L3-05 : ni le flux de scan ni l'apercu cron ne relaient une exception brute.
L3-16 : la liste blanche (ajout, retrait) entre dans la chaine d'audit.
L3-18 : entrees invalides -> 400, jamais 500.
R02   : cve_compare refuse des scans d'une autre machine.
"""
import json
import time
from unittest.mock import MagicMock, patch

import pytest

import routes.cve as cve
from tests.banc_droits import Banc

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module au compte role 2 (ADMIN_ID).
pytestmark = pytest.mark.accorde('can_scan_cve')

ADMIN = {'X-API-KEY': 'test-api-key-for-pytest', 'X-User-ID': '6',
         'Content-Type': 'application/json'}


def _banc(**kw):
    """Compte 6 : role 2, `can_scan_cve`. Table api_keys vide (repli bootstrap)."""
    return Banc(comptes={6: (2, True)}, permissions={6: {'can_scan_cve'}}, **kw)


# ── L3-09 : verrou partage ──────────────────────────────────────────────────

def test_L3_09_un_scan_tenu_par_un_autre_worker_refuse(client):
    banc = _banc(reponses={'get_lock': [{'verrou': 0}]})
    with banc.branche(), patch('routes.cve._stream_cve_scan', return_value=iter(())):
        r = client.post('/cve_scan_all', headers=ADMIN, json={})
    assert r.status_code == 429
    assert not cve._scan_lock.locked()


def test_L3_09_temoin_verrou_obtenu_le_scan_part_et_le_rend(client):
    banc = _banc(reponses={'get_lock': [{'verrou': 1}], 'release_lock': [{'rendu': 1}]})
    with banc.branche(), patch('routes.cve._stream_cve_scan', return_value=iter(['x\n'])):
        r = client.post('/cve_scan_all', headers=ADMIN, json={})
        assert r.status_code == 200 and r.data == b'x\n'
    assert any('release_lock' in q for q, _ in banc.requetes)


def test_L3_09_base_muette_repli_sur_le_verrou_du_processus(client, caplog):
    banc = _banc(reponses={'get_lock': [{'verrou': None}]})
    assert cve._scan_lock.acquire(blocking=False)
    try:
        with banc.branche(), patch('routes.cve._stream_cve_scan', return_value=iter(())):
            r = client.post('/cve_scan_all', headers=ADMIN, json={})
    finally:
        cve._scan_lock.release()
    assert r.status_code == 429
    assert any('repli' in rec.getMessage() for rec in caplog.records)


def test_L3_09_anti_rafale_lue_en_base_pas_en_memoire(client):
    """La memoire du processus est VIDE (autre worker) : la base suffit a refuser."""
    cve._user_scan_throttle.clear()
    banc = _banc(reponses={'from backend_rate_limits': [{'dernier_at': time.time() - 10}]},
                 acces={(6, 1)})
    with banc.branche():
        r = client.post('/cve_scan', headers=ADMIN, json={'machine_id': 1})
    assert r.status_code == 429
    assert not any('into backend_rate_limits' in q for q, _ in banc.requetes)


def test_L3_09_temoin_premier_scan_enregistre_le_passage(client):
    banc = _banc(reponses={'from backend_rate_limits': [], 'get_lock': [{'verrou': 1}]})
    with banc.branche(), patch('routes.cve._stream_cve_scan', return_value=iter(())):
        r = client.post('/cve_scan', headers=ADMIN, json={'machine_id': 1})
    assert r.status_code == 200
    ecrit = [p for q, p in banc.requetes if 'into backend_rate_limits' in q]
    assert ecrit and ecrit[0][0] == 'cve_scan:6'


def test_L3_09_anti_rafale_repli_memoire_si_base_en_panne(caplog):
    cve._user_scan_throttle.clear()
    banc = Banc(leve_sur='backend_rate_limits')
    with banc.branche():
        assert cve._attente_avant_scan(42, maintenant=1000.0) == 0
        assert cve._attente_avant_scan(42, maintenant=1010.0) == pytest.approx(50.0)
    cve._user_scan_throttle.clear()


# ── L3-05 : erreurs non relayees ────────────────────────────────────────────

def _flux(exc):
    machine = {'id': 1, 'name': 'srv-prod', 'ip': '192.0.2.1', 'port': 22, 'user': 'u',
               'password': 'p', 'root_password': 'r', 'platform_key_deployed': 1,
               'service_account_deployed': 0}
    with Banc(reponses={'from machines': [machine]}).branche(), \
            patch('routes.cve.server_decrypt_password', return_value='x'), \
            patch('routes.cve.ssh_session', side_effect=exc):
        return [json.loads(l) for l in cve._stream_cve_scan([1], 7.0)]


def test_L3_05_le_flux_de_scan_ne_relaie_pas_l_exception():
    ev = _flux(RuntimeError("Access denied for user 'compte'@'base.example'"))
    assert ev[-1]['type'] == 'error'
    assert 'Access denied' not in ev[-1]['message']


def test_L3_05_temoin_une_cause_de_connexion_ssh_reste_dite():
    MachineInjoignable = type('MachineInjoignable', (Exception,), {})
    ev = _flux(MachineInjoignable('192.0.2.1:22 injoignable'))
    assert '192.0.2.1:22 injoignable' in ev[-1]['message']


def test_P4_03_une_machine_injoignable_garde_sa_tentative_echouee():
    """Audit n°3 : sans ligne `failed`, la page garde la vieille date sans rien dire."""
    with patch('routes.cve.enregistre_tentative_echouee') as note:
        ev = _flux(OSError('injoignable'))
    assert ev[-1]['type'] == 'error'
    assert note.call_args_list == [((1, 7.0),)]


def test_L3_05_cron_preview_ne_relaie_pas_l_exception(client):
    with _banc().branche(), patch('routes.cve._refus_cron', side_effect=RuntimeError('/srv/secret')):
        r = client.get('/cron_preview?expr=0%203%20*%20*%20*', headers=ADMIN)
    assert '/srv/secret' not in r.get_data(as_text=True)
    assert r.get_json()['valid'] is False


# ── L3-16 : liste blanche tracee ────────────────────────────────────────────

def test_L3_16_ajout_en_liste_blanche_journalise(client):
    with _banc(reponses={'from users where id': [{'name': 'compte6'}]}).branche(), \
            patch('routes.cve.journalise') as j:
        r = client.post('/cve_whitelist', headers=ADMIN,
                        json={'cve_id': 'CVE-2024-12345', 'reason': 'faux positif'})
    assert r.status_code == 200
    assert j.call_count == 1 and 'CVE-2024-12345' in j.call_args[0][1]
    assert j.call_args[0][0] == 6


def test_L3_16_retrait_de_liste_blanche_journalise(client):
    with _banc(reponses={'from cve_whitelist where id': [{'cve_id': 'CVE-2024-1111',
                                                          'machine_id': None}]}).branche(), \
            patch('routes.cve.journalise') as j:
        r = client.delete('/cve_whitelist/3', headers=ADMIN)
    assert r.status_code == 200
    assert j.call_count == 1 and 'CVE-2024-1111' in j.call_args[0][1]


def test_L3_16_temoin_une_entree_refusee_n_est_pas_journalisee(client):
    with _banc().branche(), patch('routes.cve.journalise') as j:
        r = client.post('/cve_whitelist', headers=ADMIN,
                        json={'cve_id': 'CVE-2024', 'reason': 'x'})
    assert r.status_code == 400
    j.assert_not_called()


# ── L3-18 : validation ──────────────────────────────────────────────────────

@pytest.mark.parametrize('methode,route,corps', [
    ('post', '/cve_scan', {'machine_id': 1, 'min_cvss': 'abc'}),
    ('post', '/cve_scan', {'machine_id': 1, 'min_cvss': 11}),
    ('post', '/cve_scan', {'machine_id': 1, 'per_machine_cvss': {'1': 'x'}}),
    ('post', '/cve_scan', {'machine_id': 1, 'per_machine_cvss': [1]}),
    ('post', '/cve_scan_all', {'min_cvss': 'abc'}),
    ('get', '/cve_history?machine_id=1&limit=abc', None),
    ('post', '/cve_whitelist', {'cve_id': 'CVE-2024-12345', 'reason': 'r', 'expires_at': '2026-13-45'}),
    ('post', '/cve_whitelist', {'cve_id': 'CVE-2024-12345', 'reason': 'r', 'machine_id': 'x'}),
    ('post', '/cve_whitelist', {'cve_id': 'CVE-2024-12345\nX', 'reason': 'r'}),
    ('post', '/cve_whitelist', [1]),
    ('post', '/cve_remediation', {'cve_id': 'CVE-2024-12345', 'machine_id': 1, 'status': 'pwned'}),
    ('post', '/cve_remediation', {'cve_id': 'pas-une-cve', 'machine_id': 1}),
    ('post', '/cve_remediation', {'cve_id': 'CVE-2024-12345', 'machine_id': 'x'}),
    ('post', '/cve_remediation', {'cve_id': 'CVE-2024-12345', 'machine_id': 1, 'deadline': 'demain'}),
    ('post', '/cve_remediation', {'cve_id': 'CVE-2024-12345', 'machine_id': 1, 'assigned_to': 'x'}),
    ('get', '/cve_remediation?status=pwned', None),
    ('get', '/cve_remediation?machine_id=x', None),
])
def test_L3_18_entree_invalide_400(client, admin_headers, mock_db, methode, route, corps):
    kw = {'json': corps} if corps is not None else {}
    with patch('routes.cve._stream_cve_scan', return_value=iter(())), \
            patch('routes.cve.get_scan_history', return_value=[]):
        r = getattr(client, methode)(route, headers=admin_headers, **kw)
    assert r.status_code == 400, (route, corps, r.status_code)


def test_L3_18_limit_negatif_borne_a_1(client, admin_headers, mock_db):
    with patch('routes.cve.get_scan_history', return_value=[]) as h:
        r = client.get('/cve_history?machine_id=1&limit=-5', headers=admin_headers)
    assert r.status_code == 200 and h.call_args[0][1] == 1


def test_L3_18_temoin_entrees_valides(client, admin_headers, mock_db):
    r = client.post('/cve_remediation', headers=admin_headers, json={
        'cve_id': 'CVE-2024-12345', 'machine_id': 1, 'status': 'in_progress',
        'deadline': '2027-01-31', 'assigned_to': 3})
    assert r.status_code == 200
    r = client.post('/cve_whitelist', headers=admin_headers, json={
        'cve_id': 'CVE-2024-12345', 'reason': 'r', 'machine_id': 1, 'expires_at': '2027-01-31'})
    assert r.status_code == 200


# ── Audit n°3, P5-04 : la portee « machines » est une liste, des deux cotes ─

@pytest.mark.parametrize('valeur,statut', [('[1, 2]', 200), ('3', 400), ('[]', 400), ('x', 400)])
def test_P5_04_portee_machines_a_la_creation(client, admin_headers, mock_db, valeur, statut):
    r = client.post('/cve_schedules', headers=admin_headers, json={
        'name': 'nuit', 'cron_expression': '0 3 * * *', 'target_type': 'machines', 'target_value': valeur})
    assert r.status_code == statut, r.get_json()


@pytest.mark.parametrize('corps,statut', [
    ({'target_value': '3'}, 400), ({'target_value': '[3]'}, 200), ({'name': 'autre'}, 200)])
def test_P5_04_portee_machines_a_la_modification(client, corps, statut):
    banc = _banc(reponses={'from cve_scan_schedules': [
        {'id': 1, 'target_type': 'machines', 'target_value': '[1]', 'enabled': 1,
         'cron_expression': '0 3 * * *'}]})
    with banc.branche():
        r = client.put('/cve_schedules/1', headers=ADMIN, json=corps)
    assert r.status_code == statut, r.get_json()


# ── R02 : comparaison bornee a la machine ───────────────────────────────────

def test_R02_comparer_des_scans_d_une_autre_machine_est_refuse(client):
    banc = _banc(reponses={'from cve_scans where id in': []})
    with banc.branche():
        r = client.get('/cve_compare?machine_id=1&scan1=10&scan2=11', headers=ADMIN)
    assert r.status_code == 403


def test_R02_temoin_scans_de_la_machine_compares(client):
    banc = _banc(reponses={
        'from cve_scans where id in (%s, %s) and machine_id': [{'id': 10}, {'id': 11}],
        'from cve_findings': [],
        'select id, scan_date, cve_count': [{'id': 10, 'scan_date': None, 'cve_count': 0},
                                            {'id': 11, 'scan_date': None, 'cve_count': 0}]})
    with banc.branche():
        r = client.get('/cve_compare?machine_id=1&scan1=10&scan2=11', headers=ADMIN)
    assert r.status_code == 200 and r.get_json()['success'] is True
