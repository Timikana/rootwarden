"""
test_admin_audit2.py - Routes d'administration (audit n°2).

AD04  : l'octroi d'une permission temporaire exige le role 3 (le banc fait
        varier le SEUL role ; conftest accordait tout a tout le monde).
AD02  : restaurer sans sauvegarde de securite exige le booleen `true`.
L3-16 : octroi et retrait d'une permission temporaire entrent dans la chaine
        d'audit.
L3-18 : identifiants, dates et nom de permission invalides -> 400, pas 500.
"""
from unittest.mock import patch

import pytest

from tests.banc_droits import Banc, TOUTES

CLE = {'X-API-KEY': 'test-api-key-for-pytest', 'Content-Type': 'application/json'}
OCTROI = {'user_id': 10, 'permission': 'can_deploy_keys', 'hours': 4, 'reason': 'astreinte'}


def _compte(role):
    return Banc(comptes={7: (role, True)}, permissions={7: set(TOUTES)})


def _avec(uid):
    return dict(CLE, **{'X-User-ID': str(uid)})


# ── AD04 ────────────────────────────────────────────────────────────────────

def test_AD04_un_role_2_avec_toutes_les_permissions_n_octroie_pas(client):
    with _compte(2).branche(), patch('routes.admin.journalise', create=True):
        r = client.post('/admin/temp_permissions', headers=_avec(7), json=OCTROI)
    assert r.status_code == 403


def test_AD04_temoin_le_role_3_octroie(client):
    with _compte(3).branche(), patch('routes.admin.journalise', create=True):
        r = client.post('/admin/temp_permissions', headers=_avec(7), json=OCTROI)
    assert r.status_code == 200


# ── AD02 ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('valeur,attendu', [(True, True), ('true', False), (1, False), ('1', False)])
def test_AD02_sans_filet_exige_le_booleen_true(client, superadmin_headers, mock_db, valeur, attendu):
    with patch('db_backup.restore_backup', return_value={'success': True}) as restaure:
        client.post('/admin/backups/restore', headers=superadmin_headers,
                    json={'filename': 'rootwarden_20260101_000000.sql.gz',
                          'sans_sauvegarde_securite': valeur})
    assert restaure.call_args.kwargs['sans_sauvegarde_securite'] is attendu


# ── L3-16 ───────────────────────────────────────────────────────────────────

def test_L3_16_l_octroi_est_journalise_par_l_octroyeur(client):
    with _compte(3).branche(), patch('routes.admin.journalise', create=True) as j:
        r = client.post('/admin/temp_permissions', headers=_avec(7), json=OCTROI)
    assert r.status_code == 200
    assert j.call_count == 1
    assert j.call_args[0][0] == 7 and "'can_deploy_keys'" in j.call_args[0][1]
    assert 'user #10' in j.call_args[0][1]


def test_L3_16_le_retrait_est_journalise(client):
    banc = _compte(3)
    banc.reponses = {'from temporary_permissions where id': [{'user_id': 10,
                                                            'permission': 'can_deploy_keys'}]}
    with banc.branche(), patch('routes.admin.journalise', create=True) as j:
        r = client.delete('/admin/temp_permissions/4', headers=_avec(7))
    assert r.status_code == 200
    assert j.call_count == 1 and 'retrait #4' in j.call_args[0][1]
    assert 'can_deploy_keys' in j.call_args[0][1]


def test_L3_16_temoin_un_octroi_refuse_n_est_pas_journalise(client):
    with _compte(3).branche(), patch('routes.admin.journalise', create=True) as j:
        r = client.post('/admin/temp_permissions', headers=_avec(7),
                        json=dict(OCTROI, permission='DROP TABLE'))
    assert r.status_code == 400
    j.assert_not_called()


# ── L3-18 ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('route,corps', [
    ('/admin/temp_permissions', dict(OCTROI, user_id='abc')),
    ('/admin/temp_permissions', dict(OCTROI, user_id=-3)),
    ('/admin/temp_permissions', dict(OCTROI, machine_id='x')),
    ('/admin/temp_permissions', dict(OCTROI, permission='is_admin')),
    ('/admin/temp_permissions', [OCTROI]),
    ('/server_lifecycle', {'machine_id': 'abc', 'lifecycle_status': 'active'}),
    ('/server_lifecycle', {'machine_id': 1, 'lifecycle_status': 'retiring', 'retire_date': 'demain'}),
    ('/exclude_user', {'machine_id': 'abc', 'username': 'u'}),
    ('/admin/notification_prefs', {'user_id': 'abc', 'event_type': 'cve_scan'}),
    ('/admin/user_inventory/classify', {'machine_id': 'abc', 'username': 'u', 'status': 'managed'}),
    ('/admin/user_inventory/classify_bulk', {'machine_id': 'abc', 'status': 'managed'}),
])
def test_L3_18_entree_invalide_400(client, superadmin_headers, mock_db, route, corps):
    with patch('routes.admin.journalise', create=True):
        r = client.post(route, headers=superadmin_headers, json=corps)
    assert r.status_code == 400, (route, corps, r.status_code)


def test_L3_18_temoin_octroi_avec_machine_valide(client, superadmin_headers, mock_db):
    with patch('routes.admin.journalise', create=True):
        r = client.post('/admin/temp_permissions', headers=superadmin_headers,
                        json=dict(OCTROI, machine_id=3))
    assert r.status_code == 200


# ── Audit n°3, P6-05 : pas d'octroi sans sa trace ───────────────────────────

class _JournalEnPanne(Exception):
    pass


@pytest.mark.parametrize('geste', ['octroi', 'retrait'])
def test_sans_trace_le_droit_ne_change_pas(client, geste):
    banc = _compte(3)
    banc.reponses = {'from temporary_permissions where id': [{'user_id': 10,
                                                            'permission': 'can_deploy_keys'}]}
    with banc.branche(), patch('routes.admin.journalise', side_effect=_JournalEnPanne('1213')):
        if geste == 'octroi':
            r = client.post('/admin/temp_permissions', headers=_avec(7), json=OCTROI)
        else:
            r = client.delete('/admin/temp_permissions/4', headers=_avec(7))
    assert r.status_code == 503
    corps = r.get_json()
    assert corps['success'] is False and 'journal' in corps['message']
    ecrites = [q for q, _ in banc.requetes if 'temporary_permissions' in q
               and q.startswith(('insert', 'delete'))]
    assert ecrites == []
