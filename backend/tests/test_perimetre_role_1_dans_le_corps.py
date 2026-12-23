"""
test_perimetre_role_1_dans_le_corps.py - LA BORNE MACHINE FAITE DANS LE CORPS
D'UNE ROUTE, PAS PAR SON DECORATEUR.

Deux routes bornent le role 1 a ses machines dans leur CORPS, parce que
l'identifiant de machine n'est pas dans la requete (il est lu en base) :
  - `/machines/credential-status` filtre la liste ligne par ligne ;
  - `/iptables-rollback` controle la machine de la VERSION restauree.
L'inventaire des gardes (decorateurs) ne les voit pas. Audit n°2 : R17 (L1)
et L27 (L2), retirer ces controles laissait toute la suite verte — l'ancien
banc ne savait pas representer un role 1 borne a une machine.

Chaque cas et son temoin different par UNE variable : les machines du compte.
"""
import pytest

from tests.conftest import UTILISATEUR_ID

A_MOI, A_AUTRUI = 4242, 4243


def _ligne_machine(mid):
    return {'id': mid, 'name': f'srv-{mid}', 'password': '', 'root_password': '',
            'service_account_deployed': 0, 'platform_key_deployed': 0}


def _statut_credentials(client, user_headers, mock_cursor):
    mock_cursor._results = [_ligne_machine(A_MOI), _ligne_machine(A_AUTRUI)]
    rep = client.get('/machines/credential-status', headers=user_headers)
    assert rep.status_code == 200, rep.get_data(as_text=True)
    return sorted(m['machine_id'] for m in rep.get_json()['machines'])


@pytest.mark.accorde('can_manage_platform_key', a=UTILISATEUR_ID, machines=[A_MOI])
def test_credential_status_ne_liste_que_les_machines_du_compte(client, user_headers, mock_cursor):
    assert _statut_credentials(client, user_headers, mock_cursor) == [A_MOI]


@pytest.mark.accorde('can_manage_platform_key', a=UTILISATEUR_ID, machines=[A_MOI, A_AUTRUI])
def test_temoin_credential_status_liste_les_deux_si_les_deux_sont_attribuees(
        client, user_headers, mock_cursor):
    assert _statut_credentials(client, user_headers, mock_cursor) == [A_MOI, A_AUTRUI]


def _rollback(client, user_headers, mock_cursor):
    # Version d'iptables portee par la machine d'autrui, regles vides : si le
    # controle laisse passer, la route s'arrete a « Version vide » (409), sans SSH.
    mock_cursor._results = [{'id': 7, 'server_id': A_AUTRUI, 'rules_v4': '', 'rules_v6': '',
                             'ip': '192.0.2.10', 'port': 22, 'user': 'u', 'password': '',
                             'root_password': '', 'service_account_deployed': 0,
                             'platform_key_deployed': 0}]
    rep = client.post('/iptables-rollback', headers=user_headers, json={'history_id': 7})
    return rep.status_code, (rep.get_json() or {}).get('message')


@pytest.mark.accorde('can_manage_iptables', a=UTILISATEUR_ID, machines=[A_MOI])
def test_rollback_refuse_la_version_d_une_machine_non_attribuee(client, user_headers, mock_cursor):
    assert _rollback(client, user_headers, mock_cursor) == (403, 'Accès refusé à cette machine')


@pytest.mark.accorde('can_manage_iptables', a=UTILISATEUR_ID, machines=[A_MOI, A_AUTRUI])
def test_temoin_rollback_passe_le_controle_si_la_machine_est_attribuee(
        client, user_headers, mock_cursor):
    assert _rollback(client, user_headers, mock_cursor) == (409, 'Version vide, restauration refusée')
