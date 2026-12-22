"""
test_banc_refuse_par_defaut.py - LE BANC LUI-MEME : il refuse par defaut, il
represente les cles d'API, et il arrete les effets de bord a la frontiere.

Un banc qui accorde tout rend vert un test de garde quelle que soit la garde
(audit n°2, L8-07). Ces tests eprouvent chaque propriete du banc avec son
temoin, et passent par le VRAI code des gardes (`routes.helpers`) : clé
revoquee, portee, compte inactif — mutations H01, H03, H09 de l'audit L3,
qui survivaient faute d'une table api_keys representable.
"""
import socket
import warnings

import pytest
from flask import Flask

from tests.conftest import (ADMIN_ID, API_KEY, UTILISATEUR_ID, PlanificateurInterditEnTest,
                            ReseauInterditEnTest)


@pytest.fixture
def mini_app():
    """Deux routes minimales : l'une gardee par cle + role 2 + permission,
    l'autre par cle seule. Aucune dependance a une route metier."""
    from routes.helpers import require_api_key, require_permission, require_role
    app = Flask('banc')

    @app.route('/x/garde')
    @require_api_key
    @require_role(2)
    @require_permission('can_admin_portal')
    def garde():
        return 'ok'

    @app.route('/y/libre')
    @require_api_key
    def libre():
        return 'ok'

    return app.test_client()


def _get(client, chemin, cle=API_KEY, uid=ADMIN_ID):
    return client.get(chemin, headers={'X-API-KEY': cle, 'X-User-ID': str(uid)}).status_code


# ── Refus par defaut, et l'accord qui le leve ────────────────────────────────

def test_sans_accord_l_admin_n_a_aucune_permission(mini_app, mock_db):
    assert _get(mini_app, '/x/garde') == 403


@pytest.mark.accorde('can_admin_portal')
def test_temoin_la_permission_accordee_ouvre(mini_app, mock_db):
    assert _get(mini_app, '/x/garde') == 200


@pytest.mark.accorde('can_admin_portal', temporaire=True)
def test_une_permission_temporaire_ouvre_aussi(mini_app, mock_db):
    assert _get(mini_app, '/x/garde') == 200


@pytest.mark.accorde('can_admin_portal', actif=False)
def test_un_compte_inactif_est_refuse_malgre_sa_permission(mini_app, mock_db):
    assert _get(mini_app, '/x/garde') == 403


def test_un_compte_inconnu_est_introuvable(app, mock_db):
    from routes.helpers import get_current_user
    with app.test_request_context(headers={'X-User-ID': '777'}):
        assert get_current_user() == (0, 0)


def test_une_permission_inconnue_du_schema_est_refusee(accorde):
    with pytest.raises(ValueError):
        accorde('can_manage_tout')


# ── La table api_keys ────────────────────────────────────────────────────────

def test_temoin_table_vide_la_cle_du_banc_passe_par_l_amorcage(mini_app, mock_db):
    assert _get(mini_app, '/y/libre') == 200


def test_une_cle_revoquee_est_refusee(mini_app, mock_db, cle_api):
    cle_api(API_KEY, interne=True)
    cle_api('cle-revoquee', revoquee=True)
    assert _get(mini_app, '/y/libre', cle='cle-revoquee') == 401


def test_temoin_la_meme_cle_active_passe(mini_app, mock_db, cle_api):
    cle_api(API_KEY, interne=True)
    cle_api('cle-revoquee')
    assert _get(mini_app, '/y/libre', cle='cle-revoquee') == 200


def test_la_revocation_l_emporte_sur_une_ligne_active_de_meme_valeur(mini_app, mock_db, cle_api):
    cle_api('cle-double')
    cle_api('cle-double', revoquee=True)
    assert _get(mini_app, '/y/libre', cle='cle-double') == 401


def test_une_cle_hors_de_sa_portee_est_refusee(mini_app, mock_db, cle_api):
    cle_api('cle-etroite', portee=[r'^/x/'])
    assert _get(mini_app, '/y/libre', cle='cle-etroite') == 401


def test_temoin_une_cle_dans_sa_portee_passe(mini_app, mock_db, cle_api):
    cle_api('cle-etroite', portee=[r'^/y/'])
    assert _get(mini_app, '/y/libre', cle='cle-etroite') == 200


def test_une_portee_corrompue_est_refusee(mini_app, mock_db, cle_api):
    cle_api('cle-corrompue', portee='{pas du json')
    assert _get(mini_app, '/y/libre', cle='cle-corrompue') == 401


def test_des_qu_une_cle_est_en_table_le_repli_est_ferme(mini_app, mock_db, cle_api):
    cle_api('une-autre-cle')
    assert _get(mini_app, '/y/libre') == 401


@pytest.mark.accorde('can_admin_portal', actif=False)
def test_une_cle_au_nom_d_un_createur_inactif_n_a_plus_d_identite(mini_app, mock_db, cle_api):
    cle_api('cle-ecran', createur=ADMIN_ID)
    # L'en-tete annonce le compte role 1 : la cle agit au nom de son createur,
    # inactif, donc sans identite -> refus du role.
    assert _get(mini_app, '/x/garde', cle='cle-ecran', uid=UTILISATEUR_ID) == 403


@pytest.mark.accorde('can_admin_portal')
def test_temoin_une_cle_au_nom_d_un_createur_actif_agit_en_son_nom(mini_app, mock_db, cle_api):
    cle_api('cle-ecran', createur=ADMIN_ID)
    assert _get(mini_app, '/x/garde', cle='cle-ecran', uid=UTILISATEUR_ID) == 200


# ── La frontiere ─────────────────────────────────────────────────────────────

def test_une_connexion_reseau_est_bloquee_et_notee(tentatives_reseau):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        with pytest.raises(ReseauInterditEnTest):
            s.connect(('192.0.2.10', 22))
    assert ('connect', ('192.0.2.10', 22)) in tentatives_reseau


def test_un_nom_n_est_pas_resolu_mais_un_litteral_l_est():
    with pytest.raises(socket.gaierror):
        socket.getaddrinfo('srv-prod.example', 22)
    assert socket.getaddrinfo('192.0.2.10', 22)
    assert socket.getaddrinfo('2130706433', 22)[0][4][0] == '127.0.0.1'


def test_une_connexion_ssh_reelle_echoue_comme_une_machine_injoignable():
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    with pytest.raises(OSError):
        client.connect('192.0.2.10', port=22, username='x', password='y', timeout=1,
                       allow_agent=False, look_for_keys=False)


def test_la_base_reelle_est_injoignable_hors_mock_db():
    import mysql.connector
    with pytest.raises(mysql.connector.errors.InterfaceError):
        mysql.connector.connect(host='localhost', user='x', password='y')


def test_le_planificateur_ne_demarre_pas():
    import scheduler
    with pytest.raises(PlanificateurInterditEnTest):
        scheduler.start_scheduler()


def test_la_cle_plateforme_est_une_vraie_cle_dans_un_dossier_du_test(cle_plateforme, tmp_path_factory):
    import ssh_key_manager
    assert cle_plateforme.startswith('ssh-ed25519 ')
    assert ssh_key_manager.get_platform_private_key() is not None
    assert str(tmp_path_factory.getbasetemp()) in str(ssh_key_manager.PRIVATE_KEY_PATH)


# ── Les reglages d'anciens simulacres sont detectes ─────────────────────────

def test_un_reglage_de_simulacre_sur_une_vraie_fonction_est_detecte():
    from tests.conftest import _reglages_inertes
    import db_backup
    db_backup.list_backups.return_value = []
    assert _reglages_inertes() == [('db_backup.list_backups', 'return_value')]
    assert 'return_value' not in db_backup.list_backups.__dict__


def test_temoin_sans_reglage_rien_n_est_detecte():
    from tests.conftest import _reglages_inertes
    assert _reglages_inertes() == []


# ── La fixture de transition rend l'ancien banc, et le dit ──────────────────

def test_la_fixture_depreciee_rend_l_ancien_banc(mini_app, mock_db, request):
    with warnings.catch_warnings(record=True) as avis:
        warnings.simplefilter('always')
        request.getfixturevalue('acces_total_deprecie')
    assert any(issubclass(a.category, DeprecationWarning) for a in avis)
    assert _get(mini_app, '/x/garde') == 200
