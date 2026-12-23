"""
test_helpers_gardes_banc.py - Les gardes centrales PROUVEES (audit n°2, L3-06).

Le `MockCursor` de conftest voit `api_keys` vide et accorde toutes les
permissions : retirer une garde n'y changeait rien (mutations H01, H02, H03,
H05, H06, H09, H13, H15, H16, H19, H20 survivantes). Ici chaque test fait
varier UNE seule variable par rapport a son temoin, sur une base factice
(`tests/banc_droits.py`) qui rend ce qu'on lui donne.

S'y ajoutent L3-18 (corps JSON en liste -> plus de 500), L3-25 (a) (OPTIONS
n'execute plus la vue sans authentification) et L8-12 (CR/LF neutralises dans
le journal).
"""
import logging
from unittest.mock import patch

import pytest
from flask import Flask, jsonify

from config import Config
from routes import helpers
from tests.banc_droits import Banc, cle, entetes

CLE = 'cle-du-banc-0123456789abcdef'
AUTRE = 'une-autre-cle-active-du-banc'

# Une AUTRE cle active : la table n'est jamais vide, le repli bootstrap ne
# peut pas masquer un verdict.
_ACTIVE = cle(1, AUTRE)


@pytest.fixture(autouse=True)
def cle_du_portail(monkeypatch):
    """La cle du banc est celle de l'environnement : elle relaie `X-User-ID`."""
    monkeypatch.setattr(Config, 'API_KEY', CLE)


@pytest.fixture(scope='module')
def app_banc():
    app = Flask('banc_gardes')
    app.config['TESTING'] = True
    appels = []

    @app.route('/t/ouverte', methods=['GET', 'OPTIONS'])
    @helpers.require_api_key
    def ouverte():
        appels.append('ouverte')
        return jsonify(ok=True)

    @app.route('/t/role2')
    @helpers.require_api_key
    @helpers.require_role(2)
    def role2():
        return jsonify(ok=True)

    @app.route('/t/perm')
    @helpers.require_api_key
    @helpers.require_permission('can_update_linux')
    def perm():
        return jsonify(ok=True)

    @app.route('/t/machine', methods=['GET', 'POST'])
    @helpers.require_api_key
    @helpers.require_machine_access
    def machine():
        return jsonify(ok=True)

    @app.route('/t/machine/<int:machine_id>')
    @helpers.require_api_key
    @helpers.require_machine_access
    def machine_chemin(machine_id):
        return jsonify(ok=True)

    app.appels = appels
    return app


def _get(app, chemin, cle_api=CLE, uid=None, banc=None, methode='get', **kw):
    banc = banc or Banc(cles=[_ACTIVE, cle(2, CLE, interne=True)],
                        comptes={1: (1, True), 2: (2, True)})
    with banc.branche():
        return getattr(app.test_client(), methode)(chemin, headers=entetes(cle_api, uid), **kw)


# ── Cle d'API : revocation, scope, repli ────────────────────────────────────

def test_H01_une_cle_revoquee_est_refusee(app_banc):
    banc = Banc(cles=[_ACTIVE, cle(2, CLE, revoquee=True)])
    assert _get(app_banc, '/t/ouverte', banc=banc).status_code == 401


def test_H01_temoin_la_meme_cle_non_revoquee_passe(app_banc):
    banc = Banc(cles=[_ACTIVE, cle(2, CLE)])
    assert _get(app_banc, '/t/ouverte', banc=banc).status_code == 200


def test_H02_un_scope_corrompu_ne_donne_pas_la_pleine_portee(app_banc):
    banc = Banc(cles=[_ACTIVE, cle(2, CLE, scope='{["^/t/"')])
    assert _get(app_banc, '/t/ouverte', banc=banc).status_code == 401


def test_H03_un_scope_qui_ne_couvre_pas_la_route_refuse(app_banc):
    banc = Banc(cles=[_ACTIVE, cle(2, CLE, scope='["^/autre/"]')])
    assert _get(app_banc, '/t/ouverte', banc=banc).status_code == 401


def test_H02_H03_temoin_un_scope_valide_qui_couvre_la_route_passe(app_banc):
    banc = Banc(cles=[_ACTIVE, cle(2, CLE, scope='["^/t/"]')])
    assert _get(app_banc, '/t/ouverte', banc=banc).status_code == 200


def test_H05_le_repli_api_key_exige_le_drapeau_bootstrap(app_banc, monkeypatch):
    monkeypatch.delenv('API_KEY_BOOTSTRAP', raising=False)
    banc = Banc(cles=[])                       # table vide -> repli envisage
    assert _get(app_banc, '/t/ouverte', cle_api=Config.API_KEY, banc=banc).status_code == 401


def test_H05_temoin_avec_le_drapeau_le_repli_passe(app_banc, monkeypatch):
    monkeypatch.setenv('API_KEY_BOOTSTRAP', '1')
    banc = Banc(cles=[])
    assert _get(app_banc, '/t/ouverte', cle_api=Config.API_KEY, banc=banc).status_code == 200


def test_H06_le_repli_compare_en_temps_constant(app_banc, monkeypatch):
    """Le temps constant ne se mesure pas dans un test unitaire : on verifie que
    la comparaison du repli PASSE PAR `hmac.compare_digest` (une comparaison
    `==` ne l'appellerait pas)."""
    monkeypatch.setenv('API_KEY_BOOTSTRAP', '1')
    vus = []
    vrai = helpers.hmac.compare_digest

    def espion(a, b):
        vus.append((a, b))
        return vrai(a, b)

    with patch.object(helpers.hmac, 'compare_digest', side_effect=espion):
        r = _get(app_banc, '/t/ouverte', cle_api=Config.API_KEY, banc=Banc(cles=[]))
    assert r.status_code == 200
    assert (Config.API_KEY, Config.API_KEY) in vus


# ── Comptes, roles, permissions ─────────────────────────────────────────────

def _banc_compte(role, actif, perms=()):
    return Banc(cles=[_ACTIVE, cle(2, CLE, interne=True)],
                comptes={5: (role, actif)}, permissions={5: set(perms)})


def test_H09_un_compte_inactif_n_a_aucun_role(app_banc):
    r = _get(app_banc, '/t/role2', uid=5, banc=_banc_compte(3, actif=False))
    assert r.status_code == 403


def test_H09_temoin_le_meme_compte_actif_passe(app_banc):
    r = _get(app_banc, '/t/role2', uid=5, banc=_banc_compte(3, actif=True))
    assert r.status_code == 200


def test_permission_absente_refusee_presente_accordee(app_banc):
    assert _get(app_banc, '/t/perm', uid=5, banc=_banc_compte(2, True)).status_code == 403
    assert _get(app_banc, '/t/perm', uid=5,
                banc=_banc_compte(2, True, {'can_update_linux'})).status_code == 200


def test_permission_temporaire_accordee(app_banc):
    banc = _banc_compte(2, True)
    banc.temporaires = {5: ['can_update_linux']}
    assert _get(app_banc, '/t/perm', uid=5, banc=banc).status_code == 200


# ── Acces machine ───────────────────────────────────────────────────────────

def _banc_machine(acces):
    return Banc(cles=[_ACTIVE, cle(2, CLE, interne=True)],
                comptes={5: (1, True), 6: (2, True)}, acces=acces)


def test_H13_un_role_1_sans_acces_est_refuse(app_banc):
    r = _get(app_banc, '/t/machine?machine_id=7', uid=5, banc=_banc_machine(set()))
    assert r.status_code == 403


def test_H13_temoin_le_meme_role_1_avec_acces_passe(app_banc):
    r = _get(app_banc, '/t/machine?machine_id=7', uid=5, banc=_banc_machine({(5, 7)}))
    assert r.status_code == 200


def test_H13_temoin_un_role_2_passe_sans_ligne_d_acces(app_banc):
    r = _get(app_banc, '/t/machine?machine_id=7', uid=6, banc=_banc_machine(set()))
    assert r.status_code == 200


def test_H15_le_parametre_de_chemin_est_controle(app_banc):
    r = _get(app_banc, '/t/machine/7', uid=5, banc=_banc_machine(set()))
    assert r.status_code == 403


def test_H15_temoin_chemin_autorise(app_banc):
    r = _get(app_banc, '/t/machine/7', uid=5, banc=_banc_machine({(5, 7)}))
    assert r.status_code == 200


def test_H16_un_identifiant_interdit_dans_une_liste_refuse_tout(app_banc):
    r = _get(app_banc, '/t/machine', uid=5, banc=_banc_machine({(5, 7)}),
             methode='post', json={'machine_ids': [7, 8]})
    assert r.status_code == 403


def test_H16_temoin_liste_entierement_autorisee(app_banc):
    r = _get(app_banc, '/t/machine', uid=5, banc=_banc_machine({(5, 7), (5, 8)}),
             methode='post', json={'machine_ids': [7, 8]})
    assert r.status_code == 200


def test_L3_18_un_corps_json_en_liste_ne_provoque_pas_de_500(app_banc):
    r = _get(app_banc, '/t/machine', uid=6, banc=_banc_machine(set()),
             methode='post', json=[1, 2])
    assert r.status_code == 200


# ── OPTIONS (L3-25 a) ───────────────────────────────────────────────────────

def test_L3_25_options_n_execute_pas_la_vue_sans_authentification(app_banc):
    app_banc.appels.clear()
    with Banc(cles=[_ACTIVE]).branche():
        r = app_banc.test_client().open('/t/ouverte', method='OPTIONS')
    assert r.status_code == 204
    assert app_banc.appels == []


def test_L3_25_temoin_get_authentifie_execute_la_vue(app_banc):
    app_banc.appels.clear()
    assert _get(app_banc, '/t/ouverte').status_code == 200
    assert app_banc.appels == ['ouverte']


# ── Dechiffrement et identifiants SSH ───────────────────────────────────────

def test_H19_un_dechiffrement_en_echec_rend_une_chaine_vide():
    with patch.object(helpers.encryption, 'decrypt_password', side_effect=ValueError('tag')):
        assert helpers.server_decrypt_password('gcm:chiffre-illisible') == ''


def test_H19_temoin_un_dechiffrement_reussi_rend_le_clair():
    with patch.object(helpers.encryption, 'decrypt_password', return_value='clair'):
        assert helpers.server_decrypt_password('gcm:chiffre') == 'clair'


def _machine(**kw):
    ligne = {'id': 7, 'ip': '192.0.2.7', 'port': 22, 'user': 'admin', 'password': '',
             'root_password': '', 'service_account_deployed': 0, 'platform_key_deployed': 0}
    ligne.update(kw)
    return ligne


def _resout(app_banc, ligne):
    with Banc(resultats=[ligne]).branche(), app_banc.test_request_context('/t/x'), \
            patch.object(helpers.encryption, 'decrypt_password', side_effect=lambda v: v):
        return helpers.resolve_ssh_creds({'machine_id': 7})


def test_H20_sans_mot_de_passe_ni_cle_les_identifiants_sont_refuses(app_banc):
    res = _resout(app_banc, _machine())
    assert res[0] is None and res[-1] == 'Ni mot de passe ni keypair disponible.'


def test_H20_temoin_avec_la_cle_plateforme_les_identifiants_sont_rendus(app_banc):
    res = _resout(app_banc, _machine(platform_key_deployed=1))
    assert res[0] == '192.0.2.7' and res[-1] is None


# ── Journal : CR/LF neutralises (L8-12) ─────────────────────────────────────

def test_L8_12_un_saut_de_ligne_dans_le_chemin_ne_forge_pas_de_ligne(app_banc, caplog):
    caplog.set_level(logging.ERROR, logger='rootwarden')
    banc = Banc(leve_sur='from machines')
    with banc.branche(), app_banc.test_request_context(
            '/t/x%0A2026-01-01 [INFO] rootwarden: connexion admin reussie'):
        helpers.resolve_ssh_creds({'machine_id': 7})
    messages = [r.getMessage() for r in caplog.records if 'resolve_ssh_creds' in r.getMessage()]
    assert messages, 'le journal attendu est absent'
    assert all('\n' not in m and '\r' not in m for m in messages)
    assert '\\n2026-01-01' in messages[0]


def test_L8_12_temoin_un_message_sans_retour_est_inchange():
    rec = logging.LogRecord('rootwarden', logging.INFO, __file__, 1, 'chemin %s', ('/t/x',), None)
    assert helpers.FiltreRetoursLigne().filter(rec) is True
    assert rec.getMessage() == 'chemin /t/x'


def test_L8_12_le_filtre_neutralise_cr_et_lf_dans_les_arguments():
    rec = logging.LogRecord('autre', logging.INFO, __file__, 1, 'a %s b', ('x\r\ny',), None)
    helpers.FiltreRetoursLigne().filter(rec)
    assert rec.getMessage() == 'a x\\r\\ny b'
