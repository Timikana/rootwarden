"""
test_chatops_association.py - Audit n°3, P1-01 : qui peut lier un identifiant de
chat a un compte.

La signature Slack prouve l'identifiant de chat, pas son lien avec le compte. Un
role 2 associait SON identifiant au compte d'un collegue, puis approuvait sa
propre demande sous ce nom.

Les requetes reelles des routes et de `chatops.dispatch` tournent sur SQLite.
"""
import pytest
from flask import Flask

import approvals
import chatops
import routes.approvals
import routes.chatops
import routes.helpers
from config import Config
from tests.base_sqlite import DDL_JOURNAL, BaseSqlite
from tests.test_audit2_approbations import DDL

DEMANDEUR, COLLEGUE, SUPER = 50, 51, 52

DDL_CHATOPS = """
CREATE TABLE chatops_users (platform TEXT, chat_user_id TEXT, user_id INTEGER, label TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP, confirmed_at TEXT, PRIMARY KEY (platform, chat_user_id));
"""


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL + DDL_CHATOPS + DDL_JOURNAL)
    for module in (approvals, chatops):
        monkeypatch.setattr(module, '_conn', b.connexion)
    for module in (routes.helpers, routes.chatops, routes.approvals):
        monkeypatch.setattr(module, 'get_db_connection', b.connexion)
    monkeypatch.setattr(routes.helpers, '_validate_api_key_from_db', lambda k, p: (True, 1))
    monkeypatch.setattr(Config, 'APPROVAL_ENABLED', True)
    b.ecrit("INSERT INTO users VALUES (50,'demandeur',2,1),(51,'collegue',2,1),(52,'super',3,1)")
    b.ecrit("INSERT INTO permissions VALUES (50,1),(51,1)")
    b.ecrit("INSERT INTO approval_requests (action_type, machine_id, target, payload, requested_by, "
            "expires_at) VALUES ('reboot',1,'reboot','{}',50,'2099-01-01 00:00:00')")
    return b


@pytest.fixture
def http(base):
    app = Flask(__name__)
    app.register_blueprint(routes.chatops.bp)
    return app.test_client()


def _entete(uid):
    return {'X-API-KEY': 'x', 'X-User-ID': str(uid)}


def _associe(http, par, chat, **corps):
    return http.post('/chatops/users', headers=_entete(par),
                     json=dict({'platform': 'slack', 'chat_user_id': chat}, **corps))


def _slack(texte, chat):
    return chatops.dispatch(texte, chat, platform='slack', identite_prouvee=True)


def _demande(base):
    return base.lit("SELECT status, approved_by FROM approval_requests")[0]


@pytest.mark.parametrize('par', [DEMANDEUR, SUPER])
def test_on_n_associe_pas_le_compte_d_un_autre(base, http, par):
    r = _associe(http, par, 'U-DU-DEMANDEUR', user_id=COLLEGUE)

    assert r.status_code == 403
    assert base.lit("SELECT * FROM chatops_users") == []
    _slack('approve 1', 'U-DU-DEMANDEUR')
    assert _demande(base) == {'status': 'pending', 'approved_by': None}


def test_nul_n_approuve_sa_propre_demande_par_le_chat(base, http):
    assert _associe(http, DEMANDEUR, 'U1').status_code == 200
    assert _associe(http, DEMANDEUR, 'U2').status_code == 200
    for chat in ('U1', 'U2'):
        assert 'votre propre demande' in _slack('approve 1', chat)
    assert _demande(base)['status'] == 'pending'


def test_temoin_un_collegue_associe_par_lui_meme_approuve(base, http):
    assert _associe(http, COLLEGUE, 'U-COLLEGUE', user_id=COLLEGUE).status_code == 200
    _slack('approve 1', 'U-COLLEGUE')
    assert _demande(base) == {'status': 'approved', 'approved_by': COLLEGUE}
    assert [l['user_id'] for l in base.lit("SELECT user_id FROM user_logs")] == [COLLEGUE]


def test_une_association_anterieure_ne_vaut_rien_avant_confirmation(base, http):
    base.ecrit("INSERT INTO chatops_users (platform, chat_user_id, user_id) VALUES ('slack','U-ANCIEN',51)")
    for commande in ('status', 'approvals', 'approve 1'):
        assert "n'est pas confirmee" in _slack(commande, 'U-ANCIEN')
    assert _demande(base)['status'] == 'pending'

    vue = http.get('/chatops/users', headers=_entete(COLLEGUE)).get_json()['mappings'][0]
    assert vue['confirmee'] is False and vue['a_moi'] is True

    assert _associe(http, COLLEGUE, 'U-ANCIEN').status_code == 200
    _slack('approve 1', 'U-ANCIEN')
    assert _demande(base)['approved_by'] == COLLEGUE


def test_un_identifiant_deja_pris_n_est_pas_detourne(base, http):
    _associe(http, COLLEGUE, 'U-COLLEGUE')
    r = _associe(http, DEMANDEUR, 'U-COLLEGUE')
    assert r.status_code == 409
    assert base.lit("SELECT user_id FROM chatops_users") == [{'user_id': COLLEGUE}]


@pytest.mark.parametrize('par,statut', [(DEMANDEUR, 403), (COLLEGUE, 200), (SUPER, 200)])
def test_qui_retire_une_association(base, http, par, statut):
    _associe(http, COLLEGUE, 'U-COLLEGUE')
    r = http.delete('/chatops/users/slack/U-COLLEGUE', headers=_entete(par))
    assert r.status_code == statut
    assert len(base.lit("SELECT 1 FROM chatops_users")) == (1 if statut == 403 else 0)
