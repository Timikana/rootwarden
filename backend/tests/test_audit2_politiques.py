"""
test_audit2_politiques.py - Audit n°2 : routes de politiques sudo / SFTP.

L2-07 : une revocation (`sudo_remove`, `sftp_remove`) etait enregistree
« applied » et la politique desactivee QUEL QUE SOIT le resultat distant. Le
deploiement et le retour arriere lisaient `result.get('success')`, donc une
valeur « vraie » quelconque. Seul `success is True` fait desormais une reussite.

RAPPORT-L2 §3 : `routes/policies.py` n'avait AUCUN test (mutations D01, D02,
L39, L40 survivantes). Les gardes sont eprouvees ici une variable a la fois, et
le patch A01 (`AND machine_id = %s`) sur la vraie requete.

Aucun geste distant : `ssh_session` est un double qui COMPTE ses ouvertures, et
les gestionnaires sudo/SFTP rendent le resultat que le test leur impose. La
base est SQLite (`base_sqlite`) : ce qui est asserte est ce qui a ete ECRIT.
"""
import contextlib

import pytest

import routes.policies as pol
from tests.base_sqlite import BaseSqlite


DDL = """
CREATE TABLE server_user_inventory (id INTEGER PRIMARY KEY, machine_id INTEGER, username TEXT);
CREATE TABLE policy_deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, machine_id INTEGER,
    server_user_id INTEGER, policy_type TEXT, policy_snapshot TEXT, target_path TEXT,
    previous_file_content TEXT, new_file_content TEXT, status TEXT, validation_output TEXT,
    deployed_by INTEGER, deployed_at TEXT, rolled_back_by INTEGER, rolled_back_at TEXT,
    rollback_reason TEXT);
CREATE TABLE server_user_sudo_policies (machine_id INTEGER, server_user_id INTEGER,
    created_by INTEGER, preset TEXT, custom_rules TEXT, nopasswd INTEGER, runas TEXT,
    enabled INTEGER, origine TEXT DEFAULT 'politiques', last_deployed_at TEXT, last_deployed_path TEXT,
    UNIQUE (machine_id, server_user_id));
CREATE TABLE server_user_sftp_policies (machine_id INTEGER, server_user_id INTEGER,
    created_by INTEGER, sftp_only INTEGER, chroot_dir TEXT, working_dir TEXT,
    allow_password_auth INTEGER, allow_tcp_forwarding INTEGER, allow_agent_forwarding INTEGER,
    x11_forwarding INTEGER, enabled INTEGER, last_deployed_at TEXT, last_deployed_path TEXT,
    UNIQUE (machine_id, server_user_id));
INSERT INTO server_user_inventory VALUES (3, 5, 'alice');
INSERT INTO server_user_inventory VALUES (4, 9, 'bob');
INSERT INTO policy_deployments (machine_id, server_user_id, policy_type, status)
    VALUES (5, 3, 'sudo', 'applied');
INSERT INTO policy_deployments (machine_id, server_user_id, policy_type, status)
    VALUES (5, 3, 'sftp', 'applied');
INSERT INTO policy_deployments (machine_id, server_user_id, policy_type, status,
    previous_file_content) VALUES (9, 4, 'sudo', 'applied', 'bob ALL=(ALL) ALL');
INSERT INTO server_user_sudo_policies (machine_id, server_user_id, preset, enabled)
    VALUES (5, 3, 'apt_only', 1);
INSERT INTO server_user_sftp_policies (machine_id, server_user_id, sftp_only, enabled)
    VALUES (5, 3, 1, 1);
"""

SUPERADMIN = {'X-User-ID': '2', 'X-User-Role': '3'}
ADMIN = {'X-User-ID': '1', 'X-User-Role': '2'}


@pytest.fixture
def appli():
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(pol.bp)
    return a.test_client()


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(pol, 'get_db_connection', b.connexion)
    return b


@pytest.fixture
def sessions(monkeypatch):
    ouvertes = []

    @contextlib.contextmanager
    def session(*a, **k):
        ouvertes.append(a)
        yield object()

    monkeypatch.setattr(pol, 'ssh_session', session)
    monkeypatch.setattr(pol, '_resolve_ssh_creds',
                        lambda data: ('192.0.2.5', 22, 'u', 'p', 'r', False,
                                      int(data.get('machine_id') or 0), None))
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda *a, **k: None)
    return ouvertes


def _poste(appli, api_headers, chemin, corps, qui=SUPERADMIN):
    return appli.post(chemin, json=corps, headers={**api_headers, **qui})


def _gestionnaire(monkeypatch, module, fonction, resultat):
    monkeypatch.setattr(getattr(pol, module), fonction, lambda *a, **k: dict(resultat))


# ═════════════════════════════════════════════════════════════════════════════
# L2-07 : la revocation suit le verdict
# ═════════════════════════════════════════════════════════════════════════════

REVOCATIONS = [
    ('/policy/sudo/remove', 'sudo_manager', 'server_user_sudo_policies', 'sudo'),
    ('/policy/sftp/remove', 'sftp_manager', 'server_user_sftp_policies', 'sftp'),
]

ECHECS = [
    {'success': False, 'target_path': '/etc/x', 'message': 'rm: refuse'},
    {'target_path': '/etc/x'},                    # cle absente
    {'success': 'yes', 'target_path': '/etc/x'},  # vraie, mais pas True
    {'success': None},
]


@pytest.mark.parametrize('resultat', ECHECS, ids=['false', 'absente', 'chaine', 'none'])
@pytest.mark.parametrize('chemin, module, table, type_', REVOCATIONS,
                         ids=['sudo', 'sftp'])
def test_un_retrait_non_constate_n_est_pas_enregistre_comme_fait(
        chemin, module, table, type_, resultat, appli, api_headers, mock_db, base,
        sessions, monkeypatch):
    _gestionnaire(monkeypatch, module, 'remove_policy', resultat)

    r = _poste(appli, api_headers, chemin, {'machine_id': 5, 'server_user_id': 3})

    assert r.status_code >= 400
    assert r.get_json()['success'] is False
    assert base.lit(f"SELECT enabled FROM {table} WHERE machine_id = 5")[0]['enabled'] == 1, \
        "la politique a ete desactivee alors que le retrait n'a pas ete constate"
    lignes = base.lit("SELECT status FROM policy_deployments WHERE machine_id = 5 "
                      "AND policy_type = ? ORDER BY id", (type_,))
    assert [x['status'] for x in lignes] == ['applied', 'failed'], \
        "le deploiement en vigueur a ete supersede, ou l'echec n'est pas trace"


@pytest.mark.parametrize('chemin, module, table, type_', REVOCATIONS, ids=['sudo', 'sftp'])
def test_temoin_un_retrait_reussi_desactive_et_supersede(chemin, module, table, type_, appli,
                                                         api_headers, mock_db, base, sessions,
                                                         monkeypatch):
    _gestionnaire(monkeypatch, module, 'remove_policy',
                  {'success': True, 'target_path': '/etc/x'})

    r = _poste(appli, api_headers, chemin, {'machine_id': 5, 'server_user_id': 3})

    assert r.status_code == 200 and r.get_json()['success'] is True
    assert base.lit(f"SELECT enabled FROM {table} WHERE machine_id = 5")[0]['enabled'] == 0
    lignes = base.lit("SELECT status FROM policy_deployments WHERE machine_id = 5 "
                      "AND policy_type = ? ORDER BY id", (type_,))
    assert [x['status'] for x in lignes] == ['superseded', 'applied']


@pytest.mark.parametrize('chemin, module', [('/policy/sudo/deploy', 'sudo_manager'),
                                            ('/policy/sftp/deploy', 'sftp_manager')])
def test_un_deploiement_dont_le_succes_n_est_pas_True_est_un_echec(chemin, module, appli,
                                                                  api_headers, mock_db, base,
                                                                  sessions, monkeypatch):
    _gestionnaire(monkeypatch, module, 'deploy_policy', {'success': 'ok', 'target_path': '/x'})

    r = _poste(appli, api_headers, chemin,
               {'machine_id': 5, 'server_user_id': 3, 'preset': 'apt_only'})

    assert r.status_code == 400 and r.get_json()['success'] is False
    assert base.lit("SELECT status FROM policy_deployments ORDER BY id DESC LIMIT 1")[0]['status'] \
        == 'failed'


def test_un_retour_arriere_rate_ne_supersede_rien(appli, api_headers, mock_db, base, sessions,
                                                  monkeypatch):
    _gestionnaire(monkeypatch, 'sudo_manager', 'rollback_policy', {'success': False})

    r = _poste(appli, api_headers, '/policy/rollback', {'machine_id': 9, 'deployment_id': 3})

    assert r.status_code == 400
    statuts = [x['status'] for x in base.lit(
        "SELECT status FROM policy_deployments WHERE machine_id = 9 ORDER BY id")]
    assert statuts == ['applied', 'failed']


def test_temoin_un_retour_arriere_reussi(appli, api_headers, mock_db, base, sessions,
                                         monkeypatch):
    _gestionnaire(monkeypatch, 'sudo_manager', 'rollback_policy', {'success': True})

    r = _poste(appli, api_headers, '/policy/rollback', {'machine_id': 9, 'deployment_id': 3})

    assert r.status_code == 200
    statuts = [x['status'] for x in base.lit(
        "SELECT status FROM policy_deployments WHERE machine_id = 9 ORDER BY id")]
    assert statuts == ['rolled_back', 'applied']


# ═════════════════════════════════════════════════════════════════════════════
# L40 : un deploiement d'une AUTRE machine ne se restaure pas
# ═════════════════════════════════════════════════════════════════════════════

def test_le_retour_arriere_refuse_le_deploiement_d_une_autre_machine(appli, api_headers,
                                                                    mock_db, base, sessions,
                                                                    monkeypatch):
    _gestionnaire(monkeypatch, 'sudo_manager', 'rollback_policy', {'success': True})

    r = _poste(appli, api_headers, '/policy/rollback', {'machine_id': 5, 'deployment_id': 3})

    assert r.status_code == 400
    assert sessions == [], "une session SSH a ete ouverte pour restaurer une autre machine"


def test_un_identifiant_de_deploiement_non_numerique_est_un_400(appli, api_headers, mock_db,
                                                               base, sessions):
    r = _poste(appli, api_headers, '/policy/rollback', {'machine_id': 5, 'deployment_id': 'x'})
    assert r.status_code == 400


# ═════════════════════════════════════════════════════════════════════════════
# L39 : patch A01 — le compte distant doit appartenir a la machine
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('machine_id, attendu', [(5, ''), (9, 'bob')])
def test_le_compte_est_resolu_sur_sa_machine_seulement(machine_id, attendu, base):
    assert pol._get_username_from_server_user_id(4, machine_id) == attendu


@pytest.mark.parametrize('chemin', ['/policy/sudo/deploy', '/policy/sudo/audit',
                                    '/policy/sudo/remove', '/policy/sftp/deploy',
                                    '/policy/sftp/audit', '/policy/sftp/remove'])
def test_un_compte_d_une_autre_machine_est_introuvable(chemin, appli, api_headers, mock_db, base,
                                                       sessions):
    r = _poste(appli, api_headers, chemin,
               {'machine_id': 5, 'server_user_id': 4, 'preset': 'apt_only'})
    assert r.status_code == 404
    assert sessions == []


# ═════════════════════════════════════════════════════════════════════════════
# D01, D02 : le role 3, une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

ROUTES = [('POST', '/policy/sudo/deploy'), ('POST', '/policy/sudo/audit'),
          ('POST', '/policy/sudo/remove'), ('POST', '/policy/sftp/deploy'),
          ('POST', '/policy/sftp/audit'), ('POST', '/policy/sftp/remove'),
          ('POST', '/policy/rollback'), ('GET', '/policy/list')]


@pytest.mark.parametrize('methode, chemin', ROUTES)
def test_un_role_2_avec_toutes_les_permissions_est_refuse(methode, chemin, appli, api_headers,
                                                         mock_db, base, sessions):
    r = appli.open(chemin, method=methode, json={} if methode == 'POST' else None,
                   headers={**api_headers, **ADMIN})
    assert r.status_code == 403
    assert sessions == []


@pytest.mark.parametrize('methode, chemin', ROUTES)
def test_temoin_le_role_3_passe_la_garde(methode, chemin, appli, api_headers, mock_db, base,
                                         sessions):
    r = appli.open(chemin, method=methode, json={} if methode == 'POST' else None,
                   headers={**api_headers, **SUPERADMIN})
    assert r.status_code != 403


# ═════════════════════════════════════════════════════════════════════════════
# Contrat des gestionnaires sudo / SFTP : `error`, `restaure`, ValueError,
# RuntimeError. La route traduit, elle ne laisse pas partir le texte d'une
# exception, et un etat intermediaire est dit A PART.
# ═════════════════════════════════════════════════════════════════════════════

# (chemin, module, fonction, corps de requete)
GESTES = [
    ('/policy/sudo/deploy', 'sudo_manager', 'deploy_policy',
     {'machine_id': 5, 'server_user_id': 3, 'preset': 'apt_only'}),
    ('/policy/sftp/deploy', 'sftp_manager', 'deploy_policy',
     {'machine_id': 5, 'server_user_id': 3}),
    ('/policy/sudo/remove', 'sudo_manager', 'remove_policy',
     {'machine_id': 5, 'server_user_id': 3}),
    ('/policy/sftp/remove', 'sftp_manager', 'remove_policy',
     {'machine_id': 5, 'server_user_id': 3}),
    ('/policy/rollback', 'sudo_manager', 'rollback_policy',
     {'machine_id': 9, 'deployment_id': 3}),
]
IDS = ['sudo-deploy', 'sftp-deploy', 'sudo-remove', 'sftp-remove', 'rollback']
LECTURES = [('/policy/sudo/audit', 'sudo_manager'), ('/policy/sftp/audit', 'sftp_manager')]
SECRET = 'Traceback interne : mot de passe=XYZ'


def _leve(monkeypatch, module, fonction, exc):
    def f(*a, **k):
        raise exc
    monkeypatch.setattr(getattr(pol, module), fonction, f)


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_l_erreur_du_gestionnaire_remonte_au_client(chemin, module, fonction, corps, appli,
                                                   api_headers, mock_db, base, sessions,
                                                   monkeypatch):
    _gestionnaire(monkeypatch, module, fonction,
                  {'success': False, 'target_path': '/x', 'error': 'visudo -cf : syntaxe refusee'})
    r = _poste(appli, api_headers, chemin, corps)
    assert r.status_code in (400, 502)
    j = r.get_json()
    assert j['success'] is False
    assert 'visudo -cf : syntaxe refusee' in j['message']
    assert 'etat_intermediaire' not in j


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_l_erreur_est_bornee(chemin, module, fonction, corps, appli, api_headers, mock_db,
                             base, sessions, monkeypatch):
    _gestionnaire(monkeypatch, module, fonction, {'success': False, 'error': 'e' * 5000})
    r = _poste(appli, api_headers, chemin, corps)
    assert len(r.get_json()['message']) <= pol._ERREUR_MAX


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_un_etat_intermediaire_est_dit_a_part(chemin, module, fonction, corps, appli,
                                              api_headers, mock_db, base, sessions,
                                              monkeypatch):
    _gestionnaire(monkeypatch, module, fonction,
                  {'success': False, 'restaure': False, 'error': 'reload ssh echoue'})
    r = _poste(appli, api_headers, chemin, corps)
    j = r.get_json()
    assert j['success'] is False and j['etat_intermediaire'] is True
    assert j['message'].startswith('Etat intermediaire')
    assert 'reload ssh echoue' in j['message']


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_temoin_un_echec_restaure_n_est_pas_intermediaire(chemin, module, fonction, corps,
                                                         appli, api_headers, mock_db, base,
                                                         sessions, monkeypatch):
    """Seule la variable `restaure` change par rapport au cas precedent."""
    _gestionnaire(monkeypatch, module, fonction,
                  {'success': False, 'restaure': True, 'error': 'reload ssh echoue'})
    j = _poste(appli, api_headers, chemin, corps).get_json()
    assert 'etat_intermediaire' not in j and j['message'] == 'reload ssh echoue'


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_value_error_rend_400_avec_le_motif(chemin, module, fonction, corps, appli,
                                            api_headers, mock_db, base, sessions, monkeypatch):
    _leve(monkeypatch, module, fonction, ValueError("Nom d'utilisateur invalide : 'a;b'"))
    r = _poste(appli, api_headers, chemin, corps)
    assert r.status_code == 400
    assert r.get_json() == {'success': False, 'message': "Nom d'utilisateur invalide : 'a;b'"}
    # Aucun geste : rien n'est ecrit au journal des deploiements.
    assert base.lit("SELECT COUNT(*) AS n FROM policy_deployments")[0]['n'] == 3


@pytest.mark.parametrize('chemin, module, fonction, corps', GESTES, ids=IDS)
def test_runtime_error_rend_502_sans_le_texte(chemin, module, fonction, corps, appli,
                                              api_headers, mock_db, base, sessions,
                                              monkeypatch):
    _leve(monkeypatch, module, fonction, RuntimeError(SECRET))
    r = _poste(appli, api_headers, chemin, corps)
    assert r.status_code == 502
    j = r.get_json()
    assert j['success'] is False and j['etat_illisible'] is True
    assert 'XYZ' not in r.get_data(as_text=True)
    assert base.lit("SELECT COUNT(*) AS n FROM policy_deployments")[0]['n'] == 3


@pytest.mark.parametrize('chemin, module', LECTURES, ids=['sudo', 'sftp'])
@pytest.mark.parametrize('exc, statut', [(ValueError('nom refuse'), 400),
                                         (RuntimeError(SECRET), 502)], ids=['value', 'runtime'])
def test_lecture_traduit_les_exceptions(chemin, module, exc, statut, appli, api_headers, mock_db,
                                        base, sessions, monkeypatch):
    _leve(monkeypatch, module, 'audit_policy', exc)
    r = _poste(appli, api_headers, chemin, {'machine_id': 5, 'server_user_id': 3})
    assert r.status_code == statut
    assert 'XYZ' not in r.get_data(as_text=True)


@pytest.mark.parametrize('chemin, module', LECTURES, ids=['sudo', 'sftp'])
def test_temoin_lecture_reussie(chemin, module, appli, api_headers, mock_db, base, sessions,
                                monkeypatch):
    monkeypatch.setattr(getattr(pol, module), 'audit_policy', lambda *a, **k: (True, 'x'))
    r = _poste(appli, api_headers, chemin, {'machine_id': 5, 'server_user_id': 3})
    assert r.status_code == 200 and r.get_json()['exists'] is True


def test_une_exception_de_session_ne_part_pas_au_client(appli, api_headers, mock_db, base,
                                                       monkeypatch):
    """La session SSH, elle, reste traduite par la route (500, texte fixe)."""
    @contextlib.contextmanager
    def session(*a, **k):
        raise OSError(SECRET)
        yield  # pragma: no cover
    monkeypatch.setattr(pol, 'ssh_session', session)
    monkeypatch.setattr(pol, '_resolve_ssh_creds',
                        lambda data: ('192.0.2.5', 22, 'u', 'p', 'r', False, 5, None))
    r = _poste(appli, api_headers, '/policy/sudo/remove', {'machine_id': 5, 'server_user_id': 3})
    assert r.status_code == 500 and 'XYZ' not in r.get_data(as_text=True)
