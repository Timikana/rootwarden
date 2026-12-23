"""
Audit n°3, P2-03 : un nom reserve (`DEV`, `OPS`) bloque ce qui POSE un droit,
jamais ce qui le RETIRE.

Le compte `DEV` deploye avant l'audit n°2 gardait sa cle et `NOPASSWD:ALL` :
desactivation, revocation, suppression et retrait de politique etaient refuses.
"""
import logging
from unittest.mock import patch

import pytest

import configure_servers as cs
import identite_distante as idd
import routes.ssh as rs
import sftp_manager as sf
import sudo_manager as sm
from tests.test_audit3_verdict_deploiement import CLE, _Canal
from tests.test_ecritures_sous_identite import deballe

DANGEREUX = ['-D', '--help', '..', '.', '.cache', 'a b', 'a;b', 'a/b', 'x\n', '$(id)', '', None, 'A' * 33]


@pytest.mark.parametrize('nom', ['ALL', 'DEV', 'OPS_2', 'alice', 'john.doe', 'Debian-exim', '_apt'])
def test_la_forme_sure_suffit_pour_retirer(nom):
    assert idd.nom_sur_pour_retrait(nom)
    assert deballe(idd.en_tant_que(nom, 'rm -f x')) == (nom, 'rm -f x')


@pytest.mark.parametrize('nom', DANGEREUX)
def test_un_nom_dangereux_reste_refuse_pour_retirer(nom):
    assert not idd.nom_sur_pour_retrait(nom)
    with pytest.raises(ValueError):
        idd.en_tant_que(nom, 'true')


# ── Le deploiement ──────────────────────────────────────────────────────────

def _configure(compte=None, inventaire=()):
    canal = _Canal()
    conf = cs.ServerConfigurator({'id': 1, 'name': 'srv-prod', 'ip': '192.0.2.1', 'user': 'u',
                                  'password': '', 'root_password': ''},
                                 [compte] if compte else [], logger=logging.getLogger('t'))
    from tests.test_revocation_acces import _ConnexionInventaire
    with patch.object(cs, 'execute_command_as_root', lambda c, cmd, logger=None, **k: canal(c, cmd)), \
         patch('mysql.connector.connect', return_value=_ConnexionInventaire(list(inventaire))):
        conf.configure_users(canal)
    return canal.commandes, conf.echecs


def _retire_cle(commandes, nom):
    return any(deballe(c) == (nom, f'rm -f /home/{nom}/.ssh/authorized_keys') for c in commandes)


def _pose(commandes):
    return [c for c in commandes if 'useradd' in c or 'base64 -d > "$t"' in c or c.startswith('mv ')
            or 'visudo' in c]


def _compte(nom, **k):
    return {'name': nom, 'active': 1, 'sudo': 0, 'allowed_servers': [1],
            'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}], **k}


def test_desactiver_un_compte_reserve_retire_cle_et_sudo():
    commandes, echecs = _configure(_compte('DEV', active=0, sudo_policies={1: {'preset': 'all_nopasswd'}}))
    assert _retire_cle(commandes, 'DEV')
    assert 'rm -f /etc/sudoers.d/rootwarden-DEV' in commandes
    assert echecs == [] and _pose(commandes) == []


def test_retirer_l_acces_d_un_compte_reserve():
    commandes, echecs = _configure(inventaire=['DEV'])
    assert _retire_cle(commandes, 'DEV') and 'rm -f /etc/sudoers.d/rootwarden-DEV' in commandes
    assert echecs == []


def test_un_compte_reserve_actif_ne_recoit_rien_et_c_est_dit():
    commandes, echecs = _configure(_compte('DEV', sudo=1, sudo_policies={1: {'preset': 'all_nopasswd'}}))
    assert _pose(commandes) == [], commandes
    assert echecs == ['DEV']


def test_un_compte_reserve_actif_perd_ce_que_le_portail_lui_retire():
    commandes, echecs = _configure(_compte('DEV', ssh_keys=[], sudo_policies={1: {'preset': 'none'}}))
    assert _retire_cle(commandes, 'DEV') and 'rm -f /etc/sudoers.d/rootwarden-DEV' in commandes
    assert _pose(commandes) == [] and echecs == ['DEV']


def test_temoin_un_compte_ordinaire_est_pose():
    commandes, echecs = _configure(_compte('alice', sudo_policies={1: {'preset': 'all_nopasswd'}}))
    assert _pose(commandes) and echecs == []


# ── Les politiques sudo et SFTP ─────────────────────────────────────────────

@pytest.fixture
def machine(monkeypatch):
    """La machine : un dict chemin -> contenu, sous les deux gestionnaires."""
    fichiers = {}

    def root(_c, commande, _p, **_k):
        if commande.startswith('if test -f '):
            chemin = commande.split()[3].rstrip(';')
            return fichiers.get(chemin, '__NOT_FOUND__'), '', 0
        if commande.startswith('cp -a ') and ' && rm -f ' in commande:
            fichiers.pop(commande.split()[2], None)
        elif commande.startswith('rm -f '):
            fichiers.pop(commande.split()[2], None)
        elif commande.startswith('mv '):
            fichiers[commande.split()[2]] = 'ecrit'
        return '', '', 0
    monkeypatch.setattr(sm, 'execute_as_root', root)
    monkeypatch.setattr(sf, 'execute_as_root', root)
    return fichiers


CIBLES = [(sm, '/etc/sudoers.d/rootwarden-DEV'), (sf, '/etc/ssh/sshd_config.d/rootwarden-DEV.conf')]


@pytest.mark.parametrize('gestionnaire, chemin', CIBLES, ids=['sudo', 'sftp'])
def test_retirer_ou_annuler_une_politique_d_un_nom_reserve(machine, gestionnaire, chemin):
    for geste in (lambda: gestionnaire.remove_policy(object(), 'x', 'DEV'),
                  lambda: gestionnaire.rollback_policy(object(), 'x', 'DEV', '')):
        machine[chemin] = 'regle'
        assert gestionnaire.audit_policy(object(), 'x', 'DEV') == (True, 'regle')
        assert geste()['success'] is True
        assert chemin not in machine


@pytest.mark.parametrize('gestionnaire, chemin', CIBLES, ids=['sudo', 'sftp'])
def test_un_retour_arriere_qui_remet_une_regle_reste_refuse(machine, gestionnaire, chemin):
    with pytest.raises(ValueError):
        gestionnaire.rollback_policy(object(), 'x', 'DEV', 'DEV ALL=(root) NOPASSWD:ALL')
    assert machine == {}


# ── Les routes : seul le nom est juge ici (machine inconnue, donc 404) ──────

@pytest.mark.accorde('can_manage_remote_users')
@pytest.mark.parametrize('route, corps', [
    ('/delete_remote_user', {}), ('/remove_user_keys', {}),
    ('/server_user_remove_key', {'fingerprint_sha256': 'A' * 43}),
])
def test_les_routes_de_retrait_acceptent_un_nom_reserve(client, admin_headers, mock_db, route, corps):
    class _Cur:
        def execute(self, *_a):
            pass

        def fetchone(self):
            return None

        def fetchall(self):
            return []

    class _Conn:
        def cursor(self, **_k):
            return _Cur()

        def close(self):
            pass

    def appelle(nom):
        with patch.object(rs, 'get_db_connection', lambda: _Conn()), patch.object(rs, 'ssh_session') as s:
            r = client.post(route, headers=admin_headers, json={'machine_id': 999, 'username': nom, **corps})
        s.assert_not_called()
        return r.status_code
    assert appelle('DEV') == 404          # le nom passe, la machine est inconnue
    assert appelle('-D') == 400
    if route == '/delete_remote_user':
        assert appelle('root') == 400


@pytest.mark.accorde('can_manage_remote_users')
def test_autoriser_dans_sshd_pose_un_acces_et_reste_refuse(client, admin_headers, mock_db):
    r = client.post('/sshd_allow_user', headers=admin_headers, json={'machine_id': 999, 'username': 'DEV'})
    assert r.status_code == 400


@pytest.mark.accorde('can_manage_remote_users')
def test_l_inventaire_dit_ce_qui_reste_possible(client, admin_headers, mock_db):
    noms = ['alice', 'DEV', '..']

    class _Cur:
        def execute(self, *_a):
            pass

        def fetchone(self):
            return {'n': len(noms)}

        def fetchall(self):
            return [{'id': i, 'username': n, 'status': 'pending_review'} for i, n in enumerate(noms)]

    class _Conn:
        def cursor(self, **_k):
            return _Cur()

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    with patch.object(rs, 'get_db_connection', lambda: _Conn()):
        d = client.get('/server_users_inventory?machine_id=7', headers=admin_headers).get_json()
    assert [(c['username'], c['nom_valide'], c['retrait_possible']) for c in d['comptes']] == [
        ('alice', True, True), ('DEV', False, True), ('..', False, False)]
    assert (d['en_attente'], d['invalides_count']) == (2, 1)


def test_le_preflight_ne_promet_pas_de_creer_un_nom_refuse(monkeypatch):
    lots = iter([[{'username': 'bob', 'status': 'managed', 'managed_by': 'rootwarden'}],
                 [{'name': 'alice'}, {'name': 'DEV'}],
                 [{'name': 'alice', 'cle': CLE}, {'name': 'DEV', 'cle': CLE}], []])

    class _Conn:
        def cursor(self, **_k):
            return self

        def execute(self, *_a):
            pass

        def fetchall(self):
            return next(lots)

        def close(self):
            pass
    monkeypatch.setattr(rs, 'get_db_connection', lambda: _Conn())
    impact = rs._audit_impact(1)
    assert impact['users_to_create'] == ['alice']
    assert impact['noms_refuses'] == ['DEV']
    assert impact['users_revoked'] == ['bob']
