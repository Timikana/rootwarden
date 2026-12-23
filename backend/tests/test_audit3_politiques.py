"""
Audit n°3, P2-08 et P2-10 : le fichier sudoers (et le bloc sshd) d'un compte, ses
retours arriere, et les deux ecrans qui l'ecrivent.

Les commandes des gestionnaires et du deploiement sont EXECUTEES par `sh` sous une
racine jetable : ce qui est asserte est le fichier qui en resulte. Seuls `visudo`,
`sshd`, `systemctl`, `chown` et les comptes sont imites. La base est SQLite.
"""
import base64
import contextlib
import json
import logging
import os
import struct
import subprocess
from unittest.mock import patch

import pytest

import configure_servers as cs
import magasin_sudo
import routes.policies as pol
import routes.ssh as rs
import sftp_manager as sf
import sudo_manager as sm
from tests.base_sqlite import BaseSqlite
from tests.test_audit2_politiques import DDL, SUPERADMIN
from tests.test_audit3_verdict_deploiement import CLE

SUDOERS = '/etc/sudoers.d/rootwarden-alice'
SSHD = '/etc/ssh/sshd_config.d/rootwarden-alice.conf'


class Racine:
    """Une machine reduite a ses fichiers, sous un dossier temporaire."""

    def __init__(self, dossier):
        self.dossier = dossier
        for d in ('etc/sudoers.d', 'etc/ssh/sshd_config.d', 'tmp', 'home/alice', 'bin'):
            (dossier / d).mkdir(parents=True)
        faux = {'visudo': 'exit 0', 'sshd': 'exit 0', 'systemctl': 'exit 0', 'chown': 'exit 0',
                'chpasswd': 'cat >/dev/null', 'useradd': 'exit 0',
                'runuser': 'shift 3; exec "$@"',
                'install': 'for f; do :; done; : > "$f"',
                'id': 'echo 1001'}
        for nom, corps in faux.items():
            (dossier / 'bin' / nom).write_text(f'#!/bin/sh\n{corps}\n')
            (dossier / 'bin' / nom).chmod(0o755)
        self.illisible = False

    def fichier(self, chemin):
        return self.dossier / chemin.lstrip('/')

    def lit(self, chemin):
        f = self.fichier(chemin)
        return f.read_text().strip() if f.exists() else None

    def _sh(self, commande):
        for d in ('/etc/', '/tmp/rootwarden', '/home/'):
            commande = commande.replace(d, f'{self.dossier}{d}')
        return subprocess.run(['bash', '-c', commande], capture_output=True, text=True, timeout=20,
                              env={'PATH': f'{self.dossier}/bin:{os.environ["PATH"]}'})

    def root(self, _client, commande, _mdp=None, **_k):
        if self.illisible and commande.startswith('if test -f'):
            return '', 'refuse', 1
        r = self._sh(commande)
        return r.stdout, r.stderr, r.returncode

    def canal(self, _canal, commande, logger=None, **_k):
        """Le shell interactif : l'ECHO de la commande, puis sa sortie."""
        if self.illisible and '__RW_""POL_' in commande:
            return commande
        return commande + '\r\n' + self._sh(commande).stdout


@pytest.fixture
def machine(tmp_path, monkeypatch):
    r = Racine(tmp_path / 'racine')
    monkeypatch.setattr(sm, 'execute_as_root', r.root)
    monkeypatch.setattr(sf, 'execute_as_root', r.root)
    monkeypatch.setattr(cs, 'execute_command_as_root', r.canal)
    return r


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL.split('INSERT INTO')[0] + """
CREATE UNIQUE INDEX uq_inv ON server_user_inventory (machine_id, username);
ALTER TABLE server_user_inventory ADD COLUMN status TEXT;
ALTER TABLE server_user_inventory ADD COLUMN managed_by TEXT;
ALTER TABLE server_user_inventory ADD COLUMN notes TEXT;
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, active INTEGER);
CREATE TABLE user_machine_access (user_id INTEGER, machine_id INTEGER, sudo_preset TEXT);
CREATE TABLE user_ssh_keys (id INTEGER, user_id INTEGER, cle TEXT, toutes_machines INTEGER);
CREATE TABLE user_ssh_key_machines (key_id INTEGER, machine_id INTEGER);
INSERT INTO server_user_inventory VALUES (3, 5, 'alice', 'managed', 'rootwarden', NULL);
""")
    monkeypatch.setattr(pol, 'get_db_connection', b.connexion)
    monkeypatch.setattr(rs, 'get_db_connection', b.connexion)
    return b


@pytest.fixture
def ecran(machine, base, monkeypatch, api_headers, mock_db):
    """Les gestes de l'ecran Politiques ; rend (statut, corps)."""
    from flask import Flask
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda *a, **k: None)

    @contextlib.contextmanager
    def session(*_a, **_k):
        yield object()
    monkeypatch.setattr(pol, 'ssh_session', session)
    monkeypatch.setattr(pol, '_resolve_ssh_creds', lambda d: ('192.0.2.5', 22, 'u', 'p', 'r', False, 5, None))
    app = Flask(__name__)
    app.register_blueprint(pol.bp)
    client = app.test_client()

    def geste(chemin, **corps):
        r = client.post('/policy/' + chemin, json={'machine_id': 5, 'server_user_id': 3, **corps},
                        headers={**api_headers, **SUPERADMIN})
        return r.status_code, r.get_json()
    return geste


def _ligne(base, type_='sudo'):
    return base.lit(f"SELECT * FROM server_user_{type_}_policies WHERE machine_id = 5")[0]


def _derniere(base):
    return base.lit("SELECT * FROM policy_deployments ORDER BY id DESC LIMIT 1")[0]


# ── P2-08 : annuler un retour arriere retablit la politique ─────────────────

def test_annuler_une_annulation_retablit_la_politique_sudo(ecran, machine, base):
    ecran('sudo/deploy', preset='read_logs')
    lecture = machine.lit(SUDOERS)
    _s, d = ecran('sudo/deploy', preset='all_nopasswd', nopasswd=True)
    complet = machine.lit(SUDOERS)

    s, annulation = ecran('rollback', deployment_id=d['deployment_id'])
    assert s == 200 and machine.lit(SUDOERS) == lecture
    assert (_ligne(base)['preset'], _ligne(base)['nopasswd'], _ligne(base)['enabled']) == ('read_logs', 0, 1)
    assert (_derniere(base)['previous_file_content'], _derniere(base)['new_file_content']) == (complet, lecture)

    s, _j = ecran('rollback', deployment_id=annulation['new_deployment_id'])
    assert s == 200
    assert machine.lit(SUDOERS) == complet, "annuler l'annulation a supprime la politique"
    assert (_ligne(base)['preset'], _ligne(base)['nopasswd'], _ligne(base)['enabled']) == ('all_nopasswd', 1, 1)


def test_annuler_une_annulation_rend_la_restriction_sftp(ecran, machine, base):
    ecran('sftp/deploy', sftp_only=True, chroot_dir='/srv/sftp/alice', working_dir='/depot',
          allow_password_auth=False, allow_tcp_forwarding=False, allow_agent_forwarding=False)
    enferme = machine.lit(SSHD)
    _s, d = ecran('sftp/deploy', sftp_only=False)
    ouvert = machine.lit(SSHD)
    _s, annulation = ecran('rollback', deployment_id=d['deployment_id'])
    assert machine.lit(SSHD) == enferme
    ligne = _ligne(base, 'sftp')
    assert (ligne['sftp_only'], ligne['chroot_dir'], ligne['working_dir'], ligne['allow_password_auth'],
            ligne['enabled']) == (1, '/srv/sftp/alice', '/depot', 0, 1)
    s, _j = ecran('rollback', deployment_id=annulation['new_deployment_id'])
    assert (s, machine.lit(SSHD)) == (200, ouvert)
    ecran('rollback', deployment_id=_derniere(base)['id'])
    assert machine.lit(SSHD) == enferme, 'le compte a perdu sa restriction'


def test_annuler_le_premier_deploiement_desactive_la_ligne(ecran, machine, base):
    _s, d = ecran('sudo/deploy', preset='read_logs')
    ecran('rollback', deployment_id=d['deployment_id'])
    assert machine.lit(SUDOERS) is None and _ligne(base)['enabled'] == 0


def test_annuler_un_retrait_remet_la_politique(ecran, machine, base):
    ecran('sudo/deploy', preset='custom', custom_rules='ALL=(root) /usr/bin/id')
    avant = machine.lit(SUDOERS)
    _s, r = ecran('sudo/remove')
    assert machine.lit(SUDOERS) is None
    ecran('rollback', deployment_id=r['deployment_id'])
    assert machine.lit(SUDOERS) == avant
    assert (_ligne(base)['preset'], _ligne(base)['custom_rules'], _ligne(base)['enabled']) \
        == ('custom', 'alice ALL=(root) /usr/bin/id', 1)


def test_une_annulation_inscrite_sans_contenu_ne_detruit_plus_rien(ecran, machine, base):
    """Les lignes ecrites avant le correctif : ni l'etat d'avant, ni celui d'apres."""
    ecran('sudo/deploy', preset='read_logs')
    en_place = machine.lit(SUDOERS)
    base.ecrit("INSERT INTO policy_deployments (id, machine_id, server_user_id, policy_type, policy_snapshot, "
               "new_file_content, status) VALUES (90, 5, 3, 'sudo', ?, '', 'applied')",
               (json.dumps({'rollback_of': 1, 'reason': ''}),))
    s, j = ecran('rollback', deployment_id=90)
    assert s == 409 and j['success'] is False
    assert machine.lit(SUDOERS) == en_place


def test_un_retour_arriere_rate_ne_change_pas_la_ligne(ecran, machine, base):
    ecran('sudo/deploy', preset='read_logs')
    _s, d = ecran('sudo/deploy', preset='all_nopasswd')
    machine.fichier('/bin/visudo').write_text('#!/bin/sh\nexit 1\n')
    s, _j = ecran('rollback', deployment_id=d['deployment_id'])
    assert s == 400 and _ligne(base)['preset'] == 'all_nopasswd'


@pytest.mark.parametrize('politique', [
    {'preset': p, 'nopasswd': n, 'runas': 'root', 'services': ['nginx']}
    for p in sm.PRESET_RENDERERS for n in (True, False)] + [
    {'preset': 'custom', 'nopasswd': False, 'runas': 'root', 'custom_rules': 'ALL=(root) /usr/bin/id\n# note'}])
def test_ce_qui_est_rendu_se_relit(politique):
    contenu = sm.render_policy({'username': 'alice', **politique})
    lu = sm.politique_depuis_contenu(contenu)
    assert (lu['preset'], lu['nopasswd'], lu['runas']) \
        == (politique['preset'], politique['nopasswd'], politique['runas'])
    if politique['preset'] == 'custom':
        assert sm.render_policy({'username': 'alice', **lu}) == contenu


@pytest.mark.parametrize('contenu, preset', [
    ('alice ALL=(ALL:ALL) NOPASSWD: ALL', 'custom'),                 # ancien deploiement
    ('# a\n# b\n# user=alice preset=inconnu nopasswd=True runas=root\nalice ALL=ALL', 'custom'),
    ('', None), ('  \n', None)])
def test_un_fichier_sans_en_tete_n_est_jamais_un_prereglage_devine(contenu, preset):
    lu = sm.politique_depuis_contenu(contenu)
    assert (lu and lu['preset']) == preset


@pytest.mark.parametrize('sftp_only', [True, False])
def test_un_bloc_sshd_se_relit(sftp_only):
    p = {'sftp_only': sftp_only, 'chroot_dir': '/srv/x', 'working_dir': '/y', 'allow_password_auth': False,
         'allow_tcp_forwarding': True, 'allow_agent_forwarding': False, 'x11_forwarding': True}
    assert sf.politique_depuis_contenu(sf.render_policy({'username': 'alice', **p})) == p


# ── P2-10 : un seul fichier, deux ecrans ────────────────────────────────────

@pytest.fixture
def deploie(machine, base):
    """Un deploiement de cles ; `preset` est celui de Permissions."""
    def _deploie(preset='none', actif=1, acces=True, sudo=0):
        compte = {'name': 'alice', 'active': actif, 'sudo': sudo, 'allowed_servers': [5] if acces else [],
                  'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}],
                  'sudo_policies': {5: {'preset': preset, 'nopasswd': preset == 'all_nopasswd', 'runas': 'root',
                                        'custom_rules': ''}}}
        conf = cs.ServerConfigurator({'id': 5, 'name': 'srv-prod', 'ip': '192.0.2.5', 'user': 'u',
                                      'password': '', 'root_password': ''}, [compte],
                                     logger=logging.getLogger('t'))
        with patch('mysql.connector.connect', base.connexion):
            conf.configure_users(object())
        return conf.echecs
    return _deploie


@pytest.mark.parametrize('permissions', ['none', 'all_nopasswd'])
def test_un_deploiement_n_efface_plus_une_politique_de_l_ecran(ecran, machine, base, deploie, permissions):
    ecran('sudo/deploy', preset='custom', custom_rules='ALL=(root) /usr/bin/id')
    avant = machine.lit(SUDOERS)
    assert deploie(permissions) == []
    assert machine.lit(SUDOERS) == avant
    assert (_ligne(base)['preset'], _ligne(base)['enabled'], _ligne(base)['origine']) == ('custom', 1, 'politiques')


def test_apres_retrait_dans_politiques_le_prereglage_s_applique(ecran, machine, base, deploie):
    ecran('sudo/deploy', preset='custom', custom_rules='ALL=(root) /usr/bin/id')
    ecran('sudo/remove')
    assert deploie('read_logs') == []
    assert 'preset=read_logs' in machine.lit(SUDOERS)
    assert (_ligne(base)['preset'], _ligne(base)['origine']) == ('read_logs', 'deploiement')


@pytest.mark.parametrize('cas', [{'actif': 0}, {'acces': False}], ids=['desactive', 'sans-acces'])
def test_une_revocation_emporte_aussi_la_politique_de_l_ecran(ecran, machine, base, deploie, cas):
    ecran('sudo/deploy', preset='all_nopasswd', nopasswd=True)
    assert deploie('none', **cas) == []
    assert machine.lit(SUDOERS) is None, 'le compte garde root apres sa revocation'
    assert _ligne(base)['enabled'] == 0


def test_un_prereglage_deploye_est_inscrit_puis_suit_permissions(machine, base, deploie):
    for preset in ('read_logs', 'apt_only'):
        assert deploie(preset) == []
        assert f'preset={preset}' in machine.lit(SUDOERS)
        ligne = _ligne(base)
        assert (ligne['preset'], ligne['enabled'], ligne['origine']) == (preset, 1, 'deploiement')
        assert ligne['last_deployed_at'] and ligne['last_deployed_path'] == SUDOERS
    assert deploie('none') == []
    assert machine.lit(SUDOERS) is None and _ligne(base)['enabled'] == 0


def test_un_compte_absent_de_l_inventaire_y_est_inscrit(machine, base, deploie):
    base.ecrit("DELETE FROM server_user_inventory")
    assert deploie('read_logs') == []
    assert _ligne(base)['preset'] == 'read_logs'
    assert base.lit("SELECT username, status, managed_by FROM server_user_inventory") \
        == [{'username': 'alice', 'status': 'managed', 'managed_by': 'rootwarden'}]


@pytest.mark.parametrize('reste', [None, 'read_logs'])
def test_une_politique_effacee_par_un_ancien_deploiement_ne_bloque_pas_permissions(
        ecran, machine, base, deploie, reste):
    """La base la dit active, la machine ne la porte plus : c'est la machine qui fait foi."""
    ecran('sudo/deploy', preset='all_nopasswd')
    machine.fichier(SUDOERS).unlink()
    if reste:
        machine.fichier(SUDOERS).write_text(sm.render_policy({'username': 'alice', 'preset': reste}))
    assert deploie('apt_only') == []
    assert 'preset=apt_only' in machine.lit(SUDOERS)
    assert _ligne(base)['origine'] == 'deploiement'


def test_une_politique_illisible_n_est_ni_effacee_ni_dite_conservee(ecran, machine, base, deploie):
    ecran('sudo/deploy', preset='custom', custom_rules='ALL=(root) /usr/bin/id')
    avant = machine.lit(SUDOERS)
    machine.illisible = True
    assert deploie('none') == ['alice']
    assert machine.lit(SUDOERS) == avant and _ligne(base)['enabled'] == 1


def test_sans_la_table_le_sudo_n_est_pas_touche(ecran, machine, base, deploie, monkeypatch):
    ecran('sudo/deploy', preset='custom', custom_rules='ALL=(root) /usr/bin/id')

    def illisible(*_a):
        raise RuntimeError('base injoignable')
    monkeypatch.setattr(magasin_sudo, 'politiques_de_l_ecran', illisible)
    assert deploie('none') == ['alice']
    assert machine.lit(SUDOERS) is not None


def test_annuler_dans_politiques_rend_la_main_a_permissions(ecran, machine, base, deploie):
    """Le prereglage retabli appartient toujours a Permissions : il continue de le suivre."""
    deploie('read_logs')
    _s, d = ecran('sudo/deploy', preset='all_nopasswd')
    ecran('rollback', deployment_id=d['deployment_id'])
    assert (_ligne(base)['preset'], _ligne(base)['origine']) == ('read_logs', 'deploiement')
    deploie('apt_only')
    assert 'preset=apt_only' in machine.lit(SUDOERS)


def test_le_preflight_annonce_les_politiques_conservees(ecran, base):
    base.ecrit("INSERT INTO users VALUES (20, 'alice', 1)")
    base.ecrit("INSERT INTO user_machine_access VALUES (20, 5, 'none')")
    assert rs._audit_impact(5)['politiques_conservees'] == []
    ecran('sudo/deploy', preset='read_logs')
    assert rs._audit_impact(5)['politiques_conservees'] == ['alice']
    base.ecrit("DELETE FROM user_machine_access")       # sans acces : revoque, donc pas conservee
    impact = rs._audit_impact(5)
    assert impact['politiques_conservees'] == [] and impact['users_revoked'] == ['alice']


def _rsa(bits):
    """Une cle publique RSA de `bits` bits : seule la taille du module compte ici."""
    module = (1 << (bits - 1) | 1).to_bytes(bits // 8 + 1, 'big')
    blob = b''.join(struct.pack('>I', len(c)) + c for c in (b'ssh-rsa', b'\x01\x00\x01', module))
    return 'ssh-rsa ' + base64.b64encode(blob).decode() + ' alice@poste'


@pytest.mark.parametrize('cles, annonce', [
    ([_rsa(768)], ['alice']),            # le deploiement l'ignore, et retire donc `authorized_keys`
    ([_rsa(768), CLE], []),
    ([_rsa(2048)], []),
    (['ssh-ed25519 illisible'], ['alice']),
    ([], ['alice']),
], ids=['rsa-768', 'rsa-768-et-ed25519', 'rsa-2048', 'illisible', 'aucune'])
def test_le_preflight_annonce_ce_que_le_deploiement_retirera(machine, base, deploie, cles, annonce):
    """Une cle enregistree n'est pas une cle posee : les deux listes viennent du meme predicat."""
    base.ecrit("INSERT INTO users VALUES (20, 'alice', 1)")
    base.ecrit("INSERT INTO user_machine_access VALUES (20, 5, 'none')")
    for i, cle in enumerate(cles):
        base.ecrit("INSERT INTO user_ssh_keys VALUES (?, 20, ?, 1)", (i, cle))
    assert rs._audit_impact(5)['comptes_sans_cle'] == annonce
    compte = {'name': 'alice', 'ssh_keys': [{'cle': c, 'toutes': True} for c in cles]}
    assert (cs.cles_pour_machine(compte, 5) == []) is bool(annonce)
