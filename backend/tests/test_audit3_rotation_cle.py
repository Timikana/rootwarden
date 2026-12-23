"""
Audit n°3, P2-06 : la rotation de la cle de plateforme ne perd aucune machine.

Elle archivait l'ancienne cle, puis demandait un redeploiement par mot de passe :
une machine dont les mots de passe avaient ete effaces devenait injoignable. Et
`service_account_deployed` restait a 1 alors que le compte portait l'ancienne cle.

Les machines d'ici ont de VRAIS `authorized_keys` : les scripts de `rotation_cle`
sont executes par `sh`, et une cle n'ouvre un compte que si sa ligne est dans le
fichier. Seuls le transport SSH et `sudo` sont imites.
"""
import io
import os
import re
import subprocess
import time

import paramiko
import pytest

import rotation_cle as rc
import routes.ssh as rs
from tests.base_sqlite import BaseSqlite

pytestmark = pytest.mark.accorde('can_manage_platform_key')

SERVICE = rs.Config.NOM_COMPTE_SERVICE

DDL = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, ip TEXT, port INTEGER, user TEXT,
    password TEXT, root_password TEXT, platform_key_deployed INTEGER, platform_key_deployed_at TEXT,
    service_account_deployed INTEGER, service_account_deployed_at TEXT,
    ssh_password_required INTEGER, lifecycle_status TEXT);
"""


class _Sortie(io.BytesIO):
    def __init__(self, texte, code):
        super().__init__(texte)
        self.channel = self
        self.code = code

    def recv_exit_status(self):
        return self.code


class Machine:
    """Des comptes avec un vrai HOME, un reseau et un sudoers qu'on peut couper."""

    def __init__(self, racine, comptes):
        self.homes = {c: racine / c for c in comptes}
        for h in self.homes.values():
            (h / '.ssh').mkdir(parents=True)
            (h / '.ssh' / 'authorized_keys').write_text('')
        self.joignable, self.sudo, self.ecriture = True, True, True
        self.commandes = []

    def fichier(self, compte):
        return self.homes[compte] / '.ssh' / 'authorized_keys'

    def lignes(self, compte):
        return [li for li in self.fichier(compte).read_text().splitlines() if li.strip()]

    def accepte(self, compte, cle):
        """Comme sshd : une ligne « type blob [commentaire] », rien d'autre."""
        return any(re.match(r'ssh-ed25519 ' + re.escape(cle.get_base64()) + r'(\s|$)', li)
                   for li in self.lignes(compte))

    def execute(self, compte, commande):
        self.commandes.append((compte, commande))
        if commande.startswith('sudo '):
            if compte != SERVICE or not self.sudo:
                return _Sortie(b'', 1)
            if commande == 'sudo -n whoami':
                return _Sortie(b'root\n', 0)
            m = re.search(r'runuser -u ([A-Za-z0-9_.-]+)', commande)
            compte, commande = m.group(1), commande[len('sudo -n '):]
        if not self.ecriture:
            return _Sortie(b'', 1)
        faux = self.homes[compte] / 'bin'
        faux.mkdir(exist_ok=True)
        (faux / 'runuser').write_text('#!/bin/sh\nshift 3\nexec "$@"\n')
        (faux / 'getent').write_text(f'#!/bin/sh\necho "x:x:1:1::{self.homes[compte]}:/bin/sh"\n')
        for f in faux.iterdir():
            f.chmod(0o755)
        r = subprocess.run(['sh', '-c', commande], capture_output=True, env={
            'HOME': str(self.homes[compte]), 'PATH': f'{faux}:{os.environ["PATH"]}'}, timeout=20)
        return _Sortie(r.stdout, r.returncode)


class Client:
    parc = {}
    essais = []

    def set_missing_host_key_policy(self, _p):
        pass

    def connect(self, hostname, port, username, pkey, **k):
        assert k['look_for_keys'] is False and k['allow_agent'] is False
        self.machine, self.compte = self.parc[hostname], username
        self.essais.append((hostname, username, pkey.get_base64()))
        if not self.machine.joignable:
            raise OSError('No route to host')
        if username not in self.machine.homes or not self.machine.accepte(username, pkey):
            raise paramiko.AuthenticationException('refuse')

    def exec_command(self, commande, timeout=None):
        return None, self.machine.execute(self.compte, commande), None

    def close(self):
        pass


@pytest.fixture
def parc(tmp_path, monkeypatch, mock_db):
    """Trois machines enrolees : srv-1 et srv-2 sans mot de passe, srv-3 avec les siens."""
    import audit_chain
    import ssh_key_manager as skm
    base = BaseSqlite(DDL)
    monkeypatch.setattr(rs, 'get_db_connection', base.connexion)
    monkeypatch.setattr(rs.Config, 'APPROVAL_ENABLED', False)
    monkeypatch.setattr(rs, 'server_decrypt_password', lambda v, *_a: v or '')
    monkeypatch.setattr(rc, 'politique_cle_hote', lambda: None)
    monkeypatch.setattr(rc.paramiko, 'SSHClient', Client)
    base.journal = []
    monkeypatch.setattr(audit_chain, 'journalise',
                        lambda uid, action, conn=None: base.journal.append(action) or True)
    skm.generate_platform_key()
    base.skm, base.machines = skm, {}
    base.avant = skm.get_platform_private_key()
    for i, mdp in ((1, ''), (2, ''), (3, 'secret')):
        m = Machine(tmp_path / f'srv-{i}', ['admin', SERVICE])
        for c in m.homes:
            m.fichier(c).write_text(skm.get_platform_public_key() + '\n')
        base.machines[i] = m
        base.ecrit("INSERT INTO machines VALUES (?, ?, ?, 22, 'admin', ?, ?, 1, 'avant', 1, 'avant', 0, NULL)",
                   (i, f'srv-{i}', f'192.0.2.{i}', mdp, mdp))
    monkeypatch.setattr(Client, 'parc', {f'192.0.2.{i}': m for i, m in base.machines.items()})
    monkeypatch.setattr(Client, 'essais', [])
    return base


def _drapeaux(base, i):
    ligne, = base.lit("SELECT platform_key_deployed AS cle, service_account_deployed AS service "
                      "FROM machines WHERE id = ?", (i,))
    return ligne['cle'], ligne['service']


@pytest.fixture
def tourne(client, superadmin_headers, parc):
    return lambda: client.post('/regenerate_platform_key', headers=superadmin_headers)


def test_sain_toutes_les_machines_gardent_leur_acces(parc, tourne):
    r = tourne()
    assert r.status_code == 200, r.get_json()
    j = r.get_json()
    assert (j['success'], j['machines_pretes'], j['a_redeployer'], j['ancienne_cle_restante']) == (True, 3, [], [])
    neuve = parc.skm.get_platform_private_key()
    assert neuve.get_base64() != parc.avant.get_base64()
    for i, m in parc.machines.items():
        assert m.accepte('admin', neuve) and m.accepte(SERVICE, neuve), f'srv-{i} est perdue'
        assert not m.accepte(SERVICE, parc.avant), "l'ancienne cle ouvre encore root sans mot de passe"
        assert _drapeaux(parc, i) == (1, 1)


def test_une_machine_eteinte_sans_mot_de_passe_fait_refuser_la_rotation(parc, tourne):
    parc.machines[1].joignable = False
    r = tourne()
    assert r.status_code == 409
    j = r.get_json()
    assert j['success'] is False and j['rotation_refusee'] is True
    assert j['machines'] == [{'id': 1, 'name': 'srv-1', 'motif': 'injoignable'}]
    assert 'srv-1' in j['message']
    # RIEN n'a change : la cle, l'archive, les drapeaux, l'acces des autres.
    assert parc.skm.get_platform_private_key().get_base64() == parc.avant.get_base64()
    assert not (parc.skm.ARCHIVE_DIR).exists()
    assert [_drapeaux(parc, i) for i in (1, 2, 3)] == [(1, 1)] * 3
    assert all(parc.machines[i].accepte(SERVICE, parc.avant) for i in (1, 2, 3))
    assert any('REFUSEE' in a for a in parc.journal)


def test_la_meme_rotation_relancee_aboutit_avec_la_cle_deja_posee(parc, tourne):
    parc.machines[1].joignable = False
    tourne()
    posees = {i: parc.machines[i].lignes('admin') for i in (2, 3)}
    parc.machines[1].joignable = True
    assert tourne().status_code == 200
    # Une cle orpheline par tentative s'accumulerait sinon dans chaque compte.
    assert {i: parc.machines[i].lignes('admin') for i in (2, 3)} == posees
    assert parc.machines[1].accepte(SERVICE, parc.skm.get_platform_private_key())


def test_une_machine_eteinte_AVEC_mots_de_passe_ne_bloque_pas_et_se_redeploie(parc, tourne):
    parc.machines[3].joignable = False
    r = tourne()
    assert r.status_code == 200
    j = r.get_json()
    assert j['machines_pretes'] == 2
    assert j['a_redeployer'] == [{'id': 3, 'name': 'srv-3', 'motif': 'injoignable'}]
    assert _drapeaux(parc, 3) == (0, 0), 'le drapeau du compte de service ment apres la rotation'
    assert _drapeaux(parc, 1) == (1, 1)


@pytest.mark.parametrize('user, ssh, root, attendu', [
    ('admin', 'x', '', 409),      # le mot de passe SSH seul ne ramene pas root
    ('admin', '', 'x', 409),
    ('root', 'x', '', 200),       # temoin : en root, le mot de passe SSH suffit
    ('admin', 'x', 'x', 200),
])
def test_ce_qui_permet_de_revenir_sur_une_machine(parc, tourne, user, ssh, root, attendu):
    parc.machines[1].joignable = False
    parc.ecrit("UPDATE machines SET user = ?, password = ?, root_password = ? WHERE id = 1", (user, ssh, root))
    assert tourne().status_code == attendu


def test_un_compte_de_service_sans_root_bloque(parc, tourne):
    """La cle ouvre les deux comptes, mais plus rien ne mene a root sur srv-2."""
    parc.machines[2].sudo = False
    j = tourne().get_json()
    assert [(m['name'], m['motif']) for m in j['machines']] == [('srv-2', 'sans_root')]


def test_une_ecriture_refusee_bloque(parc, tourne):
    parc.machines[2].ecriture = False
    j = tourne().get_json()
    assert [(m['name'], m['motif']) for m in j['machines']] == [('srv-2', 'ecriture')]


def test_le_compte_ssh_qui_a_perdu_la_cle_la_recoit_du_compte_de_service(parc, tourne):
    """Un deploiement de cles reecrit `authorized_keys` d'un compte gere : la cle y manque."""
    parc.machines[2].fichier('admin').write_text('ssh-ed25519 AAAAautre alice@poste')
    assert tourne().status_code == 200
    m = parc.machines[2]
    assert m.accepte('admin', parc.skm.get_platform_private_key())
    assert 'ssh-ed25519 AAAAautre alice@poste' in m.lignes('admin'), 'la cle du compte a ete abimee'


def test_une_machine_archivee_ne_bloque_pas_et_se_dit(parc, tourne):
    parc.machines[1].joignable = False
    parc.ecrit("UPDATE machines SET lifecycle_status = 'archived' WHERE id = 1")
    j = tourne().get_json()
    assert j['success'] is True and j['a_redeployer'] == [{'id': 1, 'name': 'srv-1', 'motif': 'archivee'}]
    assert _drapeaux(parc, 1) == (0, 0)
    assert not any(h == '192.0.2.1' for h, _c, _k in Client.essais)


def test_une_machine_enrolee_pendant_la_pose_est_prise_en_compte(parc, tourne, monkeypatch):
    vraie = rc.prepare_parc

    def pendant(*a, **k):
        etats = vraie(*a, **k)
        parc.ecrit("INSERT INTO machines VALUES (4, 'srv-4', '192.0.2.4', 22, 'admin', '', '', 1, '', 1, '', 0, NULL)")
        return etats
    monkeypatch.setattr(rc, 'prepare_parc', pendant)
    r = tourne()
    assert r.status_code == 409 and [m['name'] for m in r.get_json()['machines']] == ['srv-4']


def test_un_parc_sans_cle_tourne_sans_rien_joindre(parc, tourne):
    parc.ecrit("UPDATE machines SET platform_key_deployed = 0, service_account_deployed = 0")
    assert tourne().status_code == 200
    assert Client.essais == []


def test_deux_gestes_sur_la_cle_ne_se_croisent_pas(client, admin_headers, parc, tourne):
    """Une pose lancee pendant la rotation remettrait l'ancienne cle sur une machine verifiee."""
    with rs._VERROU_CLE:
        assert tourne().status_code == 409
        for route, corps in (('/deploy_platform_key', {'machine_ids': [1]}),
                             ('/deploy_service_account', {'machine_ids': [1]}),
                             ('/remove_ssh_password', {'machine_id': 1})):
            r = client.post(route, headers=admin_headers, json=corps)
            assert r.status_code == 409 and 'en cours' in r.get_json()['message'], route
    assert tourne().status_code == 200, 'le verrou est reste tenu'


# ── L'effacement des mots de passe exige la preuve, pas le drapeau ──────────

@pytest.fixture
def efface(client, admin_headers, parc):
    def _efface(i):
        r = client.post('/remove_ssh_password', headers=admin_headers, json={'machine_id': i})
        mdp, = parc.lit("SELECT password, root_password FROM machines WHERE id = ?", (i,))
        return r, (mdp['password'], mdp['root_password'])
    return _efface


def test_sain_l_effacement_a_lieu_quand_la_cle_courante_mene_a_root(efface):
    r, reste = efface(3)
    assert r.status_code == 200 and reste == ('', '')


@pytest.mark.parametrize('panne, drapeau', [
    ('cle', 0),          # la machine REFUSE la cle : le drapeau mentait, il est corrige
    ('injoignable', 1),  # on ne sait rien : le drapeau reste
    ('sudo', 1),
])
def test_l_effacement_est_refuse_sans_preuve(parc, efface, panne, drapeau):
    m = parc.machines[3]
    if panne == 'cle':
        m.fichier(SERVICE).write_text('')
    elif panne == 'injoignable':
        m.joignable = False
    else:
        m.sudo = False
    r, reste = efface(3)
    assert r.status_code == 409 and r.get_json()['success'] is False
    assert r.get_json()['message'].startswith('Mots de passe gardes')
    assert reste == ('secret', 'secret'), 'le dernier moyen de passer root a ete efface'
    assert _drapeaux(parc, 3)[1] == drapeau


# ── Le script de pose ───────────────────────────────────────────────────────

PUB = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDF3OcRPzDUQ29GJoN0OUlbkiu5jhEWwwQiqZwklL46Y rootwarden-platform'


@pytest.mark.parametrize('avant', ['ssh-ed25519 AAAAbob bob@poste', 'ssh-ed25519 AAAAbob bob@poste\n', '', None],
                         ids=['sans-fin-de-ligne', 'normal', 'vide', 'absent'])
def test_la_pose_n_abime_pas_la_ligne_precedente(tmp_path, avant):
    f = tmp_path / '.ssh' / 'authorized_keys'
    if avant is not None:
        f.parent.mkdir()
        f.write_text(avant)
    for _ in range(2):       # rejouee : une seule ligne
        subprocess.run(['sh', '-c', rc.script_ajout_cle(PUB)], env={'HOME': str(tmp_path), 'PATH': os.environ['PATH']},
                       check=True)
    attendues = ([avant.strip()] if avant else []) + [PUB]
    assert f.read_text().splitlines() == attendues
    assert f.stat().st_mode & 0o777 == 0o600


# ── La paire de cles ────────────────────────────────────────────────────────

def test_une_vieille_cle_archivee_survit_a_sa_propre_rotation(parc):
    """L'archive gardait la date de CREATION : au-dela de 30 jours, la purge la detruisait aussitot."""
    vieux = time.time() - 400 * 86400
    for f in (parc.skm.PRIVATE_KEY_PATH, parc.skm.PUBLIC_KEY_PATH):
        os.utime(f, (vieux, vieux))
    parc.skm.regenerate_platform_key()
    privees = [f for f in parc.skm.ARCHIVE_DIR.iterdir() if f.suffix != '.pub']
    assert len(privees) == 1
    assert paramiko.Ed25519Key.from_private_key_file(str(privees[0])).get_base64() == parc.avant.get_base64()


def test_une_cle_suivante_trop_vieille_n_est_pas_reprise(parc):
    cle, _ligne, reprise = parc.skm.prepare_next_key()
    assert reprise is False
    assert parc.skm.prepare_next_key()[0].get_base64() == cle.get_base64()
    vieux = time.time() - 2 * 86400
    os.utime(parc.skm._chemins_suivante()[0], (vieux, vieux))
    autre, _ligne, reprise = parc.skm.prepare_next_key()
    assert reprise is False and autre.get_base64() != cle.get_base64()


def test_une_autre_cle_que_celle_posee_n_est_jamais_mise_en_service(parc):
    _cle, ligne, _r = parc.skm.prepare_next_key()
    for f in parc.skm._chemins_suivante():
        f.unlink()
    parc.skm.prepare_next_key()
    with pytest.raises(RuntimeError):
        parc.skm.regenerate_platform_key(ligne)
    assert parc.skm.get_platform_private_key().get_base64() == parc.avant.get_base64()


@pytest.mark.parametrize('publique', ['absente', 'ancienne'])
def test_un_arret_en_pleine_bascule_ne_fait_pas_tirer_une_nouvelle_paire(parc, publique):
    skm = parc.skm
    cle, _ligne, _r = skm.prepare_next_key()
    os.replace(skm._chemins_suivante()[0], skm.PRIVATE_KEY_PATH)
    if publique == 'absente':
        skm.PUBLIC_KEY_PATH.unlink()
    skm.generate_platform_key()      # le demarrage suivant
    assert skm.get_platform_private_key().get_base64() == cle.get_base64()
    assert cle.get_base64() in skm.get_platform_public_key()
