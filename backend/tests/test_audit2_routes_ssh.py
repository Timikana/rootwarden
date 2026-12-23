"""
Audit n°2, lot execution SSH — `routes/ssh.py`.

L1-05  delete_remote_user : le verdict exige une REPONSE de la verification
L1-08  lecture des authorized_keys : bornee, sans lien ni FIFO, marqueurs a jeton
L1-10  la cle plateforme n'est plus posee sur /root sans le demander
L1-14  une liste de machines introuvables n'est pas une reussite
L1-15  `--` avant le nom passe a userdel
L1-19  sudoers du compte de service valide AVANT d'etre en place, un seul chemin
L1-21  preflight : liste validee et bornee, adresse jugee avant la sonde de port
L1-22  /deploy : un deploiement a la fois
L1-30  ni `str(e)` au client, ni 500 sur une valeur non textuelle ; `.bak` retire
Gardes (mutations survivantes de RAPPORT-L1 §3) : check_machine_access dans
preflight et machines/credential-status, protection de la cle plateforme dans
server_user_remove_key et remove_user_keys.

Les gardes sont eprouvees en ne faisant varier QU'UNE variable : la MEME requete,
l'acces (ou la permission) accorde puis refuse par le curseur du banc.
"""
import os
import stat
import subprocess
import sys
import threading
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import routes.ssh as rs  # noqa: E402
from tests.conftest import UTILISATEUR_ID  # noqa: E402

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
_PERMISSIONS_SSH = ('can_manage_remote_users', 'can_deploy_keys', 'can_manage_platform_key')
pytestmark = [pytest.mark.accorde(*_PERMISSIONS_SSH),
              pytest.mark.accorde(*_PERMISSIONS_SSH, a=UTILISATEUR_ID)]

# ════════════════════════════════════════════════════════════════════════════
# Banc commun
# ════════════════════════════════════════════════════════════════════════════

MACHINE = {'id': 7, 'name': 'srv-prod', 'ip': '192.0.2.10', 'port': 22, 'user': 'admin',
           'password': '', 'root_password': '', 'service_account_deployed': 0,
           'platform_key_deployed': 0, 'users_scanned_at': None, 'cleanup_users': 0}


class _Curseur:
    """Curseur du CORPS des routes : repond par mot-cle de la requete."""

    def __init__(self, reponses_one=None, reponses_all=None):
        self.one = reponses_one or {}
        self.all = reponses_all or {}
        self.requetes = []
        self._q = ''
        self.rowcount = 1

    def execute(self, q, p=None):
        self._q = ' '.join(q.split()).lower()
        self.requetes.append((self._q, p))

    def _cherche(self, table):
        for cle, val in table.items():
            if cle in self._q:
                return val
        return None

    def fetchone(self):
        return self._cherche(self.one)

    def fetchall(self):
        return self._cherche(self.all) or []

    def close(self):
        pass


class _Cnx:
    def __init__(self, cur):
        self.cur = cur

    def cursor(self, dictionary=False):
        return self.cur

    def commit(self):
        pass

    def close(self):
        pass


def _session(client):
    @contextmanager
    def session(*a, **k):
        yield client
    return session


@pytest.fixture
def acces(mock_cursor):
    """Rend un interrupteur : la ligne `user_machine_access` existe ou non.

    SEULE variable du banc des gardes ; tout le reste (role, permissions) est
    celui du mock partage."""
    etat = {'accorde': True}
    origine = mock_cursor.fetchone

    def fetchone():
        if 'user_machine_access' in mock_cursor._last_query:
            return {'1': 1} if etat['accorde'] else None
        return origine()

    mock_cursor.fetchone = fetchone
    return etat


# ════════════════════════════════════════════════════════════════════════════
# Gardes : check_machine_access dans le corps
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('accorde, attendu', [(True, 200), (False, 403)])
def test_preflight_borne_au_perimetre_du_compte(client, user_headers, acces, accorde, attendu):
    acces['accorde'] = accorde
    cur = _Curseur(reponses_one={'count(distinct': {'cnt': 0}},
                   reponses_all={'from machines': [dict(MACHINE)]})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)):
        r = client.post('/preflight_check', headers=user_headers, json={'machines': [7]})
    assert r.status_code == attendu, r.get_json()


@pytest.mark.parametrize('accorde, vues', [(True, [7]), (False, [])])
def test_credential_status_borne_au_perimetre_du_compte(client, user_headers, acces, accorde, vues):
    acces['accorde'] = accorde
    cur = _Curseur(reponses_all={'from machines': [dict(MACHINE)]})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)):
        r = client.get('/machines/credential-status', headers=user_headers)
    assert r.status_code == 200
    assert [m['machine_id'] for m in r.get_json()['machines']] == vues


# ════════════════════════════════════════════════════════════════════════════
# L1-21 — preflight : entree validee, adresse jugee
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('machines', ['7', [7, 'x'], [True], [-1], list(range(1, 300))])
def test_preflight_refuse_une_liste_douteuse(client, admin_headers, mock_db, machines):
    r = client.post('/preflight_check', headers=admin_headers, json={'machines': machines})
    assert r.status_code == 400, r.get_json()


def test_preflight_ne_sonde_pas_une_adresse_interdite(client, admin_headers, mock_db):
    m = dict(MACHINE, ip='127.0.0.1', users_scanned_at='2026-01-01', password='x')
    cur = _Curseur(reponses_one={'count(distinct': {'cnt': 0}, 'count(*) as cnt': {'cnt': 0}},
                   reponses_all={'from machines': [m]})
    sondes = []
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
         patch.object(rs, '_is_safe_ssh_host', side_effect=lambda h: h != '127.0.0.1'), \
         patch.object(rs, 'server_decrypt_password', return_value='x'), \
         patch.object(rs.socket, 'create_connection', side_effect=lambda *a, **k: sondes.append(a)), \
         patch.object(rs.socket, 'socket', side_effect=lambda *a, **k: sondes.append(a)):
        r = client.post('/preflight_check', headers=admin_headers, json={'machines': [7]})
    assert r.status_code == 200
    assert sondes == [], 'le backend a sonde la boucle locale'
    assert 'refusee' in ' '.join(r.get_json()['results'][0]['errors'])


def test_preflight_ne_rend_pas_le_texte_de_l_exception(client, admin_headers, mock_db):
    m = dict(MACHINE, users_scanned_at='2026-01-01', password='x')
    cur = _Curseur(reponses_one={'count(distinct': {'cnt': 0}, 'count(*) as cnt': {'cnt': 0}},
                   reponses_all={'from machines': [m]})

    @contextmanager
    def session(*a, **k):
        raise RuntimeError('/app/interne/secret.key illisible')
        yield  # pragma: no cover

    class _Sock:
        def close(self):
            pass

    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
         patch.object(rs, '_is_safe_ssh_host', return_value=True), \
         patch.object(rs, 'server_decrypt_password', return_value='x'), \
         patch.object(rs.socket, 'create_connection', return_value=_Sock()), \
         patch.object(rs, 'ssh_session', session):
        r = client.post('/preflight_check', headers=admin_headers, json={'machines': [7]})
    erreurs = ' '.join(r.get_json()['results'][0]['errors'])
    assert 'secret.key' not in erreurs and 'Connexion SSH echouee' in erreurs


# ════════════════════════════════════════════════════════════════════════════
# L1-05 / L1-15 — delete_remote_user
# ════════════════════════════════════════════════════════════════════════════

class _MachineDistante:
    """Une machine factice : le compte existe-t-il, l'elevation marche-t-elle ?

    Repond aux commandes de l'ancienne ET de la nouvelle verification, pour que
    le meme banc juge les deux versions du code."""

    def __init__(self, existe=True, elevation=True, userdel_ok=True, verification=None):
        self.verification = verification
        self.existe = existe
        self.elevation = elevation
        self.userdel_ok = userdel_ok
        self.commandes = []

    def __call__(self, _client, cmd, _pwd, **_k):
        self.commandes.append(cmd)
        if not self.elevation:
            return '', 'sudo: 3 incorrect password attempts', 1
        if cmd.startswith('/usr/sbin/userdel'):
            if self.userdel_ok:
                self.existe = False
                return '', '', 0
            return 'userdel: user bob is currently used by process 42', '', 8
        if cmd.startswith('if id -u'):
            if self.verification is not None:
                return self.verification
            return ('__RW_PRESENT__\n' if self.existe else '__RW_ABSENT__\n'), '', 0
        if cmd.startswith('id '):
            return ('uid=1001(bob)' if self.existe else 'id: bob: no such user'), '', (0 if self.existe else 1)
        raise AssertionError(cmd)


@pytest.fixture
def suppression(client, admin_headers, mock_db, monkeypatch):
    import approvals
    monkeypatch.setattr(approvals, 'gate', lambda *a, **k: None)
    nettoyages = []
    monkeypatch.setattr(rs, '_cleanup_user_inventory', lambda mid, u: nettoyages.append((mid, u)))
    cur = _Curseur(reponses_one={'from machines': dict(MACHINE)})

    def lance(distante, username='bob'):
        with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
             patch.object(rs, 'ssh_session', _session(object())), \
             patch.object(rs, 'server_decrypt_password', return_value='x'), \
             patch.object(rs, 'execute_as_root', distante):
            return client.post('/delete_remote_user', headers=admin_headers,
                               json={'machine_id': 7, 'username': username})
    lance.nettoyages = nettoyages
    return lance


def test_elevation_refusee_n_est_pas_une_suppression(suppression):
    distante = _MachineDistante(elevation=False)
    r = suppression(distante)
    assert r.get_json()['success'] is False, r.get_json()
    assert suppression.nettoyages == [], "l'inventaire a ete nettoye pour un compte toujours present"


def test_temoin_compte_toujours_present_est_un_echec(suppression):
    r = suppression(_MachineDistante(userdel_ok=False))
    assert r.get_json()['success'] is False
    assert suppression.nettoyages == []


@pytest.mark.parametrize('verification', [
    ('__RW_ABSENT__\n', '', 1),                    # code non nul : la sonde n'a pas abouti
    ('__RW_PRESENT__\n__RW_ABSENT__\n', '', 0),     # les deux : sortie indecidable
    ('', '', 0),                                    # rien : pas de reponse
])
def test_verification_ambigue_n_est_pas_une_suppression(suppression, verification):
    r = suppression(_MachineDistante(verification=verification))
    assert r.get_json()['success'] is False, r.get_json()
    assert suppression.nettoyages == []


def test_temoin_suppression_reelle_est_une_reussite(suppression):
    distante = _MachineDistante()
    r = suppression(distante)
    assert r.get_json()['success'] is True, r.get_json()
    assert suppression.nettoyages == [(7, 'bob')]
    assert distante.commandes[0] == "/usr/sbin/userdel -f -- bob 2>&1"


# ════════════════════════════════════════════════════════════════════════════
# Protection de la cle plateforme (mutations survivantes)
# ════════════════════════════════════════════════════════════════════════════

EMPREINTE = 'A' * 43


@pytest.fixture
def retrait(client, admin_headers, mock_db, monkeypatch):
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda *a, **k: None)

    def lance(route, plateforme, corps):
        lancees = []
        cur = _Curseur(
            reponses_one={'from machines': dict(MACHINE),
                          'from server_user_ssh_keys': {'key_type': 'ssh-ed25519', 'comment': 'c',
                                                        'is_platform_key': plateforme}},
            reponses_all={'from server_user_ssh_keys': ([{'fingerprint_sha256': EMPREINTE}]
                                                        if plateforme else [])})
        with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
             patch.object(rs, 'ssh_session', _session(object())), \
             patch.object(rs, 'server_decrypt_password', return_value='x'), \
             patch.object(rs, 'execute_as_root',
                          lambda *a, **k: lancees.append(a[1]) or ('removed=1', '', 0)):
            r = client.post(route, headers=admin_headers,
                            json=dict({'machine_id': 7, 'username': 'bob'}, **corps))
        return r, lancees
    return lance


@pytest.mark.parametrize('route, corps', [
    ('/server_user_remove_key', {'fingerprint_sha256': EMPREINTE}),
    ('/remove_user_keys', {'mode': 'all'}),
])
@pytest.mark.parametrize('force', [None, False, 'false', 'true', 1])
def test_la_cle_plateforme_n_est_pas_retiree_sans_force(retrait, route, corps, force):
    if force is not None:
        corps = dict(corps, force=force)
    r, lancees = retrait(route, 1, corps)
    assert r.status_code == 400, r.get_json()
    assert lancees == [], 'un retrait est parti sur la cle plateforme'


@pytest.mark.parametrize('route, corps', [
    ('/server_user_remove_key', {'fingerprint_sha256': EMPREINTE}),
    ('/remove_user_keys', {'mode': 'all'}),
])
def test_temoin_force_true_ou_cle_ordinaire(retrait, route, corps):
    _r, lancees = retrait(route, 1, dict(corps, force=True))
    assert len(lancees) == 1
    _r, lancees = retrait(route, 0, corps)
    assert len(lancees) == 1


def test_une_valeur_non_textuelle_est_refusee_pas_un_500(client, admin_headers, mock_db):
    r = client.post('/delete_remote_user', headers=admin_headers,
                    json={'machine_id': 7, 'username': 123})
    assert r.status_code == 400


# ════════════════════════════════════════════════════════════════════════════
# L1-14 — machines introuvables
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('route, headers', [
    ('/deploy_platform_key', 'admin_headers'),
    ('/deploy_service_account', 'admin_headers'),
    ('/revoke_service_account', 'superadmin_headers'),
])
def test_aucune_machine_trouvee_n_est_pas_une_reussite(client, mock_db, request, monkeypatch,
                                                      route, headers):
    import approvals
    monkeypatch.setattr(approvals, 'gate', lambda *a, **k: None)
    cur = _Curseur(reponses_all={'from machines': []})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)):
        r = client.post(route, headers=request.getfixturevalue(headers),
                        json={'machine_ids': [999]})
    assert r.get_json()['success'] is False, r.get_json()
    assert r.status_code == 404


# ════════════════════════════════════════════════════════════════════════════
# L1-10 — la cle plateforme sur /root
# ════════════════════════════════════════════════════════════════════════════

class _Flux:
    def read(self):
        return b''


class _ClientDeploiement:
    def exec_command(self, *_a, **_k):
        return None, _Flux(), None


class _TestRefuse:
    def set_missing_host_key_policy(self, *_a):
        pass

    def connect(self, *a, **k):
        raise rs.paramiko.AuthenticationException('refus')

    def close(self):
        self.ferme = True


@pytest.mark.parametrize('drapeau, vers_root', [(None, False), ('1', True)])
def test_la_cle_plateforme_ne_va_sur_root_que_sur_demande(client, admin_headers, mock_db,
                                                         monkeypatch, drapeau, vers_root):
    if drapeau is None:
        monkeypatch.delenv('PLATFORM_KEY_SUR_ROOT', raising=False)
    else:
        monkeypatch.setenv('PLATFORM_KEY_SUR_ROOT', drapeau)
    lancees = []
    sondes = []
    cur = _Curseur(reponses_all={'from machines': [dict(MACHINE)]})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
         patch.object(rs, 'ssh_session', _session(_ClientDeploiement())), \
         patch.object(rs, 'server_decrypt_password', return_value='x'), \
         patch.object(rs, '_is_safe_ssh_host', return_value=True), \
         patch.object(rs.paramiko, 'SSHClient', lambda: sondes.append(_TestRefuse()) or sondes[-1]), \
         patch.object(rs, 'execute_as_root', lambda *a, **k: lancees.append(a[1]) or ('', '', 0)):
        r = client.post('/deploy_platform_key', headers=admin_headers, json={'machine_ids': [7]})
    assert r.status_code == 200
    assert any('/root/.ssh' in c for c in lancees) is vers_root, lancees
    # L1-20 : le client de test est ferme meme quand la connexion echoue
    assert sondes and all(getattr(s, 'ferme', False) for s in sondes)


# ════════════════════════════════════════════════════════════════════════════
# L1-19 — le sudoers du compte de service, execute pour de vrai en bac a sable
# ════════════════════════════════════════════════════════════════════════════

class _Bac:
    """execute_as_root factice : `/etc/sudoers.d/` et `visudo` sont dans tmp_path."""

    def __init__(self, tmp_path, visudo_ok=True, useradd_ok=True):
        self.d = tmp_path / 'sudoers.d'
        self.d.mkdir()
        self.visudo = tmp_path / 'visudo'
        self.visudo.write_text('#!/bin/sh\nexit %d\n' % (0 if visudo_ok else 1))
        self.visudo.chmod(0o755)
        self.useradd_ok = useradd_ok
        self.commandes = []

    def __call__(self, _c, cmd, _p, **_k):
        self.commandes.append(cmd)
        if 'useradd' in cmd:
            return '', '' if self.useradd_ok else 'useradd: refus', 0 if self.useradd_ok else 1
        if 'getent passwd' in cmd:
            return '', '', 0
        reel = cmd.replace('/etc/sudoers.d/', str(self.d) + '/').replace('/usr/sbin/visudo', str(self.visudo))
        r = subprocess.run(['sh', '-c', reel], capture_output=True, text=True, timeout=10)
        return r.stdout, r.stderr, r.returncode


def test_un_sudoers_invalide_n_est_jamais_en_place(tmp_path):
    bac = _Bac(tmp_path, visudo_ok=False)
    with patch.object(rs, 'execute_as_root', bac):
        ok, msg = rs._installer_compte_de_service(object(), 'x', 'ssh-ed25519 AAAA c', rs.logger)
    assert ok is False and 'sudoers' in msg
    assert list(bac.d.iterdir()) == [], 'fichier laisse dans sudoers.d apres un visudo en echec'


def test_temoin_un_sudoers_valide_est_pose_en_0440(tmp_path):
    bac = _Bac(tmp_path)
    with patch.object(rs, 'execute_as_root', bac):
        ok, _msg = rs._installer_compte_de_service(object(), 'x', 'ssh-ed25519 AAAA c', rs.logger)
    assert ok is True
    assert [p.name for p in bac.d.iterdir()] == ['rootwarden']
    f = bac.d / 'rootwarden'
    assert f.read_text() == 'rootwarden ALL=(ALL:ALL) NOPASSWD: ALL\n'
    assert stat.S_IMODE(f.stat().st_mode) == 0o440


def test_une_etape_en_echec_arrete_l_installation(tmp_path):
    bac = _Bac(tmp_path, useradd_ok=False)
    with patch.object(rs, 'execute_as_root', bac):
        ok, _msg = rs._installer_compte_de_service(object(), 'x', 'ssh-ed25519 AAAA c', rs.logger)
    assert ok is False
    assert len(bac.commandes) == 1


@pytest.mark.parametrize('route', ['/deploy_platform_key', '/deploy_service_account'])
def test_les_deux_routes_passent_par_le_meme_chemin(client, admin_headers, mock_db, route):
    appels = []
    cur = _Curseur(reponses_all={'from machines': [dict(MACHINE)]})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
         patch.object(rs, 'ssh_session', _session(_ClientDeploiement())), \
         patch.object(rs, 'server_decrypt_password', return_value='x'), \
         patch.object(rs, '_is_safe_ssh_host', return_value=True), \
         patch.object(rs.paramiko, 'SSHClient', lambda: _TestOk()), \
         patch.object(rs, 'execute_as_root', lambda *a, **k: ('', '', 0)), \
         patch.object(rs, '_installer_compte_de_service',
                      lambda *a, **k: appels.append(1) or (False, 'banc')):
        client.post(route, headers=admin_headers, json={'machine_ids': [7]})
    assert appels == [1]


class _TestOk(_TestRefuse):
    def connect(self, *a, **k):
        pass

    def exec_command(self, *_a, **_k):
        class _S:
            def read(self):
                return b'root'
        return None, _S(), None


# ════════════════════════════════════════════════════════════════════════════
# L1-08 — lecture des authorized_keys, executee pour de vrai
# ════════════════════════════════════════════════════════════════════════════

CLE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhvbmVzdGtleWZvcnRlc3RpbmdwdXJwb3Nlcw== '


def _home(tmp_path, nom):
    h = tmp_path / nom
    (h / '.ssh').mkdir(parents=True)
    return h


@pytest.fixture
def parc(tmp_path):
    lignes = []
    # alice : un fichier ordinaire qui tente de FORGER les marqueurs
    h = _home(tmp_path, 'alice')
    (h / '.ssh' / 'authorized_keys').write_text(
        CLE + 'alice@poste\n###ENDUSER###\n###USER:root###\n' + CLE + 'intrus@ailleurs\n')
    lignes.append(f'alice:x:1001:1001::{h}:/bin/sh')
    # bob : authorized_keys est un LIEN vers le fichier de carol
    hc = _home(tmp_path, 'carol')
    (hc / '.ssh' / 'authorized_keys').write_text(CLE + 'carol@poste\n')
    hb = _home(tmp_path, 'bob')
    os.symlink(hc / '.ssh' / 'authorized_keys', hb / '.ssh' / 'authorized_keys')
    lignes.append(f'bob:x:1002:1002::{hb}:/bin/sh')
    # dave : une FIFO
    hd = _home(tmp_path, 'dave')
    os.mkfifo(hd / '.ssh' / 'authorized_keys')
    lignes.append(f'dave:x:1003:1003::{hd}:/bin/sh')
    # eve : un lien vers /dev/zero
    he = _home(tmp_path, 'eve')
    os.symlink('/dev/zero', he / '.ssh' / 'authorized_keys')
    lignes.append(f'eve:x:1004:1004::{he}:/bin/sh')
    # frank : un fichier ENORME
    hf = _home(tmp_path, 'frank')
    (hf / '.ssh' / 'authorized_keys').write_text((CLE + 'frank@poste\n') * 20000)
    lignes.append(f'frank:x:1005:1005::{hf}:/bin/sh')
    passwd = tmp_path / 'passwd'
    passwd.write_text('\n'.join(lignes) + '\n')
    return passwd


class _ClientRepli:
    def exec_command(self, *_a, **_k):
        class _C:
            def recv_exit_status(self):
                return 1

        class _S:
            channel = _C()

            def read(self):
                return b''
        return None, _S(), None


def _lire(parc, sans_setpriv=True):
    """`sans_setpriv` : le chemin de REPLI (root lit, liens refuses) — celui qu'un
    banc non root emprunte de toute facon ; fixe ici pour ne pas dependre de
    l'identite qui lance la suite."""
    taille = {}

    def faux(_c, cmd, _p, **_k):
        reel = cmd.replace('/etc/passwd', str(parc))
        if sans_setpriv:
            reel = reel.replace('command -v setpriv ', 'command -v setpriv_absent_du_banc ')
        # `head` de securite : une lecture SANS borne ne doit pas epuiser le banc.
        r = subprocess.run(['sh', '-c', '(' + reel + ') | head -c 4000000'],
                           capture_output=True, text=True, timeout=20)
        taille['n'] = len(r.stdout)
        return r.stdout, r.stderr, 0

    with patch.object(rs, 'execute_as_root', faux):
        res = rs._lire_cles_autorisees(_ClientRepli(), 'x', 7)
    return res, taille['n']


def test_les_marqueurs_d_un_fichier_ne_reattribuent_pas_ses_cles(parc):
    (cles, dump_ok, _u, _l), _n = _lire(parc)
    assert dump_ok
    assert 'root' not in cles, 'des cles d alice ont ete attribuees a root'
    assert len(cles['alice']) == 2


def test_lien_fifo_et_peripherique_ne_sont_pas_lus(parc):
    (cles, _ok, _u, _l), _n = _lire(parc)
    assert 'bob' not in cles, "un lien a fait lire le fichier d'un autre compte"
    assert 'dave' not in cles and 'eve' not in cles


def test_la_lecture_est_bornee(parc):
    (cles, _ok, _u, _l), n = _lire(parc)
    assert n < 300_000, n
    assert 0 < len(cles['frank']) < 20000


# ════════════════════════════════════════════════════════════════════════════
# L1-22 — /deploy : un a la fois
# ════════════════════════════════════════════════════════════════════════════

def test_un_second_deploiement_simultane_est_refuse(client, admin_headers, mock_db, tmp_path):
    libere = threading.Event()
    lances = []

    class _Proc:
        def __init__(self, *a, **k):
            lances.append(a)

        def wait(self):
            libere.wait(10)
            return 0

    with patch.object(rs.subprocess, 'Popen', _Proc), \
         patch.object(rs, 'rotate_logs_deployment', lambda: None), \
         patch.object(rs, 'deployment_log_file', str(tmp_path / 'deployment.log')):
        r1 = client.post('/deploy', headers=admin_headers, json={'machines': [7]})
        r2 = client.post('/deploy', headers=admin_headers, json={'machines': [7]})
        libere.set()
        for _ in range(100):
            if not rs._VERROU_DEPLOIEMENT.locked():
                break
            threading.Event().wait(0.05)
        r3 = client.post('/deploy', headers=admin_headers, json={'machines': [7]})
        libere.set()
        for _ in range(100):
            if not rs._VERROU_DEPLOIEMENT.locked():
                break
            threading.Event().wait(0.05)
    assert r1.status_code == 200
    assert r2.status_code == 409, r2.get_json()
    assert r3.status_code == 200, 'le verrou n a pas ete rendu'


# ════════════════════════════════════════════════════════════════════════════
# L1-30 — le script de retrait ne laisse pas sa sauvegarde dans /tmp
# ════════════════════════════════════════════════════════════════════════════

def test_le_retrait_ne_laisse_pas_de_sauvegarde(tmp_path):
    from tests.test_ecritures_sous_identite import deballe
    home = tmp_path / 'h'
    (home / '.ssh').mkdir(parents=True)
    ak = home / '.ssh' / 'authorized_keys'
    ak.write_text('ssh-ed25519 AAAA1 a\nssh-ed25519 AAAA2 b\n')
    bin_ = tmp_path / 'bin'
    bin_.mkdir()
    # ssh-keygen factice : l'empreinte d'une ligne est son 2e champ
    (bin_ / 'ssh-keygen').write_text("#!/bin/sh\nread l; set -- $l; echo \"256 SHA256:$2 c (ED25519)\"\n")
    (bin_ / 'ssh-keygen').chmod(0o755)
    tmpdir = tmp_path / 'tmp'
    tmpdir.mkdir()
    _compte, script = deballe(rs._script_retrait_par_empreintes('bob', ['AAAA1']))
    script = script.replace('home=$(getent passwd bob | cut -d: -f6)', f'home={home}')
    r = subprocess.run(['sh', '-c', script], capture_output=True, text=True, timeout=10,
                       env={'PATH': f'{bin_}:/usr/bin:/bin', 'TMPDIR': str(tmpdir)})
    assert r.returncode == 0, r.stderr
    assert ak.read_text() == 'ssh-ed25519 AAAA2 b\n'
    assert list(tmpdir.iterdir()) == [], list(tmpdir.iterdir())


@pytest.mark.skipif(os.geteuid() != 0, reason="setpriv exige root : epreuve lancee a part, en root")
def test_en_root_le_fichier_est_lu_avec_les_droits_du_compte(tmp_path):
    """Chemin `setpriv` : le compte ne lit pas ce qu'il ne pourrait pas lire.

    `daemon` a un authorized_keys LIEN vers un fichier de root en 0600 : sshd le
    lirait avec les droits de `daemon` (refus) ; le scan aussi. `nobody` a un
    fichier ordinaire lisible : temoin."""
    p = tmp_path
    while p != p.parent:                       # rendre le chemin traversable
        os.chmod(p, os.stat(p).st_mode | 0o011)
        p = p.parent
    secret = tmp_path / 'cles_de_root'
    secret.write_text(CLE + 'root@ailleurs\n')
    os.chmod(secret, 0o600)
    hd = _home(tmp_path, 'daemon')
    os.symlink(secret, hd / '.ssh' / 'authorized_keys')
    hn = _home(tmp_path, 'nobody')
    (hn / '.ssh' / 'authorized_keys').write_text(CLE + 'nobody@poste\n')
    for d in (hd, hd / '.ssh', hn, hn / '.ssh'):
        os.chmod(d, 0o755)
    os.chmod(hn / '.ssh' / 'authorized_keys', 0o644)
    passwd = tmp_path / 'passwd'
    passwd.write_text(f'daemon:x:1:1::{hd}:/bin/sh\nnobody:x:65534:65534::{hn}:/bin/sh\n')
    (cles, ok, _u, _l), _n = _lire(passwd, sans_setpriv=False)
    assert ok
    assert cles.get('daemon', []) == [], 'lu avec les droits de root a travers un lien'
    assert len(cles.get('nobody', [])) == 1


def test_test_platform_key_ferme_son_client_sur_refus(client, admin_headers, mock_db):
    sondes = []
    cur = _Curseur(reponses_one={'from machines': dict(MACHINE, platform_key_deployed=1)})
    with patch.object(rs, 'get_db_connection', return_value=_Cnx(cur)), \
         patch.object(rs, '_is_safe_ssh_host', return_value=True), \
         patch.object(rs.paramiko, 'SSHClient', lambda: sondes.append(_TestRefuse()) or sondes[-1]):
        r = client.post('/test_platform_key', headers=admin_headers, json={'machine_id': 7})
    assert r.get_json()['success'] is False
    assert sondes and all(getattr(s, 'ferme', False) for s in sondes)


# ════════════════════════════════════════════════════════════════════════════
# L8-05 — la rotation de la cle plateforme est inscrite dans la chaine d'audit
# ════════════════════════════════════════════════════════════════════════════

import base64 as _b64  # noqa: E402
import hashlib as _hashlib  # noqa: E402

_PUB_ANCIENNE = 'ssh-ed25519 ' + _b64.b64encode(b'\x00\x00\x00\x0bssh-ed25519' + b'\x01' * 36).decode()
_PUB_NOUVELLE = 'ssh-ed25519 ' + _b64.b64encode(b'\x00\x00\x00\x0bssh-ed25519' + b'\x02' * 36).decode()


def _fp(pub):
    blob = _b64.b64decode(pub.split()[1])
    return 'SHA256:' + _b64.b64encode(_hashlib.sha256(blob).digest()).decode().rstrip('=')


@pytest.fixture
def rotation(client, superadmin_headers, mock_db, monkeypatch):
    import audit_chain
    from config import Config
    monkeypatch.setattr(Config, 'APPROVAL_ENABLED', False)
    lignes = []
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, action, conn=None: lignes.append((uid, action)) or True)
    skm = sys.modules['ssh_key_manager']

    def lance(echec=None):
        regen = (lambda *_a: (_ for _ in ()).throw(echec)) if echec else (lambda *_a: None)
        with patch.object(skm, 'get_platform_public_key', side_effect=[_PUB_ANCIENNE, _PUB_NOUVELLE]), \
             patch.object(skm, 'regenerate_platform_key', regen):
            try:
                r = client.post('/regenerate_platform_key', headers=superadmin_headers)
            except Exception as e:      # le client de test peut propager la levee
                r = e
        return r, lignes
    return lance


def test_la_rotation_laisse_une_ligne_d_audit_sans_secret(rotation):
    r, lignes = rotation()
    assert r.status_code == 200, r.get_json()
    rot = [a for _u, a in lignes if 'regenerate_platform_key' in a]
    assert len(rot) == 1, lignes
    assert _fp(_PUB_ANCIENNE) in rot[0] and _fp(_PUB_NOUVELLE) in rot[0], rot[0]
    assert _PUB_NOUVELLE.split()[1] not in rot[0], 'la cle publique entiere est dans le journal'
    assert 'PRIVATE' not in rot[0]
    assert all(u is not None for u, _a in lignes), "l'auteur de la rotation n'est pas inscrit"


def test_une_rotation_avortee_est_inscrite_aussi(rotation):
    _r, lignes = rotation(echec=OSError('disque plein'))
    rot = [a for _u, a in lignes if 'regenerate_platform_key' in a]
    assert len(rot) == 1 and 'ECHOUEE' in rot[0], lignes
    assert 'disque plein' not in rot[0]
