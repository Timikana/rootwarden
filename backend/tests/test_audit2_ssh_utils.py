"""
Audit n°2, lot execution SSH — `ssh_utils.py`.

L1-03  marqueur de fin de `_su_exec` aleatoire par execution
L1-04  root execute une COPIE verifiee du script temporaire, jamais le fichier du compte
L1-09  `_switch_to_root_shell` : mot de passe envoye a l'invite seulement, verdict sur l'UID
L1-13 / L8-17  `_is_safe_ssh_host` juge l'ADRESSE, plus la chaine
L1-17  stdout et stderr lus en meme temps (plus de blocage mutuel)
L1-18  pas de repli `su` quand sudo a bien lance la commande
L1-25  `load_data_from_db` : ni machines ni comptes dans les journaux, curseur ferme
L1-26  le retrait du script temporaire est attendu
SEC-PY-9  `sensible=True` masque la commande dans les journaux (mutation U10)

`conftest.py` remplace `ssh_utils` par un MagicMock : on charge le VRAI fichier.
Les scripts produits sont EXECUTES pour de vrai par `sh` (sans root ni sudo).
"""
import importlib.util
import logging
import os
import shlex
import subprocess
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

_CHEMIN = Path(__file__).resolve().parents[1] / 'ssh_utils.py'
_spec = importlib.util.spec_from_file_location('ssh_utils_reel_audit2', _CHEMIN)
su = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(su)

from tests.test_su_exec_verdict import _CanalSu, _Horloge, _Select, PROMPT  # noqa: E402

MDP = 'mdp-root-de-test'


# ════════════════════════════════════════════════════════════════════════════
# L1-13 / L8-17 — _is_safe_ssh_host
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('hote', [
    '127.0.0.1', '::1',                                  # temoins de l'audit (deja refuses)
    '::ffff:127.0.0.1', '2130706433', '0177.0.0.1', '0x7f000001', '127.1',
    'localhost', 'localhost.', 'LOCALHOST', 'srv.localhost', '[::1]',
    '[::ffff:127.0.0.1]', '169.254.169.254', '::ffff:169.254.169.254',
    '0.0.0.0', '0', '0.1.2.3', '::', 'fe80::1', '224.0.0.1',
])
def test_toute_ecriture_de_la_boucle_locale_est_refusee(hote):
    assert su._is_safe_ssh_host(hote) is False, hote


@pytest.mark.parametrize('hote', [
    '192.0.2.10', '203.0.113.5', '198.51.100.7', '10.0.0.5', '192.168.1.20',
    '2001:db8::1', '[2001:db8::1]',
])
def test_temoin_une_adresse_du_parc_reste_admise(hote):
    assert su._is_safe_ssh_host(hote) is True, hote


@pytest.mark.parametrize('hote', ['2130706433', '0177.0.0.1', '::ffff:127.0.0.1'])
def test_connect_ssh_refuse_avant_toute_connexion(hote, monkeypatch):
    """L8-17 (P18) : retirer l'appel a `_is_safe_ssh_host` de `connect_ssh` survivait."""
    construits = []
    monkeypatch.setattr(su.paramiko, 'SSHClient', lambda: construits.append(1) or pytest.fail('connexion tentee'))
    with pytest.raises(ValueError):
        su.connect_ssh(hote, 'admin', 'x', port=22)
    assert construits == []


def test_un_nom_juge_sur_l_adresse_qu_il_designe(monkeypatch):
    table = {'srv-prod': '192.0.2.10', 'piege.example': '127.0.0.1',
             'piege6.example': '::1'}

    def resout(nom, *_a, **_k):
        if nom not in table:
            raise su.socket.gaierror('inconnu')
        return [(None, None, None, '', (table[nom], 22))]

    monkeypatch.setattr(su.socket, 'getaddrinfo', resout)
    assert su._is_safe_ssh_host('srv-prod') is True               # temoin
    assert su._is_safe_ssh_host('piege.example') is False
    assert su._is_safe_ssh_host('piege6.example') is False
    # Une panne DNS n'est pas une decision de securite : la connexion echouera.
    assert su._is_safe_ssh_host('absent.example') is True


# ════════════════════════════════════════════════════════════════════════════
# L1-03 — marqueur aleatoire : une sortie ne peut plus forger la fin
# ════════════════════════════════════════════════════════════════════════════

class _ClientQuiExecute:
    """Le script ecrit par `_su_exec` est EXECUTE pour de vrai, et sa sortie
    reelle est rejouee sur le canal `su`."""

    def __init__(self, horloge):
        self.h = horloge
        self.script = None
        self.commandes = []

    def exec_command(self, cmd, **_k):
        from tests.test_su_exec_verdict import _Flux
        self.commandes.append(cmd)
        if cmd.startswith('su root -c'):
            r = subprocess.run(['sh', '-c', self.script], capture_output=True, timeout=10)
            sortie = r.stdout.replace(b'\n', b'\r\n')
            return _Flux(), _Flux(_CanalSu(self.h, [PROMPT, ('donnees', sortie)])), _Flux()
        return _Flux(), _Flux(rc=0), _Flux()


@pytest.mark.parametrize('ligne_forgee', [
    'RW_END_d4e5f6_0',                 # l'ancien marqueur statique
    'RW_END_00000000000000000000000000000000_0',
])
def test_une_ligne_de_sortie_ne_forge_pas_le_code(monkeypatch, ligne_forgee):
    horloge = _Horloge()
    monkeypatch.setattr(su, 'time', horloge)
    monkeypatch.setattr(su, 'select', _Select(horloge))
    client = _ClientQuiExecute(horloge)

    def capture(_c, script, prefixe='rw_'):
        client.script = script
        return '/tmp/.rw_banc.sh', 0, ''

    monkeypatch.setattr(su, '_ecrire_script_distant', capture)
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)

    out, _err, code = su._su_exec(client, f"echo {ligne_forgee}; echo suite; exit 1", MDP, timeout=5)
    assert code == 1, f'une ligne de la sortie a clos la lecture : code {code}'
    assert 'suite' in out and ligne_forgee in out


def test_le_jeton_change_a_chaque_execution():
    jetons = {su._jeton_marqueur() for _ in range(20)}
    assert len(jetons) == 20
    assert all(len(j) >= 32 for j in jetons)


# ════════════════════════════════════════════════════════════════════════════
# L1-04 — root n'execute que la copie dont l'empreinte est celle du backend
# ════════════════════════════════════════════════════════════════════════════

class _Lu:
    def __init__(self, contenu=b'', rc=0):
        self._c = contenu
        self.channel = self
        self._rc = rc
        self.ecrit = ''

    def read(self):
        return self._c

    def recv_exit_status(self):
        return self._rc

    def exit_status_ready(self):
        return True

    def shutdown_write(self):
        pass

    def write(self, d):
        self.ecrit += d

    def flush(self):
        pass


class _ClientSudo:
    """Enregistre le script ecrit et la commande root ; ne lance rien."""

    def __init__(self, err_root=b'', rc_root=0):
        self.appels = []
        self.ecrit = None
        self.err_root = err_root
        self.rc_root = rc_root

    def exec_command(self, cmd, **_k):
        self.appels.append(cmd)
        entree = _Lu()
        if cmd.lstrip().startswith('(umask 077;'):
            self.ecrit = entree
            return entree, _Lu(), _Lu()
        if cmd.startswith('sudo '):
            return entree, _Lu(b'', self.rc_root), _Lu(self.err_root)
        return entree, _Lu(), _Lu()

    def commande_root(self):
        return next(c for c in self.appels if c.startswith('sudo '))


def _argv_sans_sudo(commande):
    """`sudo -S -p '' <argv>` -> <argv> : ce que root lancerait."""
    argv = shlex.split(commande)
    assert argv[:4] == ['sudo', '-S', '-p', ''], argv
    return argv[4:]


@pytest.fixture
def script_pose(tmp_path, monkeypatch):
    """execute_as_root sur un client factice ; le script est pose dans tmp_path."""
    chemin = tmp_path / 'rw_script.sh'
    preuve = tmp_path / 'preuve'

    def ecrit(_c, script, prefixe='rw_'):
        chemin.write_text(script)
        return str(chemin), 0, ''

    monkeypatch.setattr(su, '_ecrire_script_distant', ecrit)
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    client = _ClientSudo()
    su.execute_as_root(client, 'echo commande-legitime', MDP)
    return client, chemin, preuve


def test_temoin_le_script_intact_est_execute(script_pose):
    client, _chemin, _preuve = script_pose
    r = subprocess.run(_argv_sans_sudo(client.commande_root()), capture_output=True,
                       text=True, timeout=10, stdin=subprocess.DEVNULL)
    assert r.returncode == 0, r.stderr
    assert 'commande-legitime' in r.stdout


def test_un_script_remplace_apres_ecriture_n_est_pas_execute(script_pose):
    client, chemin, preuve = script_pose
    # Le compte SSH (proprietaire du fichier) le remplace dans la fenetre.
    chemin.write_text(f"touch {preuve}\n")
    r = subprocess.run(_argv_sans_sudo(client.commande_root()), capture_output=True,
                       text=True, timeout=10, stdin=subprocess.DEVNULL)
    assert not preuve.exists(), 'le contenu remplace a ete execute (en root sur la cible)'
    assert r.returncode == 125, (r.returncode, r.stderr)


def test_un_lien_pose_a_la_place_n_est_pas_execute(script_pose, tmp_path):
    client, chemin, preuve = script_pose
    autre = tmp_path / 'autre.sh'
    autre.write_text(f"touch {preuve}\n")
    chemin.unlink()
    os.symlink(autre, chemin)
    r = subprocess.run(_argv_sans_sudo(client.commande_root()), capture_output=True,
                       text=True, timeout=10, stdin=subprocess.DEVNULL)
    assert not preuve.exists()
    assert r.returncode == 125


def test_le_code_de_la_commande_traverse_la_verification(tmp_path, monkeypatch):
    chemin = tmp_path / 's.sh'

    def ecrit(_c, script, prefixe='rw_'):
        chemin.write_text(script)
        return str(chemin), 0, ''

    monkeypatch.setattr(su, '_ecrire_script_distant', ecrit)
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    client = _ClientSudo()
    su.execute_as_root(client, 'exit 7', MDP)
    r = subprocess.run(_argv_sans_sudo(client.commande_root()), capture_output=True,
                       timeout=10, stdin=subprocess.DEVNULL)
    assert r.returncode == 7


def test_aucune_commande_root_ne_lance_le_fichier_du_compte(monkeypatch):
    """Les quatre lanceurs du flux aussi : `sh -c <copie verifiee>`, jamais `sh <chemin>`."""
    monkeypatch.setattr(su, '_ecrire_script_distant',
                        lambda _c, s, prefixe='rw_': ('/tmp/.rw_stream_x.sh', 0, ''))
    monkeypatch.setattr(su.select, 'select', lambda r, w, x, t=None: (r, [], []))
    for methode in ('service_account', 'password'):
        client = _ClientSudo()
        client._rootwarden_auth_method = methode
        list(su.execute_as_root_stream(client, 'dpkg -l', MDP))
        racines = [c for c in client.appels if c.startswith(('sudo ', 'su '))
                   and c not in ('sudo -n true',) and 'rw_stream' in c]
        assert racines, client.appels
        for c in racines:
            assert ' sh /tmp/' not in c, c
            assert 'sha256sum' in c, c


# ════════════════════════════════════════════════════════════════════════════
# L1-18 — sudo a lance la commande : son echec n'est pas « sudo indisponible »
# ════════════════════════════════════════════════════════════════════════════

def _sans_script(monkeypatch):
    monkeypatch.setattr(su, '_ecrire_script_distant',
                        lambda _c, s, prefixe='rw_': ('/tmp/.rw_x.sh', 0, ''))
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    rejeu = []
    monkeypatch.setattr(su, '_su_exec', lambda *a, **k: rejeu.append(a[1]) or ('', '', 0))
    return rejeu


def test_une_commande_qui_ecrit_le_texte_de_sudo_n_est_pas_rejouee(monkeypatch):
    rejeu = _sans_script(monkeypatch)
    err = (su.MARQUEUR_ELEVATION + '\n' + 'sorry, try again\n').encode()
    client = _ClientSudo(err_root=err, rc_root=1)
    _out, err_rendu, code = su.execute_as_root(client, 'commande-qui-echoue', MDP)
    assert rejeu == [], 'la commande a ete REJOUEE par su : double execution'
    assert code == 1
    assert su.MARQUEUR_ELEVATION not in err_rendu
    assert 'sorry, try again' in err_rendu


def test_temoin_sudo_absent_le_repli_su_a_lieu(monkeypatch):
    rejeu = _sans_script(monkeypatch)
    client = _ClientSudo(err_root=b'sh: 1: sudo: not found\n', rc_root=127)
    su.execute_as_root(client, 'commande', MDP)
    assert rejeu == ['commande']


# ════════════════════════════════════════════════════════════════════════════
# L1-17 — stderr plein ne bloque plus la lecture de stdout
# ════════════════════════════════════════════════════════════════════════════

class _FluxCouple:
    """stdout ne se ferme que si stderr a ete lu (fenetre SSH pleine)."""

    def __init__(self, vide):
        self.vide = vide
        self.channel = self

    def recv_exit_status(self):
        return 0

    def exit_status_ready(self):
        return True

    def shutdown_write(self):
        pass

    def write(self, d):
        pass

    def flush(self):
        pass


class _Sortie(_FluxCouple):
    def read(self):
        if not self.vide.wait(3):
            raise AssertionError('blocage mutuel : stderr jamais lu pendant stdout')
        return b'sortie'


class _Erreur(_FluxCouple):
    def read(self):
        self.vide.set()
        return b'x' * 10


class _ClientCouple:
    def __init__(self, methode=''):
        self._rootwarden_auth_method = methode

    def exec_command(self, cmd, **_k):
        if cmd.startswith('sudo '):
            vide = threading.Event()
            return _Lu(), _Sortie(vide), _Erreur(vide)
        return _Lu(), _Lu(), _Lu()


@pytest.mark.parametrize('methode', ['password', 'service_account'])
def test_stdout_et_stderr_sont_lus_ensemble(monkeypatch, methode):
    monkeypatch.setattr(su, '_ecrire_script_distant',
                        lambda _c, s, prefixe='rw_': ('/tmp/.rw_x.sh', 0, ''))
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    out, _err, code = su.execute_as_root(_ClientCouple(methode), 'bavarde', MDP, timeout=5)
    assert out == 'sortie' and code == 0


# ════════════════════════════════════════════════════════════════════════════
# SEC-PY-9 — `sensible=True` : la commande n'est dans AUCUN journal (U10)
# ════════════════════════════════════════════════════════════════════════════

SECRET = 'cGFzc3dvcmQtZGUtdGVzdA'


@pytest.mark.parametrize('rc', [0, 3])
def test_une_commande_sensible_n_est_pas_journalisee(monkeypatch, caplog, rc):
    _sans_script(monkeypatch)
    caplog.set_level(logging.DEBUG)
    su.execute_as_root(_ClientSudo(rc_root=rc), f"printf {SECRET} | chpasswd", MDP,
                       logger=logging.getLogger('banc'), sensible=True)
    assert SECRET not in caplog.text


def test_temoin_une_commande_ordinaire_est_journalisee(monkeypatch, caplog):
    _sans_script(monkeypatch)
    caplog.set_level(logging.DEBUG)
    su.execute_as_root(_ClientSudo(rc_root=0), f"printf {SECRET} | chpasswd", MDP,
                       logger=logging.getLogger('banc'))
    assert SECRET in caplog.text


# ════════════════════════════════════════════════════════════════════════════
# L1-26 — le retrait du script temporaire est ATTENDU
# ════════════════════════════════════════════════════════════════════════════

class _CanalLent:
    def __init__(self, pret_apres):
        self.n = 0
        self.pret_apres = pret_apres
        self.ferme = False
        self.statut_lu = False

    def exit_status_ready(self):
        self.n += 1
        return self.n > self.pret_apres

    def recv_exit_status(self):
        self.statut_lu = True
        return 0

    def close(self):
        self.ferme = True


class _ClientRm:
    def __init__(self, canal):
        self.canal = canal
        self.commandes = []

    def exec_command(self, cmd, **_k):
        self.commandes.append(cmd)
        sortie = _Lu()
        sortie.channel = self.canal
        return _Lu(), sortie, _Lu()


def test_le_retrait_du_script_est_attendu(monkeypatch):
    horloge = _Horloge()
    monkeypatch.setattr(su, 'time', horloge)
    canal = _CanalLent(pret_apres=3)
    client = _ClientRm(canal)
    su._supprimer_script_distant(client, '/tmp/.rw_abc.sh')
    assert client.commandes == ['rm -f /tmp/.rw_abc.sh']
    assert canal.statut_lu, "le rm n'a pas ete attendu"


def test_un_retrait_sans_fin_est_signale_et_borne(monkeypatch, caplog):
    horloge = _Horloge()
    monkeypatch.setattr(su, 'time', horloge)
    canal = _CanalLent(pret_apres=10 ** 9)
    caplog.set_level(logging.WARNING)
    su._supprimer_script_distant(_ClientRm(canal), '/tmp/.rw_abc.sh')
    assert canal.ferme
    assert 'non confirme' in caplog.text
    assert horloge.t - 1_000.0 <= 6


# ════════════════════════════════════════════════════════════════════════════
# L1-09 — _switch_to_root_shell
# ════════════════════════════════════════════════════════════════════════════

class _ShellInteractif:
    """Shell interactif rejoue. `su` : 'ok', 'absent' ; `uid` rendu par `id -u`."""

    def __init__(self, su_mode='ok', uid=0, accueil='Bienvenue # sur srv-prod\r\n$ '):
        self.su_mode = su_mode
        self.uid = uid
        self.envois = []
        self.tampon = accueil.encode()
        self.ferme = False

    def recv_ready(self):
        return bool(self.tampon)

    def recv(self, n):
        d, self.tampon = self.tampon[:n], self.tampon[n:]
        return d

    def send(self, d):
        self.envois.append(d)
        if d == 'su -\n':
            self.tampon += (b'Mot de passe : ' if self.su_mode == 'ok'
                            else b'bash: su: command not found\r\n$ ')
        elif d.startswith('echo __RW_ROOT_'):
            # Echo du terminal (litteral), puis la sortie reelle.
            self.tampon += d.replace('\n', '\r\n').encode()
            self.tampon += d[5:].replace('$(id -u)', str(self.uid)).encode()
        elif d == MDP + '\n':
            self.tampon += b'\r\n# '            # une invite « root » quelconque

    def close(self):
        self.ferme = True


class _ClientShell:
    def __init__(self, shell):
        self.shell = shell

    def invoke_shell(self):
        return self.shell


@pytest.fixture
def horloge_shell(monkeypatch):
    horloge = _Horloge()
    monkeypatch.setattr(su, 'time', horloge)
    return horloge


def test_sans_invite_le_mot_de_passe_n_est_pas_envoye(horloge_shell):
    shell = _ShellInteractif(su_mode='absent')
    with pytest.raises(Exception):
        su._switch_to_root_shell(_ClientShell(shell), MDP)
    assert not any(MDP in e for e in shell.envois), shell.envois


def test_un_dieze_sans_uid_zero_n_est_pas_root(horloge_shell):
    shell = _ShellInteractif(uid=1000)
    with pytest.raises(Exception):
        su._switch_to_root_shell(_ClientShell(shell), MDP)
    assert shell.ferme


def test_temoin_su_reussi_rend_le_canal(horloge_shell):
    shell = _ShellInteractif(uid=0)
    assert su._switch_to_root_shell(_ClientShell(shell), MDP) is shell
    assert shell.envois[:2] == ['su -\n', MDP + '\n']


# ════════════════════════════════════════════════════════════════════════════
# L1-25 — load_data_from_db
# ════════════════════════════════════════════════════════════════════════════

class _Curseur:
    def __init__(self, echoue=False):
        self.echoue = echoue
        self.ferme = False
        self._n = 0

    def execute(self, _q):
        if self.echoue:
            raise RuntimeError('base indisponible')
        self._n += 1

    def fetchall(self):
        if self._n == 1:
            return [{'id': 1, 'name': 'srv-prod', 'ip': '192.0.2.10', 'port': 22,
                     'user': 'admin', 'password': 'aes:CHIFFRE-MACHINE',
                     'root_password': 'aes:CHIFFRE-ROOT'}]
        if self._n == 2:
            return [{'user_id': 1, 'user_name': 'alice', 'active': 1, 'sudo': 0,
                     'machine_id': 1}]
        if self._n == 3:
            return [{'id': 9, 'user_id': 1, 'cle': 'ssh-ed25519 AAAACLE', 'toutes_machines': 1}]
        return []

    def close(self):
        self.ferme = True


class _Connexion:
    def __init__(self, curseur):
        self.c = curseur
        self.ferme = False

    def cursor(self, **_k):
        return self.c

    def close(self):
        self.ferme = True


def test_les_machines_ne_sont_pas_journalisees(monkeypatch, caplog):
    cnx = _Connexion(_Curseur())
    monkeypatch.setattr(su.mysql.connector, 'connect', lambda **k: cnx)
    caplog.set_level(logging.DEBUG)
    machines, users = su.load_data_from_db(logger=logging.getLogger('banc'))
    assert len(machines) == 1 and len(users) == 1          # temoin : le chargement marche
    assert 'CHIFFRE' not in caplog.text
    assert 'AAAACLE' not in caplog.text
    assert cnx.ferme and cnx.c.ferme


def test_le_curseur_est_ferme_sur_exception(monkeypatch):
    cnx = _Connexion(_Curseur(echoue=True))
    monkeypatch.setattr(su.mysql.connector, 'connect', lambda **k: cnx)
    with pytest.raises(RuntimeError):
        su.load_data_from_db(logger=logging.getLogger('banc'))
    assert cnx.c.ferme and cnx.ferme
