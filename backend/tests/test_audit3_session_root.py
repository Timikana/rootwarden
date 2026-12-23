"""
Audit n°3, P2-02 : un serveur enregistre avec l'utilisateur SSH `root`.

`su` lance par root ne demande aucun mot de passe. Attendre l'invite faisait
echouer tout le deploiement ; envoyer le mot de passe quand meme le donnait a la
commande, qui le recrachait dans sa sortie. La garde de l'audit n°2 reste : sans
invite et sans UID 0 constate, rien n'est envoye.
"""
import subprocess

import pytest

from tests.test_audit2_ssh_utils import _ShellInteractif
from tests.test_su_exec_verdict import MDP, PROMPT, _CanalSu, _Flux, _Horloge, _Select, su


class _Lu(_Flux):
    def __init__(self, texte):
        super().__init__()
        self.texte = texte

    def read(self):
        return self.texte


class _Client:
    """`id -u` rend `uid` ; le shell interactif est celui de l'audit n°2."""

    def __init__(self, uid, shell=None):
        self.uid = uid
        self.shell = shell

    def exec_command(self, cmd, **_k):
        assert cmd == 'id -u', cmd
        if isinstance(self.uid, Exception):
            raise self.uid
        return _Flux(), _Lu(self.uid), _Flux()

    def invoke_shell(self):
        return self.shell


@pytest.fixture
def horloge(monkeypatch):
    h = _Horloge()
    monkeypatch.setattr(su, 'time', h)
    monkeypatch.setattr(su, 'select', _Select(h))
    return h


@pytest.mark.parametrize('lu', [b'0\n', b'Bienvenue 1000\n0\n'], ids=['net', 'bashrc-bavard'])
def test_en_session_root_ni_su_ni_mot_de_passe(horloge, lu):
    shell = _ShellInteractif(su_mode='muet', uid=0)
    assert su._switch_to_root_shell(_Client(lu, shell), MDP) is shell
    assert not any(MDP in e or e.startswith('su') for e in shell.envois), shell.envois


@pytest.mark.parametrize('lu', [b'1000\n', b'', b'introuvable\n', OSError('canal ferme')],
                         ids=['autre-compte', 'vide', 'illisible', 'panne'])
def test_sans_uid_zero_constate_la_garde_de_l_invite_reste(horloge, lu):
    shell = _ShellInteractif(su_mode='absent')
    with pytest.raises(Exception, match='aucune invite'):
        su._switch_to_root_shell(_Client(lu, shell), MDP)
    assert not any(MDP in e for e in shell.envois), shell.envois


def test_temoin_un_compte_ordinaire_passe_toujours_par_su(horloge):
    shell = _ShellInteractif(uid=0)
    assert su._switch_to_root_shell(_Client(b'1000\n', shell), MDP) is shell
    assert shell.envois[:2] == ['su -\n', MDP + '\n']


# ── `_su_exec` : root sans sudo (Debian minimale) ───────────────────────────

class _CanalFermeEnFin(_CanalSu):
    """Canal epuise : chaque lecture vide coute du temps simule, donc une boucle
    d'attente finit sur son delai au lieu de tourner sans fin."""

    def recv(self, n):
        if not self.ev:
            self.h.sleep(0.5)
        return super().recv(n)


class _ClientSu:
    def __init__(self, horloge, monkeypatch, evenements):
        self.h, self.evenements, self.entree, self.script = horloge, evenements, _Flux(), None

        def capture(_c, script, prefixe='rw_'):
            self.script = script
            return '/tmp/.rw_banc.sh', 0, ''

        monkeypatch.setattr(su, '_ecrire_script_distant', capture)
        monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)

    def exec_command(self, cmd, **_k):
        assert cmd.startswith('su root -c')
        r = subprocess.run(['sh', '-c', self.script], capture_output=True, timeout=10)
        sortie = r.stdout.replace(b'\n', b'\r\n')
        return self.entree, _Flux(_CanalFermeEnFin(self.h, self.evenements + [('donnees', sortie)])), _Flux()


def test_su_sans_invite_ne_donne_pas_le_mot_de_passe_a_la_commande(horloge, monkeypatch):
    client = _ClientSu(horloge, monkeypatch, [])
    out, err, code = su._su_exec(client, 'echo fait; exit 3', MDP, timeout=5)
    assert client.entree.ecrit == '', 'le mot de passe root est parti dans l entree de la commande'
    assert (out.strip(), code) == ('fait', 3), (out, err, code)


def test_temoin_su_avec_invite_recoit_le_mot_de_passe(horloge, monkeypatch):
    client = _ClientSu(horloge, monkeypatch, [PROMPT])
    out, _err, code = su._su_exec(client, 'echo fait; exit 3', MDP, timeout=5)
    assert client.entree.ecrit == MDP + '\n'
    assert (out.strip(), code) == ('fait', 3)


# ── Le flux : meme cas ──────────────────────────────────────────────────────

class _ClientFlux:
    """Sans sudo : `sudo ...` echoue ; `id -u` rend l'UID demande."""

    def __init__(self, uid):
        self.uid, self.lances, self.entree = uid, [], _Flux()

    def exec_command(self, cmd, **_k):
        if cmd == 'id -u':
            return _Flux(), _Lu(self.uid), _Flux()
        if cmd.startswith('sudo'):
            f = _Lu(b'')
            f.channel = _Flux(rc=127).channel
            return _Flux(), f, _Lu(b'sudo: command not found\n')
        self.lances.append(cmd)
        return self.entree, _Flux(_CanalSu(_Horloge(), [('donnees', b'sortie\r\n')])), _Flux()


@pytest.mark.parametrize('uid, debut, ecrit', [
    (b'0\n', 'sh -c ', ''), (b'1000\n', 'su root -c ', MDP + '\n'),
], ids=['root', 'temoin-compte-ordinaire'])
def test_flux_sans_sudo(horloge, monkeypatch, uid, debut, ecrit):
    monkeypatch.setattr(su, '_ecrire_script_distant', lambda *a, **k: ('/tmp/.rw_x.sh', 0, ''))
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    client = _ClientFlux(uid)
    texte = ''.join(su.execute_as_root_stream(client, 'dpkg -l', MDP))
    assert 'sortie' in texte and 'code 0' in texte, texte
    assert len(client.lances) == 1 and client.lances[0].startswith(debut), client.lances
    assert client.entree.ecrit == ecrit


# ── `ssh_connection` du deploiement ─────────────────────────────────────────

@pytest.mark.parametrize('uid, ouvert', [(0, True), (1000, False), (None, False)])
def test_root_sans_mot_de_passe_root_enregistre(monkeypatch, uid, ouvert):
    """Le mot de passe root est inutile a une session deja root : le canal est ouvert."""
    import configure_servers as cs

    class C:
        def close(self):
            pass

    client = C()
    monkeypatch.setattr(cs, 'connect_ssh', lambda *a, **k: client)
    monkeypatch.setattr(cs, 'uid_de_session', lambda c: uid)
    monkeypatch.setattr(cs, 'switch_to_root', lambda c, p, logger=None: 'canal root')
    with cs.ssh_connection('192.0.2.7', 'root', 'x', root_password='') as (canal, _c):
        assert canal == ('canal root' if ouvert else client)
