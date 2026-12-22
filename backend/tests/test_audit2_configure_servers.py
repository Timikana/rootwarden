"""
Audit n°2, lot C — `configure_servers` (L1-24, et le prereglage `none`).

L1-24  `connect` rejouait quatre fois un echec d'authentification (fail2ban) ;
       `add_to_sudoers` annoncait « Sudoers deploye » sans verifier le `mv` ;
       `cles_pour_machine` acceptait `ssh-dss` et du RSA de toute taille.
§3     la mutation « preset none traite comme un preset a deployer » survivait.
"""
import base64
import logging
import struct

import paramiko
import pytest

import configure_servers as cs


# ── retry : ce qui ne change pas d'une tentative a l'autre n'est pas rejoue ──

class _Cible:
    def __init__(self, exc):
        self.exc = exc
        self.appels = 0
        self.logger = None

    @cs.retry(Exception, tries=4, delay=0, backoff=1)
    def connect(self):
        self.appels += 1
        raise self.exc


@pytest.mark.parametrize('exc', [
    paramiko.AuthenticationException('Authentication failed'),
    ValueError('Host SSH refuse (loopback/link-local)'),
    type('CleHoteChangee', (paramiko.SSHException,), {})('cle changee'),
])
def test_un_echec_d_authentification_n_est_pas_rejoue(exc, monkeypatch):
    monkeypatch.setattr(cs.time, 'sleep', lambda s: None)
    c = _Cible(exc)
    with pytest.raises(type(exc)):
        c.connect()
    assert c.appels == 1, f'{c.appels} tentatives pour {type(exc).__name__}'


def test_temoin_une_panne_transitoire_est_rejouee(monkeypatch):
    monkeypatch.setattr(cs.time, 'sleep', lambda s: None)
    c = _Cible(OSError('Connection reset'))
    with pytest.raises(OSError):
        c.connect()
    assert c.appels == 4


# ── cles_pour_machine : algorithmes et taille RSA ───────────────────────────

def _cle_rsa(bits):
    def chaine(b):
        return struct.pack('>I', len(b)) + b
    n = (1 << (bits - 1)) | 1
    nb = n.to_bytes((bits + 7) // 8 + 1, 'big')   # mpint : octet de tete nul
    blob = chaine(b'ssh-rsa') + chaine(b'\x01\x00\x01') + chaine(nb)
    return 'ssh-rsa ' + base64.b64encode(blob).decode() + ' test'


def _compte(*cles):
    return {'name': 'alice', 'ssh_keys': [{'cle': c, 'toutes': True} for c in cles]}


def test_ssh_dss_n_est_plus_ecrit():
    dss = 'ssh-dss AAAAB3NzaC1kc3MAAACBAP test'
    assert cs.cles_pour_machine(_compte(dss), 1) == []


@pytest.mark.parametrize('bits', [512, 768, 1023])
def test_rsa_trop_court_n_est_pas_ecrit(bits):
    assert cs.cles_pour_machine(_compte(_cle_rsa(bits)), 1) == []


def test_rsa_1024_ecrit_avec_alerte(caplog):
    caplog.set_level(logging.WARNING)
    cle = _cle_rsa(1024)
    assert cs.cles_pour_machine(_compte(cle), 1, logger=logging.getLogger('t')) == [cle]
    assert '1024 bits' in caplog.text


def test_temoin_rsa_2048_et_ed25519_ecrits():
    rsa = _cle_rsa(2048)
    ed = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test'
    assert cs.cles_pour_machine(_compte(rsa, ed), 1) == [rsa, ed]


# ── add_to_sudoers : le `mv` est verifie ─────────────────────────────────────

def _faux_legacy(mv_ok, appels):
    def fake(channel, command, logger=None, **kw):
        appels.append(command)
        if 'visudo -cf' in command:
            return f"{command}\r\nparsed OK\r\n__VISUDO_OK__\r\n"
        if '__RW_""MV_OK__' in command:
            # echo PTY de la commande ; le marqueur REEL seulement si le mv a abouti
            return f"{command}\r\n" + ("__RW_MV_OK__\r\n" if mv_ok else "mv: cannot move\r\n")
        return command
    return fake


@pytest.mark.parametrize('mv_ok', [True, False])
def test_add_to_sudoers_ne_s_annonce_deploye_que_si_le_mv_a_abouti(monkeypatch, caplog, mv_ok):
    appels = []
    monkeypatch.setattr(cs, 'execute_command_as_root', _faux_legacy(mv_ok, appels))
    caplog.set_level(logging.INFO)
    cs.add_to_sudoers(None, 'john', logger=logging.getLogger('t'),
                      policy={'preset': 'read_logs', 'nopasswd': True})
    assert ('Sudoers deploye' in caplog.text) is mv_ok, caplog.text
    # La purge de l'ancien fichier n'a lieu qu'apres une installation reussie.
    assert any('rm -f /etc/sudoers.d/john' == c for c in appels) is mv_ok, appels


# ── configure_user : le prereglage `none` RETIRE le sudo ─────────────────────

def test_preset_none_retire_le_sudo_au_lieu_de_le_deployer(monkeypatch):
    gestes = []
    monkeypatch.setattr(cs, 'add_to_sudoers', lambda *a, **k: gestes.append(('add', k.get('policy'))))
    monkeypatch.setattr(cs, 'remove_from_sudoers', lambda *a, **k: gestes.append(('remove', None)))
    monkeypatch.setattr(cs, 'user_exists', lambda *a, **k: True)
    monkeypatch.setattr(cs, 'deploy_user_config', lambda *a, **k: None)
    conf = cs.ServerConfigurator.__new__(cs.ServerConfigurator)
    conf.machine = {'id': 7, 'name': 'srv'}
    conf.logger = logging.getLogger('t')
    user = {'name': 'alice', 'active': True, 'sudo': True,
            'sudo_policies': {7: {'preset': 'none'}}}
    conf.configure_user(object(), user)
    assert gestes == [('remove', None)], gestes
    # Temoin : un vrai prereglage, meme banc, est deploye.
    gestes.clear()
    user['sudo_policies'] = {7: {'preset': 'read_logs'}}
    conf.configure_user(object(), user)
    assert gestes and gestes[0][0] == 'add', gestes
