"""
Audit n°3, P2-07 : installer sudo jusqu'au bout, et le constater ; et le repli
vers `su` quand sudo refuse, quelle que soit sa langue.

L'installation passait par un shell interactif lu jusqu'a 3 s de silence : le
canal ferme tuait `apt-get`, puis « 'sudo' installé » etait journalise.
"""
import logging
import os
import subprocess

import pytest

from tests.test_audit2_ssh_utils import MDP, _ClientSudo, _Lu, _sans_script, su

PATH_DISTANT = 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Une machine reduite a un `bin/`. `_su_exec` y execute la vraie commande, et rend son vrai code."""
    class _Machine:
        bin = tmp_path / 'bin'
        vus = []
        delai = None

        def exec_command(self, commande, timeout=None):
            self.vus.append(commande)
            r = subprocess.run(['/bin/sh', '-c', commande.replace(PATH_DISTANT, f'PATH={self.bin}')],
                               capture_output=True)
            return _Lu(), _Lu(b'Bienvenue\n' + r.stdout), _Lu()

        def pose(self, nom, corps):
            (self.bin / nom).write_text('#!/bin/sh\n' + corps + '\n')
            (self.bin / nom).chmod(0o755)
    m = _Machine()
    m.vus = []
    m.bin.mkdir()
    for outil in ('sh', 'touch', 'chmod'):
        os.symlink(f'/usr/bin/{outil}', m.bin / outil)

    def su_exec(_client, commande, _mdp, logger=None, timeout=None, **_k):
        m.vus.append(commande)
        m.delai = timeout
        r = subprocess.run(['/bin/sh', '-c', commande], capture_output=True, text=True,
                           env={'PATH': str(m.bin)})
        return r.stdout + r.stderr, '', r.returncode
    monkeypatch.setattr(su, '_su_exec', su_exec)
    return m


APT_QUI_INSTALLE = 'case "$*" in *install*sudo) : > "${0%/*}/sudo"; chmod 755 "${0%/*}/sudo";; esac'


def test_sudo_deja_present_rien_n_est_lance_en_root(machine):
    machine.pose('sudo', 'exit 0')
    su.ensure_sudo_installed(machine, MDP)
    assert len(machine.vus) == 1, machine.vus


def test_sudo_absent_est_installe_et_constate(machine, caplog):
    machine.pose('apt-get', APT_QUI_INSTALLE)
    caplog.set_level(logging.INFO)
    su.ensure_sudo_installed(machine, MDP)
    assert (machine.bin / 'sudo').exists()
    assert "'sudo' installé" in caplog.text
    assert machine.delai >= 300, 'un miroir lent serait encore coupe'


def test_un_depot_en_panne_n_empeche_pas_l_installation(machine):
    machine.pose('apt-get', 'case "$*" in update) exit 100;; esac\n' + APT_QUI_INSTALLE)
    su.ensure_sudo_installed(machine, MDP)
    assert (machine.bin / 'sudo').exists()


@pytest.mark.parametrize('apt, code', [
    ('echo "E: Unable to locate package sudo"; exit 100', 'code 100'),
    ('exit 0', 'code 0'),        # apt dit oui, sudo n'est pas la
    (None, 'apt-get'),           # pas une Debian
])
def test_sans_sudo_au_bout_ce_n_est_pas_un_succes(machine, caplog, apt, code):
    if apt:
        machine.pose('apt-get', apt)
    caplog.set_level(logging.INFO)
    with pytest.raises(RuntimeError, match="sudo n'est pas installe") as e:
        su.ensure_sudo_installed(machine, MDP)
    assert code in str(e.value)
    assert "'sudo' installé" not in caplog.text


def test_une_lecture_vide_n_est_ni_present_ni_absent(monkeypatch):
    class _Muet:
        def exec_command(self, *_a, **_k):
            return _Lu(), _Lu(b''), _Lu()
    with pytest.raises(RuntimeError, match='illisible'):
        su.ensure_sudo_installed(_Muet(), MDP)


# ── Le repli vers `su` ne lit plus le texte de sudo ─────────────────────────

@pytest.mark.parametrize('refus', [
    # sudoers.mo francais : l'accent de « autorisé » faisait rater le motif.
    "Désolé, l'utilisateur admin n'est pas autorisé à exécuter « /usr/bin/sh -c x » en tant que root sur srv-prod.",
    "admin n'est pas autorisé à exécuter sudo sur srv-prod.",
    'il est nécessaire de saisir un mot de passe',
    'Sorry, user admin is not allowed to execute sh as root on srv-prod.',
    "sudo: I'm sorry admin. I'm afraid I can't do that",
    '',
])
def test_un_refus_de_sudo_replie_sur_su_dans_toute_langue(monkeypatch, refus):
    rejeu = _sans_script(monkeypatch)
    su.execute_as_root(_ClientSudo(err_root=refus.encode() + b'\n', rc_root=1), 'commande', MDP)
    assert rejeu == ['commande']


def test_temoin_une_commande_lancee_n_est_jamais_rejouee(monkeypatch):
    rejeu = _sans_script(monkeypatch)
    err = f"{su.MARQUEUR_ELEVATION}\nalice n'est pas autorisé à exécuter sudo\n".encode()
    _o, _e, code = su.execute_as_root(_ClientSudo(err_root=err, rc_root=1), 'commande', MDP)
    assert (rejeu, code) == ([], 1)


def test_temoin_un_succes_n_est_pas_rejoue(monkeypatch):
    rejeu = _sans_script(monkeypatch)
    su.execute_as_root(_ClientSudo(err_root=(su.MARQUEUR_ELEVATION + '\n').encode()), 'commande', MDP)
    assert rejeu == []
