"""
Audit n°3, P2-11 : `AllowUsers` ecrit autrement que dans la page de manuel.

sshd lit ses mots-cles sans casse et accepte `mot=valeur`. `allowusers a b`
etait dit « absent - pas de patch necessaire », succes annonce, compte toujours
refuse. Les commandes sont executees sur un vrai fichier ; `sshd` est un faux
qui relit ce fichier comme `sshd -T` le rend (mot-cle en minuscules, un compte
par ligne).
"""
import logging
import os
import shlex
import subprocess
from unittest.mock import patch

import pytest

import routes.ssh as rs

_SSHD = r'''#!/bin/sh
[ "$1" = -t ] && exit 0
awk '{ sub(/^[ \t]*/, "") } tolower($1) ~ /^allowusers/ { sub(/=/, " "); for (i = 2; i <= NF; i++) print "allowusers " $i }' "$CONF"
'''


@pytest.fixture
def machine(tmp_path):
    conf = tmp_path / 'sshd_config'
    bin_ = tmp_path / 'bin'
    bin_.mkdir()
    for nom, corps in (('sshd', _SSHD), ('systemctl', '#!/bin/sh\nexit 0\n')):
        (bin_ / nom).write_text(corps)
        (bin_ / nom).chmod(0o755)

    def root(_c, commande, _p, **_k):
        reel = commande.replace('/etc/ssh/sshd_config.d', str(tmp_path / 'd')).replace(
            '/etc/ssh/sshd_config', shlex.quote(str(conf)))
        r = subprocess.run(['sh', '-c', reel], capture_output=True, text=True, timeout=20,
                           env={'PATH': f"{bin_}:{os.environ['PATH']}", 'CONF': str(conf)})
        return r.stdout, r.stderr, r.returncode

    def autorise(contenu, nom='rootwarden'):
        conf.write_text(contenu)
        with patch.object(rs, 'execute_as_root', root):
            return rs._ensure_sshd_allows_user(object(), 'x', nom, logging.getLogger('t'))
    autorise.conf = conf
    return autorise


@pytest.mark.parametrize('ligne', ['AllowUsers bob', 'allowusers bob', '\tALLOWUSERS  bob',
                                   'allowusers=bob', 'AllowUsers = bob'])
def test_le_compte_est_ajoute_quelle_que_soit_l_ecriture(machine, ligne):
    modifie, atteste, message = machine(f'Port 22\n{ligne}\nPasswordAuthentication no\n')
    assert (modifie, atteste) == (True, True), message
    assert machine.conf.read_text() == f'Port 22\n{ligne} rootwarden\nPasswordAuthentication no\n'


def test_deja_present_en_minuscules(machine):
    modifie, atteste, message = machine('allowusers bob rootwarden\n')
    assert (modifie, atteste) == (False, True) and 'deja' in message


@pytest.mark.parametrize('contenu', ['Port 22\n', '# allowusers bob\nPort 22\n'],
                         ids=['sans-la-ligne', 'en-commentaire'])
def test_absent_rien_a_faire(machine, contenu):
    """Sain : sans restriction, sshd accepte le compte."""
    modifie, atteste, message = machine(contenu)
    assert (modifie, atteste) == (False, True) and 'absent' in message
    assert machine.conf.read_text() == contenu


def test_une_lecture_refusee_n_est_pas_une_ligne_absente():
    with patch.object(rs, 'execute_as_root', lambda *a, **k: ('', 'elevation refusee', 1)):
        modifie, atteste, message = rs._ensure_sshd_allows_user(object(), 'x', 'bob', logging.getLogger('t'))
    assert (modifie, atteste) == (False, False), message
    assert 'impossible' in message
