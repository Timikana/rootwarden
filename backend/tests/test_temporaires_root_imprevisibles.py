"""
Les fichiers temporaires ecrits par root ont un nom IMPREVISIBLE.

Audit 2026-11-24, SEC-PY-10. Quatre commandes root passaient par un chemin FIXE
dans `/tmp`, dossier ou tout compte local peut creer un fichier :

    fail2ban    /tmp/f2b_tmp                       -> mv sur /etc/fail2ban/jail.local
    iptables    /tmp/_ipt_test.rules               -> iptables-restore --test
    sshd        /tmp/sshd_rw_patch.tmp             -> mv sur sshd_config
                /tmp/rw_sshd_t.out                 -> verdict de l'attestation
    zabbix      /tmp/zabbix-release_latest.deb     -> dpkg -i

Un compte qui pre-cree le fichier en reste proprietaire : root ecrit dedans
(`>` tronque sans changer le proprietaire), le compte en change le contenu avant
le `mv` ou le `dpkg -i`, et c'est SON contenu qui devient la configuration de
sshd, de fail2ban, ou le paquet installe.

Correction : `mktemp` (nom aleatoire, cree en 0600 par root, refuse un nom deja
pris). Pour fail2ban le temporaire vit a cote de sa cible ; pour sshd le contenu
est recopie DANS le fichier existant, qui garde proprietaire et droits.

Les tests composent les commandes par le vrai code, puis les EXECUTENT dans un
dossier jetable (`TMPDIR`), avec de faux binaires quand la commande en appelle
un qu'on ne peut pas lancer ici (`iptables-restore`, `sshd`, `dpkg`, `wget`).
Aucune machine n'est jointe.
"""
import os
import shlex
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

import fail2ban_manager as f2b
from tests.banc_fail2ban import installe
from tests.test_supervision_deploiement import banc, deploie  # noqa: F401 (fixture)


def _executer(commande, dossier, chemin_binaires=None, env_en_plus=None):
    """Lance `commande` sous `sh -c`, TMPDIR pointant dans `dossier`."""
    tmpdir = dossier / 'tmp'
    tmpdir.mkdir(exist_ok=True)
    env = {'TMPDIR': str(tmpdir), 'LC_ALL': 'C',
           'PATH': (f'{chemin_binaires}:' if chemin_binaires else '') + os.environ.get('PATH', '/usr/bin:/bin')}
    env.update(env_en_plus or {})
    r = subprocess.run(['sh', '-c', commande], env=env, capture_output=True, text=True, timeout=30)
    return r, tmpdir


def _binaire(dossier, nom, corps):
    dossier.mkdir(exist_ok=True)
    p = dossier / nom
    p.write_text('#!/bin/sh\n' + corps + '\n')
    p.chmod(0o755)
    return p


# ═════════════════════════════════════════════════════════════════════════════
# fail2ban : la liste blanche
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('avant', ['[DEFAULT]\nbantime = 600\n', '[sshd]\nenabled = true\n', None],
                         ids=['avec_default', 'sans_default', 'sans_fichier'])
def test_fail2ban_l_ecriture_s_execute_et_ne_laisse_rien(tmp_path, monkeypatch, avant):
    """Executee pour de vrai : aucun chemin fixe dans /tmp, aucun temporaire qui
    reste, et un fichier lisible quand il est cree."""
    machine = installe(monkeypatch, tmp_path)
    if avant:
        machine.jail_local.write_text(avant)
    f2b.manage_whitelist(object(), 'mot-de-passe', 'add', '192.0.2.7')

    commandes = [c.replace(str(tmp_path), '') for c in machine.commandes]
    assert any('mktemp' in c for c in commandes), 'aucune ecriture : le banc ne mesure rien'
    assert not [c for c in commandes if '/tmp/' in c], commandes
    contenu = machine.jail_local.read_text()
    assert 'ignoreip = 127.0.0.1/8 ::1 192.0.2.7' in contenu
    assert contenu.count('[DEFAULT]') == 1
    assert set((avant or '').splitlines()) <= set(contenu.splitlines())
    assert stat.S_IMODE(machine.jail_local.stat().st_mode) == 0o644
    assert sorted(p.name for p in machine.f.iterdir()) == ['jail.d', 'jail.local']


# ═════════════════════════════════════════════════════════════════════════════
# iptables : la validation a blanc
# ═════════════════════════════════════════════════════════════════════════════

REGLES = '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 192.0.2.0/24 -j ACCEPT\nCOMMIT\n'


@pytest.fixture
def faux_iptables_restore(tmp_path):
    """Recopie le fichier recu, et rend le code de `IPT_CODE`."""
    binaires = tmp_path / 'bin'
    _binaire(binaires, 'iptables-restore',
             f'[ "$1" = --test ] || exit 99\n'
             f'echo "$2" > {shlex.quote(str(tmp_path / "chemin_recu"))}\n'
             f'cat "$2" > {shlex.quote(str(tmp_path / "contenu_recu"))}\n'
             f'echo "iptables-restore: ligne 3 refusee"\n'
             f'exit "${{IPT_CODE:-0}}"')
    return binaires


def test_iptables_la_commande_n_a_plus_de_chemin_fixe():
    import inspect
    from routes import iptables as ipt
    commande = ipt._commande_test_regles(REGLES)
    assert '/tmp/' not in commande
    assert 'mktemp' in commande
    # la route passe bien par cette fonction, et par elle seule
    source = inspect.getsource(ipt.validate_iptables)
    assert '_commande_test_regles(rules_v4)' in source
    assert '/tmp/' not in source


@pytest.mark.parametrize('code', [0, 2])
def test_iptables_le_test_s_execute_et_rend_le_code(tmp_path, faux_iptables_restore, code):
    from routes import iptables as ipt

    r, tmpdir = _executer(ipt._commande_test_regles(REGLES), tmp_path,
                          chemin_binaires=faux_iptables_restore,
                          env_en_plus={'IPT_CODE': str(code)})

    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == f'EXIT_CODE={code}'
    assert 'ligne 3 refusee' in r.stdout
    assert (tmp_path / 'contenu_recu').read_text() == REGLES
    recu = (tmp_path / 'chemin_recu').read_text().strip()
    assert recu.startswith(str(tmpdir) + '/'), recu
    assert list(tmpdir.iterdir()) == [], 'le fichier de regles est reste'


# ═════════════════════════════════════════════════════════════════════════════
# sshd : le patch AllowUsers et son attestation
# ═════════════════════════════════════════════════════════════════════════════

SSHD_CONFIG = '/etc/ssh/sshd_config'


class SshdFactice:
    """`execute_as_root` de `routes.ssh` : AllowUsers present, tout reussit."""

    def __init__(self):
        self.commandes = []

    def __call__(self, client, commande, mot_de_passe, logger=None, **kw):
        self.commandes.append(commande)
        if commande.startswith('grep -rEH'):
            return (f'{SSHD_CONFIG}:AllowUsers bob\n', '', 0)
        return ('', '', 0)

    def une(self, motif):
        trouvees = [c for c in self.commandes if motif in c]
        assert len(trouvees) == 1, (motif, self.commandes)
        return trouvees[0]


@pytest.fixture
def sshd_commandes():
    import logging
    from routes import ssh as routes_ssh
    faux = SshdFactice()
    with patch.object(routes_ssh, 'execute_as_root', side_effect=faux):
        modifie, atteste, _ = routes_ssh._ensure_sshd_allows_user(
            object(), 'mot-de-passe', 'rootwarden', logging.getLogger('test'))
    assert (modifie, atteste) == (True, True)
    return faux


def test_sshd_aucun_chemin_fixe_dans_tmp(sshd_commandes):
    assert not [c for c in sshd_commandes.commandes if '/tmp/' in c], sshd_commandes.commandes


def test_sshd_le_patch_s_execute_et_garde_proprietaire_et_droits(tmp_path, sshd_commandes):
    config = tmp_path / 'sshd_config'
    config.write_text('Port 22\nAllowUsers bob\nPasswordAuthentication no\n')
    config.chmod(0o600)
    inode = config.stat().st_ino
    commande = sshd_commandes.une('awk -v u=').replace(SSHD_CONFIG, str(config))

    r, tmpdir = _executer(commande, tmp_path)

    assert r.returncode == 0, r.stderr
    assert config.read_text() == 'Port 22\nAllowUsers bob rootwarden\nPasswordAuthentication no\n'
    assert stat.S_IMODE(config.stat().st_mode) == 0o600
    assert config.stat().st_ino == inode, 'le fichier a ete remplace, pas reecrit'
    assert list(tmpdir.iterdir()) == []


def test_sshd_un_patch_en_echec_rend_un_code_non_nul(tmp_path, sshd_commandes):
    commande = sshd_commandes.une('awk -v u=').replace(SSHD_CONFIG, str(tmp_path / 'absent'))
    r, tmpdir = _executer(commande, tmp_path)
    assert r.returncode != 0
    assert not (tmp_path / 'absent').exists()
    assert list(tmpdir.iterdir()) == []


@pytest.mark.parametrize('sortie, code_sshd, attendu', [
    ('port 22\nallowusers bob rootwarden\n', 0, 0),
    ('port 22\nallowusers bob\n', 0, 5),
    ('', 1, 4),
])
def test_sshd_l_attestation_s_execute(tmp_path, sshd_commandes, sortie, code_sshd, attendu):
    binaires = tmp_path / 'bin'
    _binaire(binaires, 'sshd', f'[ "$1" = -T ] || exit 99\nprintf %s {shlex.quote(sortie)}\nexit {code_sshd}')

    r, tmpdir = _executer(sshd_commandes.une('sshd -T'), tmp_path, chemin_binaires=binaires)

    assert r.returncode == attendu, (r.stdout, r.stderr)
    assert list(tmpdir.iterdir()) == []


# ═════════════════════════════════════════════════════════════════════════════
# zabbix : le paquet du depot
# ═════════════════════════════════════════════════════════════════════════════

def _commande_depot(client, admin_headers, banc):
    banc['scripte'].codes_flux = [0, 0, 0]
    deploie(client, admin_headers)
    commande = banc['scripte'].commandes_flux[0]
    assert 'dpkg -i' in commande, commande
    return commande


def test_zabbix_le_paquet_n_a_plus_de_chemin_fixe(client, admin_headers, mock_db, banc):  # noqa: F811
    commande = _commande_depot(client, admin_headers, banc)
    assert '/tmp/' not in commande
    assert 'mktemp' in commande


@pytest.mark.parametrize('code_dpkg', [0, 1])
def test_zabbix_la_commande_s_execute(tmp_path, client, admin_headers, mock_db, banc, code_dpkg):  # noqa: F811
    """Executee avec de FAUX `apt-get`, `wget`, `fuser`, `dpkg`, `mv` et `rm` :
    rien ne touche le systeme. `wget` et `dpkg` doivent recevoir le MEME
    fichier, le code de `dpkg` doit ressortir, et le paquet ne doit pas rester."""
    commande = _commande_depot(client, admin_headers, banc)
    binaires = tmp_path / 'bin'
    trace = shlex.quote(str(tmp_path / 'trace'))
    _binaire(binaires, 'apt-get', 'exit 0')
    _binaire(binaires, 'mv', 'exit 1')
    _binaire(binaires, 'fuser', 'exit 1')
    _binaire(binaires, 'wget', f'while [ $# -gt 1 ]; do [ "$1" = -O ] && {{ echo "wget $2" >> {trace}; echo paquet > "$2"; }}; shift; done')
    _binaire(binaires, 'dpkg', f'for a; do f=$a; done; echo "dpkg $f" >> {trace}; exit {code_dpkg}')
    # `rm` reel, mais seulement sous le TMPDIR du banc ; ailleurs il ne fait rien
    _binaire(binaires, 'rm', 'for a; do case "$a" in "$TMPDIR"/*) /bin/rm -f -- "$a" ;; esac; done; exit 0')

    r, tmpdir = _executer(commande, tmp_path, chemin_binaires=binaires)

    assert (r.returncode == 0) == (code_dpkg == 0), (r.returncode, r.stderr)
    lignes = (tmp_path / 'trace').read_text().split()
    assert lignes[0] == 'wget' and lignes[2] == 'dpkg', lignes
    assert lignes[1] == lignes[3], 'wget et dpkg ne visent pas le meme fichier'
    assert lignes[1].startswith(str(tmpdir) + '/') and lignes[1].endswith('.deb')
    assert list(tmpdir.iterdir()) == [], 'le paquet telecharge est reste'
