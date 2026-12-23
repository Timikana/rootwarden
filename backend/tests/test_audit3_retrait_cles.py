"""
Audit n°3, P2-01 : retirer UNE cle ne doit en toucher aucune autre.

Le script reel est execute par `sh` sur un vrai fichier. `echo` de dash
interprete `\\c` et `\\n` : un commentaire de cle `corp\\charles` faisait
disparaitre la cle suivante, dont celle de la plateforme.
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
from unittest.mock import patch

import pytest

import routes.ssh as rs
from tests.test_ecritures_sous_identite import deballe


def _cle(n, commentaire, options=''):
    blob = (len(b'ssh-ed25519').to_bytes(4, 'big') + b'ssh-ed25519'
            + (32).to_bytes(4, 'big') + bytes([n]) * 32)
    empreinte = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    ligne = f"{options}ssh-ed25519 {base64.b64encode(blob).decode()} {commentaire}".rstrip()
    return ligne, empreinte


A_RETIRER, FP_A = _cle(1, 'cle-a-retirer')
WINDOWS, _ = _cle(2, r'corp\charles@PC-12')          # `\c` : dash coupe la sortie
SAUT, _ = _cle(3, r'corp\nadia@PC-13 \t 100% \\')     # `\n`, `\t`, `%`, `\\`
OPTIONS, _ = _cle(4, 'sauvegarde', options='from="192.0.2.0/24",no-pty ')
PLATEFORME, FP_P = _cle(9, 'rootwarden-platform')

# Le vrai `ssh-keygen` quand la machine l'a ; sinon le meme calcul, la meme
# forme de sortie (`256 SHA256:<empreinte> <commentaire> (ED25519)`).
_KEYGEN = f'''#!{sys.executable}
import base64, hashlib, sys
n = 0
for l in sys.stdin.read().splitlines():
    m = l.split()
    i = next((k for k, x in enumerate(m) if x.startswith("ssh-")), None)
    if l.startswith("#") or i is None or i + 1 >= len(m):
        continue
    try:
        b = base64.b64decode(m[i + 1], validate=True)
    except Exception:
        continue
    print("256 SHA256:" + base64.b64encode(hashlib.sha256(b).digest()).decode().rstrip("="),
          " ".join(m[i + 2:]) or "no comment", "(ED25519)")
    n += 1
sys.exit(0 if n else 255)
'''


@pytest.fixture
def machine(tmp_path):
    """Lance le script de retrait sur un vrai `authorized_keys`."""
    ssh = tmp_path / 'home' / '.ssh'
    ssh.mkdir(parents=True)
    outils = tmp_path / 'bin'
    outils.mkdir()
    if not shutil.which('ssh-keygen'):
        (outils / 'ssh-keygen').write_text(_KEYGEN)
        (outils / 'ssh-keygen').chmod(0o755)

    class M:
        ak = ssh / 'authorized_keys'
        bin = outils

        def outil(self, nom, corps):
            (outils / nom).write_text('#!/bin/sh\n' + corps)
            (outils / nom).chmod(0o755)

        def lance(self, commande):
            _compte, script = deballe(commande)
            reel = script.replace('$(getent passwd bob | cut -d: -f6)', str(tmp_path / 'home'))
            assert reel != script
            return subprocess.run(['sh', '-c', reel], capture_output=True, text=True, timeout=30,
                                  env={'PATH': f"{outils}:{os.environ['PATH']}"})

        def retire(self, *empreintes):
            return self.lance(rs._script_retrait_par_empreintes('bob', list(empreintes)))

        def restes(self):
            return sorted(p.name for p in ssh.iterdir() if p.name != 'authorized_keys')

    return M()


@pytest.mark.parametrize('piege', [WINDOWS, SAUT], ids=['antislash-c', 'antislash-n'])
def test_les_autres_cles_sont_gardees_a_l_octet(machine, piege):
    machine.ak.write_text('\n'.join(['# en-tete \\c garde', A_RETIRER, piege, OPTIONS, PLATEFORME]) + '\n')
    r = machine.retire(FP_A)
    assert r.returncode == 0, r.stderr
    assert 'removed=1' in r.stdout
    assert machine.ak.read_text() == '\n'.join(['# en-tete \\c garde', piege, OPTIONS, PLATEFORME]) + '\n'
    assert machine.restes() == []


def test_derniere_ligne_sans_saut_et_doublon(machine):
    """Sain : la cle visee figure deux fois, le fichier finit sans saut de ligne."""
    machine.ak.write_text('\n'.join([A_RETIRER, '', PLATEFORME, A_RETIRER]))
    r = machine.retire(FP_A)
    assert r.returncode == 0 and 'removed=2' in r.stdout, r.stderr
    assert machine.ak.read_text() == PLATEFORME + '\n'


def test_retirer_la_derniere_cle_du_fichier(machine):
    machine.ak.write_text(A_RETIRER + '\n')
    r = machine.retire(FP_A)
    assert r.returncode == 0 and 'removed=1' in r.stdout, r.stderr
    assert machine.ak.read_text() == ''


def test_retirer_la_cle_de_plateforme_quand_elle_est_visee(machine):
    """Sain : avec `force`, l'operateur la vise ; le controle ne s'y oppose pas."""
    machine.ak.write_text(WINDOWS + '\n' + PLATEFORME + '\n')
    r = machine.retire(FP_P)
    assert r.returncode == 0, r.stderr
    assert machine.ak.read_text() == WINDOWS + '\n'


# Un `mv` qui abime le fichier pose : ce que le controle APRES ecriture doit voir.
_MV_ABIME = '''/bin/mv "$@" || exit $?
for d; do :; done
[ -e "{temoin}" ] && exit 0
: > "{temoin}"
/bin/grep -v rootwarden-platform "$d" > "$d.x"; /bin/cat "$d.x" > "$d"; /bin/rm -f "$d.x"
'''


def test_un_resultat_faux_remet_le_fichier_d_origine(machine, tmp_path):
    origine = '\n'.join([A_RETIRER, WINDOWS, PLATEFORME]) + '\n'
    machine.ak.write_text(origine)
    machine.outil('mv', _MV_ABIME.format(temoin=tmp_path / 'deja'))
    r = machine.retire(FP_A)
    assert r.returncode == 5, (r.returncode, r.stdout, r.stderr)
    assert 'removed=' not in r.stdout
    assert machine.ak.read_text() == origine
    assert machine.restes() == []


def test_si_la_remise_echoue_la_sauvegarde_est_gardee(machine, tmp_path):
    origine = '\n'.join([A_RETIRER, PLATEFORME]) + '\n'
    machine.ak.write_text(origine)
    machine.outil('mv', f'[ -e "{tmp_path}/deja" ] && exit 1\n'
                  + _MV_ABIME.format(temoin=tmp_path / 'deja'))
    r = machine.retire(FP_A)
    assert r.returncode == 6, (r.returncode, r.stderr)
    (garde,) = machine.restes()
    assert (machine.ak.parent / garde).read_text() == origine


@pytest.mark.skipif(os.geteuid() == 0, reason='root ecrit partout')
def test_dossier_non_inscriptible_le_fichier_est_intact(machine):
    machine.ak.write_text(A_RETIRER + '\n' + PLATEFORME + '\n')
    machine.ak.parent.chmod(0o555)
    try:
        r = machine.retire(FP_A)
    finally:
        machine.ak.parent.chmod(0o755)
    assert r.returncode == 4, (r.returncode, r.stderr)
    assert machine.ak.read_text() == A_RETIRER + '\n' + PLATEFORME + '\n'


@pytest.mark.skipif(os.geteuid() == 0, reason='root ecrit partout')
def test_vidage_impossible_n_est_pas_dit_intact_pour_une_autre_raison(machine):
    """Le code du shell (2) se lisait « aucune cle visee trouvee »."""
    machine.ak.write_text(PLATEFORME + '\n')
    machine.ak.chmod(0o444)
    r = machine.lance(rs._script_vidage_complet('bob'))
    assert r.returncode == 4, (r.returncode, r.stderr)
    assert machine.ak.read_text() == PLATEFORME + '\n'


# ── Ce que la route en dit ──────────────────────────────────────────────────

def _retire_par_la_route(client, admin_headers, mock_db, retour):
    lignes = iter([
        {'id': 7, 'name': 'srv-prod', 'ip': '192.0.2.7', 'port': 22, 'user': 'u',
         'password': '', 'root_password': '', 'service_account_deployed': 1},
        {'key_type': 'ssh-ed25519', 'comment': 'x', 'is_platform_key': 0},
    ])
    requetes = []

    class _Cur:
        rowcount = 1

        def execute(self, sql, params=()):
            requetes.append(sql)

        def fetchone(self):
            return next(lignes, None)

    class _Conn:
        def cursor(self, **_k):
            return _Cur()

        def commit(self):
            pass

        def close(self):
            pass

    with patch.object(rs, 'get_db_connection', lambda: _Conn()), \
         patch.object(rs, 'ssh_session'), \
         patch.object(rs, 'execute_as_root', lambda *a, **k: retour):
        r = client.post('/server_user_remove_key', headers=admin_headers,
                        json={'machine_id': 7, 'username': 'bob', 'fingerprint_sha256': FP_A})
    return r, requetes


@pytest.mark.accorde('can_manage_remote_users')
@pytest.mark.parametrize('code, attendu', [
    (4, 'INTACT'), (5, "fichier d'origine a ete remis"), (6, "n'a pas pu etre remis"),
])
def test_un_retrait_non_controle_est_un_echec_dit(client, admin_headers, mock_db, code, attendu):
    r, requetes = _retire_par_la_route(client, admin_headers, mock_db, ('', '', code))
    corps = r.get_json()
    assert r.status_code == 500 and corps['success'] is False
    assert attendu in corps['message']
    assert not any('DELETE FROM server_user_ssh_keys' in q for q in requetes)


@pytest.mark.accorde('can_manage_remote_users')
def test_une_elevation_refusee_n_est_pas_dite_fichier_absent(client, admin_headers, mock_db):
    """Le code 1 est aussi celui d'un mot de passe root refuse."""
    r, _ = _retire_par_la_route(client, admin_headers, mock_db,
                                ('', '_su_exec : marqueur de fin absent', 1))
    assert 'marqueur de fin absent' in r.get_json()['message']
    assert 'authorized_keys' not in r.get_json()['message']


# ── Le releve des cles : le nom de compte n'est pas interprete non plus ─────

def test_un_nom_de_compte_a_antislash_garde_ses_cles_au_releve(tmp_path):
    from tests.test_audit2_routes_ssh import CLE, _home, _lire
    h = _home(tmp_path, 'charles')
    (h / '.ssh' / 'authorized_keys').write_text(CLE + 'charles@poste\n')
    passwd = tmp_path / 'passwd'
    passwd.write_text('corp\\charles' + f':x:1001:1001::{h}:/bin/sh\n')
    (cles, ok, _u, _l), _n = _lire(passwd)
    assert ok and list(cles) == ['corp\\charles'], cles


@pytest.mark.accorde('can_manage_remote_users')
def test_une_trace_impossible_n_est_pas_dite_erreur_ssh(client, admin_headers, mock_db):
    """La cle est deja retiree : dire « Erreur SSH » ferait recommencer le geste."""
    def refuse(*_a, **_k):
        raise RuntimeError('verrou du journal')

    with patch('audit_chain.journalise', refuse):
        r, _ = _retire_par_la_route(client, admin_headers, mock_db, ('removed=1', '', 0))
    corps = r.get_json()
    assert r.status_code == 500 and corps['success'] is False and corps['retiree'] is True
    assert 'a bien ete retiree' in corps['message'] and 'Erreur SSH' not in corps['message']
