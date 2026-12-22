"""
Le script temporaire ecrit sur la machine distante — audit du 2026-10-13, B-2.

En mode mot de passe, `_su_exec` et `execute_as_root_stream` ecrivent la
commande dans `/tmp/.rw_*.sh` AVEC L'UMASK PAR DEFAUT, puis `chmod 700`. Entre
les deux, le fichier est lisible par tous les comptes de la machine distante.
Ce n'est pas theorique : `configure_servers.py:928` et `:1100` posent des mots de
passe par `printf '<base64 de compte:mot de passe>' | base64 -d | chpasswd`, qui
passe par ce script.

Depuis l'audit 2026-11-24 (SEC-PY-8), le CONTENU du script arrive sur l'entree
standard de l'ecriture : il n'apparait plus dans `/proc/<pid>/cmdline`, que tout
compte local peut lire. Les deux proprietes sont verifiees ensemble.

Les tests appellent les VRAIES fonctions avec un faux client SSH qui enregistre
la commande d'ecriture, puis fait echouer cette ecriture : aucune connexion.
"""
import importlib.util
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# `conftest.py:74` remplace `ssh_utils` par un MagicMock. Importe par son nom, ce
# test appelait le MOCK : il echouait sur une liste vide, pour une raison sans
# rapport avec le defaut (mesure du 2026-10-13). On charge donc le FICHIER, comme
# `test_ssh_echo_mot_de_passe.py`.
_CHEMIN = Path(__file__).resolve().parents[1] / 'ssh_utils.py'
_spec = importlib.util.spec_from_file_location('ssh_utils_reel_script', _CHEMIN)
ssh_utils = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ssh_utils)


class _Canal:
    def __init__(self, rc):
        self._rc = rc

    def recv_exit_status(self):
        return self._rc


class _Flux:
    def __init__(self, rc=1, contenu=b''):
        self.channel = _Canal(rc)
        self._c = contenu
        self.ecrit = ''

    def read(self):
        return self._c

    def write(self, d):
        self.ecrit += d

    def flush(self):
        pass


class _ClientQuiEnregistre:
    """Enregistre chaque commande ; l'ecriture du script ECHOUE (rc=1)."""

    def __init__(self):
        self.commandes = []
        self.entrees = []

    def exec_command(self, cmd, **_k):
        self.commandes.append(cmd)
        entree = _Flux()
        self.entrees.append(entree)
        return entree, _Flux(rc=1), _Flux(rc=1, contenu=b'refus simule')


def _verifie_ecriture(client, indice):
    ecriture = client.commandes[indice]
    assert ecriture.lstrip().startswith('(umask 077;'), \
        f"le script est cree avec l'umask par defaut : {ecriture[:60]}"
    assert 'cat >' in ecriture, ecriture
    # SEC-PY-8 : le secret est sur l'entree standard, dans AUCUNE commande.
    assert 'echo secret' in client.entrees[indice].ecrit
    assert not any('secret' in c for c in client.commandes), client.commandes


def test_su_exec_ecrit_le_script_sous_umask_077():
    client = _ClientQuiEnregistre()

    ssh_utils._su_exec(client, "echo secret | chpasswd", "mdp-root")

    _verifie_ecriture(client, 0)


def test_le_flux_su_ecrit_le_script_sous_umask_077():
    client = _ClientQuiEnregistre()

    # sudo indisponible (rc=1 sur le sondage) -> repli su -> script temporaire.
    gen = ssh_utils.execute_as_root_stream(client, "echo secret | chpasswd", "mdp-root")
    try:
        next(gen)
    except (StopIteration, Exception):
        pass

    ecritures = [i for i, c in enumerate(client.commandes) if 'cat >' in c]
    assert ecritures, f"aucune ecriture de script observee : {client.commandes}"
    _verifie_ecriture(client, ecritures[0])
