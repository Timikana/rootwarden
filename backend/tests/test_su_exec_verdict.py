"""
Le verdict de `_su_exec` (repli `su` d'`execute_as_root`) — audit 2026-11-24, BUG-PY-4.

`_su_exec` rendait `real_code = 0` par defaut, et rendait la sortie brute
avec ce 0 quand les marqueurs `RW_BEGIN` / `RW_END_<code>` manquaient. Deux
chemins y menaient :

- un mot de passe root REFUSE (« su: Authentication failure ») : aucun
  marqueur, code 0 — la commande root n'avait jamais tourne ;
- une commande MUETTE plus de 3 s : la boucle de lecture s'arretait sur le
  silence, avant le marqueur de fin, et rendait 0 quel que soit le vrai code.

Et `recv_exit_status()` attendait sans limite.

Les tests rejouent le canal avec une HORLOGE SIMULEE : un silence de 5 s ou
de plusieurs heures ne coute rien, et un canal qui ne rend jamais son statut
le dit au lieu de bloquer la suite.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# `conftest.py` remplace `ssh_utils` par un MagicMock : on charge le VRAI fichier.
_CHEMIN = Path(__file__).resolve().parents[1] / 'ssh_utils.py'
_spec = importlib.util.spec_from_file_location('ssh_utils_reel_su_exec', _CHEMIN)
su = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(su)

MDP = 'mdp-root-de-test'
PROMPT = ('donnees', b'Mot de passe : ')


class _Horloge:
    def __init__(self):
        self.t = 1_000.0

    def time(self):
        return self.t

    def sleep(self, d):
        self.t += d


class _CanalSu:
    """Canal PTY de `su` rejoue : ('donnees', octets) ou ('silence', secondes)."""

    def __init__(self, horloge, evenements):
        self.h = horloge
        self.ev = list(evenements)
        self.ferme = False

    def _pret(self):
        return bool(self.ev) and self.ev[0][0] == 'donnees'

    def recv(self, _n):
        return self.ev.pop(0)[1] if self._pret() else b''

    def recv_ready(self):
        return self._pret()

    def exit_status_ready(self):
        return not self.ev or self.ferme

    def recv_exit_status(self):
        if not self.exit_status_ready():
            raise AssertionError('recv_exit_status() bloquerait sans limite')
        return 0

    def close(self):
        self.ferme = True


class _Select:
    def __init__(self, horloge):
        self.h = horloge

    def select(self, r, _w, _x, timeout=None):
        # Garde du banc : un code sans borne tournerait ici sans fin (le temps
        # simule avance, le temps reel non). On le fait ECHOUER a la place.
        if self.h.t > 1_000.0 + 100_000:
            raise AssertionError('aucune borne : plus de 100 000 s simulees')
        canal = r[0]
        if canal._pret() or not canal.ev:
            return r, [], []
        _, reste = canal.ev[0]
        pas = min(reste, timeout if timeout is not None else reste)
        self.h.t += pas
        if pas >= reste:
            canal.ev.pop(0)
        else:
            canal.ev[0] = ('silence', reste - pas)
        return [], [], []


class _Flux:
    def __init__(self, canal=None, rc=0):
        self.channel = canal if canal is not None else _CanalFini(rc)
        self.ecrit = ''

    def read(self):
        return b''

    def write(self, d):
        self.ecrit += d

    def flush(self):
        pass


class _CanalFini:
    def __init__(self, rc):
        self._rc = rc

    def recv_exit_status(self):
        return self._rc

    def shutdown_write(self):
        pass


class _Client:
    def __init__(self, canal_su):
        self.canal_su = canal_su
        self.commandes = []
        self.stdin_su = None

    def exec_command(self, cmd, **_k):
        self.commandes.append(cmd)
        if cmd.startswith('su root -c'):
            self.stdin_su = _Flux()
            return self.stdin_su, _Flux(self.canal_su), _Flux()
        return _Flux(), _Flux(rc=0), _Flux()


@pytest.fixture
def rejoue(monkeypatch):
    horloge = _Horloge()
    monkeypatch.setattr(su, 'time', horloge)
    monkeypatch.setattr(su, 'select', _Select(horloge))
    # Le marqueur est aleatoire par execution depuis l'audit n°2 (L1-03) : le
    # banc le fige pour rejouer des sorties ecrites d'avance.
    monkeypatch.setattr(su, '_jeton_marqueur', lambda: 'd4e5f6')

    def joue(evenements, timeout=120):
        canal = _CanalSu(horloge, evenements)
        client = _Client(canal)
        debut = horloge.t
        res = su._su_exec(client, 'faire-quelque-chose', MDP, timeout=timeout)
        return res, canal, client, horloge.t - debut

    return joue


def test_marqueurs_presents_le_vrai_code_est_rendu(rejoue):
    (out, err, code), _c, client, _d = rejoue([
        PROMPT,
        ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\nbonjour\r\nRW_END_d4e5f6_3\r\n'),
    ])
    assert (out, code) == ('bonjour', 3)
    assert client.stdin_su.ecrit == MDP + '\n'


def test_mot_de_passe_refuse_n_est_pas_un_succes(rejoue):
    (out, err, code), _c, _cl, _d = rejoue([
        PROMPT,
        ('donnees', b'\r\nsu: Authentication failure\r\n'),
    ])
    assert code != 0, f'un mot de passe root refuse a rendu le code 0 : {out!r}'
    assert err, 'la cause doit etre dite sur stderr'
    assert MDP not in out


def test_un_silence_de_cinq_secondes_ne_coupe_pas_la_commande(rejoue):
    (out, err, code), _c, _cl, _d = rejoue([
        PROMPT,
        ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\ndebut\r\n'),
        ('silence', 5.0),
        ('donnees', b'fin\r\nRW_END_d4e5f6_7\r\n'),
    ])
    assert code == 7, f'code {code} : la lecture s est arretee sur le silence'
    assert out == 'debut\nfin'


def test_un_code_a_deux_chiffres_coupe_en_deux_morceaux(rejoue):
    (out, err, code), _c, _cl, _d = rejoue([
        PROMPT,
        ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\nx\r\nRW_END_d4e5f6_1'),
        ('silence', 0.2),
        ('donnees', b'2\r\n'),
    ])
    assert code == 12


def test_une_commande_sans_fin_s_arrete_au_delai_et_echoue(rejoue):
    (out, err, code), canal, _cl, duree = rejoue([
        PROMPT,
        ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\npartiel\r\n'),
        ('silence', 10_000.0),
    ], timeout=60)
    assert code != 0
    assert 'delai' in err
    assert out == 'partiel'
    assert duree < 70, f'{duree:.0f} s pour un delai de 60 s'


def test_l_attente_du_statut_est_bornee(rejoue):
    # Le marqueur arrive, puis le canal ne rend JAMAIS son statut.
    (out, err, code), canal, _cl, duree = rejoue([
        PROMPT,
        ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\nok\r\nRW_END_d4e5f6_0\r\n'),
        ('silence', 10_000.0),
    ])
    assert (out, code) == ('ok', 0)
    assert canal.ferme, "le canal qui ne rend pas son statut doit etre ferme"
    assert duree < 10


# ═════════════════════════════════════════════════════════════════════════════
# Le script lui-meme : un `exit` de la commande n'emporte pas le marqueur
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('commande, code', [
    ('echo ok', 0),
    ('exit 0', 0),
    ('exit 4', 4),
    ('set -e\nfalse\necho jamais', 1),
    ('t=$(mktemp) || exit 4; echo x > "$t"; rm -f "$t"; exit 5', 5),
])
def test_le_marqueur_de_fin_porte_le_code_meme_apres_un_exit(rejoue, monkeypatch, tmp_path,
                                                            commande, code):
    """Le script ecrit par `_su_exec`, EXECUTE pour de vrai (sans root ni su).

    Une commande qui porte un `exit` — l'attestation sshd en porte trois —
    sortait avant `echo RW_END_...` : plus de marqueur, donc un echec depuis
    BUG-PY-4, meme pour un `exit 0`. Le sous-shell rend le marqueur
    systematique, avec le vrai code."""
    import subprocess
    ecrits = []

    def capture(client, script, prefixe='rw_'):
        ecrits.append(script)
        return '/tmp/.rw_banc.sh', 0, ''

    monkeypatch.setattr(su, '_ecrire_script_distant', capture)
    monkeypatch.setattr(su, '_supprimer_script_distant', lambda *a, **k: None)
    canal = _CanalSu(su.time, [PROMPT])
    su._su_exec(_Client(canal), commande, MDP, timeout=5)
    assert len(ecrits) == 1

    script = tmp_path / 'script.sh'
    script.write_text(ecrits[0])
    r = subprocess.run(['sh', str(script)], capture_output=True, text=True, timeout=10)

    lignes = r.stdout.splitlines()
    assert lignes[0] == 'RW_BEGIN_d4e5f6'
    assert lignes[-1] == f'RW_END_d4e5f6_{code}', r.stdout
    assert r.returncode == code
    assert 'jamais' not in r.stdout
