"""
Audit n°2, L1-07 / L1-28 — l'audit sshd lit ce que sshd lit, et ses correctifs
ecrivent la ou sshd les retient.

Les commandes de `apply_fix` et `toggle_directive` sont EXECUTEES pour de vrai
(`sh`, `sed` GNU) sur une copie de `sshd_config` dans `tmp_path` : le test juge
le fichier obtenu, pas le texte de la commande. Seul `sshd -t` et le
rechargement sont simules.
"""
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ssh_audit as sa  # noqa: E402


# ════════════════════════════════════════════════════════════════════════════
# Parseur
# ════════════════════════════════════════════════════════════════════════════

def _critiques(texte):
    return {f['key'] for f in sa.audit_sshd_config(texte)['findings'] if f['severity'] == 'critical'}


@pytest.mark.parametrize('texte', [
    'permitrootlogin yes\n',                         # casse
    'PermitRootLogin=yes\n',                         # Mot=valeur
    'PermitRootLogin = yes\n',
    'PERMITROOTLOGIN "yes"\n',
])
def test_les_ecritures_que_sshd_lit_sont_lues(texte):
    assert 'PermitRootLogin' in _critiques(texte), texte


def test_temoin_une_configuration_saine_est_conforme():
    assert _critiques('PermitRootLogin no\nPermitEmptyPasswords no\n') == set()


def test_un_bloc_match_n_est_pas_la_configuration_globale():
    # Global : yes. Le `no` du bloc ne vaut que pour 192.0.2.0/24.
    texte = 'Match Address 192.0.2.0/24\n    PermitRootLogin no\n'
    assert sa._parse_sshd_config(texte).get('PermitRootLogin') is None
    texte = 'PermitRootLogin no\nMatch User admin\n    PermitRootLogin yes\n'
    assert sa._parse_sshd_config(texte)['PermitRootLogin'] == 'no'


def test_la_premiere_valeur_gagne():
    assert sa._parse_sshd_config('MaxAuthTries 3\nMaxAuthTries 9\n')['MaxAuthTries'] == '3'


# ════════════════════════════════════════════════════════════════════════════
# Include developpe a sa place
# ════════════════════════════════════════════════════════════════════════════

def test_un_include_en_tete_l_emporte_sur_le_fichier_principal(monkeypatch):
    principal = 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n'
    inclus = 'PermitRootLogin yes\n'

    def faux(_c, cmd, _p, **_k):
        if cmd.startswith('cat /etc/ssh/sshd_config '):
            return principal, '', 0
        if cmd.startswith('cat /etc/ssh/sshd_config.d/'):
            return inclus, '', 0
        raise AssertionError(cmd)

    monkeypatch.setattr(sa, 'execute_as_root', faux)
    texte = sa.get_sshd_config(object(), 'x')
    assert 'PermitRootLogin' in _critiques(texte), texte
    # la ligne Include reste, le contenu suit A SA PLACE
    lignes = texte.splitlines()
    assert lignes[0].startswith('Include ')
    assert lignes.index('PermitRootLogin yes') < lignes.index('PermitRootLogin no')


def test_temoin_un_include_sans_la_directive_laisse_le_principal_decider(monkeypatch):
    def faux(_c, cmd, _p, **_k):
        if cmd.startswith('cat /etc/ssh/sshd_config '):
            return 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n', '', 0
        return 'X11Forwarding no\n', '', 0

    monkeypatch.setattr(sa, 'execute_as_root', faux)
    assert 'PermitRootLogin' not in _critiques(sa.get_sshd_config(object(), 'x'))


# ════════════════════════════════════════════════════════════════════════════
# apply_fix / toggle_directive : executes pour de vrai sur une copie
# ════════════════════════════════════════════════════════════════════════════

CONFIG = """# configuration de test
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin yes
#PermitRootLogin prohibit-password
X11Forwarding yes
Match User sauvegarde
    PermitRootLogin forced-commands-only
"""


class _Machine:
    """execute_as_root factice : les commandes de fichier tournent sur tmp_path."""

    def __init__(self, tmp_path, sshd_t=0):
        self.dir = tmp_path
        self.conf = tmp_path / 'sshd_config'
        self.conf.write_text(CONFIG)
        self.sshd_t = sshd_t
        self.commandes = []

    def __call__(self, _client, cmd, _pwd, **_k):
        self.commandes.append(cmd)
        if cmd == '/usr/sbin/sshd -t':
            return '', 'erreur simulee' if self.sshd_t else '', self.sshd_t
        if cmd.startswith('systemctl '):
            return '', '', 0
        reel = cmd.replace('/etc/ssh/', str(self.dir) + '/')
        r = subprocess.run(['sh', '-c', reel], capture_output=True, text=True, timeout=10)
        return r.stdout, r.stderr, r.returncode


@pytest.fixture
def machine(tmp_path, monkeypatch):
    m = _Machine(tmp_path)
    monkeypatch.setattr(sa, 'execute_as_root', m)
    return m


def test_apply_fix_ecrit_la_ou_sshd_la_retient(machine):
    ok, msg = sa.apply_fix(object(), 'x', 'PermitRootLogin', 'no')
    assert ok, msg
    lignes = machine.conf.read_text().splitlines()
    assert lignes[0] == 'PermitRootLogin no', lignes
    assert '# PermitRootLogin yes' in lignes                        # l'ancienne, commentee
    assert '    PermitRootLogin forced-commands-only' in lignes     # le bloc Match, intact
    assert sa._parse_sshd_config(machine.conf.read_text())['PermitRootLogin'] == 'no'
    assert 'PermitRootLogin' not in _critiques(machine.conf.read_text())


def test_apply_fix_apres_un_match_ne_vaut_plus_pour_le_seul_bloc(machine):
    """Ancien comportement : ajout EN FIN, donc dans le bloc `Match` ; le
    global restait `yes`."""
    sa.apply_fix(object(), 'x', 'X11Forwarding', 'no')
    texte = machine.conf.read_text()
    assert sa._parse_sshd_config(texte)['X11Forwarding'] == 'no'
    assert not texte.rstrip().endswith('X11Forwarding no')


def test_sshd_t_en_echec_restaure_le_fichier(tmp_path, monkeypatch):
    m = _Machine(tmp_path, sshd_t=1)
    monkeypatch.setattr(sa, 'execute_as_root', m)
    ok, _msg = sa.apply_fix(object(), 'x', 'PermitRootLogin', 'no')
    assert ok is False
    assert m.conf.read_text() == CONFIG


@pytest.mark.parametrize('cle, valeur', [
    ('AuthorizedKeysCommand', '/tmp/x'),          # directive hors liste
    ('PermitRootLogin', 'yes'),                   # valeur hors liste
    ('PermitRootLogin', "no' ; id ; '"),
    ('Banner', '/etc/shadow'),
])
def test_apply_fix_refuse_hors_liste_sans_rien_lancer(machine, cle, valeur):
    ok, _msg = sa.apply_fix(object(), 'x', cle, valeur)
    assert ok is False
    assert machine.commandes == []
    assert machine.conf.read_text() == CONFIG


def test_toggle_refuse_une_directive_hors_liste(machine):
    ok, _ = sa.toggle_directive(object(), 'x', 'AuthorizedKeysCommand', True)
    assert ok is False and machine.commandes == []


@pytest.mark.parametrize('valeur, attendu', [
    ('/etc/issue.net', True), ('x; id', False), ('a b', False), ('$(id)', False), ('', False),
])
def test_valeur_hors_directive_connue_suit_le_motif(valeur, attendu):
    assert sa._validate_value(valeur)[0] is attendu


def test_reactiver_ne_rend_pas_la_valeur_dangereuse(machine):
    """apply_fix commente `PermitRootLogin yes` ; desactiver puis reactiver la
    directive ne doit pas le decommenter aussi (L1-28)."""
    sa.apply_fix(object(), 'x', 'PermitRootLogin', 'no')
    sa.toggle_directive(object(), 'x', 'PermitRootLogin', False)
    assert 'PermitRootLogin' not in sa._parse_sshd_config(machine.conf.read_text())
    sa.toggle_directive(object(), 'x', 'PermitRootLogin', True)
    texte = machine.conf.read_text()
    assert sa._parse_sshd_config(texte)['PermitRootLogin'] == 'no', texte
    assert '# PermitRootLogin yes' in texte.splitlines()
    assert '    PermitRootLogin forced-commands-only' in texte.splitlines()


def test_toggle_sshd_t_en_echec_restaure(tmp_path, monkeypatch):
    m = _Machine(tmp_path, sshd_t=1)
    monkeypatch.setattr(sa, 'execute_as_root', m)
    ok, _ = sa.toggle_directive(object(), 'x', 'X11Forwarding', False)
    assert ok is False
    assert m.conf.read_text() == CONFIG


# ════════════════════════════════════════════════════════════════════════════
# Seuils et note
# ════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('score, note', [
    (100, 'A'), (90, 'A'), (89, 'B'), (75, 'B'), (74, 'C'), (60, 'C'),
    (59, 'D'), (40, 'D'), (39, 'F'), (0, 'F'),
])
def test_bornes_de_la_note(score, note):
    assert sa._calculate_grade(score) == note


@pytest.mark.parametrize('ligne, declenche', [
    ('MaxAuthTries 4', False), ('MaxAuthTries 5', True),
    ('LoginGraceTime 60', False), ('LoginGraceTime 61', True),
    ('ClientAliveInterval 0', True), ('ClientAliveInterval 300', False),
])
def test_seuils(ligne, declenche):
    cle = ligne.split()[0]
    cles = {f['key'] for f in sa.audit_sshd_config(ligne + '\n')['findings']}
    assert (cle in cles) is declenche


def test_directive_absente_compte_comme_zero_pour_client_alive():
    cles = {f['key'] for f in sa.audit_sshd_config('PermitRootLogin no\n')['findings']}
    assert 'ClientAliveInterval' in cles and 'Banner' in cles
