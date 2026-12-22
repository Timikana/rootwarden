"""
Aucune commande root dans une ligne de commande, aucun secret dans un journal.

Audit 2026-11-24 :

SEC-PY-8 / SEC-PY-9 — les commandes root partaient en ARGUMENT
(`sudo sh -c '<commande>'`, `sudo bash -c`, `printf '<base64 du script>' |
base64 -d > /tmp/...`). `/proc/<pid>/cmdline` est lisible par tout compte de la
machine : pendant l'execution, n'importe qui lisait `printf '<base64 de
compte:mot de passe>' | base64 -d | chpasswd` ou
`WAZUH_REGISTRATION_PASSWORD=...`. En mode canal legacy, la commande etait en
plus journalisee en `warning` (60 caracteres : le base64 complet d'un couple
court), journal diffuse par `/logs`.

Info verifiee — `execute_as_root` envoie le mot de passe root sur l'entree de
`sudo -S` ; si sudo ne le lit pas (NOPASSWD, jeton en cache), la ligne restait
sur l'entree de la commande root. C'est REEL : demontre ci-dessous en
executant le mecanisme (un shell lit une entree que personne n'a consommee).

Chaque chemin d'execution est joue avec un faux client qui enregistre les
lignes de commande ET ce qui est ecrit sur leur entree standard.
"""
import logging
import subprocess

import pytest

from tests.test_su_exec_verdict import _CanalSu, _Horloge, _Select, su

SECRET = 'cHJpdmU6U2VjcmV0LTIwMjYtYWJj'           # base64 de « prive:Secret-2026-abc »
COMMANDE = f"printf '%s' '{SECRET}' | base64 -d | chpasswd"


class _Entree:
    def __init__(self):
        self.ecrit = ''
        self.channel = self

    def write(self, d):
        self.ecrit += d

    def flush(self):
        pass

    def shutdown_write(self):
        pass


class _Sortie:
    def __init__(self, rc=0, contenu=b'', canal=None):
        self._c = contenu
        self.channel = canal or _Statut(rc)

    def read(self):
        return self._c


class _Statut:
    def __init__(self, rc):
        self._rc = rc

    def recv_exit_status(self):
        return self._rc


class _Client:
    """Enregistre (ligne de commande, entree standard) de chaque appel.

    `sudo` : 'ok' (sudo -S marche), 'nopasswd' (sudo -n marche), 'absent'.
    """

    def __init__(self, methode='password', sudo='ok', horloge=None):
        self._rootwarden_auth_method = methode
        self._sudo = sudo
        self._h = horloge
        self.appels = []

    def exec_command(self, cmd, **k):
        entree = _Entree()
        self.appels.append((cmd, entree, k))
        if k.get('get_pty'):
            fin = b'' if cmd.startswith('su ') else b'ok\r\n'
            if cmd.startswith('su '):
                fin = b'Mot de passe : \r\nRW_BEGIN_d4e5f6\r\nok\r\nRW_END_d4e5f6_0\r\n'
            return entree, _Sortie(canal=_CanalSu(self._h, [('donnees', fin)])), _Sortie()
        if cmd == 'sudo -n true':
            return entree, _Sortie(rc=0 if self._sudo == 'nopasswd' else 1), _Sortie()
        if cmd.startswith('sudo -S') and self._sudo == 'absent':
            return entree, _Sortie(rc=1), _Sortie(contenu=b'sudo: command not found')
        if cmd.startswith('su root -c'):
            canal = _CanalSu(self._h, [('donnees', b'Mot de passe : '),
                                       ('donnees', b'\r\nRW_BEGIN_d4e5f6\r\nok\r\nRW_END_d4e5f6_0\r\n')])
            return entree, _Sortie(canal=canal), _Sortie()
        return entree, _Sortie(), _Sortie()

    def lignes(self):
        return [c for c, _e, _k in self.appels]

    def entrees(self):
        return ''.join(e.ecrit for _c, e, _k in self.appels)


@pytest.fixture
def horloge(monkeypatch):
    h = _Horloge()
    monkeypatch.setattr(su, 'time', h)
    monkeypatch.setattr(su, 'select', _Select(h))
    return h


def _verifie(client):
    lignes = client.lignes()
    assert lignes, 'aucun appel : le banc ne mesure rien'
    fuites = [c for c in lignes if SECRET in c]
    assert not fuites, f'le secret est dans une ligne de commande : {fuites}'
    assert SECRET in client.entrees(), "temoin : la commande doit bien partir, par l'entree standard"


# ═════════════════════════════════════════════════════════════════════════════
# SEC-PY-8 — la commande ne part jamais en argument
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('methode, sudo', [
    ('service_account', 'ok'), ('password', 'ok'), ('password', 'absent'),
], ids=['compte_de_service', 'sudo_mot_de_passe', 'repli_su'])
def test_execute_as_root(horloge, methode, sudo):
    client = _Client(methode, sudo, horloge)
    su.execute_as_root(client, COMMANDE, 'mdp-root')
    _verifie(client)


def test_execute_command_as_root_compte_de_service(horloge, monkeypatch):
    # `isinstance(..., paramiko.SSHClient)` : le faux client doit passer pour un vrai.
    monkeypatch.setattr(su.paramiko, 'SSHClient', _Client)
    client = _Client('service_account', 'ok', horloge)
    su.execute_command_as_root(client, COMMANDE)
    _verifie(client)


@pytest.mark.parametrize('methode, sudo', [
    ('service_account', 'ok'), ('password', 'nopasswd'), ('password', 'ok'), ('password', 'absent'),
], ids=['compte_de_service', 'sudo_sans_mot_de_passe', 'sudo_mot_de_passe', 'repli_su'])
def test_execute_as_root_stream(horloge, methode, sudo):
    client = _Client(methode, sudo, horloge)
    list(su.execute_as_root_stream(client, COMMANDE, 'mdp-root'))
    _verifie(client)


def test_le_script_du_compte_de_service_est_lu_en_entier_avant_execution(horloge):
    client = _Client('service_account', 'ok', horloge)
    su.execute_as_root(client, COMMANDE, 'mdp-root')
    (ligne, entree, _k), = client.appels
    assert ligne == 'sudo sh -s'
    assert entree.ecrit == '{\n' + COMMANDE + '\n} </dev/null\n'


def test_le_bloc_stdin_s_execute_et_isole_l_entree_de_la_commande():
    """Execution REELLE de ce que recoit `sh -s` : la commande qui lit son entree
    n'avale pas la suite du script, et le code de sortie est rendu."""
    script = su._bloc_stdin('cat; echo "lu:$?"; exit 3') + 'echo NE-DOIT-PAS-ETRE-LU\n'
    r = subprocess.run(['sh', '-s'], input=script, capture_output=True, text=True, timeout=10)
    assert r.stdout == 'lu:0\n'
    assert r.returncode == 3


# ═════════════════════════════════════════════════════════════════════════════
# L'Info — le mot de passe non consomme par sudo
# ═════════════════════════════════════════════════════════════════════════════

def test_le_mecanisme_est_reel_une_ligne_non_consommee_atteint_la_commande():
    """`sudo -S` NOPASSWD ne lit pas son entree : la commande root la recoit.
    Ici `sh` joue la commande root, et l'entree porte la ligne du mot de passe."""
    sans = subprocess.run(['sh', '-c', 'cat'], input='mdp-root\n', capture_output=True, text=True)
    avec = subprocess.run(['sh', '-c', 'exec </dev/null\ncat'], input='mdp-root\n',
                          capture_output=True, text=True)
    assert sans.stdout == 'mdp-root\n', 'temoin : sans protection la commande lit le mot de passe'
    assert avec.stdout == ''


def test_execute_as_root_isole_l_entree_de_la_commande(horloge):
    client = _Client('password', 'ok', horloge)
    su.execute_as_root(client, 'cat', 'mdp-root')
    scripts = [e.ecrit for c, e, _k in client.appels if c.lstrip().startswith('(umask 077;')]
    assert scripts and scripts[0].startswith('exec </dev/null\n'), scripts


def test_le_flux_n_envoie_pas_le_mot_de_passe_quand_sudo_n_en_veut_pas(horloge):
    client = _Client('password', 'nopasswd', horloge)
    list(su.execute_as_root_stream(client, 'cat', 'mdp-root'))
    assert 'mdp-root' not in client.entrees(), client.appels
    (racine,) = [c for c, _e, k in client.appels if k.get('get_pty')]
    assert racine.startswith('sudo -n sh '), racine


def test_temoin_le_flux_envoie_le_mot_de_passe_quand_sudo_le_demande(horloge):
    client = _Client('password', 'ok', horloge)
    list(su.execute_as_root_stream(client, 'cat', 'mdp-root'))
    (entree,) = [e for _c, e, k in client.appels if k.get('get_pty')]
    assert entree.ecrit == 'mdp-root\n'


# ═════════════════════════════════════════════════════════════════════════════
# SEC-PY-9 — une commande sensible ne va dans aucun journal
# ═════════════════════════════════════════════════════════════════════════════

class _CanalLegacy:
    """Shell root interactif : rend un prompt aussitot."""

    def __init__(self):
        self.envoye = ''

    def send(self, d):
        self.envoye += d

    def recv(self, _n):
        return b'# '


@pytest.mark.parametrize('sensible', [True, False])
def test_le_mode_legacy_ne_journalise_pas_une_commande_sensible(monkeypatch, caplog, sensible):
    monkeypatch.setattr(su.select, 'select', lambda r, w, x, t=None: (r, [], []))
    caplog.set_level(logging.DEBUG)

    su.execute_command_as_root(_CanalLegacy(), COMMANDE, logger=logging.getLogger('epreuve.legacy'),
                               sensible=sensible)

    # Temoin : sans le drapeau, l'apercu journalise est bien celui de la commande.
    # Il est reconnu a une partie NON secrete : le filtre de journaux
    # (log_scrub), quand un autre test l'a installe sur le logger racine,
    # masque deja le secret lui-meme, et le temoin ne mesurerait plus rien.
    apercu_present = 'base64 -d' in caplog.text
    assert apercu_present is (not sensible), caplog.text
    if sensible:
        assert SECRET[:20] not in caplog.text, caplog.text


def test_execute_as_root_sensible_ne_journalise_pas(horloge, caplog):
    caplog.set_level(logging.DEBUG)
    for methode, sudo in (('service_account', 'ok'), ('password', 'ok'), ('password', 'absent')):
        su.execute_as_root(_Client(methode, sudo, horloge), COMMANDE, 'mdp-root',
                           logger=logging.getLogger('epreuve.sensible'), sensible=True)
    assert caplog.text, 'aucun journal : la mesure serait vide'
    assert SECRET[:20] not in caplog.text, caplog.text


def test_les_chpasswd_de_configure_servers_sont_marques_sensibles(monkeypatch):
    import configure_servers as cs
    appels = []
    monkeypatch.setattr(cs, 'execute_command_as_root',
                        lambda ch, cmd, logger=None, **k: appels.append((cmd, k)) or '')
    monkeypatch.setattr(cs, 'remove_from_sudoers', lambda *a, **k: None)
    configurateur = cs.ServerConfigurator(
        {'id': 1, 'name': 'm', 'ip': '192.0.2.1', 'user': 'u', 'password': '', 'root_password': ''},
        all_users=[], logger=logging.getLogger('epreuve.chpasswd'))

    configurateur.configure_user(object(), {'name': 'alice', 'active': 0, 'ssh_keys': []})

    chpasswd = [(c, k) for c, k in appels if 'chpasswd' in c]
    assert chpasswd, appels
    assert all(k.get('sensible') is True for _c, k in chpasswd), chpasswd


@pytest.mark.parametrize('message', [
    f"execute_command_as_root en mode legacy (channel interactif) pour '{COMMANDE[:60]}'",
    f"cmd='printf %s {SECRET} | base64 -d'",
])
def test_le_filtre_des_journaux_masque_une_charge_base64(message):
    from log_scrub import SecretScrubFilter
    enregistrement = logging.LogRecord('x', logging.WARNING, __file__, 1, message, (), None)
    SecretScrubFilter().filter(enregistrement)
    assert SECRET[:12] not in enregistrement.getMessage(), enregistrement.getMessage()
