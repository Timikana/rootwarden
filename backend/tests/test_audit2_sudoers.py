"""
Audit n°2, lot C — politiques sudo et regle de nom de compte.

L1-01  le prereglage `read_logs` accordait `cat /var/log/*` : lecture root de tout le disque.
L1-02  un compte nomme `ALL` (ou un alias en MAJUSCULES) visait TOUS les comptes dans sudoers.
L1-06  `deploy_policy` / `remove_policy` / `rollback_policy` ignoraient les codes de retour.
L1-15  un nom commencant par un tiret passait la regle, puis `useradd` / `userdel` le lisaient comme option.
L1-27  `audit_policy` jugeait sur une sous-chaine, et un echec d'elevation rendait « le fichier existe ».
L1-29  cinq regles de nom differentes : une seule desormais (`identite_distante`).

Chaque defaut a son temoin sur le meme banc : une seule variable change.
"""
import fnmatch
import re

import pytest

import configure_servers as cs
import identite_distante as idd
import sudo_manager as sm


# ═════════════════════════════════════════════════════════════════════════════
# L1-01 — read_logs : ce que la regle AUTORISE, selon la semantique de sudoers(5)
# ═════════════════════════════════════════════════════════════════════════════

def _commandes_autorisees(contenu):
    """La liste de commandes de la ligne de regle (`user ALL=(root) NOPASSWD:<cmd>, <cmd>`)."""
    ligne = [ln for ln in contenu.splitlines() if ln and not ln.startswith('#')][0]
    corps = ligne.split(') ', 1)[1]
    corps = re.sub(r'^NOPASSWD:', '', corps)
    return [c.strip() for c in corps.split(',')]


def _sudo_autorise(contenu, argv):
    """Modele de correspondance sudoers(5) : chemin exact, puis arguments.

    Une entree SANS argument n'en admet aucun ; une entree avec arguments les
    compare par motif glob, ou `*` correspond a TOUT, espaces et `/` compris
    (c'est la regle documentee, et c'est elle qui ouvrait la faille).
    """
    for entree in _commandes_autorisees(contenu):
        chemin, _, motif = entree.partition(' ')
        if chemin != argv[0]:
            continue
        args = ' '.join(argv[1:])
        if not motif:
            if not args:
                return True
            continue
        if fnmatch.fnmatchcase(args, motif):
            return True
    return False


@pytest.fixture
def read_logs():
    return sm.render_policy({'username': 'alice', 'preset': 'read_logs', 'nopasswd': True})


@pytest.mark.parametrize('argv', [
    ['/usr/bin/cat', '/var/log/../../etc/shadow'],
    ['/usr/bin/cat', '/var/log/syslog', '/etc/shadow'],
    ['/usr/bin/tail', '/var/log/x/../../../root/.ssh/id_ed25519'],
    ['/usr/bin/tail', '-n', '200', '/var/log/syslog', '/etc/shadow'],
    ['/bin/journalctl', '--no-pager', '--vacuum-time=1s'],
    ['/bin/journalctl', '--no-pager', '--file=/etc/shadow'],
])
def test_read_logs_ne_laisse_lire_que_des_journaux_nommes(read_logs, argv):
    assert not _sudo_autorise(read_logs, argv), (argv, read_logs)


@pytest.mark.parametrize('argv', [
    ['/usr/bin/cat', '/var/log/syslog'],
    ['/usr/bin/tail', '-n', '200', '/var/log/auth.log'],
    ['/usr/bin/tail', '-f', '/var/log/syslog'],
    ['/bin/journalctl', '--no-pager'],
    ['/bin/journalctl', '--no-pager', '-n', '200'],
])
def test_temoin_read_logs_lit_bien_les_journaux(read_logs, argv):
    """Temoin : le meme modele accorde la lecture legitime — il n'est pas muet."""
    assert _sudo_autorise(read_logs, argv), (argv, read_logs)


def test_temoin_le_modele_voit_la_faille_d_un_joker():
    """Temoin du modele lui-meme : l'ancienne ligne est bien jugee dangereuse."""
    ancienne = ("# x\nalice ALL=(root) NOPASSWD:/usr/bin/tail /var/log/*, /usr/bin/cat /var/log/*, "
                "/bin/journalctl --no-pager, /bin/journalctl --no-pager *\n")
    assert _sudo_autorise(ancienne, ['/usr/bin/cat', '/var/log/../../etc/shadow'])
    assert _sudo_autorise(ancienne, ['/bin/journalctl', '--no-pager', '--vacuum-time=1s'])


def test_read_logs_aucune_entree_ne_porte_de_joker(read_logs):
    assert not any(ch in c for c in _commandes_autorisees(read_logs) for ch in '*?['), read_logs


# ═════════════════════════════════════════════════════════════════════════════
# L1-02 / L1-15 / L1-29 — la regle de nom
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('nom', ['ALL', 'ADMINS', 'OPS_2', 'A'])
def test_les_mots_reserves_de_sudoers_sont_refuses_partout(nom):
    assert not idd.nom_de_compte_valide(nom)
    assert idd.motif_nom_invalide(nom) == idd.MOTIF_NOM_RESERVE
    assert not cs._valid_username(nom)
    with pytest.raises(ValueError):
        sm.render_policy({'username': nom, 'preset': 'all_nopasswd', 'nopasswd': True})
    # `en_tant_que` sert aussi aux RETRAITS : il n'exige que la forme sure
    # (audit n°3, P2-03). Les gestes qui posent un droit gardent la regle complete.
    assert idd.nom_sur_pour_retrait(nom)


@pytest.mark.parametrize('nom', ['-D', '-f', '--help', '.cache', 'a b', 'a;b', 'x\n'])
def test_tiret_et_caracteres_interdits_refuses(nom):
    assert not cs._valid_username(nom)
    import routes.ssh as rs
    assert not rs._validate_username(nom)


@pytest.mark.parametrize('nom', ['alice', 'Timikana', 'Debian-exim', 'john.doe', '_apt', 'Ab'])
def test_temoin_les_noms_reels_du_parc_passent(nom):
    assert cs._valid_username(nom)
    import routes.ssh as rs
    assert rs._validate_username(nom)


def test_le_domaine_sudoers_refuse_le_point_mais_accepte_les_majuscules():
    assert sm._validate_username('Debian-exim') == 'Debian-exim'
    with pytest.raises(ValueError):
        sm._validate_username('john.doe')


def test_add_to_sudoers_n_ecrit_rien_pour_ALL():
    ecrit = []
    cs_exec = cs.execute_command_as_root
    try:
        cs.execute_command_as_root = lambda ch, cmd, **k: ecrit.append(cmd) or '__VISUDO_OK__'
        cs.add_to_sudoers(object(), 'ALL')
        assert ecrit == [], ecrit
        # Temoin : un nom ordinaire, meme banc, produit bien une ecriture.
        cs.add_to_sudoers(object(), 'alice')
        assert ecrit, 'temoin : le repli legacy doit ecrire pour un nom ordinaire'
    finally:
        cs.execute_command_as_root = cs_exec


def test_useradd_et_id_ferment_les_options(monkeypatch):
    vus = []
    monkeypatch.setattr(cs, 'execute_command_as_root', lambda ch, cmd, **k: vus.append(cmd) or '')
    cs.user_exists(object(), 'alice')
    assert vus == ['id -u -- alice'], vus


# ═════════════════════════════════════════════════════════════════════════════
# L1-06 / L1-27 — sudo_manager lit ses codes de retour
# ═════════════════════════════════════════════════════════════════════════════

class _Machine:
    """Faux `execute_as_root` : rend (sortie, erreur, code) selon le PREFIXE de la commande.

    `echecs` : prefixe -> (sortie, erreur, code) a rendre a la place du succes.
    """

    def __init__(self, existe=False, echecs=None):
        self.existe = existe
        self.echecs = echecs or {}
        self.commandes = []

    def __call__(self, _client, cmd, _pwd, **_k):
        self.commandes.append(cmd)
        for prefixe, reponse in self.echecs.items():
            if cmd.startswith(prefixe):
                return reponse
        if cmd.startswith('if test -f'):
            return ('regle precedente', '', 0) if self.existe else ('__NOT_FOUND__', '', 0)
        if cmd.startswith('visudo'):
            return ('/tmp/x: parsed OK', '', 0)
        return ('', '', 0)


POLITIQUE = {'username': 'alice', 'preset': 'read_logs', 'nopasswd': True}


@pytest.fixture
def machine(monkeypatch):
    def fabrique(**k):
        m = _Machine(**k)
        monkeypatch.setattr(sm, 'execute_as_root', m)
        return m
    return fabrique


def test_deploy_temoin_tout_reussit(machine):
    m = machine()
    r = sm.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is True, r
    assert any(c.startswith('mv ') for c in m.commandes)


def test_deploy_mv_en_echec_rend_un_echec(machine):
    machine(echecs={'mv ': ('', 'mv: cannot move: Read-only file system', 1)})
    r = sm.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False, r
    assert 'Read-only' in r['error']


@pytest.mark.parametrize('prefixe', ['install ', 'cat > '])
def test_deploy_ecriture_du_temporaire_en_echec(machine, prefixe):
    m = machine(echecs={prefixe: ('', 'No space left on device', 1)})
    r = sm.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False, r
    assert not any(c.startswith('mv ') for c in m.commandes), m.commandes


def test_deploy_visudo_refuse_rien_n_est_installe(machine):
    m = machine(echecs={'visudo': ('syntax error\n__VISUDO_KO__', '', 0)})
    r = sm.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False
    assert not any(c.startswith('mv ') for c in m.commandes), m.commandes


def test_deploy_visudo_code_non_nul_sans_marqueur(machine):
    m = machine(echecs={'visudo': ('', 'sudo: 1 incorrect password attempt', 1)})
    assert sm.deploy_policy(object(), 'x', POLITIQUE)['success'] is False
    assert not any(c.startswith('mv ') for c in m.commandes)


def test_deploy_nettoie_le_temporaire_dans_tous_les_cas(machine):
    for echecs in ({}, {'visudo': ('__VISUDO_KO__', '', 0)}, {'mv ': ('', 'x', 1)}):
        m = machine(echecs=echecs)
        sm.deploy_policy(object(), 'x', POLITIQUE)
        tmp = [c.split()[-1] for c in m.commandes if c.startswith('install ')][0]
        assert f'rm -f {tmp}' in m.commandes, (echecs, m.commandes)


def test_deploy_snapshot_illisible_leve_et_n_ecrit_rien(machine):
    m = machine(echecs={'if test -f': ('', 'sudo: a password is required', 1)})
    with pytest.raises(RuntimeError):
        sm.deploy_policy(object(), 'x', POLITIQUE)
    assert not any(c.startswith(('install ', 'mv ')) for c in m.commandes), m.commandes


def test_deploy_garde_l_etat_precedent(machine):
    machine(existe=True)
    r = sm.deploy_policy(object(), 'x', POLITIQUE)
    assert r['previous_content'] == 'regle precedente'


def test_audit_policy_marqueur_ligne_entiere(machine):
    machine(echecs={'if test -f': ('alice ALL=(root) /x __NOT_FOUND__', '', 0)})
    assert sm.audit_policy(object(), 'x', 'alice') == (True, 'alice ALL=(root) /x __NOT_FOUND__')


def test_remove_rm_en_echec_rend_un_echec(machine):
    machine(existe=True, echecs={'rm -f /etc/sudoers.d/': ('', 'Operation not permitted', 1)})
    r = sm.remove_policy(object(), 'x', 'alice')
    assert r['success'] is False and 'error' in r, r


def test_remove_temoin(machine):
    machine(existe=True)
    r = sm.remove_policy(object(), 'x', 'alice')
    assert r['success'] is True and r['previous_content'] == 'regle precedente', r


def test_rollback_mv_en_echec_rend_un_echec(machine):
    machine(echecs={'mv ': ('', 'x', 1)})
    assert sm.rollback_policy(object(), 'x', 'alice', 'alice ALL=(root) /bin/true')['success'] is False


def test_rollback_temoin(machine):
    machine()
    assert sm.rollback_policy(object(), 'x', 'alice', 'alice ALL=(root) /bin/true')['success'] is True


def test_render_policy_sans_preset_refuse():
    with pytest.raises(ValueError):
        sm.render_policy({'username': 'alice', 'nopasswd': True})
    with pytest.raises(ValueError):
        sm.render_policy({'username': 'alice', 'preset': 'inexistant'})
