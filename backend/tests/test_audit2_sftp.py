"""
Audit n°2, lot C — `sftp_manager` lit ses codes de retour (L1-06, L1-27).

`remove_policy` rendait `success: True` quand la sauvegarde `cp -a` echouait —
et le `rm`, enchaine par `&&`, n'etait alors jamais lance. Le rechargement de
sshd etait ignore. Le retour arriere apres `sshd -t` en echec n'etait eprouve
par aucun test (mutation survivante).
"""
import pytest

import sftp_manager as sf


class _Machine:
    """Faux `execute_as_root` : succes par defaut, echecs choisis par PREFIXE de commande."""

    def __init__(self, existe=True, echecs=None):
        self.existe = existe
        self.echecs = echecs or {}
        self.commandes = []

    def __call__(self, _client, cmd, _pwd, **_k):
        self.commandes.append(cmd)
        for prefixe, reponse in self.echecs.items():
            if cmd.startswith(prefixe):
                return reponse
        if cmd.startswith('if test -f'):
            return ('Match User alice', '', 0) if self.existe else ('__NOT_FOUND__', '', 0)
        if cmd.startswith('sshd -t'):
            return ('', '', 0)
        return ('', '', 0)

    def a_lance(self, prefixe):
        return any(c.startswith(prefixe) for c in self.commandes)


POLITIQUE = {'username': 'alice', 'sftp_only': True, 'allow_password_auth': False,
             'allow_tcp_forwarding': False, 'allow_agent_forwarding': False}
CIBLE = '/etc/ssh/sshd_config.d/rootwarden-alice.conf'


@pytest.fixture
def machine(monkeypatch):
    def fabrique(**k):
        m = _Machine(**k)
        monkeypatch.setattr(sf, 'execute_as_root', m)
        return m
    return fabrique


# ── remove_policy ────────────────────────────────────────────────────────────

def test_remove_cp_en_echec_rend_un_echec(machine):
    machine(echecs={'cp -a': ('', 'cp: No space left on device', 1)})
    r = sf.remove_policy(object(), 'x', 'alice')
    assert r['success'] is False, r
    assert 'No space left' in r['error']


def test_remove_reload_en_echec_remet_le_fichier(machine):
    m = machine(echecs={'systemctl reload': ('Job failed', '', 1)})
    r = sf.remove_policy(object(), 'x', 'alice')
    assert r['success'] is False, r
    assert f'mv -f {CIBLE}.rwbak {CIBLE}' in m.commandes, m.commandes


def test_remove_temoin(machine):
    m = machine()
    r = sf.remove_policy(object(), 'x', 'alice')
    assert r['success'] is True, r
    assert m.a_lance('systemctl reload')


def test_remove_lecture_impossible_leve(machine):
    machine(echecs={'if test -f': ('', 'su: Authentication failure', 1)})
    with pytest.raises(RuntimeError):
        sf.remove_policy(object(), 'x', 'alice')


# ── deploy_policy ────────────────────────────────────────────────────────────

def test_deploy_temoin(machine):
    machine()
    assert sf.deploy_policy(object(), 'x', POLITIQUE)['success'] is True


def test_deploy_sshd_t_en_echec_restaure_la_sauvegarde(machine):
    m = machine(echecs={'sshd -t': ('line 3: Bad configuration option\n__SSHD_KO__', '', 0)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False
    assert r['restaure'] is True
    assert f'mv -f {CIBLE}.rwbak {CIBLE}' in m.commandes, m.commandes
    assert not m.a_lance('systemctl reload'), 'une config invalide ne doit jamais etre rechargee'


def test_deploy_sshd_t_non_execute_vaut_echec(machine):
    """Elevation refusee : pas de marqueur, mais un code non nul — ce n'est pas un « OK »."""
    m = machine(echecs={'sshd -t': ('', 'sudo: a password is required', 1)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False, r
    assert not m.a_lance('systemctl reload')


def test_deploy_sshd_t_en_echec_supprime_un_fichier_nouveau(machine):
    m = machine(existe=False, echecs={'sshd -t': ('__SSHD_KO__', '', 0)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False
    assert f'rm -f {CIBLE}' in m.commandes, m.commandes


def test_deploy_sauvegarde_en_echec_ne_touche_a_rien(machine):
    m = machine(echecs={'cp -a': ('', 'cp: x', 1)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False
    assert not m.a_lance('mv '), m.commandes


def test_deploy_mv_en_echec(machine):
    machine(echecs={'mv /tmp/': ('', 'mv: Read-only file system', 1)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False and 'Read-only' in r['error']


def test_deploy_reload_en_echec_restaure(machine):
    m = machine(echecs={'systemctl reload': ('Job failed', '', 1)})
    r = sf.deploy_policy(object(), 'x', POLITIQUE)
    assert r['success'] is False
    assert f'mv -f {CIBLE}.rwbak {CIBLE}' in m.commandes


def test_deploy_ecriture_en_echec(machine):
    m = machine(echecs={'cat > ': ('', 'x', 1)})
    assert sf.deploy_policy(object(), 'x', POLITIQUE)['success'] is False
    assert not m.a_lance('mv ')


@pytest.mark.parametrize('cle', ['sftp_only', 'allow_password_auth',
                                 'allow_tcp_forwarding', 'allow_agent_forwarding'])
def test_render_exige_les_cles_restrictives(cle):
    partielle = {k: v for k, v in POLITIQUE.items() if k != cle}
    with pytest.raises(ValueError):
        sf.render_policy(partielle)


# ── rollback_policy ──────────────────────────────────────────────────────────

def test_rollback_reload_en_echec(machine):
    machine(echecs={'systemctl reload': ('Job failed', '', 1)})
    assert sf.rollback_policy(object(), 'x', 'alice', 'Match User alice\n')['success'] is False


def test_rollback_temoin(machine):
    machine()
    assert sf.rollback_policy(object(), 'x', 'alice', 'Match User alice\n')['success'] is True


@pytest.mark.parametrize('nom', ['ALL', 'ADMINS', '-x', 'a.b'])
def test_nom_refuse(nom):
    """Pour POSER un bloc. Le retrait n'exige que la forme sure (audit n°3, P2-03)."""
    with pytest.raises(ValueError):
        sf.render_policy({'username': nom, 'sftp_only': True, 'allow_password_auth': False,
                          'allow_tcp_forwarding': False, 'allow_agent_forwarding': False})


@pytest.mark.parametrize('nom', ['-x', '..', 'a/b', 'a\nb', ''])
def test_un_chemin_n_est_jamais_compose_avec_un_nom_dangereux(nom):
    with pytest.raises(ValueError):
        sf._target_path(nom)
