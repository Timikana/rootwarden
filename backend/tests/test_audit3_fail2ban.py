"""
test_audit3_fail2ban.py - Audit n°3 : tout debannir, liste blanche, reglage d'une
jail, redemarrage, gestes de parc en flux.

Les fichiers et les scripts sont reels (voir `banc_fail2ban`) : on mesure ce que
contient jail.local apres le geste, pas le texte des commandes.
"""
import contextlib

import pytest

import fail2ban_manager as f2b
import routes.fail2ban as rf
from tests.banc_fail2ban import installe

pytestmark = pytest.mark.accorde('can_manage_fail2ban')
ROLE_2 = {'X-User-ID': '1', 'X-User-Role': '2'}

class Client:
    """La session SSH : la machine voit RootWarden arriver sur ce port."""

    def __init__(self, port=22):
        self.port = port

    def exec_command(self, commande, timeout=None):
        import io
        return None, io.BytesIO(f'198.51.100.7 50000 192.0.2.10 {self.port}'.encode()), None


@pytest.fixture
def banc(monkeypatch, tmp_path):
    return installe(monkeypatch, tmp_path)


# ── Tout debannir ───────────────────────────────────────────────────────────

def test_tout_debannir_debannit(banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2', '2001:db8::5', '198.51.100.0/24')
    b = f2b.unban_all(Client(), 'pw', 'sshd')
    assert (banc.etat / 'jails/sshd').read_text() == ''
    assert (b['avant'], b['debannies'], b['restantes']) == (4, 4, [])


def test_tout_debannir_quand_une_commande_ne_prend_qu_une_adresse(banc):
    (banc.etat / 'une_a_la_fois').touch()
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2', '192.0.2.3')
    assert f2b.unban_all(Client(), 'pw', 'sshd')['restantes'] == []
    assert (banc.etat / 'jails/sshd').read_text() == ''


def test_une_adresse_qui_reste_bannie_se_dit(banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    (banc.etat / 'tenace').write_text('192.0.2.2')
    b = f2b.unban_all(Client(), 'pw', 'sshd')
    assert b['debannies'] == 1 and b['restantes'] == ['192.0.2.2']


def test_une_jail_illisible_leve(banc):
    with pytest.raises(f2b.Fail2banEchec):
        f2b.unban_all(Client(), 'pw', 'inconnue')
    with pytest.raises(f2b.Fail2banEchec):
        f2b.get_jail_status(Client(), 'pw', 'inconnue')


# ── Routes ──────────────────────────────────────────────────────────────────

@pytest.fixture
def appli(monkeypatch, banc, mock_db):
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rf.bp)
    a.audit, a.historique = [], []

    @contextlib.contextmanager
    def session(ip, *args, **k):
        if ip == '192.0.2.66':
            raise OSError('chemin interne /srv/secret')
        yield Client()
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, t, **k: a.audit.append(t) or True)
    monkeypatch.setattr(rf, '_log_ban_action', lambda *x: a.historique.append(x))
    monkeypatch.setattr(rf, 'ssh_session', session)
    monkeypatch.setattr(rf, '_resolve_ssh_creds',
                        lambda d: ('192.0.2.10', 22, 'u', 'p', 'r', False, 5, None))
    return a


def _post(appli, api_headers, chemin, **corps):
    return appli.test_client().post(chemin, json={'machine_id': 5, **corps},
                                    headers={**api_headers, **ROLE_2})


def test_route_tout_debannir_dit_le_compte_constate(appli, api_headers, banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    d = _post(appli, api_headers, '/fail2ban/unban_all', jail='sshd').get_json()
    assert d['success'] is True and '2 adresse' in d['message']
    assert [x[2] for x in appli.historique] == ['*']


def test_route_tout_debannir_incomplet_est_un_echec(appli, api_headers, banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    (banc.etat / 'tenace').write_text('192.0.2.2')
    r = _post(appli, api_headers, '/fail2ban/unban_all', jail='sshd')
    assert r.status_code == 502 and '1 reste(nt)' in r.get_json()['message']
    assert appli.historique == []
