"""
test_chatops.py - Tests unitaires du module ChatOps entrant (v1.32).

/chatops/command est le SEUL endpoint public (avec /test) : son authentification
repose entierement sur la signature Slack v0 (HMAC-SHA256 + anti-rejeu 5 min) ou un
jeton partage constant-time. Plus le gate de role (correctif A01 v1.37.1) : un compte
chat mappe en role 1 ne doit PAS pouvoir approuver/rejeter du 4-eyes.

Logique pure (crypto + routage) : aucune I/O reelle (resolve_user/_decide mockes).
"""
import time
import hmac
import hashlib

import pytest

import chatops


def _sign(secret, timestamp, body):
    base = f"v0:{timestamp}:{body}".encode('utf-8')
    return 'v0=' + hmac.new(secret.encode('utf-8'), base, hashlib.sha256).hexdigest()


@pytest.fixture
def slack_secret(monkeypatch):
    secret = 'test_signing_secret_123'
    monkeypatch.setattr(chatops.Config, 'CHATOPS_SLACK_SIGNING_SECRET', secret, raising=False)
    return secret


class TestSlackSignature:
    def test_valid_signature_accepted(self, slack_secret):
        ts = str(int(time.time()))
        body = 'text=status&user_id=U123'
        sig = _sign(slack_secret, ts, body)
        assert chatops.verify_slack_signature(ts, body, sig) is True

    def test_tampered_body_rejected(self, slack_secret):
        ts = str(int(time.time()))
        sig = _sign(slack_secret, ts, 'text=status')
        assert chatops.verify_slack_signature(ts, 'text=reboot', sig) is False

    def test_wrong_secret_rejected(self, slack_secret):
        ts = str(int(time.time()))
        body = 'text=status'
        sig = _sign('other_secret', ts, body)
        assert chatops.verify_slack_signature(ts, body, sig) is False

    def test_expired_timestamp_rejected(self, slack_secret):
        # signature valide mais horodatage vieux de > 5 min -> anti-rejeu
        ts = str(int(time.time()) - 400)
        body = 'text=status'
        sig = _sign(slack_secret, ts, body)
        assert chatops.verify_slack_signature(ts, body, sig) is False

    def test_missing_parts_rejected(self, slack_secret):
        assert chatops.verify_slack_signature('', 'b', 'sig') is False
        assert chatops.verify_slack_signature(str(int(time.time())), 'b', '') is False

    def test_no_secret_configured_rejects(self, monkeypatch):
        monkeypatch.setattr(chatops.Config, 'CHATOPS_SLACK_SIGNING_SECRET', '', raising=False)
        ts = str(int(time.time()))
        assert chatops.verify_slack_signature(ts, 'b', _sign('x', ts, 'b')) is False


class TestSharedToken:
    def test_valid_token(self, monkeypatch):
        monkeypatch.setattr(chatops.Config, 'CHATOPS_TOKEN', 'sekret', raising=False)
        assert chatops.verify_token('sekret') is True

    def test_wrong_token(self, monkeypatch):
        monkeypatch.setattr(chatops.Config, 'CHATOPS_TOKEN', 'sekret', raising=False)
        assert chatops.verify_token('nope') is False

    def test_empty_config_rejects(self, monkeypatch):
        monkeypatch.setattr(chatops.Config, 'CHATOPS_TOKEN', '', raising=False)
        assert chatops.verify_token('anything') is False


class TestDispatchRoleGate:
    """Correctif A01 (v1.37.1) : approve/reject reserve au role >= 2."""

    def test_help_needs_no_user(self):
        out = chatops.dispatch('help', 'Uxxx')
        assert 'Commandes ChatOps' in out

    def test_unmapped_user_refused(self, monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (None, None, None))
        out = chatops.dispatch('status', 'Uxxx')
        assert 'pas associe' in out.lower() or 'lock' in out.lower()

    def test_approve_role1_refused(self, monkeypatch):
        # compte chat mappe en role 1 : ne doit PAS pouvoir approuver
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (5, 1, 'ops'))
        called = {'decide': False}
        monkeypatch.setattr(chatops, '_decide', lambda *a, **k: called.__setitem__('decide', True) or 'X')
        out = chatops.dispatch('approve 3', 'Uops', identite_prouvee=True)
        assert 'reserve' in out.lower() or 'insuffisant' in out.lower()
        assert called['decide'] is False, "_decide ne doit pas etre appele pour un role 1"

    def test_approve_role2_reaches_decide(self, monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'admin'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)
        monkeypatch.setattr(chatops, '_decide', lambda rid, dec, aid, ar: f'DECIDED:{dec}:{aid}')
        out = chatops.dispatch('approve 3', 'Uadmin', identite_prouvee=True)
        assert out == 'DECIDED:approved:7'

    def test_reject_role2_reaches_decide(self, monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'admin'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)
        monkeypatch.setattr(chatops, '_decide', lambda rid, dec, aid, ar: f'DECIDED:{dec}')
        out = chatops.dispatch('reject 9 trop risque', 'Uadmin', identite_prouvee=True)
        assert out == 'DECIDED:rejected'


class TestDispatchPermissionGate:
    """SEC-PY-5 (audit 2026-11-24) : la decision exige la MEME regle que la route
    web — role >= 2 ET `can_admin_portal`, ou role 3 sans condition."""

    @pytest.mark.parametrize('commande', ['approve 3', 'reject 3'])
    def test_role2_SANS_permission_refuse(self, commande, monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'admin'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: False)
        called = {'decide': False}
        monkeypatch.setattr(chatops, '_decide',
                            lambda *a, **k: called.__setitem__('decide', True) or 'X')

        out = chatops.dispatch(commande, 'Uadmin', identite_prouvee=True)

        assert 'insuffisant' in out.lower()
        assert called['decide'] is False

    def test_role3_sans_permission_decide(self, monkeypatch):
        """Comme `require_permission` : le role 3 passe sans la permission."""
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (8, 3, 'super'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: False)
        monkeypatch.setattr(chatops, '_decide', lambda rid, dec, aid, ar: f'DECIDED:{dec}')

        assert chatops.dispatch('approve 3', 'Usuper', identite_prouvee=True) == 'DECIDED:approved'

    def test_permission_illisible_refuse(self, monkeypatch):
        def _panne():
            raise RuntimeError('base injoignable')
        monkeypatch.setattr(chatops, '_conn', _panne)

        assert chatops._a_la_permission_d_approbation(7) is False

    @pytest.mark.parametrize('permanente, temporaire, attendu', [
        ({'can_admin_portal': 1}, None, True),
        ({'can_admin_portal': 0}, {'ok': 1}, True),
        ({'can_admin_portal': 0}, None, False),
        (None, None, False),
    ])
    def test_permanente_OU_temporaire(self, permanente, temporaire, attendu, monkeypatch):
        class _Cur:
            def __init__(self):
                self.n = 0

            def execute(self, sql, params=None):
                self.n += 1

            def fetchone(self):
                return permanente if self.n == 1 else temporaire

        class _Conn:
            def cursor(self, dictionary=False):
                return _Cur()

            def close(self):
                pass

        monkeypatch.setattr(chatops, '_conn', lambda: _Conn())

        assert chatops._a_la_permission_d_approbation(7) is attendu


class TestIdentiteNonProuveeParLeJeton:
    """SEC-PY-6 (audit 2026-11-24) : le jeton partage authentifie l'INTEGRATION.

    L'auteur (`user_id` du corps JSON) y est une declaration : avec le jeton, on
    se faisait passer pour n'importe quel administrateur mappe — y compris pour
    approuver SA PROPRE demande sous le nom d'un autre.
    """

    @pytest.fixture
    def appli(self, monkeypatch):
        from flask import Flask
        from routes.chatops import bp
        monkeypatch.setattr(chatops.Config, 'CHATOPS_ENABLED', True, raising=False)
        monkeypatch.setattr(chatops.Config, 'CHATOPS_TOKEN', 'jeton-de-test', raising=False)
        monkeypatch.setattr(chatops.Config, 'CHATOPS_SLACK_SIGNING_SECRET', 'secret-slack',
                            raising=False)
        # Un administrateur mappe, porteur de la permission : seule l'identite
        # PROUVEE doit les distinguer.
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'admin'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)
        appli = Flask(__name__)
        appli.register_blueprint(bp)
        return appli.test_client()

    @pytest.fixture
    def decisions(self, monkeypatch):
        prises = []
        monkeypatch.setattr(chatops, '_decide',
                            lambda rid, dec, aid, ar: prises.append((rid, dec, aid)) or 'DECIDE')
        return prises

    @pytest.mark.parametrize('commande', ['approve 3', 'reject 3'])
    def test_le_jeton_ne_suffit_pas_pour_DECIDER(self, commande, appli, decisions):
        reponse = appli.post('/chatops/command',
                             headers={'X-ChatOps-Token': 'jeton-de-test'},
                             json={'text': commande, 'user_id': 'U-admin'})

        assert reponse.status_code == 200
        assert decisions == [], "une decision a ete prise sur une identite declaree"
        assert 'pas prouve' in reponse.get_json()['text']

    def test_le_jeton_suffit_pour_LIRE(self, appli, decisions, monkeypatch):
        monkeypatch.setattr(chatops, '_list_pending', lambda: 'LISTE')
        reponse = appli.post('/chatops/command',
                             headers={'X-ChatOps-Token': 'jeton-de-test'},
                             json={'text': 'approvals', 'user_id': 'U-admin'})

        assert reponse.get_json()['text'] == 'LISTE'

    def test_la_signature_slack_prouve_l_auteur(self, appli, decisions):
        """Le temoin : la meme decision, SIGNEE, est prise."""
        ts = str(int(time.time()))
        corps = 'text=approve+3&user_id=U-admin'
        reponse = appli.post('/chatops/command', data=corps,
                             content_type='application/x-www-form-urlencoded',
                             headers={'X-Slack-Request-Timestamp': ts,
                                      'X-Slack-Signature': _sign('secret-slack', ts, corps)})

        assert reponse.get_json()['text'] == 'DECIDE'
        assert decisions == [('3', 'approved', 7)]

    def test_par_defaut_l_identite_n_est_PAS_prouvee(self, monkeypatch, decisions):
        """Un appelant qui oublie le parametre tombe du cote du refus."""
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'admin'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)

        chatops.dispatch('approve 3', 'U-admin')

        assert decisions == []
