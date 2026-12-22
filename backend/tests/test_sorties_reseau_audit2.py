"""
test_sorties_reseau_audit2.py - Courriel, webhook, ticketing, registre Docker
(audit n°2). conftest remplace ces modules par des simulacres : on charge ici
les VRAIS fichiers, sous un autre nom, sans reseau (tout envoi est intercepte).

L01-L06 : echappement HTML, en-tetes, TLS verifiant, destinataire unique.
L3-11   : pas d'identifiants SMTP sur une connexion en clair.
K01-K03 / L3-12 : garde SSRF du webhook (fermee si elle ne peut juger),
          redirections refusees, signature, horodatage et nonce signes.
Q01 / L3-25 g : garde SSRF du ticketing, corps d'erreur non repris.
D01/D02 / L3-21 : hote, depot, tag et realm du registre ; hote prive declare.
"""
import hashlib
import hmac
import importlib.util
import json
import ssl
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_RACINE = Path(__file__).resolve().parent.parent


def _charge(nom):
    spec = importlib.util.spec_from_file_location(f'{nom}_reel_audit2', _RACINE / f'{nom}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mail = _charge('mail_utils')
webhooks = _charge('webhooks')
ticketing = _charge('ticketing')
registre = _charge('docker_registry')


# ── Courriel ────────────────────────────────────────────────────────────────

def test_L01_L06_le_nom_et_le_resume_sont_echappes():
    html = mail._build_html('<script>x</script>', '192.0.2.1',
                            [{'cve_id': 'CVE-2024-1', 'summary': '<img src=x onerror=y>',
                              'cvss': 9.8, 'severity': 'CRITICAL'}], '2026-01-01', 7.0)
    assert '<script>' not in html and '&lt;script&gt;' in html
    assert '<img' not in html and '&lt;img' in html


@pytest.fixture
def config_mail(monkeypatch):
    for k, v in {'MAIL_ENABLED': True, 'MAIL_FROM': 'rw@example.com', 'MAIL_TO': 'ops@example.com',
                 'MAIL_SMTP_HOST': 'smtp.example.com', 'MAIL_SMTP_PORT': 587,
                 'MAIL_SMTP_TLS': True, 'MAIL_SMTP_USER': '', 'MAIL_SMTP_PASSWORD': '',
                 'MAIL_SMTP_LOGIN_EN_CLAIR': False}.items():
        monkeypatch.setattr(mail.Config, k, v, raising=False)

    def regle(**reglages):
        for k, v in reglages.items():
            monkeypatch.setattr(mail.Config, k, v, raising=False)
    return regle


def test_L02_un_retour_ligne_dans_le_nom_ne_forge_pas_d_en_tete(config_mail):
    vus = []
    with patch.object(mail, '_envoie_smtp', side_effect=lambda dest, msg: vus.append(msg)):
        assert mail.send_cve_report('srv-prod\r\nBcc: tiers@example.org', '192.0.2.1',
                                    [{'cve_id': 'CVE-2024-1', 'cvss': 5, 'severity': 'MEDIUM'}], 5.0)
    assert '\n' not in vus[0]['Subject'] and '\r' not in vus[0]['Subject']
    assert vus[0]['Bcc'] is None


def test_L04_un_destinataire_multiple_est_refuse(config_mail):
    with patch.object(mail, '_envoie_smtp') as envoi:
        assert mail.send_email('a@example.com, b@example.org', 's', 'b') is False
    envoi.assert_not_called()


def test_L04_temoin_un_destinataire_unique_part(config_mail):
    with patch.object(mail, '_envoie_smtp') as envoi:
        assert mail.send_email('a@example.com', 's', 'b') is True
    envoi.assert_called_once()


class _Smtp:
    instances = []

    def __init__(self, *a, **kw):
        self.args, self.kw, self.appels = a, kw, []
        _Smtp.instances.append(self)

    def __getattr__(self, nom):
        def enregistre(*a, **kw):
            self.appels.append((nom, a, kw))
        return enregistre


def _envoie(regle, **reglages):
    regle(**reglages)
    _Smtp.instances = []
    msg = mail.MIMEText('x')
    with patch.object(mail.smtplib, 'SMTP', _Smtp), patch.object(mail.smtplib, 'SMTP_SSL', _Smtp):
        mail._envoie_smtp(['ops@example.com'], msg)
    return _Smtp.instances[0]


def _verifiant(ctx):
    return isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_L03_starttls_avec_un_contexte_verifiant(config_mail):
    s = _envoie(config_mail, MAIL_SMTP_TLS=True, MAIL_SMTP_PORT=587)
    starttls = [a for a in s.appels if a[0] == 'starttls']
    assert starttls and _verifiant(starttls[0][2].get('context'))


def test_L05_smtps_avec_un_contexte_verifiant(config_mail):
    s = _envoie(config_mail, MAIL_SMTP_TLS=False, MAIL_SMTP_PORT=465)
    assert _verifiant(s.kw.get('context'))


def test_L3_11_identifiants_refuses_sur_une_connexion_en_clair(config_mail):
    with pytest.raises(RuntimeError, match='EN CLAIR'):
        _envoie(config_mail, MAIL_SMTP_TLS=False, MAIL_SMTP_PORT=25,
                MAIL_SMTP_USER='compte', MAIL_SMTP_PASSWORD='secret')
    assert _Smtp.instances == []          # refus AVANT toute connexion


def test_L3_11_temoin_relais_en_clair_sans_identifiants(config_mail):
    s = _envoie(config_mail, MAIL_SMTP_TLS=False, MAIL_SMTP_PORT=25)
    assert [a[0] for a in s.appels if a[0] in ('login', 'sendmail')] == ['sendmail']


def test_L3_11_temoin_identifiants_sous_starttls(config_mail):
    s = _envoie(config_mail, MAIL_SMTP_TLS=True, MAIL_SMTP_PORT=587,
                MAIL_SMTP_USER='compte', MAIL_SMTP_PASSWORD='secret')
    assert [a[0] for a in s.appels if a[0] in ('starttls', 'login')] == ['starttls', 'login']


def test_L3_11_drapeau_explicite_retablit_l_ancien_comportement(config_mail):
    s = _envoie(config_mail, MAIL_SMTP_TLS=False, MAIL_SMTP_PORT=25, MAIL_SMTP_LOGIN_EN_CLAIR=True,
                MAIL_SMTP_USER='compte', MAIL_SMTP_PASSWORD='secret')
    assert any(a[0] == 'login' for a in s.appels)


# ── Webhook ─────────────────────────────────────────────────────────────────

@pytest.fixture
def webhook(monkeypatch):
    monkeypatch.setattr(webhooks, 'WEBHOOK_ENABLED', True)
    monkeypatch.setattr(webhooks, 'WEBHOOK_URL', 'https://hooks.example.com/x')
    monkeypatch.setattr(webhooks, 'WEBHOOK_TYPE', 'generic')
    monkeypatch.setattr(webhooks, 'WEBHOOK_EVENTS', [])
    monkeypatch.setattr(webhooks, 'WEBHOOK_SECRET', 'secret-de-test')
    return webhooks


def _poste(garde):
    faux_scanner = MagicMock()
    if isinstance(garde, Exception):
        faux_scanner._url_is_safe_external.side_effect = garde
    else:
        faux_scanner._url_is_safe_external.return_value = garde
    with patch.dict(sys.modules, {'cve_scanner': faux_scanner}), \
            patch.object(webhooks.requests, 'post', return_value=MagicMock(status_code=200)) as post:
        ok = webhooks.send_webhook('t', 'm', 'cve_critical')
    return ok, post


def test_K01_une_cible_refusee_par_la_garde_n_est_pas_contactee(webhook):
    ok, post = _poste(False)
    assert ok is False
    post.assert_not_called()


def test_L3_12_une_garde_qui_ne_peut_pas_juger_ferme(webhook):
    ok, post = _poste(RuntimeError('resolution impossible'))
    assert ok is False
    post.assert_not_called()


def test_K01_K02_temoin_cible_sure_envoyee_sans_suivre_les_redirections(webhook):
    ok, post = _poste(True)
    assert ok is True
    assert post.call_args.kwargs['allow_redirects'] is False


def test_K03_L3_12_le_corps_signe_porte_horodatage_et_nonce(webhook):
    _, post = _poste(True)
    corps = post.call_args.kwargs['data']
    entetes = post.call_args.kwargs['headers']
    attendu = hmac.new(b'secret-de-test', corps, hashlib.sha256).hexdigest()
    assert entetes['X-RootWarden-Signature'] == f'sha256={attendu}'
    donnees = json.loads(corps)
    assert isinstance(donnees['timestamp'], int) and len(donnees['nonce']) == 32
    assert entetes['X-RootWarden-Timestamp'] == str(donnees['timestamp'])


def test_L3_12_deux_envois_deux_nonces(webhook):
    _, p1 = _poste(True)
    _, p2 = _poste(True)
    assert json.loads(p1.call_args.kwargs['data'])['nonce'] != \
        json.loads(p2.call_args.kwargs['data'])['nonce']


def test_K03_temoin_sans_secret_pas_de_signature(webhook, monkeypatch):
    monkeypatch.setattr(webhooks, 'WEBHOOK_SECRET', '')
    _, post = _poste(True)
    assert 'X-RootWarden-Signature' not in post.call_args.kwargs['headers']


# ── Ticketing ───────────────────────────────────────────────────────────────

def test_Q01_une_url_refusee_n_est_pas_contactee():
    with patch.object(ticketing, '_url_is_safe_external', return_value=False), \
            patch.object(ticketing.requests, 'post') as post:
        with pytest.raises(ticketing.TicketError):
            ticketing._post('https://169.254.169.254/x', {}, {})
    post.assert_not_called()


def test_L3_25g_le_corps_d_erreur_n_est_pas_repris():
    reponse = MagicMock(status_code=500, text='jeton-interne-0123456789')
    with patch.object(ticketing, '_url_is_safe_external', return_value=True), \
            patch.object(ticketing.requests, 'post', return_value=reponse):
        with pytest.raises(ticketing.TicketError) as e:
            ticketing._post('https://itsm.example.com/x', {}, {})
    assert 'jeton-interne' not in str(e.value) and '500' in str(e.value)


# ── Registre Docker ─────────────────────────────────────────────────────────

@pytest.fixture
def reg(monkeypatch):
    monkeypatch.delenv('DOCKER_REGISTRY_PRIVATE_HOSTS', raising=False)
    monkeypatch.delenv('DOCKER_REGISTRY_TOKENS', raising=False)
    get = MagicMock(return_value=MagicMock(status_code=200, headers={'Docker-Content-Digest': 'sha256:ab'}))
    monkeypatch.setattr(registre, '_safe_get', get)
    monkeypatch.setattr(registre, '_url_is_safe_external', lambda u: 'auth.interdit' not in u)
    # Resolution DNS simulee : aucun acces reseau.
    adresses = {'registry.interne': '10.0.0.5', 'ghcr.io': '203.0.113.10',
                'registry-1.docker.io': '203.0.113.11'}
    faux_socket = MagicMock()
    faux_socket.getaddrinfo = lambda nom, *_: [(None, None, None, None, (adresses[nom], 0))]
    monkeypatch.setattr(registre, 'socket', faux_socket, raising=False)
    return get


def test_D01_un_hote_invalide_n_est_pas_contacte(reg):
    assert registre.get_remote_digest('mal forme.io/app:1') is None
    reg.assert_not_called()


@pytest.mark.parametrize('ref', ['ghcr.io/org/../admin:1', 'ghcr.io/org/app:1?x=y',
                                 'ghcr.io/Org/App:1', 'ghcr.io/org/app:-1'])
def test_L3_21_depot_ou_tag_hors_grammaire_ignores(reg, ref):
    assert registre.get_remote_digest(ref) is None
    reg.assert_not_called()


def test_L3_21_un_registre_prive_non_declare_n_est_pas_contacte(reg):
    assert registre.get_remote_digest('registry.interne:5000/app:1') is None
    reg.assert_not_called()


def test_L3_21_temoin_un_registre_prive_declare_est_contacte(reg, monkeypatch):
    monkeypatch.setenv('DOCKER_REGISTRY_PRIVATE_HOSTS', 'registry.interne:5000')
    assert registre.get_remote_digest('registry.interne:5000/app:1') == 'sha256:ab'


def test_L3_21_temoin_un_registre_public_est_contacte(reg):
    assert registre.get_remote_digest('ghcr.io/org/app:v2') == 'sha256:ab'
    assert registre.get_remote_digest('nginx:1.25') == 'sha256:ab'


def test_D02_un_realm_refuse_n_est_pas_contacte(reg):
    jeton = registre._bearer_from_challenge(
        'Bearer realm="https://auth.interdit/token",service="x"', 'ghcr.io', 'org/app')
    assert jeton is None
    reg.assert_not_called()


def test_D02_temoin_un_realm_sur_est_contacte(reg):
    reg.return_value = MagicMock(status_code=200, json=lambda: {'token': 'jt'})
    assert registre._bearer_from_challenge(
        'Bearer realm="https://auth.example.com/token",service="x"', 'ghcr.io', 'org/app') == 'jt'
