"""
La connexion SMTP est fermee meme quand l'envoi echoue — audit 2026-11-24, BUG-PY-22.

`smtp.quit()` etait apres `sendmail`, hors `finally`. conftest.py remplace
`mail_utils` par une doublure : le vrai module est charge depuis son fichier.
"""
import importlib.util
import pathlib
import smtplib
from unittest.mock import patch

import pytest


@pytest.fixture
def mu():
    spec = importlib.util.spec_from_file_location(
        'mail_utils_reel', pathlib.Path(__file__).resolve().parent.parent / 'mail_utils.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Smtp:
    instances = []

    def __init__(self, *a, **k):
        self.ferme = False
        self.envois = []
        _Smtp.instances.append(self)

    def ehlo(self):
        pass

    def starttls(self, **k):
        pass

    def login(self, *a):
        pass

    def sendmail(self, de, a, corps):
        self.envois.append((de, a, corps))

    def quit(self):
        self.ferme = True

    def close(self):
        self.ferme = True


@pytest.fixture
def smtp_factice(mu, monkeypatch):
    _Smtp.instances = []
    monkeypatch.setattr(mu.smtplib, 'SMTP', _Smtp)
    monkeypatch.setattr(mu.Config, 'MAIL_ENABLED', True, raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_TO', 'admin@example.com', raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_FROM', 'noreply@example.com', raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_SMTP_HOST', 'smtp.example.com', raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_SMTP_PORT', 587, raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_SMTP_TLS', True, raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_SMTP_USER', '', raising=False)
    monkeypatch.setattr(mu.Config, 'MAIL_SMTP_PASSWORD', '', raising=False)
    return _Smtp


def test_connexion_fermee_quand_le_serveur_refuse(mu, smtp_factice):
    with patch.object(smtp_factice, 'sendmail', side_effect=smtplib.SMTPDataError(554, b'non')):
        assert mu.send_cve_report('srv', '10.0.0.1', [{'severity': 'HIGH'}]) is False
    assert smtp_factice.instances and smtp_factice.instances[0].ferme is True


def test_connexion_fermee_apres_un_envoi_reussi(mu, smtp_factice):
    assert mu.send_cve_report('srv', '10.0.0.1', [{'severity': 'HIGH'}]) is True
    assert smtp_factice.instances[0].ferme is True
    assert len(smtp_factice.instances[0].envois) == 1
