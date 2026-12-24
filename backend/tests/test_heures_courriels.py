"""
Le rapport CVE par courriel donne l'heure dans le fuseau d'affichage, et le nomme.

Le backend tourne en UTC et ecrivait cette heure telle quelle : « 14:00 » pour un
scan de 16:00 a Paris, sans le dire. L'avis d'expiration, lui, porte un JOUR
(`users.password_expires_at` est une DATE) : il ne se convertit pas.
"""
import importlib.util
import pathlib
from datetime import datetime

import pytest

import horodatage


@pytest.fixture(autouse=True)
def fuseau_par_defaut(monkeypatch):
    monkeypatch.delenv('DISPLAY_TIMEZONE', raising=False)


@pytest.mark.parametrize('stockee, attendu', [
    (datetime(2026, 7, 1, 22, 30), '02/07/2026 00:30 (Europe/Paris)'),   # ete, et le JOUR change
    (datetime(2026, 12, 24, 8, 0), '24/12/2026 09:00 (Europe/Paris)'),   # hiver
])
def test_une_date_en_base_est_rendue_dans_le_fuseau_d_affichage(stockee, attendu):
    assert horodatage.affiche(stockee) == attendu


def test_le_fuseau_se_configure(monkeypatch):
    monkeypatch.setenv('DISPLAY_TIMEZONE', 'America/Montreal')
    assert horodatage.affiche(datetime(2026, 7, 1, 12, 0)) == '01/07/2026 08:00 (America/Montreal)'


@pytest.mark.parametrize('nom', ['', 'Pas/UnFuseau', '../etc/passwd', '/etc/passwd'])
def test_un_fuseau_illisible_retombe_sur_le_defaut_du_portail(monkeypatch, nom):
    monkeypatch.setenv('DISPLAY_TIMEZONE', nom)
    assert horodatage.nom_fuseau() == 'Europe/Paris'


def _corps_html(brut):
    import email
    msg = email.message_from_string(brut)
    return next(p for p in msg.walk() if p.get_content_type() == 'text/html') \
        .get_payload(decode=True).decode('utf-8')


def test_le_rapport_cve_porte_l_heure_locale_et_son_fuseau(monkeypatch):
    # conftest.py remplace `mail_utils` par une doublure : le vrai module est
    # charge depuis son fichier.
    spec = importlib.util.spec_from_file_location(
        'mail_utils_reel', pathlib.Path(__file__).resolve().parent.parent / 'mail_utils.py')
    mu = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mu)
    for cle, valeur in {'MAIL_ENABLED': True, 'MAIL_TO': 'admin@example.com',
                        'MAIL_FROM': 'noreply@example.com', 'MAIL_SMTP_HOST': 'smtp.example.com'}.items():
        monkeypatch.setattr(mu.Config, cle, valeur, raising=False)
    partis = []
    monkeypatch.setattr(mu, '_envoie_smtp', lambda dest, msg: partis.append(msg.as_string()))
    monkeypatch.setattr(horodatage, '_maintenant_utc', lambda: datetime(2026, 7, 1, 14, 0))

    assert mu.send_cve_report('srv-prod', '192.0.2.10', [
        {'cve_id': 'CVE-2026-0001', 'severity': 'HIGH', 'cvss': 8.0, 'package': 'p', 'version': '1', 'summary': 's'},
    ]) is True

    assert '01/07/2026 16:00 (Europe/Paris)' in _corps_html(partis[0])

