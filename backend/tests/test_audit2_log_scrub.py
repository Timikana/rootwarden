"""
Audit n°2, L1-12 — `log_scrub` masque la valeur ENTIERE, et echoue ferme.

Chaque motif de `_SECRET_PATTERNS` a son cas : retirer un motif fait echouer
au moins un test (les mutations de retrait survivaient). Le temoin : un
message ordinaire traverse le filtre intact.
"""
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import log_scrub  # noqa: E402


def _filtre(msg, *args):
    rec = logging.LogRecord('banc', logging.INFO, __file__, 1, msg, args, None)
    assert log_scrub.SecretScrubFilter().filter(rec) is True
    return rec.getMessage()


@pytest.mark.parametrize('message, secret', [
    # L1-12 : la valeur s'arretait a la virgule ou a l'espace
    ('password=debut,fin', 'fin'),
    ("{'password': 'mot de passe'}", 'de passe'),
    ('{"password": "mot de passe"}', 'de passe'),
    ("{'root_password': 'a\\'b c'}", 'b c'),
    ("apercu tronque {'password': 'mot de pa", 'de pa'),
    ('passwd: x,y', 'y'),
    # un cas par motif (tuer le retrait de chacun)
    ('password=s3cr3t-valeur', 's3cr3t-valeur'),
    ('token=jeton-de-test-123', 'jeton-de-test-123'),
    ("{'secret': 'graine totp'}", 'graine totp'),
    ('WAZUH_REGISTRATION_PASSWORD=inscription-xyz agent', 'inscription-xyz'),
    ("agent-auth --password 'deux mots' -m 192.0.2.10", 'deux mots'),
    ('-password valeur-option', 'valeur-option'),
    ('api_key=cle-api-de-test', 'cle-api-de-test'),
    ('Authorization: Bearer porteur.abc.def', 'porteur.abc.def'),
    ('jeton opc_org.ABCdef123', 'opc_org.ABCdef123'),
    ("printf '%s' 'YWxpY2U6bW90LWRlLXBhc3Nl' | base64 -d | chpasswd", 'YWxpY2U6bW90LWRlLXBhc3Nl'),
    ('-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----',
     'b3BlbnNzaC1rZXk'),
    ('cle tronquee -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk', 'b3BlbnNzaC1rZXk'),
])
def test_la_valeur_entiere_est_masquee(message, secret):
    sortie = _filtre(message)
    assert secret not in sortie, sortie
    assert 'SCRUBBED' in sortie


def test_les_arguments_du_message_sont_masques_aussi():
    assert 'de passe' not in _filtre('connexion %s', {'password': 'mot de passe'})


@pytest.mark.parametrize('message', [
    'Deploiement termine sur srv-prod (192.0.2.10) : 3 comptes',
    'PasswordAuthentication no',
    'tokens restants: 5',
])
def test_temoin_un_message_ordinaire_est_intact(message):
    assert _filtre(message) == message


def test_un_message_inconstructible_n_est_pas_ecrit_tel_quel():
    """Echec FERME : `%` mal forme -> getMessage() leve ; le message brut,
    qui porte le secret, n'est pas ecrit."""
    rec = logging.LogRecord('banc', logging.INFO, __file__, 1,
                            'password=en-clair %d', ('pas un nombre',), None)
    assert log_scrub.SecretScrubFilter().filter(rec) is True
    assert 'en-clair' not in rec.getMessage()
    assert rec.getMessage() == log_scrub.MESSAGE_ILLISIBLE


def test_une_cle_complete_est_masquee_et_la_suite_reste_lisible():
    """La cle COMPLETE n'emporte pas la suite du message (seule une cle sans
    fin — message tronque — masque jusqu'au bout)."""
    sortie = _filtre('avant -----BEGIN RSA PRIVATE KEY-----\nTUlJRQ\n'
                     '-----END RSA PRIVATE KEY----- apres')
    assert 'TUlJRQ' not in sortie
    assert sortie.startswith('avant ') and sortie.endswith(' apres'), sortie
