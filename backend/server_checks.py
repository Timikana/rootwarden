#!/usr/bin/env python3
"""
server_checks.py - Utilitaires de surveillance et d'interrogation des serveurs pour RootWarden.

Rôle :
    Fournit deux utilitaires de bas niveau : déchiffrer un mot de passe stocké en
    base (decrypt_password) et analyser la sortie de /etc/os-release
    (parse_os_release).

Dépendances clés :
    - encryption.Encryption : déchiffrement AES/libsodium des mots de passe
    - config.Config         : paramètres globaux

Audit n°2, L3-25 (d) : aucun repli vers ssh_utils n'existe plus (retiré par le
patch A02) ; l'en-tête le citait encore. `decrypt_password` n'est plus appelée
par le code de production (les routes passent par
routes.helpers.server_decrypt_password) ; elle est gardée pour compatibilité
avec le MÊME contrat : échec fermé, chaîne vide.
"""

import logging
from encryption import Encryption
from config import Config

# Initialiser le logger. PAS de `logging.basicConfig` ici (audit 2026-11-24,
# BUG-PY-5) : ce module est importe par routes/monitoring.py, donc AVANT le
# basicConfig de server.py. Le sien configurait le logger racine le premier
# (StreamHandler, INFO) et rendait celui de server.py sans effet : server.log
# restait vide, le handler GELF n'etait jamais branche et LOG_LEVEL ignore.
# Seul le point d'entree configure le logger racine.
logger = logging.getLogger(__name__)

# Initialiser l'objet de chiffrement/déchiffrement
encryptor = Encryption()

def decrypt_password(encrypted_password, logger=None):
    """
    Déchiffre un mot de passe chiffré stocké en base de données.

    Déchiffre via l'instance globale ``encryptor`` (Encryption) qui gère tous
    les formats (AES-GCM AEAD, sodium, CBC legacy + rotation OLD_SECRET_KEY).

    Patch A02 : le fallback vers ``ssh_utils.decrypt_password`` (dechiffreur
    "best-effort" qui devine un plaintext par heuristique) a ete RETIRE car il
    annulait la garantie d'integrite du patch A02-02. Fail-closed en cas d'echec.

    Args:
        encrypted_password: Mot de passe chiffré (chaîne ou None).
        logger            : Logger optionnel pour enregistrer les erreurs.

    Returns:
        Le mot de passe en clair (str), ou une chaîne vide si ``encrypted_password``
        est falsy ou si le déchiffrement échoue.
    """
    if not encrypted_password:
        return ""
    try:
        return encryptor.decrypt_password(encrypted_password)
    except Exception as e:
        # Audit n°2, L3-25 (d) : le message nommait « update_server », qui
        # n'appelle pas cette fonction. Jamais le texte chiffré dans le journal.
        if logger:
            logger.error("Erreur de dechiffrement (fail-closed) : %s", type(e).__name__)
        return ""

def parse_os_release(output):
    """
    Extrait la version lisible depuis la sortie brute de /etc/os-release.

    Cherche en priorité la clé ``PRETTY_NAME``, puis ``VERSION`` comme fallback.
    Si aucune des deux n'est trouvée, retourne "Inconnue".

    Args:
        output (str): Contenu brut de /etc/os-release.

    Returns:
        Chaîne de version lisible (ex: "Ubuntu 22.04.4 LTS"), ou "Inconnue".
    """
    lines = output.splitlines()
    pretty = "Inconnue"
    for line in lines:
        if line.startswith('PRETTY_NAME='):
            pretty = line.split('=', 1)[1].strip().strip('"')
            break
        elif line.startswith('VERSION='):
            pretty = line.split('=', 1)[1].strip().strip('"')
    return pretty

