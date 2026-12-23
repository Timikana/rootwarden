#!/usr/bin/env python3
"""
ssh_key_manager.py - Gestion de la keypair Ed25519 de la plateforme RootWarden.

La plateforme utilise une paire de cles Ed25519 pour s'authentifier aupres
des serveurs distants sans stocker de password SSH en BDD.

Cycle de vie :
  1. generate_platform_key() cree la keypair au premier demarrage
  2. get_platform_private_key_path() retourne le chemin de la cle privee
  3. get_platform_public_key() retourne la pubkey (pour l'afficher dans l'UI)
  4. La cle est persistee dans un volume Docker nomme

Usage dans server.py :
  from ssh_key_manager import generate_platform_key, get_platform_public_key
  generate_platform_key()  # au demarrage
"""

import os
import secrets
import time
from datetime import datetime
import logging
import base64
from pathlib import Path

import paramiko
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

_log = logging.getLogger(__name__)

PLATFORM_SSH_DIR = Path('/app/platform_ssh')
PRIVATE_KEY_PATH = PLATFORM_SSH_DIR / 'rootwarden_ed25519'
PUBLIC_KEY_PATH = PLATFORM_SSH_DIR / 'rootwarden_ed25519.pub'

# ══ L'ARCHIVE VIT HORS DE PORTEE DU CHEMIN D'AUTHENTIFICATION ═══════════════
#
# `get_platform_private_key()` ne lit QUE `PRIVATE_KEY_PATH` — un chemin fixe,
# jamais un motif (verifie : aucun glob sur `platform_ssh/` dans tout le
# backend, et seul ce module y touche). Un SOUS-REPERTOIRE lui est donc
# structurellement inatteignable.
#
# CE N'EST PAS UN DETAIL D'IMPLEMENTATION, C'EST LA CONDITION DU GESTE :
# on regenere une paire de cles parce qu'on SUPPOSE l'ancienne compromise. Si
# l'ancienne restait utilisable en repli, la rotation serait du theatre —
# l'attaquant qui la detient garderait son acces, et le portail affirmerait
# avoir tourne. L'archive est un artefact INERTE, pour une reprise humaine.
ARCHIVE_DIR = PLATFORM_SSH_DIR / 'archive'

# Delai de destruction. IL NE DEPEND PAS DE `LOG_RETENTION_DAYS` — cette
# variable vaut 0 par defaut et eteint deja trois nettoyages qui ne sont pas des
# politiques de retention (E-180). Une purge de SECRET accrochee a elle ne
# tournerait jamais, et personne ne le verrait.
#
# Un secret archive sans date de destruction est un secret permanent qui a
# seulement change de nom.
RETENTION_PAR_DEFAUT = 30


def _lire_retention(brut) -> int:
    """`PLATFORM_KEY_ARCHIVE_DAYS` lu sans surprise (audit n°2, L1-23).

    - absent             -> 30 ;
    - entier positif     -> sa valeur ;
    - `0`                -> purge DESACTIVEE, comme le documente
                            `srv-docker.env.example` — mais dit a chaque purge ;
    - negatif ou illisible -> 30, avec un avertissement. Un negatif signifiait
      « ne jamais purger » sans le dire, et une valeur illisible faisait echouer
      l'import du module au demarrage.
    """
    if brut is None or str(brut).strip() == '':
        return RETENTION_PAR_DEFAUT
    try:
        jours = int(str(brut).strip())
    except ValueError:
        _log.warning("PLATFORM_KEY_ARCHIVE_DAYS=%r illisible : %d jours retenus",
                     brut, RETENTION_PAR_DEFAUT)
        return RETENTION_PAR_DEFAUT
    if jours < 0:
        _log.warning("PLATFORM_KEY_ARCHIVE_DAYS=%d negatif : %d jours retenus",
                     jours, RETENTION_PAR_DEFAUT)
        return RETENTION_PAR_DEFAUT
    return jours


ARCHIVE_RETENTION_DAYS = _lire_retention(os.getenv('PLATFORM_KEY_ARCHIVE_DAYS'))


def _ecrire_atomique(cible: Path, contenu: bytes, mode: int):
    """Ecrit `contenu` dans `cible`, cree DIRECTEMENT avec `mode` (audit n°2, L1-23).

    La cle privee etait ecrite par `write_bytes` PUIS passee en 0600 : entre les
    deux, elle existait avec les droits de l'umask (0644 par defaut). Le fichier
    est desormais cree par `os.open(..., mode)` dans un nom temporaire du meme
    repertoire (O_EXCL : jamais un fichier ou un lien existant), puis renomme :
    a aucun instant la cible n'existe avec d'autres droits, ni a moitie ecrite.
    """
    tmp = cible.with_name(f'.{cible.name}.{os.getpid()}.{secrets.token_hex(4)}')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), mode)
    try:
        os.fchmod(fd, mode)              # l'umask ne peut qu'enlever ; on fixe exactement
        with os.fdopen(fd, 'wb') as f:
            fd = None
            f.write(contenu)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp), str(cible))
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise


def _archive_platform_key():
    """Copie la paire courante dans l'archive. Rend le prefixe, ou None.

    Une COPIE, et l'appelant remplace aussitot la paire courante : a aucun
    instant la plateforme n'est sans cle. La copie porte la date de l'ARCHIVAGE :
    un fichier deplace gardait celle de sa creation, et la purge qui suit
    detruisait sur-le-champ une cle de plus de 30 jours.
    """
    if not PRIVATE_KEY_PATH.exists() and not PUBLIC_KEY_PATH.exists():
        return None
    ARCHIVE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(str(ARCHIVE_DIR), 0o700)
    horodatage = datetime.now().strftime('%Y%m%dT%H%M%S')
    prefixe = ARCHIVE_DIR / f'rootwarden_ed25519.{horodatage}'
    for source, suffixe in ((PRIVATE_KEY_PATH, ''), (PUBLIC_KEY_PATH, '.pub')):
        if source.exists():
            _ecrire_atomique(Path(str(prefixe) + suffixe), source.read_bytes(), 0o600)
    _log.warning("Ancienne keypair ARCHIVEE dans %s (destruction dans %d jours)",
                 prefixe, ARCHIVE_RETENTION_DAYS)
    return str(prefixe)


def purge_platform_key_archives():
    """Detruit les cles archivees plus vieilles que `ARCHIVE_RETENTION_DAYS`.

    Appelee a chaque rotation ET par l'ordonnanceur, hors de toute porte de
    retention. Les deux, parce qu'aucune des deux ne suffit : une rotation qui
    n'arrive plus laisserait l'archive indefiniment, et un ordonnanceur arrete
    ferait de meme.

    Rend le nombre de fichiers detruits.
    """
    if not ARCHIVE_DIR.exists():
        return 0
    if ARCHIVE_RETENTION_DAYS == 0:
        _log.warning("Purge archive DESACTIVEE (PLATFORM_KEY_ARCHIVE_DAYS=0) : "
                     "les cles plateforme archivees sont conservees sans limite")
        return 0
    limite = time.time() - ARCHIVE_RETENTION_DAYS * 86400
    detruits = 0
    for fichier in ARCHIVE_DIR.iterdir():
        try:
            if fichier.is_file() and fichier.stat().st_mtime < limite:
                fichier.unlink()
                detruits += 1
        except Exception as e:
            _log.error("Purge archive : %s non detruit (%s)", fichier, e)
    if detruits:
        _log.warning("Purge archive : %d cle(s) plateforme detruite(s) (> %d jours)",
                     detruits, ARCHIVE_RETENTION_DAYS)
    return detruits


def _ecrire_paire(privee: Path, publique: Path) -> str:
    """Tire une paire Ed25519, l'ecrit, et rend la ligne publique."""
    cle = Ed25519PrivateKey.generate()
    pem = cle.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.OpenSSH,
        encryption_algorithm=serialization.NoEncryption()
    )
    pub = cle.public_key().public_bytes(
        encoding=serialization.Encoding.OpenSSH,
        format=serialization.PublicFormat.OpenSSH
    ).decode()
    ligne = f"{pub} rootwarden-platform"
    _ecrire_atomique(privee, pem, 0o600)
    _ecrire_atomique(publique, (ligne + '\n').encode(), 0o644)
    for chemin in (privee, publique):
        try:
            os.chown(str(chemin), os.getuid(), os.getgid())
        except OSError:
            pass
    return ligne


def _publique_accordee() -> bool:
    """La cle publique est la, et c'est celle de la cle privee ; la reecrit sinon.

    Un arret entre les deux remplacements d'une rotation laisse la nouvelle cle
    privee avec l'ancienne publique, ou sans publique. Regenerer couperait tout
    le parc ; la publique se deduit de la privee.
    """
    try:
        cle = paramiko.Ed25519Key.from_private_key_file(str(PRIVATE_KEY_PATH))
    except Exception as e:
        _log.error("Cle plateforme privee illisible : %s", type(e).__name__)
        return PUBLIC_KEY_PATH.exists()
    if PUBLIC_KEY_PATH.exists() and cle.get_base64() in PUBLIC_KEY_PATH.read_text().split():
        return True
    _log.warning("Cle publique de la plateforme absente ou d'une autre paire : reecrite")
    _ecrire_atomique(PUBLIC_KEY_PATH,
                     f"{cle.get_name()} {cle.get_base64()} rootwarden-platform\n".encode(), 0o644)
    return True


def generate_platform_key():
    """
    Genere une paire de cles Ed25519 si elle n'existe pas encore.
    Idempotent : ne regenere pas si la cle existe deja.
    Affiche la pubkey dans les logs pour copie facile.
    """
    PLATFORM_SSH_DIR.mkdir(parents=True, exist_ok=True)
    # 0700 (audit n°2, L1-23 ; etait 0755) : seul le processus du backend lit ce
    # volume — aucun autre conteneur ne le monte, et le chart Helm le pose deja
    # en 0700. Sous Kubernetes, un volume qui n'appartient pas au processus
    # refuse le chmod : ce n'est pas une raison d'empecher le demarrage (les
    # fichiers de cle, eux, sont crees en 0600 quoi qu'il arrive).
    try:
        os.chmod(str(PLATFORM_SSH_DIR), 0o700)
    except OSError as e:
        _log.warning("Droits 0700 impossibles sur %s (%s) : verifier le proprietaire du volume.",
                     PLATFORM_SSH_DIR, type(e).__name__)
    # S'assurer que le dossier appartient au process courant
    try:
        os.chown(str(PLATFORM_SSH_DIR), os.getuid(), os.getgid())
    except OSError:
        pass

    if PRIVATE_KEY_PATH.exists() and _publique_accordee():
        pubkey = PUBLIC_KEY_PATH.read_text().strip()
        _log.info("Cle plateforme existante : %s", pubkey[:80] + '...')
        return

    _log.info("Generation de la keypair Ed25519 de la plateforme...")

    pubkey_str = _ecrire_paire(PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)

    _log.info("=" * 60)
    _log.info("CLE PUBLIQUE DE LA PLATEFORME :")
    _log.info(pubkey_str)
    _log.info("=" * 60)


def get_platform_private_key_path() -> str:
    """Retourne le chemin de la cle privee, ou None si elle n'existe pas."""
    if PRIVATE_KEY_PATH.exists():
        return str(PRIVATE_KEY_PATH)
    return None


def get_platform_private_key():
    """Charge et retourne l'objet paramiko Ed25519Key, ou None."""
    path = get_platform_private_key_path()
    if not path:
        return None
    try:
        return paramiko.Ed25519Key.from_private_key_file(path)
    except Exception as e:
        _log.warning("Impossible de charger la cle plateforme : %s", e)
        return None


def get_platform_public_key() -> str:
    """Retourne la cle publique au format OpenSSH, ou None."""
    if PUBLIC_KEY_PATH.exists():
        return PUBLIC_KEY_PATH.read_text().strip()
    return None


# ══ LA ROTATION EN DEUX TEMPS (audit n°3, P2-06) ═══════════════════════════
#
# L'ancienne cle etait archivee AVANT que la nouvelle soit posee : une machine
# sans mot de passe enregistre n'acceptait plus rien de ce que la plateforme
# savait presenter. La cle SUIVANTE est d'abord creee a cote ; l'appelant la
# pose sur les machines avec la cle courante, encore valide, puis appelle
# `regenerate_platform_key()`, qui la met en service.
#
# Une cle suivante est reprise d'une tentative a l'autre (une rotation refusee
# se relance), mais pas au-dela d'un jour : une vieille cle qui a attendu sur le
# meme volume que l'ancienne ne vaut pas une cle neuve si ce volume a fuite.
SUIVANTE_DUREE_MAX = 86400


def _chemins_suivante():
    return (PRIVATE_KEY_PATH.with_name(PRIVATE_KEY_PATH.name + '.suivante'),
            PRIVATE_KEY_PATH.with_name(PRIVATE_KEY_PATH.name + '.suivante.pub'))


def prepare_next_key():
    """Rend `(cle paramiko, ligne publique, reprise)` de la cle SUIVANTE.

    `reprise` est vrai si elle vient d'une tentative precedente : des machines
    la portent peut-etre deja. La cle courante n'est pas touchee.
    """
    privee, publique = _chemins_suivante()
    if privee.exists() and publique.exists() \
            and 0 <= time.time() - privee.stat().st_mtime < SUIVANTE_DUREE_MAX:
        try:
            cle = paramiko.Ed25519Key.from_private_key_file(str(privee))
            ligne = publique.read_text().strip()
            if cle.get_base64() in ligne.split():
                return cle, ligne, True
        except Exception as e:
            _log.warning("Cle suivante illisible (%s) : une autre est tiree", type(e).__name__)
    ligne = _ecrire_paire(privee, publique)
    return paramiko.Ed25519Key.from_private_key_file(str(privee)), ligne, False


def regenerate_platform_key(posee=None):
    """Met la cle SUIVANTE en service et archive l'ancienne.

    `posee` : la ligne publique que l'appelant a posee sur les machines
    (`rotation_cle`). Leve si ce n'est pas elle qui attend : en servir une autre
    couperait tout le parc. Sans `posee`, la cle suivante est tiree au besoin.
    """
    # ON ARCHIVE, ON NE DETRUIT PAS. Le volume `platform_ssh` n'est pas
    # sauvegarde : `unlink()` portait sur la seule copie existante, et une
    # rotation lancee par erreur etait irreversible.
    suivante = _chemins_suivante()
    if posee is None:
        prepare_next_key()
    elif not suivante[0].exists() or suivante[1].read_text().strip() != posee.strip():
        raise RuntimeError("la cle suivante n'est plus celle qui a ete posee sur les machines")
    _archive_platform_key()
    # La privee d'abord : si le processus meurt entre les deux, la publique se
    # deduit d'elle au demarrage suivant (`_publique_accordee`).
    for source, cible in zip(suivante, (PRIVATE_KEY_PATH, PUBLIC_KEY_PATH)):
        os.replace(str(source), str(cible))
    try:
        purge_platform_key_archives()
    except OSError as e:      # la nouvelle cle est deja en service : ce n'est pas un echec
        _log.error("Purge archive impossible : %s", type(e).__name__)
    _log.warning("Nouvelle keypair de plateforme en service, l'ancienne est archivee")
