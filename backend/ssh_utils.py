#!/usr/bin/env python3
"""
ssh_utils.py - Utilitaires SSH et base de données pour le projet RootWarden.

Rôle :
    Centralise toutes les primitives SSH (connexion, élévation de privilèges,
    exécution de commandes) et les fonctions d'accès à la base de données MySQL
    utilisées par server.py, configure_servers.py et iptables_manager.py.

Fonctions principales :
    connect_ssh()              - Ouvre une connexion SSH Paramiko (authentification par mot de passe).
    ssh_session()              - Context manager : connexion SSH avec fermeture garantie.
    execute_as_root()          - Exécute une commande en root via sudo -S (fallback : su -c).
    execute_as_root_stream()   - Idem, en streaming (générateur de chunks pour réponses SSE/plain).
    load_data_from_db()        - Charge machines + utilisateurs depuis MySQL.
    load_selected_machines()   - Charge un sous-ensemble de machines par IDs.
    ensure_sudo_installed()    - Installe sudo via su- si absent (bootstrap Debian minimal).
    validate_machine_id()      - Valide et convertit un machine_id reçu en requête.
    clean_output()             - Supprime les séquences ANSI d'une sortie shell.

Élévation de privilèges :
    1. Méthode recommandée : ``sudo -S -p ''`` - le mot de passe est envoyé via stdin,
       jamais dans la commande. Retourne un exit code réel.
    2. Fallback : ``su root -c`` - utilisé sur les systèmes sans sudo (Debian minimal).
    3. Bootstrap uniquement : ``_switch_to_root_shell()`` - ouvre un shell interactif
       via ``su -`` pour installer sudo si absent.

Sécurité :
    - Le mot de passe root est transmis exclusivement via stdin (jamais en argument).
    - Les clés de chiffrement sont lues depuis Config - jamais codées en dur.
    - Le déchiffrement des secrets passe par encryption.Encryption.decrypt_password
      (AES-GCM AEAD). Le déchiffreur legacy "best-effort" a été retiré (audit A02).

Dépendances :
    paramiko, mysql-connector-python, PyCryptodome, cryptography,
    config.Config, encryption.Encryption.
"""

import contextlib
import logging
import re
import shlex
import time
import paramiko
import mysql.connector
from base64 import b64decode, b64encode
from Crypto.Cipher import AES
import select
from config import Config
from encryption import Encryption

# ===================================================
# Clé de déchiffrement AES (32 caractères pour AES-256)
# ===================================================
SECRET_KEY = Config.SECRET_KEY

# ===================================================
# Configuration MySQL
# ===================================================
db_config = Config.DB_CONFIG

# db_config = {
#     'host': 'db',          # Ou "localhost" si vous n'êtes pas en Docker
#     'user': 'rootwarden_user',
#     'password': 'rootwarden_password',
#     'database': 'rootwarden'
# }

# ===================================================
# Fonctions utilitaires (nettoyage, padding, etc.)
# ===================================================
def validate_machine_id(value) -> int:
    """
    Valide et convertit un machine_id reçu depuis une requête JSON.

    Accepte entiers, chaînes numériques et tout type convertible en int.
    Protège contre les injections en refusant les valeurs négatives, nulles ou non numériques.

    Args:
        value: Valeur brute extraite du JSON (int, str, float…).

    Returns:
        int: machine_id validé, strictement positif.

    Raises:
        ValueError: Si la valeur n'est pas convertible en entier ou est <= 0.
    """
    try:
        mid = int(value)
        if mid <= 0:
            raise ValueError()
        return mid
    except (TypeError, ValueError):
        raise ValueError(f"machine_id invalide : {value!r}")


@contextlib.contextmanager
def ssh_session(ip: str, port: int, ssh_user: str, ssh_password: str, logger=None,
                force_password: bool = False, service_account: bool = False):
    """
    Context manager : ouvre une connexion SSH et garantit sa fermeture.

    Usage :
        with ssh_session(ip, port, user, pwd, logger) as client:
            out, err, code = execute_as_root(client, "apt update", root_password)
        # Forcer le password (ignorer la keypair) :
        with ssh_session(ip, port, user, pwd, logger, force_password=True) as client:
            ...
        # Utiliser le compte de service rootwarden (sudoers NOPASSWD) :
        with ssh_session(ip, port, user, pwd, logger, service_account=True) as client:
            ...
    """
    client = None
    try:
        client = connect_ssh(ip, ssh_user, ssh_password, port, logger=logger,
                             force_password=force_password, service_account=service_account)
        yield client
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def clean_output(output: str) -> str:
    """
    Supprime les séquences d'échappement ANSI d'une chaîne et fait un strip().
    """
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', output).strip()

def unpad(data: bytes) -> bytes:
    """
    Retire le padding PKCS7 et valide son intégrité.

    Vérifie que le dernier octet indique une longueur de padding entre 1 et 16,
    et que tous les octets de padding ont la même valeur (validation stricte).

    Args:
        data (bytes): Données paddées (multiple de 16 octets).

    Returns:
        bytes: Données sans padding.

    Raises:
        ValueError: Si les données sont vides, si la longueur de padding est hors
                    plage [1-16], ou si le padding est corrompu.
    """
    if not data:
        raise ValueError("Données vides lors de la suppression du padding.")
    padding_length = data[-1]
    if padding_length < 1 or padding_length > 16:
        raise ValueError(f"Longueur de padding invalide : {padding_length}")
    for i in range(1, padding_length + 1):
        if data[-i] != padding_length:
            raise ValueError("Padding PKCS7 invalide détecté.")
    return data[:-padding_length]

# ===================================================
# (retire v1.23.1) Dechiffrement legacy "best-effort"
# ===================================================
# La fonction decrypt_password() a ete SUPPRIMEE (audit A02). Elle devinait
# un plaintext par heuristique (decode errors=ignore, troncature null byte,
# extraction d'octets imprimables, padding PKCS7 arbitraire) -> annulait la
# garantie integrite/anti-padding-oracle. Le dechiffrement passe desormais
# exclusivement par encryption.Encryption.decrypt_password (AES-GCM AEAD).

# ===================================================
# Gestion SSH (connexion, root)
# ===================================================
def _is_safe_ssh_host(host: str) -> bool:
    """Blocklist SSH host (A10-SSRF-N4). True si autorise.

    Refuse explicitement loopback (127/8), link-local (169.254/16), 0/8,
    IPv6 loopback/link-local. Les IPs privees RFC1918 et FQDN sont OK
    (cas legitime : LAN d'entreprise).
    """
    if not host:
        return False
    s = host.strip()
    if (s.startswith('127.') or s.startswith('169.254.') or s.startswith('0.')
            or s == '::1' or s.lower().startswith('fe80:')
            or s.lower() in ('localhost', '0:0:0:0:0:0:0:0', '::')):
        return False
    return True


# ══ CLES D'HOTE SSH : CONFIANCE AU PREMIER USAGE — audit du 2026-10-13, H-3 ══
#
# Le backend se connectait avec `paramiko.AutoAddPolicy()` sur NEUF sites : il
# acceptait sans verification la cle de n'importe quel hote, puis lui envoyait le
# mot de passe SSH et le mot de passe ROOT. Une usurpation ARP sur le LAN, ou la
# reprise de l'IP d'une machine retiree, recoltait les mots de passe root du parc.
# (`ROADMAP.md:280` le classait « decision de conception » : reouverte.)
#
# paramiko verifie la cle PENDANT l'echange de cles, AVANT toute authentification :
# un refus ici garantit qu'AUCUN secret ne part vers l'imposteur.
#
#   premiere connexion  -> cle enregistree (`ssh_host_keys`) et acceptee
#   meme cle            -> acceptee
#   cle DIFFERENTE      -> CleHoteChangee : refus, journalise
#   base injoignable    -> refus (fail-closed) : sans base, le backend n'agit pas
#
# `SSH_HOST_KEY_POLICY=auto` restaure l'ancien comportement : un INTERRUPTEUR
# d'urgence, journalise a chaque connexion, pas un mode de fonctionnement.

class CleHoteChangee(paramiko.SSHException):
    """La cle presentee par l'hote differe de celle memorisee : refus."""


class MachineInjoignable(paramiko.SSHException):
    """La connexion TCP au port SSH n'a pas abouti : aucune authentification
    n'a ete tentee, et aucune autre methode n'en aboutirait davantage."""


# Delai de la connexion TCP, pour les trois tentatives de `connect_ssh`. Seule la
# premiere en avait un : derriere un pare-feu qui JETTE les paquets, les deux
# suivantes attendaient le delai du systeme (environ deux minutes chacune).
_DELAI_CONNEXION_TCP = 10


def _connecte(client, host, port, **kwargs):
    """`client.connect`, ou `MachineInjoignable` si la couche TCP echoue.

    2026-10-26, constat en production : une machine dont le pare-feu rejetait
    le SSH (« No route to host ») etait annoncee « Pas de password et keypair
    non deployee ». Les deux tentatives par cle avalaient TOUTE erreur en
    niveau debug, puis la tentative par mot de passe, faute de mot de passe en
    base, inventait une cause d'authentification. Refus de connexion, absence
    de route, delai depasse, nom introuvable : ce sont des `OSError`, levees
    avant tout echange SSH — les replis frapperaient au meme port.
    """
    try:
        client.connect(hostname=host, port=port, timeout=_DELAI_CONNEXION_TCP, **kwargs)
    except OSError as e:
        # `NoValidConnectionsError` ne rend que « Unable to connect » : la cause
        # qui distingue un port ferme (« Connection refused ») d'un pare-feu
        # (« No route to host ») est dans `errors`, une par adresse essayee.
        causes = getattr(e, 'errors', None)
        cause = '; '.join(sorted({str(x) for x in causes.values()})) if causes else str(e)
        raise MachineInjoignable(
            f"Machine injoignable en SSH sur {host}:{port} : {cause}") from e


def _empreinte_cle(cle) -> str:
    import hashlib
    return hashlib.sha256(cle.asbytes()).hexdigest()


class PolitiqueTofu(paramiko.MissingHostKeyPolicy):
    """Confiance au premier usage, memoire en base (`ssh_host_keys`)."""

    def missing_host_key(self, client, hostname, key):
        _log = logging.getLogger(__name__)
        empreinte = _empreinte_cle(key)
        conn = mysql.connector.connect(**db_config)   # injoignable -> leve : refus
        try:
            cur = conn.cursor()
            cur.execute("SELECT fingerprint_sha256 FROM ssh_host_keys WHERE hote = %s", (hostname,))
            ligne = cur.fetchone()
            if ligne is None:
                cur.execute(
                    "INSERT INTO ssh_host_keys (hote, key_type, key_b64, fingerprint_sha256) "
                    "VALUES (%s, %s, %s, %s)",
                    (hostname, key.get_name(), key.get_base64(), empreinte))
                conn.commit()
                _log.warning("Cle d'hote SSH ENREGISTREE (premier usage) : %s %s sha256=%s",
                             hostname, key.get_name(), empreinte)
                return
            if ligne[0] == empreinte:
                cur.execute("UPDATE ssh_host_keys SET last_seen = NOW() WHERE hote = %s", (hostname,))
                conn.commit()
                return
            _log.error("Cle d'hote SSH CHANGEE pour %s : memorisee sha256=%s, presentee sha256=%s "
                       "- connexion REFUSEE (usurpation possible, ou machine reinstallee)",
                       hostname, ligne[0], empreinte)
            raise CleHoteChangee(
                f"Cle d'hote SSH CHANGEE pour {hostname} : connexion refusee. Si la machine a "
                f"ete reinstallee, oubliez sa cle depuis la page Serveurs ; sinon, une "
                f"usurpation est possible.")
        finally:
            try:
                conn.close()
            except Exception:
                pass


def politique_cle_hote():
    """LA politique de cle d'hote, pour TOUS les clients paramiko du backend.

    Un seul fabricant : aucun site ne peut garder `AutoAddPolicy` par oubli
    (`tests/test_cle_hote_tofu.py` le verifie sur tout le backend).
    """
    import os
    if os.getenv('SSH_HOST_KEY_POLICY', 'tofu').strip().lower() == 'auto':
        logging.getLogger(__name__).warning(
            "SSH_HOST_KEY_POLICY=auto : cles d'hote NON verifiees (interrupteur d'urgence)")
        return paramiko.AutoAddPolicy()
    return PolitiqueTofu()


def _ferme_client(client):
    """Ferme un client paramiko avant de relever : aucun appelant ne le recevra.

    BUG-PY-20 (audit 2026-11-24) : sur un refus (cle d'hote changee, machine
    injoignable, authentification), `connect_ssh` relevait sans fermer — le
    transport et son thread restaient ouverts jusqu'au ramasse-miettes.
    """
    try:
        client.close()
    except Exception:
        pass


def connect_ssh(host: str, username: str, password: str, port: int = 22,
                logger=None, force_password: bool = False,
                service_account: bool = False) -> paramiko.SSHClient:
    """
    Etablit une connexion SSH - essaie d'abord la keypair plateforme,
    puis tombe en fallback sur le password.

    Ordre d'authentification :
      0. Compte de service 'rootwarden' via keypair (si service_account=True)
      1. Keypair Ed25519 de la plateforme (si le fichier existe et force_password=False)
      2. Password (fallback, ou si force_password=True)

    Le champ `client._rootwarden_auth_method` est defini apres connexion
    pour savoir quel mode a ete utilise ('service_account', 'keypair' ou 'password').

    Args:
        host (str)         : Adresse IP ou nom d'hote.
        username (str)     : Utilisateur SSH.
        password (str)     : Mot de passe (fallback ou sudo).
        port (int)         : Port SSH (defaut 22).
        logger             : Logger Python optionnel.
        force_password (bool) : Si True, ignore la keypair et utilise le password.
        service_account (bool): Si True, tente le compte 'rootwarden' (NOPASSWD sudo).

    Returns:
        paramiko.SSHClient: Client SSH connecte.
    """
    _logger = logger or logging.getLogger(__name__)

    # Patch A10-SSRF-N4 (OWASP A10) : defense-in-depth - refuse les hosts
    # loopback/link-local meme si la validation cote PHP a ete contournee
    # (script interne, futur blueprint, etc). Les IPs privees RFC1918
    # restent autorisees pour les LAN d'entreprise.
    if not _is_safe_ssh_host(host):
        raise ValueError(f"Host SSH refuse (loopback/link-local) : {host}")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(politique_cle_hote())

    def _enable_keepalive(c):
        """Active le keepalive SSH (30s) pour eviter les timeouts sur les operations longues."""
        transport = c.get_transport()
        if transport:
            transport.set_keepalive(30)

    # Tentative 0 : compte de service 'rootwarden' via keypair (NOPASSWD sudo)
    if service_account and not force_password:
        try:
            from ssh_key_manager import get_platform_private_key
            pkey = get_platform_private_key()
            if pkey:
                _connecte(client, host, port, username=Config.NOM_COMPTE_SERVICE,
                          pkey=pkey, look_for_keys=False, allow_agent=False)
                client._rootwarden_auth_method = 'service_account'
                _enable_keepalive(client)
                _logger.info("SSH service account auth OK → %s:%d", host, port)
                return client
        except (CleHoteChangee, MachineInjoignable):
            # Un refus de cle d'hote, ou une machine injoignable, n'est pas un
            # echec d'authentification : les tentatives suivantes verraient la
            # meme cle, ou le meme port ferme. On s'arrete ICI — en fermant le
            # client (BUG-PY-20 : son transport restait ouvert).
            _ferme_client(client)
            raise
        except paramiko.AuthenticationException:
            _logger.debug("SSH service account auth echouee pour %s:%d - fallback", host, port)
            try:
                client.close()
            except Exception:
                pass
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(politique_cle_hote())
        except Exception as e:
            _logger.debug("SSH service account non disponible (%s) - fallback", e)
            try:
                client.close()
            except Exception:
                pass
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(politique_cle_hote())

    # Tentative 1 : keypair plateforme
    if not force_password:
        try:
            from ssh_key_manager import get_platform_private_key
            pkey = get_platform_private_key()
            if pkey:
                _connecte(client, host, port, username=username,
                          pkey=pkey, look_for_keys=False, allow_agent=False)
                client._rootwarden_auth_method = 'keypair'
                _enable_keepalive(client)
                _logger.info("SSH keypair auth OK → %s:%d (user=%s)", host, port, username)
                return client
        except (CleHoteChangee, MachineInjoignable):
            _ferme_client(client)
            raise
        except paramiko.AuthenticationException:
            _logger.debug("SSH keypair auth echouee pour %s:%d - fallback password", host, port)
            # Fermer et recreer le client pour le fallback
            try:
                client.close()
            except Exception:
                pass
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(politique_cle_hote())
        except Exception as e:
            _logger.debug("SSH keypair non disponible (%s) - fallback password", e)
            try:
                client.close()
            except Exception:
                pass
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(politique_cle_hote())

    # Tentative 2 : password (fallback ou force)
    if not password:
        _ferme_client(client)
        raise paramiko.AuthenticationException(
            f"Pas de password et keypair non deployee pour {host}:{port}"
        )

    try:
        _connecte(client, host, port, username=username,
                  password=password, look_for_keys=False, allow_agent=False)
        client._rootwarden_auth_method = 'password'
        _enable_keepalive(client)
        _logger.info("SSH password auth OK → %s:%d (user=%s)", host, port, username)
        return client
    except paramiko.AuthenticationException:
        _logger.error("Erreur d'authentification à %s:%d pour %s", host, port, username)
        _ferme_client(client)
        raise
    except Exception as e:
        _logger.error("Erreur connexion SSH à %s:%d : %s", host, port, e)
        _ferme_client(client)
        raise

def _switch_to_root_shell(client: paramiko.SSHClient, root_password: str,
                           logger=None) -> paramiko.Channel:
    """
    Usage INTERNE uniquement (bootstrap sudo).
    Ouvre un shell interactif et passe en root via su -.
    Préférer execute_as_root() pour toutes les autres opérations.
    """
    _log = logger or logging.getLogger(__name__)
    try:
        channel = client.invoke_shell()
        time.sleep(1)
        if channel.recv_ready():
            channel.recv(1024)
        channel.send("su -\n")
        time.sleep(1)
        channel.send(f"{root_password}\n")
        time.sleep(2)
        channel.send("exec bash --norc --noprofile\n")
        time.sleep(1)
        output = ""
        deadline = time.time() + 5
        while time.time() < deadline:
            if channel.recv_ready():
                # ══ TRI DE `rw-decode-errors-ignore` — 2026-09-04 ══════════
                #
                # Constatation REELLE de severite ERROR, au journal CI depuis le
                # 2026-05-19 et JAMAIS triee : le job etait rouge pour une autre
                # raison (trois motifs qui ne compilaient pas) et
                # `continue-on-error` l'absorbait. **Un rouge tolere n'a pas
                # seulement masque que trois controles n'existaient pas : il a
                # masque cette constatation-ci, qui est vraie.**
                #
                # ── POURQUOI LA RAISON DE LA REGLE NE S'APPLIQUE PAS ICI ──
                #
                # Le message de la regle invoque « un padding oracle sur un
                # DECHIFFREMENT ». Il n'y a **aucun dechiffrement** a cet
                # endroit : c'est la sortie d'un pseudo-terminal, lue par
                # tranches de 1024 octets en attendant un prompt.
                #
                # ── ET `errors='ignore'` EST LE BON CHOIX, PAS UNE TOLERANCE ──
                #
                # `recv(1024)` coupe a une frontiere d'octets ARBITRAIRE : un
                # caractere UTF-8 multi-octets peut etre scinde entre deux
                # tranches. En decodage strict, toute banniere non ASCII coupee
                # a la mauvaise place ferait LEVER cette fonction. Le strict
                # serait donc moins sur, pas plus.
                #
                # Et l'octet perdu ne peut pas changer le verdict : le predicat
                # est `'#' in output`, et `#` (0x23) est ASCII — il ne peut etre
                # ni un octet de tete ni un octet de continuation d'une sequence
                # multi-octets. **Ignorer des octets malformes ne peut donc ni
                # CREER ni DETRUIRE un `#`.**
                #
                # ── CE QUI REFUTERAIT CE TRI, ET IL FAUT LE RELIRE ALORS ──
                #
                #   1. si le predicat cessait d'etre ASCII — un prompt localise,
                #      un marqueur accentue : des octets perdus pourraient alors
                #      changer le verdict ;
                #   2. si `output` cessait d'etre confine. Il n'est aujourd'hui
                #      NI journalise NI retourne, et l'exception porte un
                #      message STATIQUE. Le rendre, le journaliser ou
                #      l'interpoler dans une erreur ferait sortir un contenu qui
                #      vient d'un PTY — lequel echote ce qu'on lui envoie, et
                #      la ligne au-dessus lui envoie le mot de passe root.
                #      **Ce serait un defaut d'une autre famille que celui que
                #      la regle signale.**
                #
                # Qualifie par LECTURE (semgrep indisponible sur l'hote et dans
                # les trois conteneurs). L'amelioration juste — un decodeur
                # INCREMENTAL, qui garde les octets partiels au lieu de les
                # jeter — est de la robustesse, pas de la securite : elle ne
                # change aucun verdict de ce bloc.
                #
                # nosemgrep: rw-decode-errors-ignore
                output += channel.recv(1024).decode('utf-8', errors='ignore')
                if '#' in output:
                    break
            time.sleep(0.3)
        if '#' not in output:
            raise Exception("Échec su - : prompt root non détecté.")
        _log.info("Shell root (bootstrap) ouvert.")
        return channel
    except Exception as e:
        _log.error("_switch_to_root_shell : %s", e)
        raise


# Gardé pour compatibilité avec du code externe éventuel
switch_to_root = _switch_to_root_shell


# ══ AUCUNE COMMANDE ROOT DANS UNE LIGNE DE COMMANDE (audit 2026-11-24, SEC-PY-8/9) ══
#
# `/proc/<pid>/cmdline` est lisible par TOUT compte local. Les commandes root
# partaient en argument — `sudo sh -c '<commande>'`, `sudo bash -c`, et l'ecriture
# du script temporaire `printf '<base64 du script>' | base64 -d` — et le shell de
# connexion du compte SSH les portait aussi. Or certaines commandes portent un
# secret : `printf '<base64 de compte:mot de passe>' | base64 -d | chpasswd`
# (`configure_servers.py`), `WAZUH_REGISTRATION_PASSWORD=...` (`routes/wazuh.py`).
# N'importe quel compte de la machine les lisait pendant l'execution.
#
# Desormais la commande voyage sur l'ENTREE STANDARD, jamais en argument :
#   - compte de service, sans PTY : `sudo sh -s`, la commande sur stdin
#     (`_bloc_stdin`) ;
#   - tout le reste (mot de passe, PTY, `su`) : un script 0600 ecrit PAR STDIN
#     (`_ecrire_script_distant`), puis `sudo ... sh <chemin>` — seul le chemin
#     est en argument.
# Dans le script, `printf` est une commande INTERNE du shell : le secret ne
# devient l'argument d'aucun processus.


def _commande_ecriture_script(chemin: str) -> str:
    """La commande qui pose un script temporaire sur la machine distante.

    Le CONTENU arrive sur l'entree standard (SEC-PY-8) : il n'apparait dans
    aucune ligne de commande. `(umask 077; ...)` : le fichier est CREE en 0600,
    jamais lisible par les autres comptes, pas meme un instant (audit
    2026-10-13, B-2). `set -C` : la creation echoue si le chemin existe deja
    (lien pose d'avance, fichier d'autrui). Un seul ecrivain pour tous les
    appelants : ils ne peuvent plus diverger.
    """
    return f"(umask 077; set -C; cat > {chemin}) && chmod 700 {chemin}"


def _fermer_ecriture(flux):
    """Signale la fin de l'entree standard au distant (best effort)."""
    try:
        flux.channel.shutdown_write()
    except Exception:
        pass


def _ecrire_script_distant(client, script: str, prefixe: str = 'rw_'):
    """Pose `script` dans un fichier 0600 du compte SSH ; rend (chemin, code, erreur).

    Le contenu passe par l'entree standard de `cat`, jamais par un argument.
    """
    import uuid
    chemin = f"/tmp/.{prefixe}{uuid.uuid4().hex[:12]}.sh"
    w_stdin, w_stdout, w_stderr = client.exec_command(_commande_ecriture_script(chemin), timeout=10)
    w_stdin.write(script)
    w_stdin.flush()
    _fermer_ecriture(w_stdin)
    w_stdout.read()
    w_rc = w_stdout.channel.recv_exit_status()
    w_err = w_stderr.read().decode('utf-8', errors='replace') if w_rc != 0 else ''
    return chemin, w_rc, w_err


def _supprimer_script_distant(client, chemin: str):
    """Retire le script temporaire (best effort : il est 0600 et au compte SSH)."""
    try:
        client.exec_command(f"rm -f {chemin}", timeout=5)
    except Exception:
        pass


def _bloc_stdin(command: str) -> str:
    """La commande, telle qu'elle est envoyee sur l'entree de `sh -s`.

    Le bloc `{ ... } </dev/null` est LU EN ENTIER avant d'etre execute, et ses
    commandes lisent /dev/null : une commande qui lit son entree ne peut donc
    pas avaler la suite du script (elle lisait avant un canal jamais ferme, et
    attendait le delai).
    """
    return "{\n" + command + "\n} </dev/null\n"


def _apercu(command: str, sensible: bool) -> str:
    """Ce que les journaux disent d'une commande : rien si elle porte un secret."""
    return '<commande sensible masquee>' if sensible else command[:60]


def _attendre_fin_canal(canal, delai: float):
    """Attend au plus `delai` secondes que le canal rende son statut ; le ferme sinon.

    Rend le statut, ou None si le canal ne l'a pas rendu a temps.
    """
    limite = time.time() + delai
    while not canal.exit_status_ready():
        if time.time() >= limite:
            try:
                canal.close()
            except Exception:
                pass
            return None
        time.sleep(0.1)
    return canal.recv_exit_status()


def _su_exec(client: paramiko.SSHClient, command: str, root_password: str,
             logger=None, timeout: int = 120, sensible: bool = False):
    """
    Execute une commande en root via ``su`` (fallback si sudo absent).

    Strategie **temp script** pour contourner les 3 bugs PTY :
      1. Ecrit la commande dans un script temporaire (en tant que user normal,
         pas de root, pas de PTY)
      2. Execute le script via ``su root -c 'sh /tmp/.rw_xxx.sh'`` (PTY pour le
         mot de passe su uniquement)
      3. Parse la sortie entre des markers pour extraire le vrai stdout et le
         vrai exit code - les markers ne sont QUE dans le script, jamais dans
         l'echo PTY de la ligne de commande

    Pourquoi ca marche :
      - Les pipes/redirections sont dans le script .sh, interpretes par ``sh``,
        pas par le PTY → les ecritures fonctionnent reellement
      - Les markers ``RW_BEGIN`` / ``RW_END_N`` n'apparaissent qu'une fois
        (output du echo dans le script), pas dans l'echo PTY (qui n'affiche
        que ``su root -c 'sh /tmp/.rw_xxx.sh'``)
      - Le vrai exit code est capture dans le script via ``$?``
    """
    _log = logger or logging.getLogger(__name__)

    _MARKER_BEGIN = 'RW_BEGIN_d4e5f6'
    _MARKER_END   = 'RW_END_d4e5f6'
    tmp_name = None

    try:
        # ── Etape 1 : ecrire le script temp (user normal, pas de PTY) ────────
        #
        # La commande tourne dans un SOUS-SHELL `( ... )` : un `exit N` ou un
        # `set -e` qu'elle porte termine le sous-shell, pas le script, et le
        # marqueur de fin est TOUJOURS ecrit avec le vrai code. Sans cela, un
        # `exit 0` (l'attestation sshd en porte trois) sortait avant le
        # marqueur, et l'absence de marqueur est desormais un echec (BUG-PY-4).
        script = (f"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                  f"echo {_MARKER_BEGIN}\n(\n{command}\n)\n_rc=$?\n"
                  f"echo {_MARKER_END}_$_rc\nexit $_rc\n")
        tmp_name, w_rc, w_err = _ecrire_script_distant(client, script)
        if w_rc != 0:
            _log.error("_su_exec: echec ecriture script temp: %s", w_err)
            return "", w_err, w_rc

        # ── Etape 2 : executer le script en root via su (PTY pour le mdp) ────
        su_cmd = f"su root -c {shlex.quote('sh ' + tmp_name)}"
        stdin, stdout, stderr = client.exec_command(su_cmd, get_pty=True, timeout=timeout)

        # Attendre le prompt de mot de passe (max 5 s)
        prompt_buf = ""
        deadline_prompt = time.time() + 5
        while time.time() < deadline_prompt:
            r, _, _ = select.select([stdout.channel], [], [], 0.3)
            if r:
                chunk = stdout.channel.recv(256).decode('utf-8', errors='replace')
                prompt_buf += chunk
                if any(k in prompt_buf.lower() for k in ('password', 'mot de passe', 'assword:')):
                    break
            elif prompt_buf:
                break

        stdin.write(root_password + '\n')
        stdin.flush()

        # ══ LIRE JUSQU'AU MARQUEUR DE FIN, PAS JUSQU'AU SILENCE (BUG-PY-4) ══
        #
        # La boucle s'arretait apres 3 s sans donnees : une commande muette
        # plus longtemps etait coupee, et le code RENDU valait 0 faute de
        # marqueur. Un mot de passe root refuse (« su: Authentication
        # failure ») rendait 0 lui aussi. La fin est desormais le marqueur
        # `RW_END_<code>` (ligne COMPLETE : un code a deux chiffres peut
        # arriver en deux morceaux), la fermeture du canal, ou le delai.
        fin_re = re.compile(r'(?m)^' + _MARKER_END + r'_(\d+)\r?\n')
        raw = ""
        deadline_cmd = time.time() + timeout
        delai_depasse = False
        while not fin_re.search(raw):
            reste = deadline_cmd - time.time()
            if reste <= 0:
                delai_depasse = True
                break
            r, _, _ = select.select([stdout.channel], [], [], min(0.5, reste))
            if r:
                chunk = stdout.channel.recv(4096).decode('utf-8', errors='replace')
                if not chunk:
                    break
                raw += chunk
            elif stdout.channel.exit_status_ready():
                while stdout.channel.recv_ready():
                    chunk = stdout.channel.recv(4096).decode('utf-8', errors='replace')
                    if chunk:
                        raw += chunk
                break

        # Attente du statut BORNEE : `recv_exit_status()` attendait sans fin
        # un canal que le serveur ne fermait pas.
        _attendre_fin_canal(stdout.channel, min(5.0, max(0.0, deadline_cmd - time.time())))

        # ── Etape 3 : parser la sortie ───────────────────────────────────────
        # Nettoyer \r, null bytes, sequences ANSI
        raw = raw.replace('\r\n', '\n').replace('\r', '').replace('\x00', '')
        ansi_re = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        raw = ansi_re.sub('', raw)

        # Chercher les markers - ils n'apparaissent qu'une fois (dans le script)
        lines = raw.split('\n')
        begin_idx = None
        end_idx = None
        real_code = None
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped == _MARKER_BEGIN and begin_idx is None:
                begin_idx = i
            elif begin_idx is not None:
                m = re.fullmatch(_MARKER_END + r'_(\d+)', stripped)
                if m:
                    end_idx = i
                    real_code = int(m.group(1))
                    break

        if begin_idx is None or end_idx is None:
            # FAIL-CLOSED : sans le marqueur de fin, on ne sait PAS ce qui
            # s'est passe — mot de passe refuse, `su` absent, delai depasse.
            # Ce n'est jamais un succes. L'echo eventuel du mot de passe est
            # retire de la sortie rendue.
            raison = ('delai depasse' if delai_depasse
                      else "mot de passe root refuse ou su indisponible")
            brut = raw if begin_idx is None else '\n'.join(lines[begin_idx + 1:])
            sans_echo, fin_de_tampon = filtre_echo_mot_de_passe(root_password)
            sortie = sans_echo(brut) + fin_de_tampon()
            _log.warning("_su_exec: marqueur de fin absent (%s) pour cmd='%s...'",
                         raison, _apercu(command, sensible))
            return (clean_output(sortie),
                    f"_su_exec : marqueur de fin absent ({raison})",
                    124 if delai_depasse else 1)

        out = '\n'.join(lines[begin_idx + 1:end_idx])
        _log.info("_su_exec code=%d cmd='%s...'", real_code, _apercu(command, sensible))
        return clean_output(out), "", real_code

    except Exception as e:
        _log.error("_su_exec '%s': %s", _apercu(command, sensible), e)
        raise

    finally:
        # ── Etape 4 : nettoyage du script temp (best effort) ────────────────
        if tmp_name:
            _supprimer_script_distant(client, tmp_name)


# Prefixe des commandes de `execute_as_root_stream`, qui tournent dans un PTY.
#
# Face a un terminal, `dpkg -l`, `systemctl status`, `journalctl` ou `git log`
# lancent un PAGER et attendent une touche qui ne viendra jamais : le flux reste
# ouvert sans fin et tient un thread du backend. Mesure du 2026-10-22 sur un sshd
# isole : `dpkg -l` en PTY -> processus `pager` encore vivant apres 3 minutes.
_SANS_PAGER = "export PAGER=cat SYSTEMD_PAGER=cat DPKG_PAGER=cat GIT_PAGER=cat; "


# Erreurs stderr qui indiquent que sudo n'est pas utilisable sur ce serveur
_SUDO_UNAVAILABLE = (
    'sudo: command not found',
    'sudo: not found',
    'sudo : commande introuvable',
    'sudo : introuvable',
    'not in the sudoers',
    'pas dans le fichier sudoers',
    'is not allowed to run sudo',
    "n'est pas autorise",
    'sudo: unable to resolve',
    'aucun mot de passe',
    'no password was provided',
    'incorrect password attempt',
    'saisie de mot de passe incorrecte',
    'sorry, try again',
    'essayez de nouveau',
)


def _execute_compte_de_service(client, command: str, shell: str, timeout: int):
    """`sudo <shell> -s` du compte de service, la commande sur l'ENTREE standard.

    Rend (sortie, erreur, code) bruts. Aucune ligne de commande ne porte la
    commande (SEC-PY-8) : seul `sudo sh -s` est visible dans `/proc`.
    """
    stdin, stdout, stderr = client.exec_command(f"sudo {shell} -s", timeout=timeout)
    stdin.write(_bloc_stdin(command))
    stdin.flush()
    _fermer_ecriture(stdin)
    out = stdout.read().decode('utf-8', errors='replace')
    err = stderr.read().decode('utf-8', errors='replace')
    code = stdout.channel.recv_exit_status()
    return out, err, code


def execute_as_root(client: paramiko.SSHClient, command: str, root_password: str,
                    logger=None, timeout: int = 120, sensible: bool = False):
    """
    Exécute une commande en root avec détection automatique de la méthode :

    0. Si connecté via le compte de service rootwarden (NOPASSWD sudo),
       exécute ``sudo sh -s`` sans envoyer de mot de passe.
    1. Essaie ``sudo -S`` (recommandé, exit code réel, pas de prompt à détecter).
    2. Si sudo est absent ou l'utilisateur n'est pas dans les sudoers,
       retombe sur ``su root -c`` - compatible avec Debian sans sudo configuré.

    Le mot de passe est toujours transmis via stdin, jamais dans la commande.
    La COMMANDE aussi (SEC-PY-8) : elle n'apparait dans aucune ligne de
    commande lisible par les autres comptes de la machine. ``sensible=True``
    la retire en plus des journaux (SEC-PY-9).

    Returns:
        (stdout: str, stderr: str, exit_code: int)
    """
    _log = logger or logging.getLogger(__name__)
    apercu = _apercu(command, sensible)

    # Compte de service rootwarden : NOPASSWD sudo, pas besoin de password
    if getattr(client, '_rootwarden_auth_method', '') == 'service_account':
        try:
            out, err, code = _execute_compte_de_service(client, command, 'sh', timeout)
            if code != 0:
                _log.warning("execute_as_root (service_account) code=%d cmd='%s...' err=%s",
                             code, apercu, err[:200])
            else:
                _log.info("execute_as_root OK (service_account): %s", apercu)
            return clean_output(out), clean_output(err), code
        except Exception as e:
            _log.error("execute_as_root service_account '%s': %s", apercu, e)
            raise

    # Mot de passe : la commande est posee dans un script 0600 (par stdin), et
    # seul son chemin part en argument.
    #
    # `exec </dev/null` EN TETE (Info de l'audit 2026-11-24, verifiee) : le mot
    # de passe est envoye sur l'entree de `sudo -S`, et sudo ne le lit QUE s'il
    # le demande. Avec NOPASSWD, ou un jeton en cache, la ligne restait sur
    # l'entree standard de la commande root, qui pouvait la lire. Desormais la
    # commande lit /dev/null : la ligne non consommee n'atteint personne.
    chemin = None
    try:
        chemin, w_rc, w_err = _ecrire_script_distant(client, "exec </dev/null\n" + command + "\n")
        if w_rc != 0:
            _log.error("execute_as_root: echec ecriture script temp: %s", w_err)
            return "", w_err, w_rc

        stdin, stdout, stderr = client.exec_command(f"sudo -S -p '' sh {chemin}", timeout=timeout)
        stdin.write(root_password + '\n')
        stdin.flush()
        _fermer_ecriture(stdin)

        out  = stdout.read().decode('utf-8', errors='replace')
        err  = stderr.read().decode('utf-8', errors='replace')
        code = stdout.channel.recv_exit_status()

        # sudo non disponible → fallback su -c
        if code != 0 and any(msg in err for msg in _SUDO_UNAVAILABLE):
            _log.info("sudo indisponible ('%s'), fallback su -c", err.strip()[:80])
            return _su_exec(client, command, root_password, logger=logger, timeout=timeout,
                            sensible=sensible)

        if code != 0:
            _log.warning("execute_as_root code=%d cmd='%s...' err=%s",
                         code, apercu, err[:200])
        else:
            _log.info("execute_as_root OK (code 0): %s", apercu)

        return clean_output(out), clean_output(err), code

    except Exception as e:
        _log.error("execute_as_root '%s': %s", apercu, e)
        raise

    finally:
        if chemin:
            _supprimer_script_distant(client, chemin)


def _flux_interrompu(canal, delai):
    """Ferme le canal d'une commande en flux qui a depasse son delai, et le dit."""
    try:
        canal.close()
    except Exception:
        pass
    yield f"\nDélai dépassé ({delai} s) : exécution interrompue.\n"


def filtre_echo_mot_de_passe(secret, lignes_surveillees=8, octets_surveilles=4096):
    """
    Filtre les lignes d'ECHO d'un mot de passe en tete d'un flux PTY.

    Rend un couple ``(sans_echo, fin_de_tampon)`` :

    - ``sans_echo(texte)`` rend le texte a emettre, ampute des LIGNES COMPLETES
      qui SONT le secret ;
    - ``fin_de_tampon()`` rend le dernier fragment retenu, une fois la commande
      terminee — vide s'il n'etait que le secret.

    POURQUOI UN FILTRE PAR CONTENU ET NON PAR POSITION.

    Le correctif precedent jetait tout ce qui precede le PREMIER saut de ligne,
    en supposant que l'echo du mot de passe est la premiere ligne renvoyee. La
    supposition est juste ; ce qui etait faux, c'est qu'il n'y en aurait QU'UNE.

    Mesure sur une machine du parc (``sudo -S -p '' sh -c 'id -u'``, PTY,
    ecriture immediate du mot de passe), morceaux bruts lus sur le canal ::

        morceau 1 : '<mot de passe>\\r\\n'
        morceau 2 : '<mot de passe>\\r\\n'
        morceau 3 : '0\\r\\n'

    Le mot de passe est echote DEUX fois. L'ancien filtre en jetait un ; le
    second traversait et arrivait en ligne 2 du flux rendu au navigateur — donc
    a l'ecran, dans le journal d'execution du module `update/`.

    Un filtre qui porte sur une POSITION suppose qu'il sait combien de lignes le
    precedent. Celui-ci porte sur le CONTENU : sur une fenetre bornee de debut
    de flux, toute ligne complete egale au secret est jetee, quel que soit son
    rang, et les autres passent. Il couvre ainsi l'echo double, l'echo unique,
    l'absence d'echo, et l'invite « Mot de passe : » que ``su`` ecrit avant.

    Le texte est bufferise jusqu'au saut de ligne : un echo scinde sur une
    frontiere ``recv(4096)`` est donc reconstitue avant d'etre compare, ce qu'un
    simple ``replace`` ne savait pas faire.

    La fenetre est bornee EN LIGNES ET EN OCTETS pour que le flux ne puisse
    jamais rester bloque dans le tampon : au-dela, le filtre laisse tout passer.
    Un secret vide desactive le filtre.
    """
    secret = (secret or '').strip()
    etat = {'surveille': bool(secret), 'tampon': '', 'lignes': 0, 'octets': 0}

    def sans_echo(texte):
        if not etat['surveille']:
            return texte

        etat['tampon'] += texte
        etat['octets'] += len(texte)
        sortie = []

        while True:
            coupure = etat['tampon'].find('\n')
            if coupure == -1:
                break
            ligne = etat['tampon'][:coupure]
            etat['tampon'] = etat['tampon'][coupure + 1:]
            etat['lignes'] += 1
            if ligne.strip('\r \t') != secret:
                sortie.append(ligne + '\n')
            if etat['lignes'] >= lignes_surveillees:
                etat['surveille'] = False
                sortie.append(etat['tampon'])
                etat['tampon'] = ''
                break

        if etat['surveille'] and etat['octets'] > octets_surveilles:
            # Sortie de fenetre sans saut de ligne : le flux doit couler.
            etat['surveille'] = False
            sortie.append(etat['tampon'])
            etat['tampon'] = ''

        return ''.join(sortie)

    def fin_de_tampon():
        reste = etat['tampon']
        etat['tampon'] = ''
        if reste.strip('\r \t') == secret:
            return ''
        return reste

    return sans_echo, fin_de_tampon


# Delai par defaut d'une commande en flux : une mise a jour complete du parc se
# compte en minutes, pas en heures. Au-dela, la commande est interrompue et le
# flux rend un ECHEC (None), jamais un succes.
DELAI_FLUX_PAR_DEFAUT = 3600


def execute_as_root_stream(client: paramiko.SSHClient, command: str,
                            root_password: str, logger=None,
                            timeout: int = DELAI_FLUX_PAR_DEFAUT, sensible: bool = False):
    """
    Exécute une commande en root via ``sudo -S`` et renvoie la sortie en streaming.

    ``timeout`` borne la duree TOTALE (BUG-PY-19, audit 2026-11-24) : sans lui,
    une commande qui attend une saisie (invite dpkg, pager, mot de passe) ou un
    canal jamais clos tenait un thread du backend indefiniment. Delai depasse :
    message dans le flux, canal ferme, valeur rendue None (echec).

    Si connecté via le compte de service rootwarden (NOPASSWD sudo),
    exécute directement ``sudo sh <script>`` sans envoyer de mot de passe, avec PTY.

    La commande est posee dans un script 0600 ECRIT PAR STDIN ; seul son chemin
    part en argument (SEC-PY-8 : `/proc/<pid>/cmdline` est lisible par tous).
    Un PTY interdit de la passer sur l'entree standard : il l'echoterait, et
    couperait les lignes longues.

    Utilise ``exec_command`` avec PTY → stdout et stderr fusionnés, sortie en temps réel.
    ``select.select`` évite tout blocage ; exit_status_ready() détecte la fin de commande.
    """
    _log = logger or logging.getLogger(__name__)
    _ansi_re = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    apercu = _apercu(command, sensible)

    # Compte de service rootwarden : NOPASSWD sudo, pas de mot de passe.
    #
    # ══ LE PTY, AUSSI ICI (2026-10-22) ══════════════════════════════════════
    # Sans pseudo-terminal, la sortie standard distante est un TUBE : les
    # programmes la tamponnent par blocs, et stderr n'etait jamais lu. Mesure sur
    # un sshd isole, quatre lignes espacees d'une seconde a travers `grep` :
    #     sans PTY  t=4,1 s  les quatre lignes ensemble ; stderr PERDU
    #     avec PTY  une ligne par seconde ; stderr fusionne dans le flux
    # C'est le chemin de toutes les machines ou le compte de service est
    # deploye — donc celui ou « les journaux n'arrivent pas en direct ». La
    # branche mot de passe a toujours utilise un PTY : les commandes sont deja
    # eprouvees dans ce mode.
    entete = ''
    mot_de_passe = None
    if getattr(client, '_rootwarden_auth_method', '') == 'service_account':
        mode = 'service_account'
    else:
        # ══ LE MOT DE PASSE N'EST ENVOYE QUE SI SUDO LE DEMANDE (Info audit 2026-11-24) ══
        #
        # Ecrit dans le PTY, le mot de passe n'est lu par `sudo -S` que si sudo
        # en a besoin. Avec NOPASSWD (ou un jeton en cache), la ligne restait
        # dans le terminal, a la disposition de la commande root — une invite
        # dpkg l'aurait prise pour une reponse. On demande donc d'abord a sudo
        # s'il peut agir SANS mot de passe.
        _nin, _nout, _nerr = client.exec_command("sudo -n true", timeout=5)
        _fermer_ecriture(_nin)
        _nout.read()
        _nerr.read()
        if _nout.channel.recv_exit_status() == 0:
            mode = 'sudo-nopasswd'
        else:
            # Detecte si sudo est utilisable : envoyer le mot de passe via sudo -S
            # et verifier si stderr contient un message d'erreur connu (sudoers, etc.)
            _sin, _sout, _serr = client.exec_command("sudo -S -p '' true", timeout=5)
            _sin.write(root_password + '\n')
            _sin.flush()
            _fermer_ecriture(_sin)
            _sout.read()
            _sudo_err = _serr.read().decode('utf-8', errors='replace')
            _sudo_rc = _sout.channel.recv_exit_status()
            can_sudo = _sudo_rc == 0 and not any(msg in _sudo_err for msg in _SUDO_UNAVAILABLE)
            mot_de_passe = root_password
            if can_sudo:
                mode = 'sudo'
            else:
                # Fallback su : script temp pour les memes raisons que _su_exec
                mode = 'su'
                entete = "export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"

    chemin, w_rc, w_err = _ecrire_script_distant(client, entete + _SANS_PAGER + command + "\n",
                                                 prefixe='rw_stream_')
    if w_rc != 0:
        _log.error("execute_as_root_stream: echec ecriture script temp: %s", w_err)
        yield f"ERROR: ecriture du script temporaire impossible : {w_err.strip()[:200]}\n"
        return None
    root_cmd = {
        'service_account': f"sudo sh {chemin}",
        'sudo-nopasswd':   f"sudo -n sh {chemin}",
        'sudo':            f"sudo -S -p '' sh {chemin}",
        'su':              f"su root -c {shlex.quote('sh ' + chemin)}",
    }[mode]
    _log.info("execute_as_root_stream: %s (mode=%s)", apercu, mode)

    try:
        stdin, stdout, stderr = client.exec_command(root_cmd, get_pty=True)
        if mode == 'su':
            # su affiche "Mot de passe :" - attendre l'invite avant d'envoyer
            time.sleep(1)
        if mot_de_passe is not None:
            stdin.write(mot_de_passe + '\n')
            stdin.flush()

        yield "Début de l'exécution...\n"

        # L'echo PTY du mot de passe est filtre PAR CONTENU, pas par position :
        # il apparait DEUX fois, et l'ancien correctif n'en jetait qu'un. Le
        # detail, la mesure et les bornes sont dans `filtre_echo_mot_de_passe`,
        # remontee au niveau module pour etre testable seule. Sans mot de passe
        # envoye, le filtre est inerte.
        _sans_echo, _fin_de_tampon = filtre_echo_mot_de_passe(mot_de_passe or '')

        limite = time.time() + timeout
        while True:
            if time.time() >= limite:
                yield from _flux_interrompu(stdout.channel, timeout)
                return None
            r, _, _ = select.select([stdout.channel], [], [], 0.5)
            if r:
                chunk = stdout.channel.recv(4096)
                if not chunk:
                    break
                # L'ANSI est retire AVANT la comparaison : une sequence de
                # controle collee a l'echo le rendrait meconnaissable.
                text = _sans_echo(_ansi_re.sub('', chunk.decode('utf-8', errors='replace')))
                if text.strip():
                    yield text
            elif stdout.channel.exit_status_ready():
                while stdout.channel.recv_ready():
                    chunk = stdout.channel.recv(4096)
                    if chunk:
                        text = _sans_echo(_ansi_re.sub('', chunk.decode('utf-8', errors='replace')))
                        if text.strip():
                            yield text
                break

        _reste = _fin_de_tampon()
        if _reste.strip():
            yield _reste

        code = _attendre_fin_canal(stdout.channel, max(0.0, min(5.0, limite - time.time())))
        if code is None:
            yield from _flux_interrompu(stdout.channel, timeout)
            return None
        yield f"\nExécution terminée (code {code}).\n"

        # LE CODE DE SORTIE EST RENDU A L'APPELANT, pas seulement affiche.
        # Ajout ADDITIF : `yield from` sans affectation l'ignore, donc aucun
        # appelant existant ne change. Il permet aux routes de flux de
        # decider (desinstallation : ne vider l'inventaire QUE si la commande
        # a reussi) au lieu d'annoncer un succes inconditionnel.
        return code

    except Exception as e:
        _log.error("execute_as_root_stream '%s': %s", apercu, e)
        yield f"ERROR: {e}\n"
        return None

    finally:
        # Nettoyage du script temp, quelle que soit l'issue (delai compris).
        _supprimer_script_distant(client, chemin)


# ── Alias de compatibilité descendante ──────────────────────────────────────
# Ces noms sont encore utilisés dans iptables_manager.py et configure_servers.py.
# Ils seront supprimés dans une future version.

def execute_command_as_root(channel_or_client, command, logger=None, timeout=120,
                             root_password=None, sensible: bool = False):
    """
    Alias de compatibilité.
    Si service account (SSHClient avec _rootwarden_auth_method='service_account'),
    utilise sudo directement sans password.
    Si ``root_password`` est fourni, utilise le nouveau execute_as_root().
    Sinon, tombe en mode dégradé (shell interactif legacy).

    ``sensible=True`` : la commande porte un secret et n'apparait dans aucun
    journal (SEC-PY-9). En mode legacy, elle etait journalisee en `warning`
    (60 premiers caracteres) a chaque appel — soit, pour un `chpasswd`, le
    base64 de « compte:mot de passe », diffuse ensuite par `/logs`.
    """
    # Service account : sudo NOPASSWD, la commande sur l'entree standard de
    # `bash -s`, jamais en argument (SEC-PY-8, voir `execute_as_root`).
    if isinstance(channel_or_client, paramiko.SSHClient) and \
       getattr(channel_or_client, '_rootwarden_auth_method', '') == 'service_account':
        _log = logger or logging.getLogger(__name__)
        out, err, code = _execute_compte_de_service(channel_or_client, command, 'bash', timeout)
        if code != 0:
            _log.warning("execute_command_as_root (SA) code=%d cmd='%s...' err=%s",
                         code, _apercu(command, sensible), err[:200])
        return clean_output(out)

    if root_password is not None:
        out, _err, _code = execute_as_root(channel_or_client, command,
                                           root_password, logger=logger, timeout=timeout,
                                           sensible=sensible)
        return out
    # Mode legacy : channel interactif (à supprimer quand tous les call sites seront migrés)
    _log = logger or logging.getLogger(__name__)
    channel = channel_or_client
    _log.warning("execute_command_as_root en mode legacy (channel interactif) pour '%s'",
                 _apercu(command, sensible))
    channel.send(f"{command}\n")
    output = ""
    last_data = time.time()
    deadline  = time.time() + timeout
    while time.time() < deadline:
        r, _, _ = select.select([channel], [], [], 0.5)
        if r:
            chunk = channel.recv(4096).decode('utf-8', errors='replace')
            if not chunk:
                break
            output += chunk
            last_data = time.time()
            c = clean_output(output)
            if c.endswith('#') or c.rstrip().endswith('$ '):
                break
        elif output and (time.time() - last_data) >= 3.0:
            break
    return clean_output(output)

# `execute_command_as_root_exec` RETIRE (audit 2026-10-13, B-3) : zero appelant,
# et il ecrivait le mot de passe root dans un PTY sans le filtre d'echo de
# `filtre_echo_mot_de_passe` — un code mort qui attendait d'etre reutilise.

# ===================================================
# Lecture de la BDD (machines, users)
# ===================================================
def load_data_from_db(logger=None) -> tuple[list, list]:
    """
    Charge toutes les machines et tous les utilisateurs depuis la base de données.

    Effectue deux requêtes :
        1. ``SELECT … FROM machines`` - toutes les machines avec identifiants SSH.
        2. Jointure ``users LEFT JOIN user_machine_access`` - tous les utilisateurs
           avec leur liste de machine_ids autorisés (regroupés par user_id).

    Args:
        logger: Logger Python optionnel. Si None, utilise ``logging.getLogger()``.

    Returns:
        tuple[list[dict], list[dict]]:
            - machines : liste de dicts (id, name, ip, port, user, password, root_password).
            - users    : liste de dicts (name, active, sudo, ssh_keys[], allowed_servers[]).
              `ssh_keys` : [{cle, toutes, machines}] — migration 067, plusieurs cles
              par compte, chacune posee partout ou seulement sur `machines`.

    Raises:
        Exception: Tout échec de connexion ou de requête MySQL est propagé après log.
    """
    try:
        db = mysql.connector.connect(**db_config)
        cursor = db.cursor(dictionary=True)

        # Table machines
        cursor.execute("SELECT id, name, ip, port, user, password, root_password, platform_key_deployed, service_account_deployed FROM machines")
        machines = cursor.fetchall()

        # Jointure users -> user_machine_access (avec preset sudo par machine v1.22.0+)
        cursor.execute("""
            SELECT
                u.id AS user_id,
                u.name AS user_name,
                u.active,
                u.sudo,
                uma.machine_id,
                uma.sudo_preset,
                uma.sudo_nopasswd,
                uma.sudo_runas,
                uma.sudo_custom_rules
            FROM users u
            LEFT JOIN user_machine_access uma ON u.id = uma.user_id
        """)
        user_machines = cursor.fetchall()

        # Migration 067 : les cles et leur portee. `users.ssh_key` n'est plus lue.
        cursor.execute("SELECT id, user_id, cle, toutes_machines FROM user_ssh_keys ORDER BY id")
        lignes_cles = cursor.fetchall()
        cursor.execute("SELECT key_id, machine_id FROM user_ssh_key_machines")
        portees = {}
        for r in cursor.fetchall():
            portees.setdefault(r['key_id'], set()).add(r['machine_id'])
        cles_par_compte = {}
        for k in lignes_cles:
            cles_par_compte.setdefault(k['user_id'], []).append({
                'cle': k['cle'],
                'toutes': bool(k['toutes_machines']),
                'machines': portees.get(k['id'], set()),
            })

        cursor.close()
        db.close()

        # Regrouper par user_id - on stocke aussi le preset sudo par machine (desired state)
        users_dict = {}
        for record in user_machines:
            uid = record['user_id']
            if uid not in users_dict:
                users_dict[uid] = {
                    "name": record['user_name'],
                    "active": record['active'],
                    "sudo": record['sudo'],
                    "ssh_keys": cles_par_compte.get(uid, []),
                    "allowed_servers": [],
                    "sudo_policies": {},  # v1.22.2 : machine_id -> {preset, nopasswd, runas, custom_rules}
                }
            mid = record.get('machine_id')
            if mid:
                users_dict[uid]['allowed_servers'].append(mid)
                users_dict[uid]['sudo_policies'][mid] = {
                    'preset': record.get('sudo_preset') or 'none',
                    'nopasswd': bool(record.get('sudo_nopasswd')),
                    'runas': record.get('sudo_runas') or 'root',
                    'custom_rules': record.get('sudo_custom_rules') or '',
                }

        users = list(users_dict.values())

        # Logs pour débogage
        if logger:
            logger.debug(f"Machines chargées : {machines}")
            logger.debug(f"Utilisateurs chargés : {users}")
        else:
            logging.debug(f"Machines chargées : {machines}")
            logging.debug(f"Utilisateurs chargés : {users}")

        return machines, users

    except Exception as e:
        if logger:
            logger.error(f"Erreur lors du chargement MySQL : {e}")
        else:
            logging.error(f"Erreur lors du chargement MySQL : {e}")
        raise
def ensure_sudo_installed(client: paramiko.SSHClient, root_password: str,
                           logger=None):
    """
    Vérifie la présence de sudo et l'installe si absent (bootstrap Debian minimal).

    Comme sudo peut ne pas être installé, cette fonction utilise obligatoirement
    ``_switch_to_root_shell()`` (su -) pour ouvrir un shell root interactif,
    puis exécute ``apt-get install -y sudo`` si dpkg indique que le paquet manque.

    Note : Cette fonction doit être appelée en premier, avant tout appel à
    ``execute_as_root()``, sur les machines Debian fraîchement installées.

    Args:
        client (paramiko.SSHClient): Connexion SSH ouverte.
        root_password (str)        : Mot de passe root en clair.
        logger                     : Logger Python optionnel.

    Raises:
        Exception: Si l'ouverture du shell root ou l'installation de sudo échoue.
    """
    _log = logger or logging.getLogger(__name__)
    try:
        _log.info("Vérification de 'sudo'.")
        channel = _switch_to_root_shell(client, root_password, logger=_log)
        try:
            out = execute_command_as_root(channel,
                "dpkg-query -W -f='${Status}' sudo 2>/dev/null || echo 'missing'",
                logger=_log)
            if "install ok installed" not in out:
                _log.info("'sudo' absent - installation en cours.")
                execute_command_as_root(channel,
                    "apt-get update && apt-get install -y sudo", logger=_log)
                _log.info("'sudo' installé.")
            else:
                _log.info("'sudo' déjà présent.")
        finally:
            try:
                channel.close()
            except Exception:
                pass
    except Exception as e:
        _log.error("ensure_sudo_installed : %s", e)
        raise
