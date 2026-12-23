# utils/encryption.py
"""
encryption.py - Chiffrement et déchiffrement des mots de passe (RootWarden).

Rôle :
    Fournit la classe ``Encryption`` qui implémente un double mécanisme de chiffrement
    compatible avec le code PHP du frontend (openssl_encrypt / openssl_decrypt).

Formats :
    1. libsodium / PyNaCl (préfixe "sodium:") - écriture par défaut, AEAD.
    2. AES-256-GCM (préfixe "gcm:") - écriture de secours, AEAD.
    3. AES-256-CBC (préfixe "aes:" ou valeur sans préfixe) - LECTURE SEULE,
       format hérité sans MAC, accepté uniquement sur ce chemin nommé
       (``decrypt_cbc_herite``) et converti par ``rechiffre``.

Rotation de SECRET_KEY (audit n°2, L3-01) :
    SECRET_KEY = nouvelle clé, OLD_SECRET_KEY = ancienne clé. Les trois formats
    essaient la clé principale puis l'ancienne ; l'ancienne se lit EXACTEMENT
    comme la principale (hexadécimal décodé). ``rechiffrer_secrets.py`` réécrit
    ensuite les valeurs sous la nouvelle clé, après quoi OLD_SECRET_KEY se retire.

Sécurité :
    - Ne jamais logguer le mot de passe en clair ni la clé.
    - L'ancienne clé (OLD_SECRET_KEY) ne sert qu'au déchiffrement ; tout
      chiffrement utilise SECRET_KEY.

Dépendances :
    cryptography (AES-GCM, AES-CBC hérité, HKDF), PyNaCl (optionnel),
    config.Config (clés de chiffrement).
"""

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from base64 import b64encode, b64decode
import logging
import os
from config import Config

_log = logging.getLogger(__name__)

_HEX = frozenset('0123456789abcdefABCDEF')
# Une seule alerte par processus quand l'ancienne cle sert encore.
_ANCIENNE_CLE_SIGNALEE = []
_CLE_NON_CONFORME_SIGNALEE = []


class CleNonConforme(ValueError):
    """SECRET_KEY interdit l'ECRITURE : pas exactement 64 caracteres hexadecimaux."""


def refus_ecriture_cle(key):
    """Raison de refuser un CHIFFREMENT sous `key`, ou None si elle convient.

    Audit n°2, L3-02, alignement avec le portail : une cle qui n'est pas
    EXACTEMENT 64 caracteres hexadecimaux (32 octets) est lue differemment des
    deux cotes (le portail la decode par `hex2bin`). Le portail refuse d'ecrire
    sous une telle cle ; le backend aussi. La LECTURE reste toleree (toutes les
    interpretations sont essayees) et signalee, pour ne couper l'acces a aucun
    secret deja ecrit : la sortie est une rotation (OLD_SECRET_KEY + nouvelle
    cle conforme + rechiffrer_secrets.py).
    """
    if isinstance(key, str) and len(key) == 64 and all(c in _HEX for c in key):
        return None
    return ("SECRET_KEY n'est pas une chaine de 64 caracteres hexadecimaux : chiffrement "
            "refuse (le portail la lit autrement). Generez-en une (openssl rand -hex 32) "
            "et faites une rotation (OLD_SECRET_KEY = l'actuelle, puis rechiffrer_secrets.py).")


def interpretations_de_cle(key):
    """Les lectures possibles d'une cle de configuration, la bonne d'abord.

    Une cle hexadecimale de 32 ou 64 caracteres est DECODEE (16 ou 32 octets) :
    c'est ainsi que la cle principale a toujours ete lue, et ainsi que PHP la lit
    (`hex2bin`). Toute autre chaine est prise en octets UTF-8, tronquee a 32.

    Audit n°2, L3-01 : l'ancienne cle (`OLD_SECRET_KEY`) passait par une branche
    a part qui ne decodait JAMAIS l'hexadecimal. Or l'ancienne cle est, par
    definition, l'ancienne cle PRINCIPALE : ses blobs ont ete chiffres sous sa
    forme decodee. Apres une rotation conforme a la procedure, plus rien ne se
    dechiffrait. Pour ne pas casser un parc qui aurait ecrit des blobs sous
    l'ancienne lecture (UTF-8 tronque d'une chaine hexadecimale), les DEUX
    lectures sont rendues pour une cle hexadecimale : la decodee d'abord.
    """
    if not key:
        raise ValueError("La clé ne peut pas être vide")
    brut = key.encode('utf-8')[:32] if isinstance(key, str) else bytes(key)[:32]
    if isinstance(key, str) and len(key) in (32, 64) and all(c in _HEX for c in key):
        decodee = bytes.fromhex(key)
        return [decodee] if decodee == brut else [decodee, brut]
    return [brut]


def lecture_du_portail(key):
    """Les 32 octets que le portail tirait d'une cle NON conforme (`CleSecrete::pourLecture`).

    Decodee si elle est hexadecimale, sinon vide, puis completee par des octets
    nuls. Une cle conforme se lit pareil des deux cotes.
    """
    decodee = bytes.fromhex(key) if len(key) % 2 == 0 and all(c in _HEX for c in key) else b''
    return decodee[:32].ljust(32, b'\0')


class Encryption:
    """
    Gestionnaire de chiffrement/déchiffrement à double couche pour RootWarden.

    Écriture : libsodium (``sodium:``), à défaut AES-256-GCM (``gcm:``) — deux
    formats authentifiés (AEAD).

    Lecture :
        - ``gcm:``    : AES-GCM, clé principale puis ancienne clé ;
        - ``sodium:`` : SecretBox, clé principale puis ancienne clé. Un échec
          REFUSE : il ne retombe plus sur l'AES-CBC (audit n°2, L3-27) ;
        - ``aes:`` ou valeur sans préfixe : AES-CBC HÉRITÉ, sans MAC. C'est le
          seul chemin qui accepte du CBC, et il est nommé : ``decrypt_cbc_herite``.
          ``rechiffre`` convertit ces valeurs en format authentifié.

    Attributs d'instance :
        is_sodium_available (bool) : True si PyNaCl est installé et importable.
        secret_key (bytes)         : clé principale dérivée HKDF (32 octets).
        secret_key_raw (bytes)     : clé principale brute (lecture héritée).
        old_secret_key (str)       : ancienne clé (Config.OLD_SECRET_KEY), peut être vide.
        old_key_bytes (bytes|None) : ancienne clé brute, None si non configurée.
        old_key_derived (bytes|None) : ancienne clé dérivée HKDF.
    """

    def __init__(self):
        """
        Initialise le gestionnaire de chiffrement.

        Raises:
            ValueError: Si SECRET_KEY est vide.
        """
        self.is_sodium_available = self._check_sodium_available()

        from config import Config
        self.secret_key_raw = self._prepare_key(Config.SECRET_KEY)
        # HKDF derivation - separe les usages (passwords vs TOTP)
        self.secret_key = self._derive_key(self.secret_key_raw, b'rootwarden-aes')
        self.old_secret_key = getattr(Config, 'OLD_SECRET_KEY', '') or ''
        # Ecriture refusee (lecture toleree) pour une cle non conforme : voir
        # `refus_ecriture_cle`. Signale une fois par processus.
        self.refus_ecriture = refus_ecriture_cle(Config.SECRET_KEY)
        if self.refus_ecriture and not _CLE_NON_CONFORME_SIGNALEE:
            _CLE_NON_CONFORME_SIGNALEE.append(True)
            _log.warning("%s Lecture des secrets existants toleree.", self.refus_ecriture)

        # (cle, est_ancienne) dans l'ordre d'essai : principale derivee, principale
        # brute (blobs anterieurs au HKDF), puis CHAQUE lecture de l'ancienne cle,
        # derivee puis brute.
        self._cles = [(self.secret_key, False), (self.secret_key_raw, False)]
        if self.old_secret_key:
            anciennes = interpretations_de_cle(self.old_secret_key)
            self.old_key_bytes = anciennes[0]
            self.old_key_derived = self._derive_key(self.old_key_bytes, b'rootwarden-aes')
            for brute in anciennes:
                self._cles.append((self._derive_key(brute, b'rootwarden-aes'), True))
                self._cles.append((brute, True))
        else:
            self.old_key_bytes = None
            self.old_key_derived = None
        vues, uniques = set(), []
        for cle, ancienne in self._cles:
            if cle not in vues:
                vues.add(cle)
                uniques.append((cle, ancienne))
        self._cles = uniques

    def lit_aussi_comme_le_portail(self):
        """Ajoute la lecture que le portail faisait d'une OLD_SECRET_KEY non conforme.

        Reservee a `rechiffrer_secrets.py`, le temps d'une rotation : completee par
        des zeros, cette cle est previsible (nulle si l'ancienne n'est pas
        hexadecimale). Le service ne doit pas accepter un secret ecrit sous elle.
        """
        if not self.old_secret_key or refus_ecriture_cle(self.old_secret_key) is None:
            return
        brute = lecture_du_portail(self.old_secret_key)
        connues = {cle for cle, _ in self._cles}
        for cle in (self._derive_key(brute, b'rootwarden-aes'), brute):
            if cle not in connues:
                self._cles.append((cle, True))

    def _check_sodium_available(self):
        """
        Vérifie si PyNaCl (implémentation Python de libsodium) est disponible.

        Returns:
            bool: True si PyNaCl est utilisable, False sinon.
        """
        try:
            import nacl.secret  # noqa: F401
            import nacl.utils   # noqa: F401
            return True
        except ImportError:
            _log.warning("PyNaCl n'est pas disponible, utilisation de AES uniquement.")
            return False

    def _prepare_key(self, key, is_old_key=False):
        """
        Convertit une clé (hexadécimale ou brute) en octets, comme `interpretations_de_cle`.

        `is_old_key` est conservé pour la compatibilité des appelants : il ne
        change PLUS la lecture (audit n°2, L3-01). L'ancienne clé se lit comme
        la principale.

        Raises:
            ValueError: Si la clé est vide.
        """
        return interpretations_de_cle(key)[0]

    def _derive_key(self, key_material: bytes, info: bytes) -> bytes:
        """Derive une cle via HKDF-SHA256 pour separer les usages."""
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info,
        ).derive(key_material)

    def pad(self, data):
        """Applique le padding PKCS7 (blocs de 16 octets)."""
        block_size = 16
        padding_length = block_size - (len(data) % block_size)
        padding = bytes([padding_length] * padding_length)
        return data + padding

    def unpad(self, data: bytes) -> bytes:
        """Remove and validate PKCS7 padding."""
        if not data:
            return b''
        padding_length = data[-1]
        if padding_length < 1 or padding_length > 16 or padding_length > len(data):
            raise ValueError(f"Padding PKCS7 invalide : {padding_length}")
        if data[-padding_length:] != bytes([padding_length] * padding_length):
            raise ValueError("Padding PKCS7 corrompu")
        return data[:-padding_length]

    def encrypt_password(self, password, use_sodium=True):
        """
        Chiffre un mot de passe : libsodium si disponible, sinon AES-256-GCM.

        Returns:
            str: ``sodium:<b64>`` ou ``gcm:<b64>`` ; "" pour une entrée vide.

        Raises:
            CleNonConforme: SECRET_KEY n'est pas 64 caracteres hexadecimaux
                            (voir `refus_ecriture_cle`) ; rien n'est ecrit.
        """
        if not password:
            return ""
        if self.refus_ecriture:
            raise CleNonConforme(self.refus_ecriture)

        if use_sodium and self.is_sodium_available:
            try:
                import nacl.secret
                import nacl.utils

                box = nacl.secret.SecretBox(self.secret_key)
                # Nonce ALEATOIRE a chaque chiffrement (jamais fixe ni compteur).
                nonce = nacl.utils.random(nacl.secret.SecretBox.NONCE_SIZE)
                encrypted = box.encrypt(password.encode('utf-8'), nonce)
                return f"sodium:{b64encode(encrypted).decode('ascii')}"
            except Exception as e:
                _log.warning("Erreur lors du chiffrement avec Sodium: %s", e)
                # Continuer avec AES-GCM comme méthode de secours

        # Patch A02-01 : on n'ecrit PLUS d'AES-CBC (sans MAC, malleable).
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            nonce = os.urandom(12)  # 96 bits recommandes pour GCM
            ct = AESGCM(self.secret_key).encrypt(nonce, password.encode('utf-8'), associated_data=None)
            return f"gcm:{b64encode(nonce + ct).decode('ascii')}"
        except Exception as e:
            _log.error("Erreur lors du chiffrement AES-GCM: %s", e)
            raise

    # ── Dechiffrement ───────────────────────────────────────────────────────

    def _dechiffre_gcm(self, b64: str):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        blob = b64decode(b64)
        if len(blob) < 13:
            raise ValueError("Ciphertext GCM trop court")
        nonce, ct = blob[:12], blob[12:]
        for cle, ancienne in self._cles:
            if len(cle) not in (16, 24, 32):
                continue
            try:
                return AESGCM(cle).decrypt(nonce, ct, associated_data=None).decode('utf-8'), ancienne
            except Exception:
                continue
        raise ValueError("Echec dechiffrement GCM (tag invalide)")

    def _dechiffre_sodium(self, b64: str):
        if not self.is_sodium_available:
            raise ValueError("PyNaCl absent : format sodium illisible")
        import nacl.secret
        donnees = b64decode(b64)
        for cle, ancienne in self._cles:
            if len(cle) != nacl.secret.SecretBox.KEY_SIZE:
                continue
            try:
                return nacl.secret.SecretBox(cle).decrypt(donnees).decode('utf-8'), ancienne
            except Exception:
                continue
        # Audit n°2, L3-27 : PAS de repli vers l'AES-CBC. Un blob `sodium:` qui
        # ne s'ouvre sous aucune cle est altere ou chiffre ailleurs : le passer au
        # CBC sans MAC, c'etait accepter un texte modifie.
        raise ValueError("Echec dechiffrement Sodium (toutes cles essayees)")

    def _dechiffre_cbc(self, b64: str):
        """AES-256-CBC HERITE, sans MAC. PKCS7 et UTF-8 stricts. Rend (clair, ancienne)."""
        try:
            decoded_data = b64decode(b64)
        except Exception:
            raise ValueError("Données base64 invalides")
        if len(decoded_data) < 32 or len(decoded_data) % 16:
            raise ValueError("Données CBC de longueur invalide")
        iv, encrypted_data = decoded_data[:16], decoded_data[16:]
        # Patch A02-02 : un seul chemin strict par cle (PKCS7 valide), jamais
        # errors='ignore', jamais de troncature au premier octet nul.
        for cle, ancienne in self._cles:
            if len(cle) not in (16, 24, 32):
                continue
            try:
                decryptor = Cipher(algorithms.AES(cle), modes.CBC(iv),
                                   backend=default_backend()).decryptor()
                raw_data = decryptor.update(encrypted_data) + decryptor.finalize()
                return self.unpad(raw_data).decode('utf-8'), ancienne
            except Exception as e:
                _log.debug("Echec dechiffrement CBC : %s", e)
                continue
        raise ValueError("Echec de dechiffrement (toutes les cles essayees)")

    def dechiffre_avec_cle(self, encrypted_password: str):
        """Dechiffre et dit si l'ANCIENNE cle a servi : rend (clair, ancienne).

        Leve ValueError si aucune cle ne convient. Seul point d'aiguillage par
        prefixe : `decrypt_password` et `rechiffre` en dependent.
        """
        if not encrypted_password:
            return "", False
        if encrypted_password.startswith("gcm:"):
            return self._dechiffre_gcm(encrypted_password[4:])
        if encrypted_password.startswith("sodium:"):
            return self._dechiffre_sodium(encrypted_password[7:])
        if encrypted_password.startswith("aes:"):
            return self._dechiffre_cbc(encrypted_password[4:])
        # Valeur SANS prefixe : AES-CBC herite ecrit par l'ancien PHP. Nomme
        # comme tel, et converti par `rechiffre`.
        return self._dechiffre_cbc(encrypted_password)

    def decrypt_password(self, encrypted_password: str) -> str:
        """
        Point d'entrée principal du déchiffrement - détecte le format par préfixe.

        Raises:
            ValueError: Si aucune clé ne déchiffre la valeur (jamais de texte
                        partiel, jamais la valeur chiffrée rendue telle quelle).
        """
        if not encrypted_password:
            return ""
        clair, ancienne = self.dechiffre_avec_cle(encrypted_password)
        if ancienne and not _ANCIENNE_CLE_SIGNALEE:
            _ANCIENNE_CLE_SIGNALEE.append(True)
            _log.warning("Secret dechiffre avec OLD_SECRET_KEY : rechiffrer le parc "
                         "(python rechiffrer_secrets.py --appliquer) puis retirer OLD_SECRET_KEY")
        return clair

    def decrypt_cbc_herite(self, encrypted_password: str) -> str:
        """Le SEUL chemin AES-CBC sans MAC : formats `aes:` et sans prefixe, herites."""
        if encrypted_password.startswith("aes:"):
            encrypted_password = encrypted_password[4:]
        return self._dechiffre_cbc(encrypted_password)[0]

    def decrypt_php_compatible(self, encrypted_password: str) -> str:
        """AES-256-CBC herite, compatible ``openssl_decrypt`` (IV[16] + chiffre, base64).

        Alias conserve de `decrypt_cbc_herite`. Leve ValueError si toutes les
        cles (principale et ancienne, chacune sous ses lectures) echouent.
        """
        if not encrypted_password:
            return ""
        return self.decrypt_cbc_herite(encrypted_password)

    def decrypt_simple(self, encrypted_password: str) -> str:
        """Ancien doublon de `decrypt_php_compatible` (audit n°2, L3-25 d).

        Il essayait les memes cles avec le meme algorithme : il n'apportait aucune
        chance de plus, seulement un second chemin a maintenir. Il delegue.
        """
        return self.decrypt_php_compatible(encrypted_password)

    def rechiffre(self, encrypted_password: str):
        """Rend la valeur RECHIFFREE sous la cle principale, ou None si elle l'est deja.

        A rechiffrer : tout ce qui a ete ouvert par l'ancienne cle, et tout format
        herite sans MAC (`aes:` ou sans prefixe). Leve ValueError si la valeur
        ne se dechiffre pas : elle n'est alors PAS touchee par l'appelant.
        """
        if not encrypted_password:
            return None
        clair, ancienne = self.dechiffre_avec_cle(encrypted_password)
        herite = not encrypted_password.startswith(("gcm:", "sodium:"))
        if not (ancienne or herite):
            return None
        nouveau = self.encrypt_password(clair)
        if self.decrypt_password(nouveau) != clair:   # relu avant d'etre rendu
            raise ValueError("Rechiffrement non relu a l'identique")
        return nouveau

    def test_decryption(self, encrypted_password):
        """
        Utilitaire de diagnostic - tente de déchiffrer un mot de passe sans lever d'exception.

        Pratique pour les scripts de test (test_decrypt.py, test_crypto.php) ou pour
        vérifier rapidement si une valeur stockée en BDD est déchiffrable avec la clé actuelle.

        Args:
            encrypted_password (str): Valeur chiffrée à tester.

        Returns:
            str | None: Mot de passe déchiffré, ou None si le déchiffrement échoue.
        """
        try:
            # Ne pas afficher de logs directs
            decrypted = self.decrypt_password(encrypted_password)
            return decrypted
        except Exception as e:
            # Capture l'erreur sans l'afficher directement
            return None
