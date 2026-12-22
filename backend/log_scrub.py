"""
log_scrub.py - Filtre logging qui scrubbe les secrets avant ecriture.

Patch A09-04 + A09-NEW-01 (OWASP A09 Logging & Monitoring Failures) :
Centralise le SecretScrubFilter pour qu'il soit applique a TOUS les handlers
de logging (server.log, deployment.log, iptables.log, update_servers.log,
graylog GELF, etc.), pas seulement server.log.

Usage :
    from log_scrub import attach_scrub
    handler = logging.FileHandler('/app/logs/deployment.log')
    attach_scrub(handler)
    logger.addHandler(handler)

Ou bien sur le root logger :
    from log_scrub import install_scrub_on_root
    install_scrub_on_root()
"""

import re
import logging


# ══ LA VALEUR ENTIERE, PAS SON PREMIER MOT (audit n°2, L1-12) ══
#
# Le masquage s'arretait a la premiere virgule ou au premier espace :
# `password=debut,fin` laissait `fin` en clair, `{'password': 'mot de passe'}`
# laissait `de passe`. Une valeur est desormais masquee EN ENTIER :
#   - entre guillemets : jusqu'au guillemet fermant (echappements compris), ou
#     jusqu'a la fin du message si le guillemet ne se ferme pas (apercu tronque) ;
#   - sans guillemets : jusqu'au prochain blanc — virgules comprises.
# Masquer trop vaut mieux que masquer trop peu.
_VALEUR = r"""(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|'[^']*$|"[^"]*$|[^\s'"]+)"""


def _cle(nom: str) -> re.Pattern:
    """`<nom>` suivi de `:` ou `=` (eventuellement entre guillemets), puis la valeur."""
    return re.compile(r"(" + nom + r"""['"]?\s*[:=]\s*)""" + _VALEUR, re.IGNORECASE)


# Patterns scrub : passwords, tokens, api_keys, OpenCVE tokens.
# Append des patterns specifiques quand de nouveaux secrets sont introduits.
_SECRET_PATTERNS = [
    (_cle(r"pass(?:word|wd)"), r"\1***SCRUBBED***"),
    (_cle(r"token"), r"\1***SCRUBBED***"),
    (_cle(r"secret"), r"\1***SCRUBBED***"),
    # `WAZUH_REGISTRATION_PASSWORD=` avait son motif : `pass(?:word|wd)` (sans
    # casse) le couvre, et la mutation qui le retirait ne changeait rien.
    (re.compile(r"(--?(?:registration[-_])?password[=\s]+)" + _VALEUR, re.IGNORECASE), r"\1***SCRUBBED***"),
    (_cle(r"api[_-]?key"), r"\1***SCRUBBED***"),
    (re.compile(r"(authorization:\s*bearer\s+)(\S+)", re.IGNORECASE), r"\1***SCRUBBED***"),
    (re.compile(r"(opc_org\.[A-Za-z0-9_.-]+)"), "***OPENCVE-TOKEN-SCRUBBED***"),
    # Charge base64 d'une commande shell (`printf '%s' '<b64>' | base64 -d | chpasswd`
    # porte « compte:mot de passe »). Audit 2026-11-24, SEC-PY-9 : les commandes
    # sensibles ne sont plus journalisees (`sensible=True`) ; ceci est la derniere
    # ligne de defense, et un apercu tronque a 60 caracteres n'a plus sa fin
    # `| chpasswd` pour le reconnaitre — toute charge `printf %s` est donc masquee.
    (re.compile(r"(printf\s+'?%s'?\s+'?)([A-Za-z0-9+/]{12,}={0,2})"), r"\1***SCRUBBED***"),
    # Cles SSH inline (BEGIN ... PRIVATE KEY ... END)
    (re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----", re.DOTALL),
     "-----SCRUBBED PRIVATE KEY-----"),
    # Debut de cle sans sa fin (message tronque) : tout ce qui suit est masque.
    (re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*\Z", re.DOTALL),
     "-----SCRUBBED PRIVATE KEY-----"),
]

# Ce qui remplace un message que le filtre n'a pas pu traiter.
MESSAGE_ILLISIBLE = "[message retire : le filtre de secrets n'a pas pu le traiter]"


class SecretScrubFilter(logging.Filter):
    """Rewrite log records to scrub credentials/tokens before write.

    ECHEC FERME (audit n°2, L1-12) : si le message ne peut pas etre construit
    ou filtre (`%` mal forme, `__str__` qui leve), il est REMPLACE par
    `MESSAGE_ILLISIBLE` — il n'est plus ecrit tel quel. L'enregistrement est
    garde (le journal dit qu'il s'est passe quelque chose).
    """

    def filter(self, record):
        try:
            msg = record.getMessage()
            for pat, repl in _SECRET_PATTERNS:
                msg = pat.sub(repl, msg)
        except Exception:
            msg = MESSAGE_ILLISIBLE
        record.msg = msg
        record.args = ()
        return True


# Singleton filter instance (un seul objet a attacher partout).
_scrub_filter = SecretScrubFilter()


def attach_scrub(handler: logging.Handler) -> logging.Handler:
    """Attache le scrub filter au handler. Idempotent."""
    # Ne pas dupliquer si deja present
    for f in handler.filters:
        if isinstance(f, SecretScrubFilter):
            return handler
    handler.addFilter(_scrub_filter)
    return handler


def install_scrub_on_root() -> None:
    """Installe le scrub sur tous les handlers du root logger (et futurs)."""
    root = logging.getLogger()
    for h in root.handlers:
        attach_scrub(h)
    # Patch addHandler pour auto-attacher sur les futurs handlers.
    if not getattr(root, '_rw_scrub_patched', False):
        original = root.addHandler
        def patched(handler):
            attach_scrub(handler)
            original(handler)
        root.addHandler = patched
        root._rw_scrub_patched = True
