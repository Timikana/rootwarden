# config/config.py
"""
config.py - Configuration centralisée du projet RootWarden (Gestion_SSH_KEY).

Rôle :
    Charge et valide toutes les variables d'environnement au démarrage.
    Regroupe les paramètres sous la classe ``Config`` pour un accès global unifié.

Variables obligatoires (le backend s'arrête avec sys.exit(1) si elles sont absentes) :
    SECRET_KEY      - Clé AES-256 principale pour le chiffrement des mots de passe (hex 64 chars).
    API_KEY         - Clé d'authentification X-API-KEY requise sur toutes les routes sensibles.

Variables optionnelles notables :
    OLD_SECRET_KEY  - Ancienne clé AES pour migration transparente des mots de passe.
    OPENCVE_*       - Paramètres de connexion à l'instance OpenCVE (vide = fonctionnalité désactivée).
    MAIL_*          - Configuration SMTP pour l'envoi de rapports CVE par e-mail.
    DEBUG_MODE      - Active le mode debug Flask (NE JAMAIS utiliser en production).

Sécurité :
    Les clés de chiffrement ne doivent jamais être loguées ni exposées dans les réponses API.
    Utiliser srv-docker.env (exclu du dépôt git) pour les valeurs sensibles.

Dépendances : os, sys (stdlib uniquement - pas de dépendances tierces).
"""

import os
import sys

def _require_env(name: str) -> str:
    """
    Lit une variable d'environnement obligatoire.

    Si la variable est absente ou vide, affiche un message d'erreur explicite sur stderr
    et termine le processus avec ``sys.exit(1)`` pour bloquer tout démarrage insécurisé.

    Args:
        name (str): Nom de la variable d'environnement à lire.

    Returns:
        str: Valeur de la variable d'environnement.

    Raises:
        SystemExit: Si la variable est absente ou vide.
    """
    value = os.getenv(name)
    if not value:
        print(f"[ERREUR CRITIQUE] La variable d'environnement '{name}' est obligatoire. "
              f"Copiez srv-docker.env.example en srv-docker.env et renseignez vos valeurs.",
              file=sys.stderr)
        sys.exit(1)
    return value


# ══ SECRET_KEY : LONGUEUR, FORME, ET VALEUR D'EXEMPLE (audit n°2, L3-02) ═══════
#
# `_require_env` n'exigeait que le non-vide : `SECRET_KEY='x'` et la valeur
# d'EXEMPLE publique de `srv-docker.env.example` demarraient le backend, et le
# chiffrement des mots de passe du parc tournait avec. Le portail (lot B du meme
# audit) refuse les memes valeurs : les deux cotes partagent cette cle.
#
# Ce qui est REFUSE hors mode debug (aucun parc ne peut en dependre sans etre
# deja compromis) :
#   - la valeur d'exemple (prefixe CHANGEZ_MOI, toute casse) ;
#   - une cle de moins de 32 caracteres.
# Ce qui est SEULEMENT SIGNALE, bruyamment, parce qu'un parc existant peut avoir
# chiffre ses secrets avec et qu'un refus au redemarrage le rendrait inaccessible :
#   - une cle longue NON hexadecimale (le portail la lit comme une cle nulle :
#     les deux cotes divergent, voir L4-02 / L5-03) ;
#   - une cle hexadecimale de 32 caracteres (128 bits, et non 256).
# Remede : `openssl rand -hex 32`, puis rotation (OLD_SECRET_KEY + rechiffrer_secrets.py).
SECRET_KEY_LONGUEUR_MIN = 32


def controle_secret_key(valeur: str, debug: bool) -> list[str]:
    """Rend les alertes sur `valeur` ; leve RuntimeError pour une cle refusee."""
    brute = (valeur or '').strip()
    refus = None
    if brute.upper().startswith('CHANGEZ_MOI'):
        refus = "SECRET_KEY porte la valeur d'exemple (CHANGEZ_MOI...)"
    elif len(brute) < SECRET_KEY_LONGUEUR_MIN:
        refus = (f"SECRET_KEY trop courte ({len(brute)} caracteres, "
                 f"minimum {SECRET_KEY_LONGUEUR_MIN})")
    if refus:
        if not debug:
            raise RuntimeError(refus + " en mode non-debug. Generez-la (openssl rand -hex 32) "
                               "dans srv-docker.env avant de demarrer.")
        return [refus + " (toleree en mode debug seulement)"]
    est_hex = all(c in '0123456789abcdefABCDEF' for c in brute)
    if est_hex and len(brute) == 64:
        return []
    if est_hex and len(brute) == 32:
        return ["SECRET_KEY hexadecimale de 32 caracteres : cle de 128 bits. "
                "Recommande : 64 caracteres (openssl rand -hex 32), puis rotation."]
    return ["SECRET_KEY n'est pas une chaine hexadecimale de 64 caracteres : le portail "
            "la lit comme une cle NULLE et les deux cotes divergent. Generez une cle "
            "(openssl rand -hex 32) et faites une rotation (OLD_SECRET_KEY)."]


def _signale(alertes: list[str]) -> list[str]:
    """Ecrit chaque alerte sur stderr (le journal n'est pas encore configure)."""
    for alerte in alertes:
        print(f"[ALERTE SECURITE] {alerte}", file=sys.stderr)
    return alertes


class Config:
    # ══ LE NOM DU COMPTE DE SERVICE, UNE SEULE FOIS ══════════════════════════
    #
    # Il vivait en TROIS endroits : `ssh_utils` (le seul qui AUTHENTIFIE
    # reellement), `configure_servers._RESERVED_SA_USER`, et `routes/ssh.py`.
    # Trois copies d'une valeur dont depend l'acces a toute machine sans mot de
    # passe stocke — `srv-prod` en est une.
    #
    # IL VIT ICI ET PAS DANS `ssh_utils`, ET C'EST UNE MESURE :
    # `backend/tests/conftest.py:74` remplace `ssh_utils` par un `MagicMock`.
    # Une constante qui en viendrait deviendrait un Mock sous test, et les deux
    # gardes qui la comparent — `_purge_legacy_sudoers` et la sonde de
    # revocation — cesseraient de proteger SANS QUE RIEN NE LE DISE. Mesure du
    # 2026-08-27 : deux tests rouges avant ce deplacement.
    #
    # UNE VALEUR QUI GARDE UN COMPORTEMENT NE DOIT PAS VIVRE DANS UN MODULE
    # QU'ON REMPLACE POUR TESTER. `config` n'est pas mocke, et ce nom EST de la
    # configuration.
    NOM_COMPTE_SERVICE = 'rootwarden'

    # Classe de configuration globale du backend RootWarden (cette description
    # etait une chaine perdue au milieu de la classe, audit n°2 L3-25 c).
    _DESCRIPTION = """
    Classe de configuration globale du backend RootWarden.

    Tous les attributs sont des valeurs de classe (pas d'instance) : ils sont évalués
    une seule fois au chargement du module, avant le démarrage du serveur Flask.

    Attributs principaux :
        SECRET_KEY (str)      : Clé AES-256 principale (hex 64 chars ou brut 32 chars).
        OLD_SECRET_KEY (str)  : Ancienne clé pour migration transparente (optionnel).
        ENCRYPTION_KEY (str)  : Clé secondaire utilisée côté PHP.
        API_KEY (str)         : Clé HTTP X-API-KEY protégeant les routes sensibles.
        DB_CONFIG (dict)      : Paramètres de connexion MySQL (host, user, password, database, port).
        SSH_TIMEOUT (int)     : Timeout SSH en secondes (défaut : 360).
        DEBUG (bool)          : Mode debug Flask - false en production.
        LOG_LEVEL (str)       : Niveau de log Python (DEBUG, INFO, WARNING…).
        OPENCVE_URL (str)     : URL de l'instance OpenCVE.
        OPENCVE_USERNAME (str): Identifiant OpenCVE.
        OPENCVE_PASSWORD (str): Mot de passe OpenCVE.
        CVE_CACHE_TTL (int)   : Durée de mise en cache des résultats CVE en secondes.
        CVE_MIN_CVSS (float)  : Score CVSS minimum pour remonter une CVE (défaut : 7.0).
        MAIL_ENABLED (bool)   : Active l'envoi de rapports CVE par e-mail.
        MAIL_FROM (str)       : Adresse expéditeur des e-mails.
        MAIL_TO (str)         : Destinataires (séparés par des virgules).
        MAIL_SMTP_* (str/int) : Paramètres SMTP (host, port, user, password, TLS).
    """
    # Clés de chiffrement AES-256 - obligatoires, sans valeur par défaut
    SECRET_KEY     = _require_env('SECRET_KEY')
    OLD_SECRET_KEY = os.getenv('OLD_SECRET_KEY', '')  # Optionnel : ancienne clé pour migration
    ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', '')  # Optionnel : clé secondaire PHP (non utilisée par le backend Python)

    # CORS Configuration
    CORS_ORIGINS = os.getenv('CORS_ORIGINS', 'localhost')

    # Database Configuration
    DB_CONFIG = {
        'user':     os.getenv('DB_USER', 'rootwarden_user'),
        'password': os.getenv('DB_PASSWORD', 'rootwarden_password'),
        'host':     os.getenv('DB_HOST', 'db'),
        'database': os.getenv('DB_NAME', 'rootwarden'),
        'port':     int(os.getenv('DB_PORT', 3306)),
    }

    # SSH Configuration
    SSH_TIMEOUT = int(os.getenv('SSH_TIMEOUT', 360))

    # ── Mode Debug ──────────────────────────────────────────────────────────
    # DEBUG_MODE=true active :
    #   • Logging niveau DEBUG (très verbeux : requêtes SSH, déchiffrement, etc.)
    #   • Flask en mode debug (rechargement automatique, stack traces)
    #   • Réponses d'erreur détaillées dans l'API
    # ⚠️  NE JAMAIS activer en production : expose des informations sensibles.
    DEBUG         = os.getenv('DEBUG_MODE', 'false').lower() == 'true'
    LOG_LEVEL     = os.getenv('LOG_LEVEL', 'DEBUG' if DEBUG else 'INFO').upper()

    # Audit n°2, L3-02 : refus ou alerte, voir `controle_secret_key`.
    ALERTES_SECRET_KEY = _signale(controle_secret_key(SECRET_KEY, DEBUG))

    # Patch A05 : refuser le mot de passe DB par defaut hors mode debug. Avant,
    # un deploiement qui oubliait DB_PASSWORD demarrait silencieusement avec un
    # mot de passe trivial et publiquement connu (present dans le depot).
    if not DEBUG and DB_CONFIG['password'] == 'rootwarden_password':
        raise RuntimeError(
            "DB_PASSWORD non defini (valeur par defaut detectee) en mode non-debug. "
            "Configurez DB_PASSWORD dans srv-docker.env avant de demarrer."
        )

    # ── Feature flags (toggles ON/OFF de modules entiers) ───────────────────
    # Quand un flag est OFF :
    #   - Backend : le blueprint correspondant n'est pas enregistre (404 sur
    #     /<module>/* automatiquement)
    #   - PHP : helper feature_enabled('xxx') retourne false -> menu cache,
    #     pages /xxx/* abortent en 404
    # Defaults a true pour ne pas casser les deploiements existants.
    WAZUH_ENABLED = os.getenv('WAZUH_ENABLED', 'true').lower() == 'true'

    # ══ GEOIP_ENABLED : le SEUL effet sortant qui n'avait pas son interrupteur ══
    #
    # `fail2ban_manager.geoip_lookup` interroge `ipwho.is` en HTTPS (il
    # interrogeait auparavant `ip-api.com` en HTTP CLAIR). Neuf autres
    # effets sortants ont deja leur drapeau (APPROVAL, CHATOPS, CVE_ENRICH,
    # NVD_ENRICHMENT, TICKETING, MAIL, WAZUH, WEBHOOK, BACKUP) ; celui-la n'en
    # avait pas. Pour un outil auto-heberge en environnement clos, « aucun trafic
    # sortant » n'etait donc pas exprimable sur ce geste, sauf a ne pas s'en servir.
    #
    # Defaut `'false'` (SEC-PY-15, audit 2026-11-24). Le defaut etait `'true'`
    # par iso-comportement ; or ce geste envoie a un tiers des adresses IP
    # — une donnee personnelle — sans que personne ne l'ait
    # decide. Un appel sortant de cette nature s'ALLUME, il ne s'eteint pas.
    # Rallumer : `GEOIP_ENABLED=true` dans srv-docker.env (documente la-bas) ;
    # la fonction elle-meme est inchangee. Eteinte, l'ecran affiche
    # « desactivee » (code `OFF`), distinct d'une panne du service (`??`).
    GEOIP_ENABLED = os.getenv('GEOIP_ENABLED', 'false').lower() == 'true'

    # Clé d'API pour authentifier les requêtes du frontend - obligatoire
    API_KEY = _require_env('API_KEY')

    # Audit 2026-11-24, FRT-6 : la valeur d'EXEMPLE de `srv-docker.env.example`
    # (prefixe CHANGEZ_MOI) est publique, dans le depot. Elle etait acceptee
    # parce que `_require_env` n'exige que le non-vide — alors que le mot de
    # passe de base par defaut, lui, est refuse ci-dessus. Meme regle, meme
    # condition : hors mode debug, on ne demarre pas avec une cle connue de tous.
    if not DEBUG and API_KEY.strip().upper().startswith('CHANGEZ_MOI'):
        raise RuntimeError(
            "API_KEY porte la valeur d'exemple (CHANGEZ_MOI...) en mode non-debug. "
            "Generez-la (openssl rand -hex 32) dans srv-docker.env avant de demarrer."
        )

    # ── OpenCVE ─────────────────────────────────────────────────────────────
    # Supporte opencve.io (cloud) et les instances on-prem.
    # Laisser vide pour désactiver la fonctionnalité CVE.
    OPENCVE_URL      = os.getenv('OPENCVE_URL', 'https://app.opencve.io')
    OPENCVE_USERNAME = os.getenv('OPENCVE_USERNAME', '')
    OPENCVE_PASSWORD = os.getenv('OPENCVE_PASSWORD', '')
    OPENCVE_TOKEN    = os.getenv('OPENCVE_TOKEN', '')  # Bearer token pour OpenCVE v2 on-prem
    CVE_CACHE_TTL    = int(os.getenv('CVE_CACHE_TTL', '3600'))   # secondes
    CVE_MIN_CVSS     = float(os.getenv('CVE_MIN_CVSS', '7.0'))   # seuil par défaut
    # Pagination OpenCVE : limit=100 / 20 pages = jusqu'a 2000 CVE par composant
    # (necessaire pour kernel/openssl qui ont des milliers de CVE indexees).
    CVE_PAGE_LIMIT   = int(os.getenv('CVE_PAGE_LIMIT', '100'))
    CVE_MAX_PAGES    = int(os.getenv('CVE_MAX_PAGES', '20'))
    # Plafond de duree d'un scan CVE PAR MACHINE (secondes, 0 = sans plafond).
    # Au-dela, le scan s'arrete et est enregistre INCOMPLET (status 'failed') :
    # une source CVE qui repond au compte-gouttes ne bloque plus le scheduler
    # des heures. Large par defaut : sans cle NVD, le filtre de version espace
    # ses appels de 6 s et un premier scan peut legitimement durer.
    CVE_SCAN_MAX_SECONDS = int(os.getenv('CVE_SCAN_MAX_SECONDS', '10800'))
    # Enrichissement via NVD 2.0 API pour filtrer par version installee.
    # Sans ca, OpenCVE renvoie toutes les CVE d'un produit sans tenir compte
    # de la version courante -> bcp de faux positifs.
    NVD_ENRICHMENT_ENABLED = os.getenv('NVD_ENRICHMENT_ENABLED', 'true').lower() == 'true'
    NVD_API_URL      = os.getenv('NVD_API_URL', 'https://services.nvd.nist.gov/rest/json/cves/2.0')
    NVD_API_KEY      = os.getenv('NVD_API_KEY', '')  # optionnel : 50 req/30s avec, 5 sans
    NVD_CACHE_TTL    = int(os.getenv('NVD_CACHE_TTL', '604800'))  # 7 jours par defaut

    # Correctifs publies par Debian (suivi de securite, public, sans cle). Debian
    # corrige sans changer la version amont : sans ces donnees, une machine a jour
    # reste couverte de CVE deja corrigees. Injoignable : le scan se fait sans.
    DEBIAN_TRACKER_ENABLED = os.getenv('DEBIAN_TRACKER_ENABLED', 'true').lower() == 'true'
    DEBIAN_TRACKER_URL     = os.getenv('DEBIAN_TRACKER_URL', 'https://security-tracker.debian.org/tracker/data/json')
    DEBIAN_TRACKER_TTL     = int(os.getenv('DEBIAN_TRACKER_TTL', '21600'))   # 6 h

    # Enrichissement EPSS (FIRST.org) + CISA KEV pour la priorisation des CVE.
    # EPSS = probabilite d'exploitation (0..1), KEV = exploitation in-the-wild
    # averee. Gratuit, sans cle. Best-effort : si l'API est injoignable, le scan
    # CVE continue (les findings restent priorises sur le CVSS seul).
    CVE_ENRICH_ENABLED    = os.getenv('CVE_ENRICH_ENABLED', 'true').lower() == 'true'
    EPSS_API_URL          = os.getenv('EPSS_API_URL', 'https://api.first.org/data/v1/epss')
    KEV_CATALOG_URL       = os.getenv('KEV_CATALOG_URL', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')
    CVE_ENRICH_CACHE_TTL  = int(os.getenv('CVE_ENRICH_CACHE_TTL', '86400'))   # EPSS par CVE : 24h
    KEV_CACHE_TTL         = int(os.getenv('KEV_CACHE_TTL', '86400'))          # catalogue KEV : 24h

    # ── Workflow d'approbation 4-eyes ───────────────────────────────────────
    # Les actions listees exigent l'aval d'un SECOND admin avant execution.
    # ACTIF PAR DEFAUT (l'ancien commentaire « opt-in, defaut false » etait
    # faux, audit n°2 L3-25 c). Le repli compte autant que le fichier d'exemple : qui ne
    # copie pas l'exemple obtient CE defaut-la, et la decision ne vaudrait sinon
    # que pour ceux qui lisent le fichier. Les deux ont ete bascules ensemble.
    APPROVAL_ENABLED   = os.getenv('APPROVAL_ENABLED', 'true').lower() == 'true'
    APPROVAL_ACTIONS   = {a.strip() for a in os.getenv(
        'APPROVAL_ACTIONS',
        'delete_remote_user,reboot_server,revoke_service_account,regenerate_platform_key'
    ).split(',') if a.strip()}
    APPROVAL_TTL_HOURS = int(os.getenv('APPROVAL_TTL_HOURS', '24'))

    # ── ChatOps bidirectionnel (reception de commandes) ─────────────────────
    # Les webhooks sortants restent geres par webhooks.py. Ici : le sens entrant.
    # Auth : signing secret Slack (HMAC) et/ou jeton partage (Teams/generique).
    CHATOPS_ENABLED               = os.getenv('CHATOPS_ENABLED', 'false').lower() == 'true'
    CHATOPS_SLACK_SIGNING_SECRET  = os.getenv('CHATOPS_SLACK_SIGNING_SECRET', '')
    CHATOPS_TOKEN                 = os.getenv('CHATOPS_TOKEN', '')

    # ── Ticketing ITSM (GLPI / Jira / ServiceNow / generique) ───────────────
    # Transforme un finding (ex CVE) en ticket. Si desactive, les tickets crees
    # restent 'local' (traces en base sans reference externe).
    TICKETING_ENABLED   = os.getenv('TICKETING_ENABLED', 'false').lower() == 'true'
    TICKETING_PROVIDER  = os.getenv('TICKETING_PROVIDER', 'generic').lower()  # jira|servicenow|glpi|generic
    TICKETING_URL       = os.getenv('TICKETING_URL', '')
    TICKETING_USER      = os.getenv('TICKETING_USER', '')
    TICKETING_TOKEN     = os.getenv('TICKETING_TOKEN', '')
    TICKETING_PROJECT   = os.getenv('TICKETING_PROJECT', '')      # cle projet Jira
    TICKETING_APP_TOKEN = os.getenv('TICKETING_APP_TOKEN', '')    # App-Token GLPI
    TICKETING_AUTO_KEV  = os.getenv('TICKETING_AUTO_KEV', 'false').lower() == 'true'

    # ── Notifications email ──────────────────────────────────────────────────
    MAIL_ENABLED       = os.getenv('MAIL_ENABLED', 'false').lower() == 'true'
    MAIL_FROM          = os.getenv('MAIL_FROM', '')
    MAIL_TO            = os.getenv('MAIL_TO', '')            # virgule pour plusieurs
    MAIL_SMTP_HOST     = os.getenv('MAIL_SMTP_HOST', 'localhost')
    MAIL_SMTP_PORT     = int(os.getenv('MAIL_SMTP_PORT', '587'))
    MAIL_SMTP_USER     = os.getenv('MAIL_SMTP_USER', '')
    MAIL_SMTP_PASSWORD = os.getenv('MAIL_SMTP_PASSWORD', '')
    MAIL_SMTP_TLS      = os.getenv('MAIL_SMTP_TLS', 'true').lower() == 'true'
    # Audit n°2, L3-11 : les identifiants SMTP ne partent JAMAIS sur une
    # connexion en clair (ni STARTTLS ni port 465). Ce drapeau, a eviter,
    # retablit l'ancien comportement pour un relais qui l'exigerait.
    MAIL_SMTP_LOGIN_EN_CLAIR = os.getenv('MAIL_SMTP_LOGIN_EN_CLAIR', 'false').lower() == 'true'
