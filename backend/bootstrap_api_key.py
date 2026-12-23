"""
bootstrap_api_key.py - Auto-insertion legacy api_key au demarrage du backend.

Contexte :
    Depuis v1.21, le backend Python verifie X-API-KEY contre la table api_keys
    et non plus contre Config.API_KEY. Sur une prod fraichement migree, tant
    qu'aucune ligne active ne matche le SHA-256 de Config.API_KEY (env), toutes
    les routes retournent 401.

    Le hotfix v1.21.4 / v1.21.5 fait ce bootstrap dans maj.sh (etape 5c). Mais
    si maj.sh est skip (script pas a jour, container db down au moment du run,
    deploy custom qui n'appelle pas maj.sh), le probleme persiste.

    Ce module deplace le bootstrap DANS LE BACKEND : a chaque demarrage du
    container python, on verifie qu'une cle active matche Config.API_KEY ;
    sinon on INSERT la legacy. Idempotent, sur. Plus de dependance shell.

Securite :
    - Insertion auto uniquement si Config.API_KEY est set (sinon no-op).
    - auto_generated=1 pour tracabilite UI/audit.
    - Nom suffixe par la date UTC et le debut du hachage : deux cles posees le
      meme jour portent deux noms (la colonne est UNIQUE).
    - Pas de UPDATE silencieux : on ne ressuscite jamais une cle revoquee.
    - Une cle orpheline (createur supprime) est revoquee au demarrage : le
      backend la refuse deja (`_validate_api_key_from_db`).
    - Aucun secret n'est log (seulement le prefix et le hash 12 premiers chars).
"""

import hashlib
import logging
from datetime import datetime, timezone

logger = logging.getLogger('rootwarden')


def bootstrap_legacy_api_key():
    """
    Verifie la table api_keys et insere la legacy si necessaire.

    Algo :
      1. Si Config.API_KEY vide -> rien a faire (no-op silencieux).
      2. SELECT COUNT(*) WHERE key_hash=sha256(API_KEY) AND revoked_at IS NULL.
         Si >= 1 : tout est OK, log INFO bref et exit.
      2b. Si une ligne REVOQUEE porte ce hachage : la cle d'environnement a ete
         revoquee par un exploitant -> on ne la reinsere PAS (log ERROR avec la
         marche a suivre : changer API_KEY). Audit 2026-11-24, FRT-9.
      3. Sinon INSERT IGNORE 'proxy-internal-legacy-bootstrap-YYYYMMDD-xxxxxxxx'
         avec hash, prefix derive, scope=NULL, auto_generated=1.
      4. Log WARNING explicite avec action recommandee.
      5. Revoque les cles d'utilisateur SANS createur, sauf celle de
         l'environnement. Les anciennes API_KEY (`auto_generated=1`) ne sont que
         refusees : revoquees, un retour a l'ancien `srv-docker.env` couperait
         le portail sans recours.

    Best-effort : toute exception est logged en warning et ne bloque pas
    le boot du backend (le scheduler et les routes doivent demarrer meme
    si MySQL est temporairement indisponible).
    """
    try:
        from config import Config
        env_key = getattr(Config, 'API_KEY', '') or ''
        if not env_key:
            logger.info("bootstrap_legacy_api_key: Config.API_KEY vide, skip")
            return

        key_hash = hashlib.sha256(env_key.encode('utf-8')).hexdigest()
        prefix_seed = hashlib.sha256(b'proxy-internal-legacy').hexdigest()[:6]
        legacy_prefix = f"legacy_{prefix_seed}"
        bootstrap_date = datetime.now(timezone.utc).strftime('%Y%m%d')
        legacy_name = f"proxy-internal-legacy-bootstrap-{bootstrap_date}-{key_hash[:8]}"

        from routes.helpers import get_db_connection
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            _revoque_les_orphelines(cur, key_hash)
            conn.commit()
            cur.execute(
                "SELECT COUNT(*) FROM api_keys "
                "WHERE key_hash = %s AND revoked_at IS NULL",
                (key_hash,)
            )
            row = cur.fetchone()
            active_match = int(row[0]) if row else 0

            if active_match >= 1:
                logger.info(
                    "bootstrap_legacy_api_key: cle active deja en base "
                    "(hash=%s..., count=%d), rien a faire",
                    key_hash[:12], active_match
                )
                return

            # ══ UNE CLE REVOQUEE NE REVIENT PAS — audit 2026-11-24, FRT-9 ══
            #
            # Le comptage ci-dessus ne regardait que les lignes ACTIVES : une
            # cle d'environnement REVOQUEE n'y figurait plus, et elle etait donc
            # reinseree a chaque redemarrage, sous un nom date — contre la
            # docstring de ce module (« on ne ressuscite jamais une cle
            # revoquee ») et contre la decision de l'exploitant. Revoquer la
            # cle du portail sans changer `API_KEY` ne revoquait rien.
            cur.execute(
                "SELECT COUNT(*) FROM api_keys "
                "WHERE key_hash = %s AND revoked_at IS NOT NULL",
                (key_hash,)
            )
            row = cur.fetchone()
            revoquees = int(row[0]) if row else 0
            if revoquees >= 1:
                logger.error(
                    "bootstrap_legacy_api_key: la cle Config.API_KEY a ete REVOQUEE "
                    "(hash=%s..., %d ligne(s)) : elle n'est PAS reinseree. Generez une "
                    "nouvelle API_KEY dans srv-docker.env (openssl rand -hex 32) et "
                    "redemarrez : le portail et le backend la partagent.",
                    key_hash[:12], revoquees
                )
                return

            cur.execute("SELECT COUNT(*) FROM api_keys")
            row = cur.fetchone()
            total = int(row[0]) if row else 0

            cur.execute(
                "INSERT IGNORE INTO api_keys "
                "(name, key_prefix, key_hash, scope_json, created_by, auto_generated) "
                "VALUES (%s, %s, %s, NULL, NULL, 1)",
                (legacy_name, legacy_prefix, key_hash)
            )
            inserted = cur.rowcount
            conn.commit()

            if inserted == 1:
                logger.warning(
                    "bootstrap_legacy_api_key: aucune cle active ne matchait "
                    "Config.API_KEY (%d ligne(s) en base) -> insere %s "
                    "(prefix=%s, scope=NULL, auto_generated=1). "
                    "Action recommandee : cree une cle scopee dans /adm/api_keys.php "
                    "puis revoque cette legacy.",
                    total, legacy_name, legacy_prefix
                )
            else:
                # Un autre processus a pu l'inserer au meme instant. Sinon, le portail
                # sera refuse a chaque requete : ce n'est pas une information.
                cur.execute(
                    "SELECT COUNT(*) FROM api_keys WHERE key_hash = %s AND revoked_at IS NULL",
                    (key_hash,)
                )
                row = cur.fetchone()
                if not (row and int(row[0])):
                    logger.error(
                        "bootstrap_legacy_api_key: la cle Config.API_KEY n'a PAS pu etre "
                        "enregistree (nom %s deja pris) : toutes les requetes du portail "
                        "seront refusees (401). Renommez ou supprimez cette ligne de "
                        "api_keys, puis redemarrez le backend.", legacy_name
                    )
        finally:
            conn.close()
    except Exception as exc:
        logger.warning(
            "bootstrap_legacy_api_key: echec best-effort (%s) - "
            "le backend demarre quand meme",
            exc
        )


def _revoque_les_orphelines(cur, hachage_env):
    """Revoque les cles d'utilisateur dont le createur n'existe plus."""
    cur.execute(
        "UPDATE api_keys SET revoked_at = NOW() WHERE revoked_at IS NULL "
        "AND created_by IS NULL AND COALESCE(auto_generated, 0) = 0 AND key_hash <> %s",
        (hachage_env,)
    )
    if cur.rowcount > 0:
        logger.warning(
            "bootstrap_legacy_api_key: %d cle(s) d'API revoquee(s) : leur createur "
            "n'existe plus. Creez-en de nouvelles pour les scripts qui les utilisaient.",
            cur.rowcount
        )
