#!/usr/bin/env bash
# bootstrap-legacy-api-key.sh
#
# Script d'urgence pour insérer la clé legacy 'proxy-internal-legacy-bootstrap-<date>-<hache>'
# dans la table api_keys quand aucune clé active ne matche l'env API_KEY.
#
# Utilisation :
#   ./scripts/bootstrap-legacy-api-key.sh            # exécution réelle
#   ./scripts/bootstrap-legacy-api-key.sh --dry-run  # affiche sans toucher
#
# Pré-requis :
#   - srv-docker.env présent à la racine du projet avec API_KEY renseignée
#   - container rootwarden_db en cours d'exécution (MYSQL_DATABASE et
#     MYSQL_ROOT_PASSWORD sont lus dans SON environnement, jamais sur l'hôte)
#
# Idempotent : si une clé active matche déjà l'env API_KEY, ne fait rien.
# Refus : si la clé de l'env a été RÉVOQUÉE, elle n'est pas réinsérée (même
# règle que maj.sh, étape 5c, et backend/bootstrap_api_key.py).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${PROJECT_ROOT}/srv-docker.env"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

DRY_RUN=0
# Une option inconnue arrete le script AVANT tout geste (audit n°2, L7-01) :
# `--dry-rn` lancait l'insertion reelle.
case "${1:-}" in
    "") ;;
    --dry-run)
        DRY_RUN=1
        echo -e "${CYAN}[dry-run]${NC} aucune modification ne sera appliquee" ;;
    *)
        echo -e "${RED}ERREUR${NC} : option inconnue '${1}' (seule option : --dry-run). Rien n'a ete fait." >&2
        exit 2 ;;
esac
if [ "$#" -gt 1 ]; then
    echo -e "${RED}ERREUR${NC} : un seul argument attendu (--dry-run). Rien n'a ete fait." >&2
    exit 2
fi

if [ ! -f "${ENV_FILE}" ]; then
    echo -e "${RED}ERREUR${NC} : ${ENV_FILE} introuvable" >&2
    exit 1
fi

# Le releve de `docker ps` est lu EN ENTIER avant d'etre filtre : sous
# `pipefail`, `docker ps | grep -q` peut tuer docker (SIGPIPE) quand grep sort a
# la premiere ligne, et le tube echoue alors a tort (audit n°2, L7-22).
NOMS_CONTENEURS=$(docker ps --format '{{.Names}}' 2>/dev/null || true)
if ! grep -qx 'rootwarden_db' <<< "${NOMS_CONTENEURS}"; then
    echo -e "${RED}ERREUR${NC} : container rootwarden_db non demarre" >&2
    echo "Lancer './start.sh -d' avant ce script." >&2
    exit 1
fi

API_KEY_ENV=$(grep -m1 "^API_KEY=" "${ENV_FILE}" | cut -d'=' -f2- || true)

if [ -z "${API_KEY_ENV}" ]; then
    echo -e "${RED}ERREUR${NC} : API_KEY manquante dans ${ENV_FILE}" >&2
    exit 1
fi

# Audit 2026-11-24, INF-3/INF-11 : le mot de passe root etait lu ici puis recopie
# dans un `sh -c "MYSQL_PWD='…'"` — visible dans `ps`, et une apostrophe cassait
# la citation (le reste etait INTERPRETE par le shell du conteneur). Le mot de
# passe et le nom de la base sont desormais lus dans l'environnement DU
# CONTENEUR, entre apostrophes simples ; la requete passe par l'entree standard.
mysql_racine() {
    docker exec -i rootwarden_db sh -c \
        'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot "$@" "$MYSQL_DATABASE"' mysql_racine "$@"
}

LEGACY_HASH=$(printf '%s' "${API_KEY_ENV}" | sha256sum | awk '{print $1}')
PREFIX_SEED=$(printf '%s' 'proxy-internal-legacy' | sha256sum | awk '{print substr($1,1,6)}')
LEGACY_PREFIX="legacy_${PREFIX_SEED}"
BOOTSTRAP_DATE=$(date -u +%Y%m%d)
# Meme nom que backend/bootstrap_api_key.py : `name` est UNIQUE, et sans le debut du
# hache une seconde API_KEY le meme jour etait ignoree en silence.
LEGACY_NAME="proxy-internal-legacy-bootstrap-${BOOTSTRAP_DATE}-${LEGACY_HASH:0:8}"

echo -e "${CYAN}[bootstrap]${NC} hash=${LEGACY_HASH:0:12}... prefix=${LEGACY_PREFIX}"

AK_MATCH=$(mysql_racine -N -B 2>/dev/null <<SQL || true
SELECT COUNT(*) FROM api_keys WHERE key_hash='${LEGACY_HASH}' AND revoked_at IS NULL;
SQL
)

if [ -z "${AK_MATCH}" ]; then
    echo -e "${RED}ERREUR${NC} : lecture de api_keys impossible — rien n'est insere." >&2
    exit 1
fi
if [ "${AK_MATCH}" != "0" ]; then
    echo -e "${GREEN}OK${NC} : une cle active matche deja l'env API_KEY (count=${AK_MATCH}). Rien a faire."
    exit 0
fi

# ⛔ UNE CLE REVOQUEE NE RESSUSCITE PAS (audit n°2, L7-03). Ce script ne
# cherchait qu'une cle ACTIVE, puis inserait la meme empreinte sous un nom date
# du jour : `key_hash` n'est pas UNIQUE (seul `name` l'est), donc `INSERT
# IGNORE` passait, et une cle revoquee — peut-etre parce qu'elle avait fuite —
# redevenait valide. maj.sh (etape 5c) et backend/bootstrap_api_key.py refusent
# deja ce cas ; ce chemin d'urgence fait desormais de meme. Lecture en echec =
# refus aussi.
AK_REVOQUEE=$(mysql_racine -N -B 2>/dev/null <<SQL || true
SELECT COUNT(*) FROM api_keys WHERE key_hash='${LEGACY_HASH}' AND revoked_at IS NOT NULL;
SQL
)
if [ "${AK_REVOQUEE:-NULL}" != "0" ]; then
    if [ -z "${AK_REVOQUEE}" ]; then
        echo -e "${RED}ERREUR${NC} : impossible de verifier si la cle a ete revoquee — rien n'est insere." >&2
    else
        echo -e "${RED}REFUS${NC} : la cle API_KEY de srv-docker.env a ete REVOQUEE (${AK_REVOQUEE} ligne(s)) : elle n'est pas reinseree." >&2
        echo -e "  Generez une nouvelle API_KEY (openssl rand -hex 32), reportez-la dans srv-docker.env, puis redemarrez." >&2
    fi
    exit 1
fi

AK_TOTAL=$(echo 'SELECT COUNT(*) FROM api_keys;' | mysql_racine -N -B 2>/dev/null || true)

echo -e "${YELLOW}Diagnostic${NC} : ${AK_TOTAL:-?} ligne(s) en table, aucune active ne matche l'env API_KEY"
echo -e "${YELLOW}Action${NC}     : insertion de '${LEGACY_NAME}' (scope=NULL, auto_generated=1)"

if [ "${DRY_RUN}" -eq 1 ]; then
    echo -e "${CYAN}[dry-run]${NC} INSERT IGNORE INTO api_keys (name, key_prefix, key_hash, scope_json, created_by, auto_generated)"
    echo -e "${CYAN}[dry-run]${NC} VALUES ('${LEGACY_NAME}', '${LEGACY_PREFIX}', '${LEGACY_HASH}', NULL, NULL, 1);"
    exit 0
fi

mysql_racine -B <<SQL
INSERT IGNORE INTO api_keys (name, key_prefix, key_hash, scope_json, created_by, auto_generated)
VALUES ('${LEGACY_NAME}', '${LEGACY_PREFIX}', '${LEGACY_HASH}', NULL, NULL, 1);
SQL

echo -e "${GREEN}OK${NC} : legacy inseree. Teste avec un appel API_proxy maintenant."
echo -e "${YELLOW}Rappel${NC} : cree une cle scopee dans /cles-api puis revoque ${LEGACY_NAME}."
