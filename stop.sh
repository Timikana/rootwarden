#!/bin/bash
# =============================================================================
# stop.sh - Arret propre de RootWarden
# =============================================================================
#
# Usage :
#   ./stop.sh             # arret simple (down)
#   ./stop.sh -v          # arret + suppression des volumes nommes (DESTRUCTIF)
#   ./stop.sh --rmi       # arret + suppression des images
#
# Pour redemarrer ensuite : ./start.sh -d
# =============================================================================

# `-u` et `pipefail` : voir start.sh (audit 2026-11-24, INF-17).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/srv-docker.env"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

# ── Detection Docker Compose ─────────────────────────────────────────────────
if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
else
    echo -e "${RED}[stop]${NC} Ni 'docker compose' (v2) ni 'docker-compose' (v1) detecte." >&2
    exit 1
fi

cd "${SCRIPT_DIR}"

# ── Memes fichiers et meme environnement que start.sh et maj.sh ──────────────
# Audit n°2, L7-21 : `down` partait sans `--env-file` ni les fichiers du
# durcissement. compose lisait alors `.env` (absent) au lieu de srv-docker.env :
# une variable d'interpolation du projet (COMPOSE_PROJECT_NAME, COMPOSE_PROFILES,
# ...) posee dans srv-docker.env n'etait pas vue, et l'arret ne visait pas
# forcement le projet que start.sh avait demarre.
source "${SCRIPT_DIR}/scripts/compose-durci.sh"
_DURCI=$(drapeaux_compose_durci "${ENV_FILE}" "${SCRIPT_DIR}")
[ -z "$_DURCI" ] || DC="${DC} ${_DURCI}"
ENVF=()
[ ! -f "${ENV_FILE}" ] || ENVF=(--env-file "${ENV_FILE}")

# ── Detection profile preprod si actif ───────────────────────────────────────
PROFILE_FLAG=""
if [ -f "${ENV_FILE}" ]; then
    DEBUG_MODE=$(grep -m1 "^DEBUG_MODE=" "${ENV_FILE}" 2>/dev/null | cut -d'=' -f2- || true)
    if [ "${DEBUG_MODE}" = "true" ]; then
        PROFILE_FLAG="--profile preprod"
    fi
fi

# ── Garde-fou : -v supprime les donnees BDD ──────────────────────────────────
case "${1:-}" in
    -v|--volumes)
        echo -e "${RED}[ATTENTION]${NC} L'option -v supprime les volumes nommes."
        echo -e "  Vous allez perdre : ${YELLOW}base de donnees, sessions PHP, keypair plateforme${NC}."
        # Entree fermee : `read` echoue -> REPLY vide -> annule (rien de supprime).
        REPLY=""
        read -p "Continuer ? (o/N) " -n 1 -r || true
        echo
        if [[ ! ${REPLY:-} =~ ^[OoYy]$ ]]; then
            echo -e "${YELLOW}[stop]${NC} Annule."
            exit 0
        fi
        echo -e "${YELLOW}[stop]${NC} Arret + suppression des volumes..."
        ${DC} "${ENVF[@]}" ${PROFILE_FLAG} down -v
        ;;
    --rmi)
        echo -e "${YELLOW}[stop]${NC} Arret + suppression des images..."
        ${DC} "${ENVF[@]}" ${PROFILE_FLAG} down --rmi local
        ;;
    *)
        echo -e "${GREEN}[stop]${NC} Arret des conteneurs..."
        ${DC} "${ENVF[@]}" ${PROFILE_FLAG} down "$@"
        ;;
esac

echo -e "${GREEN}[stop]${NC} OK. Pour redemarrer : ${YELLOW}./start.sh -d${NC}"
