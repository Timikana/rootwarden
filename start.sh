#!/bin/bash
# =============================================================================
# start.sh - Demarrage securise de RootWarden
# =============================================================================
#
# Utiliser ce script au lieu de "docker-compose up" directement.
# Il securise les fichiers sensibles avant de lancer les conteneurs.
#
# Usage :
#   ./start.sh          → demarrage normal (foreground)
#   ./start.sh -d       → demarrage en arriere-plan (detached)
#   ./start.sh down     → arret des conteneurs
#   ./start.sh logs     → afficher les logs
#
# Refuse de demarrer (sans toucher aux conteneurs) si le backend refuserait
# srv-docker.env, ou si la base doit etre convertie et ne peut pas etre sauvegardee.
# =============================================================================

# `-u` : une variable non definie est une faute, pas une chaine vide.
# `pipefail` : un tube echoue si l'un de ses membres echoue — chaque tube dont
# l'echec est ATTENDU (grep sans correspondance) porte donc son `|| true`.
# (audit 2026-11-24, INF-17)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/srv-docker.env"
ENV_EXAMPLE="${SCRIPT_DIR}/srv-docker.env.example"

# ── Couleurs ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${GREEN}[RootWarden]${NC} Demarrage securise..."

# ── Detection Docker Compose (v2 plugin ou v1 standalone) ────────────────────
if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
else
    echo -e "${RED}[RootWarden]${NC} Ni 'docker compose' (v2) ni 'docker-compose' (v1) detecte." >&2
    exit 1
fi

# ── Durcissement des conteneurs (audit 2026-10-13, H-4) ─────────────────────
# `COMPOSE_DURCI=true` dans srv-docker.env ajoute docker-compose.prod.yml a
# TOUTES les commandes compose de ce script. Option absente : commandes
# inchangees. Voir scripts/compose-durci.sh.
source "${SCRIPT_DIR}/scripts/compose-durci.sh"
_DURCI=$(drapeaux_compose_durci "${ENV_FILE}" "${SCRIPT_DIR}")
if [ -n "$_DURCI" ]; then
    DC="${DC} ${_DURCI}"
    echo -e "${GREEN}[RootWarden]${NC} Durcissement des conteneurs ACTIF (docker-compose.prod.yml)"
fi

# ── Verification du fichier .env ─────────────────────────────────────────────
if [ ! -f "${ENV_FILE}" ]; then
    echo -e "${RED}[ERREUR]${NC} Fichier srv-docker.env introuvable."
    echo -e "  Copiez le modele : ${YELLOW}cp srv-docker.env.example srv-docker.env${NC}"
    echo -e "  Puis remplissez les valeurs avant de relancer."
    exit 1
fi

# ── Merge automatique des cles manquantes (sans toucher aux secrets) ─────────
# Compare srv-docker.env.example avec srv-docker.env et AJOUTE les cles
# manquantes a la fin (avec leur commentaire). Ne modifie JAMAIS les valeurs
# deja presentes. Utile apres `git pull` qui ajoute des nouvelles vars.
if [ -f "${SCRIPT_DIR}/scripts/env-merge.sh" ]; then
    chmod +x "${SCRIPT_DIR}/scripts/env-merge.sh" 2>/dev/null || true
    bash "${SCRIPT_DIR}/scripts/env-merge.sh" || {
        echo -e "${YELLOW}[RootWarden]${NC} env-merge a echoue, on continue avec l'env existant."
    }
fi

# ── Securisation des permissions fichier ─────────────────────────────────────
# chmod 600 = lisible/ecrivable uniquement par le proprietaire
echo -e "${GREEN}[RootWarden]${NC} Securisation des fichiers sensibles..."

chmod 600 "${ENV_FILE}" 2>/dev/null && \
    echo -e "  ${GREEN}✓${NC} srv-docker.env → chmod 600 (proprietaire uniquement)" || \
    echo -e "  ${YELLOW}!${NC} srv-docker.env → chmod impossible (Windows/NTFS ?)"

# Securiser aussi les certificats s'ils existent
if [ -d "${SCRIPT_DIR}/certs" ]; then
    chmod 600 "${SCRIPT_DIR}"/certs/*.pem "${SCRIPT_DIR}"/certs/*.key "${SCRIPT_DIR}"/certs/*.crt 2>/dev/null && \
        echo -e "  ${GREEN}✓${NC} certs/ → chmod 600" || true
fi

# ── Verification des valeurs par defaut dangereuses ──────────────────────────
# La liste vit dans scripts/secrets-par-defaut.sh, partagee avec maj.sh.
source "${SCRIPT_DIR}/scripts/secrets-par-defaut.sh"
source "${SCRIPT_DIR}/scripts/attendre-sante.sh"
source "${SCRIPT_DIR}/scripts/sauvegarde-avant-changement-db.sh"
echo -e "${GREEN}[RootWarden]${NC} Verification des secrets..."
DEFAUTS=$(secrets_par_defaut "${ENV_FILE}")
WARNINGS=0
for cle in ${DEFAUTS}; do
    echo -e "  ${RED}✗ DANGER${NC} : ${cle} utilise la valeur par defaut de srv-docker.env.example"
    echo -e "    → Generez une valeur unique : ${YELLOW}openssl rand -hex 32${NC}"
    WARNINGS=$((WARNINGS + 1))
done

# Avec ces valeurs le backend s'arrete aussitot demarre : le dire ici, plutot que
# laisser un portail dont plus aucun geste ne passe. `down` et `logs` restent libres.
case "${1:-up}" in
    down|stop|logs) SECRETS_REFUSES="" ;;
    *) SECRETS_REFUSES=$(secrets_refuses "${ENV_FILE}") ;;
esac
if [ -n "$SECRETS_REFUSES" ]; then
    echo ""
    echo -e "${RED}[RootWarden]${NC} Demarrage annule : le backend refuserait de demarrer avec ce srv-docker.env :"
    explique_secrets_refuses "$SECRETS_REFUSES"
    echo -e "  Corriger ${YELLOW}srv-docker.env${NC}, puis relancer. Les conteneurs n'ont pas ete touches."
    exit 3
fi

if [ "$WARNINGS" -gt 0 ]; then
    echo ""
    echo -e "${RED}[SECURITE]${NC} ${WARNINGS} secret(s) utilisent les valeurs par defaut !"
    echo -e "  Modifiez ${YELLOW}srv-docker.env${NC} avant de deployer en production."
    echo ""
    # Entree fermee (cron, tube) : `read` echoue -> REPLY vide -> annule.
    REPLY=""
    read -p "Continuer quand meme ? (o/N) " -n 1 -r || true
    echo
    if [[ ! ${REPLY:-} =~ ^[OoYy]$ ]]; then
        echo -e "${RED}[RootWarden]${NC} Demarrage annule. Corrigez les secrets et relancez."
        exit 1
    fi
fi

# ── Detection du mode debug ──────────────────────────────────────────────────
# Si DEBUG_MODE=true dans srv-docker.env, active le profile preprod
# (mock-opencve + test-server) automatiquement.
PROFILE_FLAG=""
DEBUG_MODE=$(valeur_env "${ENV_FILE}" DEBUG_MODE)
if [ "${DEBUG_MODE}" = "true" ]; then
    PROFILE_FLAG="--profile preprod"
    echo -e "${YELLOW}[RootWarden]${NC} Mode DEBUG actif → mock-opencve + test-server actives"
fi

# ── Lancement Docker Compose ─────────────────────────────────────────────────
cd "${SCRIPT_DIR}"

case "${1:-up}" in
    down|stop)
        echo -e "${GREEN}[RootWarden]${NC} Arret des conteneurs..."
        ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} down "${@:2}"
        ;;
    logs)
        ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} logs "${@:2}"
        ;;
    *)
        # ── LE NUMERO DE VERSION, AVANT QUE LES CONTENEURS MONTENT ───────────
        # `laravel/version.txt` n'est pas suivi par git : il est DERIVE du
        # depot, et c'est ce script qui le pose avant que les conteneurs montent.
        #
        # ⚠ CE COMMENTAIRE A ETE CORRIGE LE 2026-09-10. Il disait
        # « `legacy/version.txt` […] le pied de page des DEUX portails lit ce
        # fichier, monte en lecture seule dans chacun ». Les deux moities sont
        # devenues fausses avec `patch 08` :
        #   - le montage `./legacy/version.txt:/var/www/html/version.txt:ro` a
        #     ete RETIRE des deux composes (`docker-compose.yml:54`) et n'a pas
        #     de remplaçant : `laravel/` est monte sur `/var/www/html`, donc
        #     `laravel/version.txt` y arrive tout seul ;
        #   - il n'y a plus qu'UN portail — le legacy est eteint.
        # La raison de poser le fichier ICI survit intacte : le pied de page le
        # lit, et `ecrire-version.sh` le derive du compte de commits.
        # Le script tolere son propre echec (hors depot git) : voir son en-tete.
        echo -e "${GREEN}[RootWarden]${NC} Version..."
        "${SCRIPT_DIR}/scripts/ecrire-version.sh" || true

        # ── LA BASE NE SE CONVERTIT PAS SANS DUMP, ICI NON PLUS ──────────────
        # Si le code demande une autre serie MySQL que celle des donnees, `up`
        # les convertit, sans retour possible. Meme garde que maj.sh : un
        # demarrage apres un maj.sh arrete, un `git pull` ou une rotation de cle
        # passait par ici sans dump. Installation neuve ou version inchangee :
        # rien n'est demande ni sauvegarde.
        echo -e "${GREEN}[RootWarden]${NC} Verification de la base..."
        IMG_DB=$(image_de_la_base "${SCRIPT_DIR}" ${DC} --env-file "${ENV_FILE}")
        if [ -z "$IMG_DB" ] || ! sauvegarde_si_image_db_change rootwarden_db "$IMG_DB" \
                "${SCRIPT_DIR}/backups-maj" 0 "${ENV_FILE}"; then
            echo -e "${RED}[RootWarden]${NC} Demarrage annule : la base n'a pas ete sauvegardee (voir ci-dessus)." >&2
            exit 1
        fi
        if [ "$CONVERSION_BASE" -eq 1 ]; then
            ${DC} --env-file "${ENV_FILE}" up -d db
            attend_conversion "${MAJ_ATTENTE_BASE:-1800}" || exit 1
        fi

        echo -e "${GREEN}[RootWarden]${NC} Lancement des conteneurs..."
        ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} up "$@"
        ;;
esac
