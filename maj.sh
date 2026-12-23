#!/bin/bash
# =============================================================================
# maj.sh - Mise a jour complete de RootWarden
# =============================================================================
#
# Le code est MONTE dans les conteneurs (./laravel, ./backend) : des que l'arbre
# git avance, le portail sert la nouvelle version. Tout ce qui peut refuser la
# mise a jour passe donc AVANT, sur une copie de la version visee
# (.git/maj-preparation) :
#   1. version visee  : derniere ETIQUETTE posee par la CI (job auto-tag)
#   2. controles      : secrets que le backend refuserait, base, place du dump
#   3. images         : docker compose build, depuis la copie
#   4. dump           : base sauvegardee si sa version MySQL change
# ... et seulement ensuite, la bascule :
#   5. git avance, env-merge.sh (nouvelles cles), migrations, up -d,
#      paquets PHP, redemarrage du backend
#   6. verdict        : « OK » si `python` et `laravel` sont reellement sains
# Un echec avant 5 laisse le code et les conteneurs d'origine en service.
#
# Usage :
#   ./maj.sh             # MAJ standard (propose le canal beta/release si interactif)
#   ./maj.sh --beta      # force le canal BETA   (branche 'beta')
#   ./maj.sh --release   # force le canal RELEASE (branche 'main')
#   ./maj.sh --no-pull   # deploie le code deja en place (pas de git)
#   ./maj.sh --no-build  # skip docker build
#   ./maj.sh --check     # dry-run : verifie sans rien executer (3 = serait refusee)
#   ./maj.sh --sans-etiquette   # deploie la TETE de la branche, validee ou non
#                               # (aussi : MAJ_SANS_ETIQUETTE=1)
#
# Variables : MAJ_ATTENTE_SANTE (s, defaut 300) : attente de `python` et `laravel` ;
#   MAJ_ATTENTE_BASE (s, defaut 1800) : attente d'une conversion MySQL.
#
# Ce qui est deploye (audit 2026-11-24, INF-2) :
#   Par defaut, la derniere etiquette `vX.Y.Z` contenue dans origin/<branche> —
#   celles que le job `auto-tag` de la CI pose APRES toutes les portes (tests,
#   SAST, SCA, Trivy, chart). La tete de la branche n'est PAS tiree tant que la
#   CI ne l'a pas etiquetee, et maj.sh REFUSE de continuer si le commit a deployer
#   ne porte aucune etiquette (en avance sur la derniere version validee).
#   `--sans-etiquette` leve ce controle, sciemment : c'est le seul moyen de
#   suivre le canal beta, qu'auto-tag n'etiquette pas.
#
# Canal de mise a jour :
#   - release (main) : version stable.
#   - beta           : nouveautes en avant-premiere (branche 'beta').
#   Choix memorise dans .update_channel une fois le code bascule ; forcable via
#   --beta / --release ou la variable d'env MAJ_CHANNEL=beta|release.
#
# Codes de sortie : 0 OK, 1 echec, 2 option inconnue, 3 secret a corriger (ou
#   --check : la mise a jour serait refusee).
#
# Idempotent : peut etre rejoue sans casse.
# =============================================================================

# `-u` : une variable non definie est une faute, pas une chaine vide.
# `pipefail` : un tube echoue si l'un de ses membres echoue. Chaque tube dont
# l'echec est ATTENDU (grep sans correspondance) porte son `|| true`, et aucun
# `cmd | grep -q` ne subsiste : grep -q qui s'arrete tot tue l'ecrivain
# (SIGPIPE) et ferait echouer le tube a tort (audit 2026-11-24, INF-17).
set -euo pipefail

# ── Ou sont les scripts, ou est l'installation ───────────────────────────────
# maj.sh se termine TOUJOURS dans la version qu'il installe : celui en place
# prepare la copie, puis execute le maj.sh de cette copie (etape 1c). SCRIPT_DIR
# est alors la copie, RACINE l'installation. Lance a la main, c'est le meme dossier.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RACINE="$SCRIPT_DIR"
PREP=""
if [ -n "${MAJ_PREPARATION:-}" ] && [ "$MAJ_PREPARATION" = "$SCRIPT_DIR" ] && [ -n "${MAJ_RACINE:-}" ]; then
    RACINE="$MAJ_RACINE"
    PREP="$MAJ_PREPARATION"
fi
ENV_FILE="${RACINE}/srv-docker.env"
# Pas `backups/` : l'entrypoint du backend le donne a l'uid 999 a chaque
# demarrage, et un operateur du groupe docker ne peut plus y ecrire.
DOSSIER_DUMPS="${RACINE}/backups-maj"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Les arguments d'origine, pour la relance dans la version visee (etape 1c).
ORIG_ARGS=("$@")
# Une etape qui echoue sans arreter le script le DIT ici : le resume final
# le relit, au lieu d'afficher « OK » apres un echec (mesure le 2026-10-05).
ECHECS_MAJ=()

DO_PULL=1
DO_BUILD=1
DRY_RUN=0
SANS_ETIQUETTE=0
[ "${MAJ_SANS_ETIQUETTE:-0}" = "1" ] && SANS_ETIQUETTE=1
CHANNEL_ARG=""        # vide = a determiner (env / fichier / prompt)
CHANNEL_FILE="${RACINE}/.update_channel"
for arg in "$@"; do
    case "$arg" in
        --no-pull) DO_PULL=0 ;;
        --no-build) DO_BUILD=0 ;;
        --check|--dry-run) DRY_RUN=1 ;;
        --sans-etiquette) SANS_ETIQUETTE=1 ;;
        --beta) CHANNEL_ARG="beta" ;;
        --release|--main|--stable) CHANNEL_ARG="release" ;;
        --channel=*) CHANNEL_ARG="${arg#*=}" ;;
        # ⛔ UNE OPTION INCONNUE ARRETE TOUT, AVANT LE MOINDRE GESTE (audit n°2,
        # L7-01). Elle ne faisait qu'un avertissement : `--chek` (pour `--check`)
        # construisait, redemarrait et concluait « [maj] OK ». Une faute de
        # frappe sur l'option de simulation lancait donc le deploiement reel.
        -h|--help)
            sed -n '/^# Usage :/,/^#$/p' "$0"
            exit 0 ;;
        *)
            echo -e "${RED}[maj]${NC} Option inconnue : ${arg} — rien n'a ete fait." >&2
            echo -e "  Options : --beta --release --channel=<beta|release> --no-pull --no-build --check --sans-etiquette" >&2
            exit 2 ;;
    esac
done
for v in MAJ_ATTENTE_SANTE MAJ_ATTENTE_BASE; do
    [[ "${!v:-0}" =~ ^[0-9]+$ ]] || { echo -e "${RED}[maj]${NC} ${v} doit etre un nombre de secondes — rien n'a ete fait." >&2; exit 2; }
done

cd "${RACINE}"
# Charges tout de suite : la bascule remplace ces fichiers en cours de route.
source "${SCRIPT_DIR}/scripts/compose-durci.sh"
source "${SCRIPT_DIR}/scripts/secrets-par-defaut.sh"
source "${SCRIPT_DIR}/scripts/attendre-sante.sh"
source "${SCRIPT_DIR}/scripts/sauvegarde-avant-changement-db.sh"
source "${SCRIPT_DIR}/scripts/compte-operations-composer.sh"

# ── Sortir en disant dans quel etat on laisse l'installation ─────────────────
# ETAPE = controles   : rien n'a bouge (l'arbre et les conteneurs d'origine) ;
#         bascule     : l'arbre a avance, aucun conteneur n'a change -> on revient ;
#         deploiement : base et conteneurs ont pu changer -> pas de retour automatique.
ETAPE=controles
DEPART=$(git rev-parse HEAD 2>/dev/null || true)
BRANCHE_DEPART=$(git symbolic-ref -q --short HEAD 2>/dev/null || true)
DEJA_SERVI=0
DUMP_BASE=""
CONVERSION_BASE=0
REFUS_SIMULE=0
IMAGES_AVANT=()
court() { git rev-parse --short "${1:-HEAD}" 2>/dev/null || echo "?"; }

revient_au_depart() {
    if [ -z "$BRANCHE_DEPART" ]; then git checkout -q --detach "$DEPART"
    elif [ "$(git symbolic-ref -q --short HEAD || true)" != "$BRANCHE_DEPART" ]; then git checkout -q "$BRANCHE_DEPART"
    else git reset -q --keep "$DEPART"    # --keep : refuse plutot que de perdre une modification locale
    fi
    [ "$(git rev-parse HEAD)" = "$DEPART" ]
}

# Une construction qui echoue a mi-chemin laisse des images neuves sous le nom que
# `up` emploie : un simple ./start.sh les mettrait en service avec l'ancien code.
rend_images() {
    local ligne nom copie
    for ligne in ${IMAGES_AVANT[@]+"${IMAGES_AVANT[@]}"}; do
        nom=${ligne%%|*}; copie=${ligne#*|}
        docker tag "$copie" "$nom" 2>/dev/null || echo -e "  ${RED}!${NC} image ${nom} : l'ancienne (${copie}) n'a pas pu etre remise en place" >&2
    done
}

fin() {
    local rc=$?
    trap - EXIT
    if [ "$rc" -ne 0 ] && [ "$DRY_RUN" -eq 0 ]; then
        echo "" >&2
        case "$ETAPE" in
            controles)
                rend_images
                if [ "$DEJA_SERVI" -eq 1 ]; then
                    echo -e "${RED}[maj]${NC} Mise a jour arretee. L'ancien maj.sh avait deja avance le code : $(court) est SERVI par le portail," >&2
                    echo -e "  avec les conteneurs et la base d'avant. Corriger la cause, puis relancer ./maj.sh --no-pull." >&2
                else
                    echo -e "${RED}[maj]${NC} Mise a jour arretee : rien n'a change. Code en place : $(court) ; conteneurs et base non touches." >&2
                fi ;;
            bascule)
                rend_images
                if revient_au_depart; then
                    echo -e "${RED}[maj]${NC} Mise a jour arretee : retour au code de depart ($(court)). Conteneurs et base non touches." >&2
                else
                    echo -e "${RED}[maj]${NC} Mise a jour arretee, et le retour au code de depart a ECHOUE : le portail sert $(court)." >&2
                    echo -e "  Revenir a la main : git status, puis git reset --keep ${DEPART}" >&2
                fi ;;
            deploiement)
                echo -e "${RED}[maj]${NC} Etat laisse : le code $(court) est EN PLACE (avant : $(court "$DEPART")). Pas de retour automatique :" >&2
                echo -e "  les migrations et les conteneurs ont pu changer. Corriger la cause, puis relancer ./maj.sh (rejouable)." >&2
                [ "$CONVERSION_BASE" -eq 0 ] || \
                    echo -e "  La base passe en MySQL ${VERSION_VISEE} (irreversible) ; dump d'avant : ${DUMP_BASE}" >&2 ;;
        esac
    fi
    # Chemin litteral, dans l'installation : ne peut rien viser d'autre.
    [ -z "$PREP" ] || ( cd "$RACINE" && rm -rf -- .git/maj-preparation ) || true
    exit "$rc"
}
trap fin EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# refuse <code> : arrete la mise a jour. En simulation, le note et continue.
refuse() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${CYAN}  [dry-run]${NC} la mise a jour REELLE s'arreterait ici."
        REFUS_SIMULE=1
        return 0
    fi
    exit "$1"
}

# ── Selection du canal de mise a jour (beta / release) ───────────────────────
# Priorite : flag (--beta/--release) > MAJ_CHANNEL env > .update_channel >
# prompt interactif > defaut 'release'.
CHANNEL="${CHANNEL_ARG:-${MAJ_CHANNEL:-}}"
if [ -z "$CHANNEL" ] && [ -f "$CHANNEL_FILE" ]; then
    CHANNEL="$(tr -d '[:space:]' < "$CHANNEL_FILE" 2>/dev/null)"
fi
if [ -z "$CHANNEL" ]; then
    if [ -t 0 ]; then
        echo -e "${GREEN}[maj]${NC} Quel canal de mise a jour ?"
        echo -e "    ${CYAN}1${NC}) release  (branche main)  - stable"
        echo -e "    ${CYAN}2${NC}) beta     (branche beta)  - nouveautes en avant-premiere"
        printf "  Choix [1/2] (defaut 1) : "
        read -r _ch
        case "$_ch" in
            2|beta|b) CHANNEL="beta" ;;
            *) CHANNEL="release" ;;
        esac
    else
        CHANNEL="release"   # non-interactif (cron/CI) : stable par defaut
    fi
fi
# Normalisation + mapping canal -> branche git
case "$CHANNEL" in
    beta)            TARGET_BRANCH="beta" ;;
    release|main|"") CHANNEL="release"; TARGET_BRANCH="main" ;;
    *)
        echo -e "${RED}[maj]${NC} Canal inconnu : '${CHANNEL}' (attendu : beta | release)." >&2
        exit 1
        ;;
esac
[ -n "$PREP" ] || echo -e "${GREEN}[maj]${NC} Canal : ${CYAN}${CHANNEL}${NC} -> branche ${CYAN}${TARGET_BRANCH}${NC}"

# ── Detection Docker Compose ─────────────────────────────────────────────────
if docker compose version >/dev/null 2>&1; then
    COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
    COMPOSE=(docker-compose)
else
    echo -e "${RED}[maj]${NC} Docker Compose introuvable." >&2
    exit 1
fi

# ── Durcissement des conteneurs (audit 2026-10-13, H-4) ─────────────────────
# `COMPOSE_DURCI=true` dans srv-docker.env ajoute docker-compose.prod.yml a
# TOUTES les commandes compose de ce script. Option absente : commandes
# inchangees. Voir scripts/compose-durci.sh.
_DURCI=$(drapeaux_compose_durci "${ENV_FILE}" "${RACINE}")
read -ra _FICHIERS <<< "$_DURCI"
# DC = l'installation ; DCP = la version visee (sa copie, tant qu'elle existe).
DC=("${COMPOSE[@]}" ${_FICHIERS[@]+"${_FICHIERS[@]}"} --env-file "${ENV_FILE}")
if [ -n "$_DURCI" ] && [ -z "$PREP" ]; then
    echo -e "${GREEN}[maj]${NC} Durcissement des conteneurs ACTIF (docker-compose.prod.yml)"
fi
pose_compose_prep() {
    DCP=("${DC[@]}")
    [ -n "$PREP" ] || return 0
    DCP=("${COMPOSE[@]}" --project-directory "$PREP" -f "${PREP}/docker-compose.yml")
    # `-f` coupe le chargement automatique de la surcharge locale : on la nomme.
    [ ! -f "${RACINE}/docker-compose.override.yml" ] || DCP+=(-f "${RACINE}/docker-compose.override.yml")
    [ -z "$_DURCI" ] || DCP+=(-f "${PREP}/docker-compose.prod.yml")
    DCP+=(--env-file "${ENV_FILE}")
}

# conteneur_en_marche NOM : le releve de `docker ps` est lu EN ENTIER avant
# d'etre filtre (voir l'en-tete : pas de `docker ps | grep -q` sous pipefail).
conteneur_en_marche() {
    local noms
    noms=$(docker ps --format '{{.Names}}' 2>/dev/null) || return 1
    grep -qx -- "$1" <<< "$noms"
}

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${CYAN}  [dry-run]${NC} $*"
    else
        echo -e "${CYAN}  >${NC} $*"
        "$@"
    fi
}

# ── Etape 1 : la version visee, SANS toucher a l'arbre ───────────────────────
NOUVEAU="$DEPART"

explique_reprise() {
    cat >&2 <<REPRISE
    1. git status                          s'il y a des modifications locales : git diff > ../modifications.patch
    2. git branch avant-maj                garde le code actuel
    3. git fetch --force --tags origin     reprend les etiquettes du depot (remplace les locales de meme nom)
    4. docker stop rootwarden_laravel rootwarden_python     le nouveau code est servi des l'etape 5
    5. git reset --keep "\$(git describe --tags --abbrev=0 --match 'v[0-9]*' origin/${TARGET_BRANCH})"
    6. ./maj.sh
  En cas de refus a l'etape 6 : git reset --keep avant-maj && docker start rootwarden_python rootwarden_laravel
REPRISE
}

calcule_cible() {
    local base="" sortie rejets communs locaux etiquette
    echo -e "${GREEN}[maj 1/6]${NC} Version a deployer (canal ${CHANNEL} -> ${TARGET_BRANCH})..."
    # Reference explicite : sur un clone limite a une branche, `git fetch origin
    # beta` ne creait pas origin/beta.
    if ! run git fetch -q --no-tags origin "+refs/heads/${TARGET_BRANCH}:refs/remotes/origin/${TARGET_BRANCH}"; then
        echo -e "${RED}[maj]${NC} branche ${TARGET_BRANCH} illisible sur le depot distant (reseau, droits, ou branche absente)." >&2
        [ "$CHANNEL" = release ] || echo -e "  Revenir au canal stable : ./maj.sh --release" >&2
        exit 1
    fi
    if ! git rev-parse -q --verify "refs/remotes/origin/${TARGET_BRANCH}" >/dev/null; then
        echo -e "  ${YELLOW}!${NC} origin/${TARGET_BRANCH} inconnue ici tant que git fetch n'a pas tourne : version non determinee"
        return 0
    fi

    if [ "$BRANCHE_DEPART" = "$TARGET_BRANCH" ]; then base="$DEPART"
    else base=$(git rev-parse -q --verify "refs/heads/${TARGET_BRANCH}" || true); fi

    if ! git merge-base "${base:-$DEPART}" "origin/${TARGET_BRANCH}" >/dev/null; then
        echo -e "${RED}[maj]${NC} L'historique de origin/${TARGET_BRANCH} a ete REECRIT : il n'a plus rien de commun avec celui de cette installation." >&2
        echo -e "  maj.sh ne le remplace pas de lui-meme. Marche a suivre (README, « Mettre à jour ») :" >&2
        explique_reprise
        refuse 1; return 0
    fi

    # Les etiquettes de la CI decident de ce qui est deploye.
    if [ "$DRY_RUN" -eq 1 ]; then
        run git fetch --no-tags origin 'refs/tags/*:refs/tags/*'
    elif ! sortie=$(LC_ALL=C git fetch --no-tags origin 'refs/tags/*:refs/tags/*' 2>&1); then
        rejets=$( { grep 'would clobber existing tag' <<< "$sortie" || true; } \
                    | awk '{for (i=2;i<=NF;i++) if ($i=="->") {print $(i-1); break}}' | tr '\n' ' ')
        if [ -z "$rejets" ]; then
            echo "$sortie" >&2
            echo -e "${RED}[maj]${NC} lecture des etiquettes du depot distant impossible." >&2
        else
            echo -e "${RED}[maj]${NC} des etiquettes de cette installation ne designent pas le meme commit que celles du depot : ${rejets}" >&2
            echo -e "  Ce sont elles qui disent quelle version a ete validee : maj.sh ne choisit pas a votre place." >&2
            echo -e "  Reprendre celles du depot (les locales de meme nom sont remplacees, le code ne change pas) :" >&2
            echo -e "    git fetch --force --tags origin && ./maj.sh" >&2
        fi
        exit 1
    fi

    if [ "$SANS_ETIQUETTE" -eq 1 ]; then
        echo -e "  ${YELLOW}!${NC} --sans-etiquette : la TETE de ${TARGET_BRANCH} est visee, que la CI l'ait validee ou non"
        NOUVEAU=$(git rev-parse "origin/${TARGET_BRANCH}")
    else
        # ⚠ CE PAS TIRAIT LA TETE DE LA BRANCHE, VALIDEE OU NON (audit 2026-11-24,
        # INF-2). Un commit pousse dont la CI etait rouge — ou pas encore finie —
        # partait en production au `maj.sh` suivant. On avance desormais jusqu'a
        # la derniere etiquette que `auto-tag` a posee, et seulement elle.
        etiquette=$(git for-each-ref --merged "origin/${TARGET_BRANCH}" --sort=-v:refname \
                        --count=1 --format='%(refname:short)' 'refs/tags/v[0-9]*' 2>/dev/null || true)
        if [ -z "$etiquette" ]; then
            echo -e "${RED}[maj]${NC} aucune etiquette vX.Y.Z de la CI dans origin/${TARGET_BRANCH} : rien de valide a deployer." >&2
            echo -e "  La CI n'etiquette que main (job auto-tag). Pour deployer quand meme la tete : --sans-etiquette." >&2
            refuse 1; return 0
        fi
        echo -e "  derniere version validee par la CI : ${CYAN}${etiquette}${NC}"
        NOUVEAU=$(git rev-parse "${etiquette}^{commit}")
    fi

    # On n'avance qu'en ligne droite. Une branche locale EN AVANCE reste ou elle est
    # (le controle de l'etiquette, plus bas, dira si elle est deployable).
    if [ -n "$base" ] && ! git merge-base --is-ancestor "$base" "$NOUVEAU"; then
        if git merge-base --is-ancestor "$NOUVEAU" "$base"; then
            NOUVEAU="$base"
        else
            echo -e "${RED}[maj]${NC} la branche locale ${TARGET_BRANCH} porte des commits que le depot distant n'a pas :" >&2
            { git log --oneline -n 5 "$base" "^origin/${TARGET_BRANCH}" || true; } | sed 's/^/      /' >&2
            echo -e "  maj.sh ne les ecarte pas de lui-meme. Pour reprendre la version du depot en les gardant de cote :" >&2
            explique_reprise
            NOUVEAU="$DEPART"
            refuse 1; return 0
        fi
    fi

    if [ "$BRANCHE_DEPART" != "$TARGET_BRANCH" ]; then
        if [ "$CHANNEL" = beta ] && [ "$SANS_ETIQUETTE" -eq 0 ] && git merge-base --is-ancestor "$NOUVEAU" "$DEPART"; then
            echo -e "${RED}[maj]${NC} le canal beta ne porte AUCUNE etiquette de la CI plus recente que le code en place." >&2
            echo -e "  Pour deployer sa tete, non validee : ./maj.sh --beta --sans-etiquette" >&2
            refuse 1; return 0
        fi
        echo -e "  ${YELLOW}!${NC} Bascule ${BRANCHE_DEPART:-$(court)} -> ${TARGET_BRANCH}"
        if ! git diff --quiet || ! git diff --cached --quiet; then
            echo -e "${RED}[maj]${NC} Modifications locales non commitees : impossible de changer de canal proprement." >&2
            echo -e "  Committez/stash vos changements puis relancez (ou restez sur ${BRANCHE_DEPART:-ce commit} avec --no-pull)." >&2
            refuse 1; return 0
        fi
        if ! git merge-base --is-ancestor "$DEPART" "$NOUVEAU"; then
            echo -e "  ${YELLOW}!${NC} le code en place porte des commits absents de ${TARGET_BRANCH} : ils ne seront plus servis, leurs migrations restent en base"
        fi
    else
        # Ce que git refuserait au moment de la bascule, dit AVANT la construction.
        locaux=$( { git diff --name-only HEAD; git ls-files --others --exclude-standard; } | LC_ALL=C sort -u)
        communs=$(LC_ALL=C comm -12 <(printf '%s\n' "$locaux") <(git diff --name-only "$DEPART" "$NOUVEAU" | LC_ALL=C sort -u) | grep . || true)
        if [ -n "$communs" ]; then
            echo -e "${RED}[maj]${NC} des fichiers modifies localement changent aussi dans la nouvelle version :" >&2
            sed 's/^/      /' <<< "$communs" >&2
            echo -e "  Garder vos changements (git diff > ../modifications.patch), remettre ces fichiers d'origine, et relancer." >&2
            refuse 1; return 0
        fi
    fi
    if [ "$NOUVEAU" = "$DEPART" ]; then echo -e "  code en place deja a jour ($(court "$NOUVEAU"))"
    else echo -e "  $(court "$DEPART") -> $(court "$NOUVEAU")"; fi
}

# Patch A08-NEW-01 (OWASP A08 Data Integrity) : signature GPG du commit vise.
# Empeche le deploiement de code non signe (compromission remote, MITM sur git,
# push malicieux). Verifiee AVANT d'executer quoi que ce soit de cette version.
#
# MODE PAR DEFAUT : warning si non signe (ne bloque pas - retrocompat
# avec les setups dev sans GPG). Pour activer la verification STRICTE
# (recommandee en prod), set MAJ_REQUIRE_SIGNED=1.
verifie_signature() {
    if git verify-commit "$NOUVEAU" >/dev/null 2>&1; then
        echo -e "  ${GREEN}OK${NC} signature GPG de $(court "$NOUVEAU") valide"
        return 0
    fi
    if [ "${MAJ_REQUIRE_SIGNED:-0}" = "1" ]; then
        echo -e "${RED}[maj]${NC} $(court "$NOUVEAU") non signe GPG ou signature invalide (mode strict MAJ_REQUIRE_SIGNED=1)." >&2
        echo -e "  Configurer git config commit.gpgsign true + cle GPG du committer." >&2
        echo -e "  Pour bypass temporaire : unset MAJ_REQUIRE_SIGNED puis relancer." >&2
        refuse 1; return 0
    fi
    echo -e "  ${YELLOW}!${NC} $(court "$NOUVEAU") non signe GPG (mode permissif - set MAJ_REQUIRE_SIGNED=1 pour exiger)."
}

# ── Le commit VISE porte-t-il une etiquette de la CI ? ──────────────────────
# Une branche locale en avance (tete tiree avant ce controle, commits locaux)
# et `--no-pull` visent un commit que rien n'a encore qualifie.
verifie_etiquette() {
    local etiquettes
    [ "$SANS_ETIQUETTE" -eq 0 ] || return 0
    etiquettes=$(git tag --points-at "$NOUVEAU" --list 'v[0-9]*' 2>/dev/null || true)
    if [ -z "$etiquettes" ]; then
        echo -e "${RED}[maj]${NC} le commit a deployer ($(court "$NOUVEAU")) ne porte AUCUNE etiquette de la CI." >&2
        echo -e "  Il n'a pas (encore) passe toutes les portes, ou il est en avance sur la derniere version validee." >&2
        echo -e "  Pour le deployer sciemment : ./maj.sh --sans-etiquette" >&2
        refuse 1; return 0
    fi
    echo -e "  ${GREEN}OK${NC} commit etiquete par la CI : $(tr '\n' ' ' <<< "$etiquettes")"
}

# ── Lance par un maj.sh ANTERIEUR (premiere mise a jour vers ce mecanisme) ───
# L'ancien avance l'arbre PUIS se relance ici, sans dire d'ou il venait : le
# nouveau code est deja servi. On le retire aussitot, et on reprend depuis le
# debut : le `--no-pull` recu est le sien, pas un choix de l'exploitant, et il a
# pu tirer la tete de la branche sans ses etiquettes.
reprend_ancien_maj() {
    local avant a args=()
    DEJA_SERVI=1
    avant=$(git rev-parse -q --verify 'HEAD@{1}' 2>/dev/null || true)
    case "$(git reflog -1 --format=%gs HEAD 2>/dev/null || true)" in
        merge*|pull*) ;;
        *) avant="" ;;
    esac
    if [ -n "$avant" ] && [ "$avant" != "$NOUVEAU" ] && git merge-base --is-ancestor "$avant" "$NOUVEAU" \
       && git reset -q --keep "$avant"; then
        DEPART="$avant"; DEJA_SERVI=0
        echo -e "  code d'origine ($(court)) remis en service le temps des controles"
    else
        echo -e "  ${YELLOW}!${NC} code de depart inconnu : $(court) est deja servi pendant les controles"
    fi
    for a in ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}; do [ "$a" = --no-pull ] || args+=("$a"); done
    ORIG_ARGS=(${args[@]+"${args[@]}"})
    NOUVEAU="$DEPART"; DO_PULL=1
}

# ── Etape 1c : une copie de la version visee, et son propre maj.sh ───────────
#
# Construire et controler demandent les fichiers de la nouvelle version ; les
# prendre dans l'arbre les mettrait en service. Et maj.sh se met a jour
# LUI-MEME : sans relance, une nouvelle etape ne s'executerait qu'a la mise a
# jour SUIVANTE. On execute donc le maj.sh de la copie — jamais remplace
# pendant que bash le lit. Placee APRES la signature et l'etiquette : on
# n'execute que ce qu'on a accepte de deployer.
prepare_copie() {
    local occupant arbre
    if [ ! -d .git ]; then
        echo -e "${RED}[maj]${NC} ${RACINE} n'est pas un clone git ordinaire : mise a jour par git impossible (./maj.sh --no-pull deploie le code en place)." >&2
        exit 1
    fi
    # Un seul maj.sh a la fois ; les restes d'un maj.sh tue sont repris.
    if ! mkdir .git/maj-preparation 2>/dev/null; then
        occupant=$(cat .git/maj-preparation/.pid 2>/dev/null || true)
        if [[ "$occupant" =~ ^[0-9]+$ ]] && kill -0 "$occupant" 2>/dev/null; then
            echo -e "${RED}[maj]${NC} une autre mise a jour est en cours (processus ${occupant})." >&2
            exit 1
        fi
        rm -rf -- .git/maj-preparation
        mkdir .git/maj-preparation
    fi
    PREP="${RACINE}/.git/maj-preparation"
    chmod 700 .git/maj-preparation
    echo "$$" > .git/maj-preparation/.pid
    # Les modifications locales suivies (un requirements.txt complete, par
    # exemple) restent dans l'arbre : l'image doit les contenir aussi. Elles sont
    # ajoutees a la version visee dans un index a part ; celui du depot ne bouge pas.
    git diff --name-only -z HEAD > "${PREP}/.modifies"
    arbre=$(
        export GIT_INDEX_FILE="${PREP}/.index"
        git read-tree "$NOUVEAU"
        git update-index -z --add --remove --stdin < "${PREP}/.modifies"
        git write-tree
    )
    git -c tar.umask=022 archive --format=tar "$arbre" | tar -x -C "$PREP"
    ln -s "$ENV_FILE" "$PREP/srv-docker.env"
    if grep -q 'MAJ_PREPARATION' "$PREP/maj.sh"; then
        trap - EXIT
        exec env MAJ_PREPARATION="$PREP" MAJ_RACINE="$RACINE" MAJ_NOUVEAU="$NOUVEAU" MAJ_REEXEC=1 \
            bash "$PREP/maj.sh" ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"} "--channel=${CHANNEL}"
    fi
    # Version visee anterieure a ce mecanisme : celui-ci va jusqu'au bout.
}

BRANCHE_VISEE="$BRANCHE_DEPART"
if [ -n "$PREP" ]; then
    NOUVEAU=$(git rev-parse --verify "${MAJ_NOUVEAU:?}^{commit}")
    [ "$DO_PULL" -eq 0 ] || BRANCHE_VISEE="$TARGET_BRANCH"
else
    if [ -n "${MAJ_REEXEC:-}" ] && [ "$DRY_RUN" -eq 0 ]; then
        echo -e "${GREEN}[maj 1/6]${NC} Relance par le maj.sh de la version precedente..."
        reprend_ancien_maj
    fi
    if [ "$DO_PULL" -eq 1 ]; then
        calcule_cible
        BRANCHE_VISEE="$TARGET_BRANCH"
        verifie_signature
    else
        echo -e "${GREEN}[maj 1/6]${NC} git SKIP (--no-pull) : code en place $(court)"
    fi
    verifie_etiquette
    if [ "$NOUVEAU" != "$DEPART" ]; then
        if [ "$DRY_RUN" -eq 0 ]; then prepare_copie
        else echo -e "${CYAN}  [dry-run]${NC} controles faits avec les fichiers du code EN PLACE (la mise a jour reelle prend ceux de la version visee)"; fi
    fi
fi
pose_compose_prep

# ── Etape 2 : les controles qui peuvent refuser la mise a jour ───────────────
echo -e "${GREEN}[maj 2/6]${NC} Controles avant tout changement..."
if [ ! -f "${ENV_FILE}" ]; then
    echo -e "${RED}[maj]${NC} ${ENV_FILE} absent. Copier d'abord : cp srv-docker.env.example srv-docker.env" >&2
    exit 1
fi

# (audit 2026-11-24, INF-17) start.sh remettait srv-docker.env en 600 et
# signalait les secrets laisses a leur valeur d'exemple ; maj.sh — le geste de
# toutes les mises a jour — ne faisait ni l'un ni l'autre. Un fichier recopie
# ou restaure en 644 le restait.
if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${CYAN}  [dry-run]${NC} chmod 600 ${ENV_FILE}"
elif chmod 600 "${ENV_FILE}" 2>/dev/null; then
    echo -e "  ${GREEN}OK${NC} srv-docker.env -> chmod 600 (proprietaire uniquement)"
else
    echo -e "  ${YELLOW}!${NC} srv-docker.env -> chmod 600 impossible (systeme de fichiers ?)"
fi
SECRETS_DEFAUT=$(secrets_par_defaut "${ENV_FILE}")
if [ -n "$SECRETS_DEFAUT" ]; then
    echo -e "  ${RED}✗ DANGER${NC} secrets encore a leur valeur d'exemple : ${SECRETS_DEFAUT//$'\n'/ }"
    echo -e "    → les remplacer dans ${YELLOW}srv-docker.env${NC}"
fi

# ── 2a : les secrets avec lesquels le backend ne demarre pas ─────────────────
# Aucune variable ne leve ce refus : la mise a jour laisserait le backend arrete.
SECRETS_REFUSES=$(secrets_refuses "${ENV_FILE}")
if [ -n "$SECRETS_REFUSES" ]; then
    echo -e "  ${RED}✗${NC} le backend refuserait de demarrer avec ce srv-docker.env :" >&2
    explique_secrets_refuses "$SECRETS_REFUSES" >&2
    echo -e "  Corriger ${YELLOW}srv-docker.env${NC} SANS redemarrer les conteneurs, puis relancer ./maj.sh." >&2
    refuse 3
fi

# ── 2b : SECRET_KEY doit etre 64 caracteres hexadecimaux ─────────────────────
# (audit n°2, L3-02 / L5-03) Une cle d'au moins 32 caracteres d'une autre forme
# laisse demarrer le backend et LIRE les secrets, mais le backend et le portail
# refusent d'en chiffrer de nouveaux : ajouter un serveur ou changer un mot de
# passe echouerait. `MAJ_SECRET_KEY_NON_CONFORME=1` assume cet ecart-la.
SECRET_KEY_ACTUELLE=$(valeur_env "${ENV_FILE}" SECRET_KEY)
if ! grep -q '^SECRET_KEY|' <<< "$SECRETS_REFUSES" && ! grep -qx 'SECRET_KEY' <<< "$SECRETS_DEFAUT" \
   && ! [[ "$SECRET_KEY_ACTUELLE" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo -e "  ${RED}✗${NC} SECRET_KEY n'est pas une chaine de 64 caracteres hexadecimaux (${#SECRET_KEY_ACTUELLE} caracteres)."
    echo -e "    Apres cette mise a jour, aucun nouveau secret ne pourrait etre chiffre."
    echo -e "    → faire la rotation decrite dans ${YELLOW}OPERATIONS.md${NC} (§7) : valeur actuelle recopiee dans"
    echo -e "      OLD_SECRET_KEY, nouvelle valeur (openssl rand -hex 32) dans SECRET_KEY, puis ./maj.sh SANS"
    echo -e "      redemarrer les conteneurs avant, et enfin les deux outils de rechiffrement."
    if [ "${MAJ_SECRET_KEY_NON_CONFORME:-0}" = 1 ]; then
        echo -e "  ${YELLOW}!${NC} MAJ_SECRET_KEY_NON_CONFORME=1 : ecart assume, la mise a jour continue."
    else
        [ "$DRY_RUN" -eq 1 ] || echo -e "  (MAJ_SECRET_KEY_NON_CONFORME=1 pour mettre a jour quand meme, et faire la rotation ensuite)" >&2
        refuse 3
    fi
fi

# ── 2c : la base — sa version change-t-elle, et le dump est-il possible ? ────
#
# Audit 2026-10-21. Un changement de serie MySQL (9.2.0 -> 9.7 LTS) convertit le
# dossier de donnees au premier demarrage : IRREVERSIBLE. `up -d` le ferait en
# silence. On retelecharge l'image visee (les correctifs de la LTS arrivent ainsi) ;
# la place du dump est eprouvee ICI, le dump lui-meme se prend juste avant la bascule.
IMG_DB=$(image_de_la_base "${PREP:-$RACINE}" "${DCP[@]}")
if [ -z "$IMG_DB" ]; then
    echo -e "${RED}[maj]${NC} image de la base introuvable dans docker-compose.yml : arret par precaution." >&2
    exit 1
fi
run "${DCP[@]}" pull db || \
    echo -e "  ${YELLOW}!${NC} pull de ${IMG_DB} impossible - comparaison avec l'image locale"
if ! etat_base rootwarden_db "$IMG_DB" "$(volume_de_la_base "$ENV_FILE")" "$DRY_RUN"; then
    echo -e "${RED}[maj]${NC} Etat de la base illisible : arret par precaution." >&2
    refuse 1
elif [ "$ETAT_BASE" = retrogradation ]; then
    explique_retrogradation "$DOSSIER_DUMPS" >&2
    refuse 1
elif [ "$ETAT_BASE" = conversion ] && ! dossier_inscriptible "$DOSSIER_DUMPS" "$DRY_RUN"; then
    echo -e "${RED}[maj]${NC} la base doit etre sauvegardee avant sa conversion." >&2
    explique_dossier "$DOSSIER_DUMPS" >&2
    refuse 1
fi

# ── Etape 3 : construction des images, depuis la copie ───────────────────────
if [ "$DO_BUILD" -eq 1 ]; then
    echo -e "${GREEN}[maj 3/6]${NC} docker compose build..."
    if [ "$DRY_RUN" -eq 0 ]; then
        for c in rootwarden_laravel rootwarden_python; do
            nom=$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null || true)
            [ -n "$nom" ] || continue
            # Un second NOM, pas l'identifiant : avec le magasin d'images de
            # containerd, une image dont la construction reprend le nom n'est plus
            # adressable ensuite (mesure le 2026-12-23).
            copie="rootwarden-avant-maj:${c##*_}"
            if docker tag "$nom" "$copie" 2>/dev/null; then IMAGES_AVANT+=("${nom}|${copie}")
            else echo -e "  ${YELLOW}!${NC} image ${nom} : pas de copie de l'actuelle, un echec de construction ne pourra pas la remettre"; fi
        done
    fi
    # `--pull` : SANS LUI, LES CORRECTIFS DES IMAGES DE BASE N'ARRIVENT JAMAIS.
    # `docker compose build` reutilise l'image de base deja presente sur l'hote :
    # `php:8.4-apache` et `python:3.13-slim` restaient figes au jour du premier
    # build. Mesure du 2026-10-21 : image en service PHP 8.4.25 contre 8.4.27 publie,
    # et Trivy y relevait 16 failles critiques + 206 hautes corrigeables — 0 apres
    # reconstruction avec --pull.
    if ! run "${DCP[@]}" build --pull; then
        echo -e "${RED}[maj]${NC} Construction des images ECHOUEE (voir ci-dessus)." >&2
        exit 1
    fi
else
    echo -e "${GREEN}[maj 3/6]${NC} docker build SKIP (--no-build)"
fi

# ── Etape 4 : dump VERIFIE de la base si sa version change ───────────────────
echo -e "${GREEN}[maj 4/6]${NC} Sauvegarde de la base si sa version change..."
if ! sauvegarde_si_image_db_change rootwarden_db "$IMG_DB" "$DOSSIER_DUMPS" "$DRY_RUN" "$ENV_FILE"; then
    [ "$DRY_RUN" -eq 1 ] || { echo -e "${RED}[maj]${NC} Sauvegarde de la base IMPOSSIBLE." >&2; exit 1; }
fi

# ── Etape 5 : la bascule — a partir d'ici le portail sert la nouvelle version ─
echo -e "${GREEN}[maj 5/6]${NC} Bascule sur la nouvelle version..."
if [ "$DRY_RUN" -eq 1 ]; then
    [ "$NOUVEAU" = "$DEPART" ] || echo -e "${CYAN}  [dry-run]${NC} git : $(court "$DEPART") -> $(court "$NOUVEAU")"
    run bash "${RACINE}/scripts/env-merge.sh" --dry-run
else
    ETAPE=bascule
    if [ "$BRANCHE_DEPART" != "$BRANCHE_VISEE" ]; then
        # -B n'ecarte aucun commit : calcule_cible a verifie l'avance en ligne droite.
        git checkout -q -B "$BRANCHE_VISEE" "$NOUVEAU"
        git branch -q --set-upstream-to="origin/${BRANCHE_VISEE}" 2>/dev/null || true
    elif [ "$NOUVEAU" != "$DEPART" ]; then
        run git merge -q --ff-only "$NOUVEAU"
    fi
    if [ "$(git rev-parse HEAD)" != "$NOUVEAU" ]; then
        echo -e "${RED}[maj]${NC} git n'a pas atteint $(court "$NOUVEAU")." >&2
        exit 1
    fi
    # Le bit executable n'est pas toujours conserve (umask, FS Windows-mounted).
    chmod +x "${RACINE}/scripts/env-merge.sh" 2>/dev/null || true
    bash "${RACINE}/scripts/env-merge.sh"
    # Le choix du canal n'est retenu qu'ici : un canal refuse ne doit pas
    # s'imposer aux lancements suivants.
    printf '%s\n' "$CHANNEL" > "$CHANNEL_FILE" 2>/dev/null || true
    ETAPE=deploiement
fi

# ── Etape 5 : Migrations DB ──────────────────────────────────────────────────
echo -e "${GREEN}[maj 5/6]${NC} Migrations DB..."
# Si le container python tourne deja, on lance le script dedans. Sinon il
# tournera au prochain demarrage via l'entrypoint.
if conteneur_en_marche rootwarden_python; then
    if [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${CYAN}  [dry-run]${NC} docker exec rootwarden_python sh -c 'cd /app && python db_migrate.py'"
    else
        # Un echec ne coupe pas la suite (le redemarrage la retente, via
        # l'entrypoint), mais il est COMPTE : le resume final ne dit plus « OK »
        # apres une migration ratee (audit n°2, L7-02).
        if ! run docker exec rootwarden_python sh -c 'cd /app && python db_migrate.py'; then
            echo -e "  ${RED}!${NC} Migration en direct ECHOUEE - retentee au redemarrage, a verifier."
            ECHECS_MAJ+=("migration de la base echouee en direct (voir docker logs rootwarden_python)")
        fi
    fi
else
    echo -e "  ${YELLOW}!${NC} Container python pas encore demarre - migrations au prochain start."
fi

# ── Etape 5 : up -d (recree avec nouveau code/env/migrations) ────────────────
echo -e "${GREEN}[maj 5/6]${NC} docker compose up -d..."
PROFIL=()
DEBUG_MODE=$(valeur_env "${ENV_FILE}" DEBUG_MODE)
if [ "${DEBUG_MODE}" = "true" ]; then
    PROFIL=(--profile preprod)
    echo -e "  ${YELLOW}DEBUG_MODE=true${NC} -> profile preprod active"
fi
# ── Le numero de version, DERIVE, avant que les conteneurs se recreent ───────
# La bascule (etape 5) vient de changer le compte de commits : c'est donc ICI
# que le numero devient juste, et pas avant. Le fichier n'est plus suivi par
# git — c'est ce script qui le pose, et le montage de fichier EXIGE qu'il
# existe avant le `up`.
[ "$DRY_RUN" -eq 1 ] || "${RACINE}/scripts/ecrire-version.sh" || true

# La base d'abord, seule, quand ses donnees vont etre converties : `up -d`
# abandonnerait au bout du controle de sante, portail et backend arretes.
if [ "$CONVERSION_BASE" -eq 1 ]; then
    run "${DC[@]}" up -d db
    if [ "$DRY_RUN" -eq 0 ] && ! attend_conversion "${MAJ_ATTENTE_BASE:-1800}"; then
        echo -e "${RED}[maj]${NC} la base n'est pas revenue apres sa conversion." >&2
        exit 1
    fi
fi
if ! run "${DC[@]}" ${PROFIL[@]+"${PROFIL[@]}"} up -d; then
    echo -e "${RED}[maj]${NC} docker compose up -d a ECHOUE : des conteneurs peuvent etre arretes (docker ps -a)." >&2
    exit 1
fi

# ── Etape 5a : les paquets PHP suivent composer.lock ────────────────────────
#
# `vendor/` n'est pas suivi par git, et l'entrypoint ne lance `composer install`
# que si `vendor/autoload.php` est ABSENT (`laravel/docker-entrypoint.sh:18-21`).
# Un `git pull` qui apporte un nouveau `composer.lock` laissait donc les ANCIENS
# paquets en service — avec une CI verte, puisque la CI audite le lockfile et non
# ce qui tourne. Mesure du 2026-10-05 : quatre paquets vulnerables corriges dans
# le lockfile, et aucun mis a jour sur l'hote.
#
# On demande a composer ce qu'il FERAIT (`--dry-run`), et on n'agit que s'il y a
# quelque chose a faire : sur une mise a jour sans changement de dependances,
# rien n'est installe ni redemarre. Memes options que l'entrypoint, sans quoi
# chaque passage verrait des « differences » qui n'en sont pas.
#
# Le redemarrage de `laravel` qui suit n'est pas un confort : l'entrypoint
# remet storage/ et bootstrap/cache/ a www-data. Sans lui, les fichiers que
# `composer` vient d'ecrire en root (package:discover) resteraient en root.
if conteneur_en_marche rootwarden_laravel; then
    echo -e "${GREEN}[maj 5a]${NC} Paquets PHP (composer.lock)..."
    # Les options viennent de laravel/options-composer.sh, execute DANS le
    # conteneur (son APP_ENV, son .env) : le meme predicat que l'entrypoint.
    # `--no-dev` en production (audit 2026-11-24, INF-14). Le script est lu
    # sur l'HOTE et passe par l'entree standard : il marche aussi avec un
    # conteneur demarre avant son arrivee.
    COMPOSER_OPTS=$(docker exec -i -w /var/www/html rootwarden_laravel sh -s \
                        < "${RACINE}/laravel/options-composer.sh" 2>/dev/null || true)
    if [ -z "$COMPOSER_OPTS" ]; then
        COMPOSER_OPTS="--no-interaction --prefer-dist --no-progress"
        echo -e "  ${YELLOW}!${NC} options composer illisibles dans le conteneur : options par defaut"
    fi
    echo -e "  options : ${COMPOSER_OPTS}"
    PREVU=$(docker exec -w /var/www/html rootwarden_laravel \
                composer install --dry-run ${COMPOSER_OPTS} 2>&1 || true)
    N_OPS=$(compte_operations_composer "$PREVU")
    if [ "$N_OPS" = "0" ]; then
        echo -e "  ${GREEN}OK${NC} paquets deja conformes a composer.lock"
    elif [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${CYAN}  [dry-run]${NC} composer install (${N_OPS:-?} operation(s)) puis restart laravel"
    else
        [ -n "$N_OPS" ] || echo -e "  ${YELLOW}!${NC} sortie de composer non reconnue : on installe par precaution"
        echo -e "  ${CYAN}>${NC} composer install (${N_OPS:-?} operation(s))"
        if docker exec -w /var/www/html rootwarden_laravel composer install ${COMPOSER_OPTS}; then
            if ! "${DC[@]}" ${PROFIL[@]+"${PROFIL[@]}"} restart laravel >/dev/null 2>&1; then
                echo -e "  ${RED}!${NC} restart laravel a ECHOUE"
                ECHECS_MAJ+=("redemarrage de laravel echoue apres composer install")
            fi
            # VERIFIER apres le geste, pas croire la commande : on redemande.
            APRES=$(docker exec -w /var/www/html rootwarden_laravel \
                        composer install --dry-run ${COMPOSER_OPTS} 2>&1 || true)
            if [ "$(compte_operations_composer "$APRES")" = "0" ]; then
                echo -e "  ${GREEN}OK${NC} paquets conformes a composer.lock (verifie)"
            else
                echo -e "  ${RED}!${NC} paquets PAS conformes apres installation — les anciens peuvent etre en service"
                ECHECS_MAJ+=("paquets PHP non conformes a composer.lock apres installation")
            fi
        else
            echo -e "  ${RED}!${NC} composer install a ECHOUE — les ANCIENS paquets sont en service"
            ECHECS_MAJ+=("composer install a echoue : anciens paquets PHP en service")
        fi
    fi
else
    echo -e "  ${YELLOW}!${NC} conteneur laravel absent : paquets PHP non verifies"
fi

# ── Etape 5b : redemarrer le service qui ne peut PAS recharger ──────────────
#
# ⚠ CE PAS REDEMARRAIT `php` — LE SERVICE DU LEGACY — ET SUR UN MOTIF FAUX.
#
# L'ancien commentaire disait : « PHP-FPM/Apache utilisent OPcache qui garde
# les versions compilees en memoire […] Sans restart, on sert l'ancienne
# version pendant des heures. » Mesure du 2026-09-08 sur les DEUX conteneurs :
#
#     opcache.enable              => On
#     opcache.validate_timestamps => On      <- OPcache REVALIDE
#     opcache.revalidate_freq     => 2       <- toutes les 2 secondes
#     temoin : ini_get("opcache.validate_timestamps") rend "1" — deux lectures
#     independantes qui concordent
#
# Donc PHP n'a jamais servi l'ancienne version « pendant des heures » : au pire
# DEUX SECONDES. Le pas etait inutile sur son propre motif, ET vise sur le
# service mort depuis l'extinction.
#
# ── LE SERVICE QUI EN A REELLEMENT BESOIN ──────────────────────────────────
#
# `python` est monte en bind (`./backend:/app`) et porte :
#     hypercorn_config.py:14   workers = 4
#     hypercorn_config.py:17   use_reloader = False
#
# Quatre workers gardent en memoire le module importe AU DEMARRAGE, et aucun
# mecanisme ne le revalide. C'est le raisonnement de l'ancien commentaire,
# juste, applique au mauvais des deux services montes en bind.
#
# ⛔ ET C'EST CE TROU QUI A LAISSE 19 COMMITS `backend/` HORS SERVICE PENDANT
# 21 HEURES, dont trois correctifs de commande root. Un exploitant lançant
# `./maj.sh` croyait avoir mis a jour.
#
# ⚠ `laravel` n'est PAS redemarre, et c'est MESURE : il revalide comme `php`.
# L'ajouter serait le meme geste sans fondement, dans l'autre sens.
# ⚠ `php` n'est plus redemarre : il part avec `patchs-en-attente/07`.
if [ "$DRY_RUN" -eq 0 ]; then
    echo -e "${GREEN}[maj]${NC} Redemarrer le backend Python (workers sans rechargement)..."
    # L'echec est COMPTE (audit n°2, L7-02) : ce script l'ecrivait lui-meme
    # (« le code commite n'est PAS en service ») puis concluait « [maj] OK ».
    if ! "${DC[@]}" ${PROFIL[@]+"${PROFIL[@]}"} restart python >/dev/null 2>&1; then
        echo -e "  ${RED}!${NC} Restart python a ECHOUE — le code commite n'est PAS en service."
        ECHECS_MAJ+=("redemarrage du backend python echoue : l'ancien code est en service")
    fi
fi

# ── Etape 5c : bootstrap proxy-internal-legacy si env API_KEY orpheline ─────
# Cas d'upgrade pre-v1.21 -> v1.21+ : avant, le proxy PHP authentifiait via
# Config.API_KEY (env var). Depuis v1.21, le backend Python verifie la cle
# contre la table api_keys. Le fallback legacy est opt-in via API_KEY_BOOTSTRAP=1.
#
# Probleme decouvert sur prod (v1.21.3) : tant qu'un admin n'a pas cree sa
# 1ere cle via /cles-api (qui auto-insere proxy-internal-legacy), la
# table api_keys reste vide, le proxy PHP envoie l'env API_KEY que personne
# ne reconnait -> 401 systematique sur toutes les routes (deploy_platform_key,
# list_machines, etc.). Plus rien ne marche dans l'UI apres maj.
#
# Bug v1.21.4 (decouvert v1.21.5) : la condition initiale "table vide" loupe
# le cas ou la table contient des cles scopees ou une legacy revoquee dont
# AUCUNE ne matche le hash de l'env API_KEY. Resultat : 401 persistant apres
# maj alors que les conditions sont presentes.
#
# Fix v1.21.5 : on bootstrap si aucune ligne active (revoked_at IS NULL) ne
# matche le SHA-256 de l'env API_KEY. Pour eviter la collision UNIQUE sur
# 'proxy-internal-legacy' (ex: ancienne legacy revoquee laissee pour audit),
# on suffixe le nom : 'proxy-internal-legacy-bootstrap-YYYYMMDD-<debut du hache>'.
# (cf. CONTRIBUTING-SECURITY.md A07).
#
# ⚠ LE MOT DE PASSE ROOT NE PASSE PLUS PAR L'HOTE (audit 2026-11-24, INF-3/INF-11).
# Il etait lu dans srv-docker.env puis recopie dans un `sh -c "MYSQL_PWD='…'"` :
# visible dans `ps` pendant toute la requete, et une apostrophe dans le mot de
# passe cassait la citation — ce qui suivait etait INTERPRETE par le shell du
# conteneur. `mysql_racine` lit le mot de passe ET le nom de la base dans
# l'environnement DU CONTENEUR, entre apostrophes simples (meme modele que
# scripts/sauvegarde-avant-changement-db.sh), et la requete passe par l'entree
# standard.
mysql_racine() {
    docker exec -i rootwarden_db sh -c \
        'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot "$@" "$MYSQL_DATABASE"' mysql_racine "$@"
}
if [ "$DRY_RUN" -eq 0 ] && conteneur_en_marche rootwarden_db; then
    API_KEY_ENV=$(valeur_env "${ENV_FILE}" API_KEY)
    if [ -n "$API_KEY_ENV" ]; then
        # SHA256 de la cle env : sert au test ET a l'insertion
        LEGACY_HASH=$(printf '%s' "$API_KEY_ENV" | sha256sum | awk '{print $1}')
        # Verifie si une cle ACTIVE matche deja le hash de l'env API_KEY
        AK_MATCH=$(mysql_racine -N -B 2>/dev/null <<SQL || true
SELECT COUNT(*) FROM api_keys WHERE key_hash='${LEGACY_HASH}' AND revoked_at IS NULL;
SQL
        )
        # Audit 2026-11-24, FRT-9 : une cle d'environnement REVOQUEE ne se
        # reinsere pas (meme regle que backend/bootstrap_api_key.py). Lecture
        # en echec = on ne reinsere pas non plus.
        AK_REVOQUEE=$(mysql_racine -N -B 2>/dev/null <<SQL || true
SELECT COUNT(*) FROM api_keys WHERE key_hash='${LEGACY_HASH}' AND revoked_at IS NOT NULL;
SQL
        )
        if [ "${AK_MATCH:-NULL}" = "0" ] && [ "${AK_REVOQUEE:-NULL}" != "0" ]; then
            echo -e "${YELLOW}[maj 5c]${NC} La cle API_KEY de srv-docker.env a ete REVOQUEE : elle n'est pas reinseree."
            echo -e "  Generez une nouvelle API_KEY (openssl rand -hex 32) puis redemarrez les conteneurs."
        fi
        if [ "${AK_MATCH:-NULL}" = "0" ] && [ "${AK_REVOQUEE:-NULL}" = "0" ]; then
            PREFIX_SEED=$(printf '%s' 'proxy-internal-legacy' | sha256sum | awk '{print substr($1,1,6)}')
            LEGACY_PREFIX="legacy_${PREFIX_SEED}"
            BOOTSTRAP_DATE=$(date -u +%Y%m%d)
            # Meme nom que backend/bootstrap_api_key.py : `name` est UNIQUE, et sans le
            # debut du hache une seconde API_KEY le meme jour etait ignoree en silence.
            LEGACY_NAME="proxy-internal-legacy-bootstrap-${BOOTSTRAP_DATE}-${LEGACY_HASH:0:8}"
            # Compte les lignes existantes pour info (rappel rotation)
            AK_TOTAL=$(echo 'SELECT COUNT(*) FROM api_keys;' | mysql_racine -N -B 2>/dev/null || true)
            echo -e "${GREEN}[maj 5c]${NC} Aucune cle active ne matche l'env API_KEY (${AK_TOTAL:-?} ligne(s) en base) -> bootstrap ${LEGACY_NAME}..."
            # INSERT IGNORE : le backend, redemarre juste avant, a pu poser la meme ligne
            mysql_racine -B <<SQL
INSERT IGNORE INTO api_keys (name, key_prefix, key_hash, scope_json, created_by, auto_generated)
VALUES ('${LEGACY_NAME}', '${LEGACY_PREFIX}', '${LEGACY_HASH}', NULL, NULL, 1);
SQL
            echo -e "  ${GREEN}OK${NC} cle legacy inseree (scope=NULL, auto_generated=1)."
            echo -e "  ${YELLOW}Action recommandee${NC} : creer une cle scopee dans /cles-api,"
            echo -e "  rotater srv-docker.env:API_KEY puis revoquer ${LEGACY_NAME}."
        fi
    fi
fi

# ── Etape 5d : anciennete des cles API (rappel rotation) ─────────────────────
# Pas une etape de mise a jour : juste un warning en fin de pipeline si des
# cles API non-auto-generees datent depuis longtemps. Seuils : 90j (warning),
# 180j (alerte). Base sur created_at, pas last_used_at - une cle compromise
# reste compromise meme si elle est utilisee tous les jours.
if [ "$DRY_RUN" -eq 0 ] && conteneur_en_marche rootwarden_db; then
    # silent on errors : si la table/colonne n'existe pas (boot initial), skip
    AGE_REPORT=$(mysql_racine -N -B 2>/dev/null <<'SQL' || true
SELECT
  SUM(CASE WHEN DATEDIFF(NOW(), created_at) >= 180 THEN 1 ELSE 0 END) AS critical,
  SUM(CASE WHEN DATEDIFF(NOW(), created_at) BETWEEN 90 AND 179 THEN 1 ELSE 0 END) AS warning
FROM api_keys
WHERE revoked_at IS NULL
  AND COALESCE(auto_generated, 0) = 0;
SQL
    )
    if [ -n "$AGE_REPORT" ]; then
        CRIT=$(echo "$AGE_REPORT" | awk '{print $1}')
        WARN=$(echo "$AGE_REPORT" | awk '{print $2}')
        if [ "${CRIT:-0}" != "0" ] && [ "${CRIT:-NULL}" != "NULL" ]; then
            echo ""
            echo -e "${RED}[maj]${NC} ${CRIT} cle(s) API actives > 180 jours - rotation recommandee."
            echo -e "  Aller dans /cles-api > Revoquer puis ${CYAN}↻ Renouveler${NC}."
        elif [ "${WARN:-0}" != "0" ] && [ "${WARN:-NULL}" != "NULL" ]; then
            echo ""
            echo -e "${YELLOW}[maj]${NC} ${WARN} cle(s) API actives entre 90 et 180 jours - pense a les rotater."
            echo -e "  Voir /cles-api."
        fi
    fi
fi

# ── Etape 6 : le verdict ─────────────────────────────────────────────────────
if [ "$DRY_RUN" -eq 1 ]; then
    echo ""
    if [ "$REFUS_SIMULE" -eq 1 ]; then
        echo -e "${RED}[maj]${NC} Simulation : la mise a jour REELLE serait REFUSEE (voir ci-dessus). Rien n'a ete modifie."
        exit 3
    fi
    echo -e "${GREEN}[maj]${NC} Simulation terminee : aucun refus. Rien n'a ete modifie."
    exit 0
fi

# `up -d` et `restart` rendent 0 pour un conteneur qui meurt aussitot : on
# attend que les deux services REPONDENT avant de conclure.
echo -e "${GREEN}[maj 6/6]${NC} Attente de python et laravel (jusqu'a ${MAJ_ATTENTE_SANTE:-300} s chacun)..."
for service in python laravel; do
    if attend_sante "rootwarden_${service}" "${MAJ_ATTENTE_SANTE:-300}"; then
        echo -e "  ${GREEN}OK${NC} ${service} en service"
        continue
    fi
    echo -e "  ${RED}!${NC} ${service} : ${CAUSE_SANTE}. Dernieres lignes de son journal :"
    { docker logs --tail 15 "rootwarden_${service}" 2>&1 || true; } | sed 's/^/      /'
    ECHECS_MAJ+=("${service} n'est pas en service : ${CAUSE_SANTE} (docker logs --tail 100 rootwarden_${service})")
done

echo ""
if [ "${#ECHECS_MAJ[@]}" -gt 0 ]; then
    echo -e "${RED}[maj] TERMINE AVEC ${#ECHECS_MAJ[@]} ECHEC(S)${NC} :"
    for e in "${ECHECS_MAJ[@]}"; do echo -e "  ${RED}-${NC} $e"; done
    exit 1
fi
[ -z "$DUMP_BASE" ] || echo -e "${GREEN}[maj]${NC} Dump de la base d'avant : ${YELLOW}${DUMP_BASE}${NC} (non chiffre : le ranger hors du serveur)"
echo -e "${GREEN}[maj] OK${NC}. Verifier l'etat : ${YELLOW}docker ps${NC} ou ${YELLOW}./start.sh logs${NC}"
