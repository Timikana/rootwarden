#!/bin/bash
# =============================================================================
# maj.sh - Mise a jour complete de RootWarden
# =============================================================================
#
# Pipeline standard pour appliquer les nouveautes du repo amont :
#   1. avance jusqu'a la derniere ETIQUETTE posee par la CI (job auto-tag)
#   2. env-merge.sh    : ajoute les nouvelles cles a srv-docker.env
#   3. docker compose build (si Dockerfile modifie)
#   4. db_migrate.py   : applique les migrations en attente
#   5. docker compose up -d (recree les containers avec nouveau code/env)
#
# Usage :
#   ./maj.sh             # MAJ standard (propose le canal beta/release si interactif)
#   ./maj.sh --beta      # force le canal BETA   (branche 'beta')
#   ./maj.sh --release   # force le canal RELEASE (branche 'main')
#   ./maj.sh --no-pull   # skip git pull (deja fait)
#   ./maj.sh --no-build  # skip docker build
#   ./maj.sh --check     # dry-run : verifie sans rien executer
#   ./maj.sh --sans-etiquette   # deploie la TETE de la branche, validee ou non
#                               # (aussi : MAJ_SANS_ETIQUETTE=1)
#
# Ce qui est deploye (audit 2026-11-24, INF-2) :
#   Par defaut, la derniere etiquette `vX.Y.Z` contenue dans origin/<branche> —
#   celles que le job `auto-tag` de la CI pose APRES toutes les portes (tests,
#   SAST, SCA, Trivy, chart). La tete de la branche n'est PAS tiree tant que la
#   CI ne l'a pas etiquetee, et maj.sh REFUSE de continuer si le commit en place
#   ne porte aucune etiquette (en avance sur la derniere version validee).
#   `--sans-etiquette` leve ce controle, sciemment : c'est le seul moyen de
#   suivre le canal beta, qu'auto-tag n'etiquette pas.
#
# Canal de mise a jour :
#   - release (main) : version stable.
#   - beta           : nouveautes en avant-premiere (branche 'beta').
#   Choix memorise dans .update_channel ; forcable via --beta / --release ou
#   la variable d'env MAJ_CHANNEL=beta|release.
#
# Idempotent : peut etre rejoue sans casse.
# =============================================================================

# `-u` : une variable non definie est une faute, pas une chaine vide.
# `pipefail` : un tube echoue si l'un de ses membres echoue. Chaque tube dont
# l'echec est ATTENDU (grep sans correspondance) porte son `|| true`, et aucun
# `cmd | grep -q` ne subsiste : grep -q qui s'arrete tot tue l'ecrivain
# (SIGPIPE) et ferait echouer le tube a tort (audit 2026-11-24, INF-17).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ENV_FILE="${SCRIPT_DIR}/srv-docker.env"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Les arguments d'origine, pour la relance apres auto-mise a jour (etape 1).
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
CHANNEL_FILE="${SCRIPT_DIR}/.update_channel"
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

cd "${SCRIPT_DIR}"

# ── Selection du canal de mise a jour (beta / release) ───────────────────────
# Priorite : flag (--beta/--release) > MAJ_CHANNEL env > .update_channel >
# prompt interactif > defaut 'release'. Le choix retenu est memorise.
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
# Memorise le choix pour les prochaines MAJ (sauf dry-run)
if [ "$DRY_RUN" -eq 0 ]; then
    printf '%s\n' "$CHANNEL" > "$CHANNEL_FILE" 2>/dev/null || true
fi
echo -e "${GREEN}[maj]${NC} Canal : ${CYAN}${CHANNEL}${NC} -> branche ${CYAN}${TARGET_BRANCH}${NC}"

# ── Detection Docker Compose ─────────────────────────────────────────────────
if docker compose version >/dev/null 2>&1; then
    DC="docker compose"
elif command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
else
    echo -e "${RED}[maj]${NC} Docker Compose introuvable." >&2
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
    echo -e "${GREEN}[maj]${NC} Durcissement des conteneurs ACTIF (docker-compose.prod.yml)"
fi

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

# ── Etape 1 : git pull ───────────────────────────────────────────────────────
if [ "$DO_PULL" -eq 1 ]; then
    echo -e "${GREEN}[maj 1/5]${NC} git pull (canal ${CHANNEL} -> ${TARGET_BRANCH})..."
    current=$(git rev-parse --abbrev-ref HEAD)
    # `--tags` : les etiquettes de la CI decident de ce qui est deploye.
    run git fetch --tags origin "${TARGET_BRANCH}"
    # Bascule sur la branche du canal choisi si on n'y est pas deja.
    if [ "$current" != "$TARGET_BRANCH" ]; then
        echo -e "  ${YELLOW}!${NC} Bascule ${current} -> ${TARGET_BRANCH}"
        if [ "$DRY_RUN" -eq 0 ]; then
            if ! git diff --quiet || ! git diff --cached --quiet; then
                echo -e "${RED}[maj]${NC} Modifications locales non commitees : impossible de changer de canal proprement." >&2
                echo -e "  Committez/stash vos changements puis relancez (ou restez sur ${current} avec --no-pull)." >&2
                exit 1
            fi
            # Cree la branche locale suivant origin/<branche> si absente, sinon checkout simple.
            if git show-ref --verify --quiet "refs/heads/${TARGET_BRANCH}"; then
                run git checkout "${TARGET_BRANCH}"
            else
                run git checkout -b "${TARGET_BRANCH}" --track "origin/${TARGET_BRANCH}"
            fi
        fi
    fi
    SELF_AVANT=$(sha256sum "${SCRIPT_DIR}/maj.sh" | cut -d' ' -f1)
    if [ "$SANS_ETIQUETTE" -eq 1 ]; then
        echo -e "  ${YELLOW}!${NC} --sans-etiquette : la TETE de ${TARGET_BRANCH} est tiree, que la CI l'ait validee ou non"
        run git pull --ff-only origin "${TARGET_BRANCH}"
    else
        # ⚠ CE PAS TIRAIT LA TETE DE LA BRANCHE, VALIDEE OU NON (audit 2026-11-24,
        # INF-2). Un commit pousse dont la CI etait rouge — ou pas encore finie —
        # partait en production au `maj.sh` suivant. On avance desormais jusqu'a
        # la derniere etiquette que `auto-tag` a posee, et seulement elle.
        ETIQUETTE=$(git for-each-ref --merged "origin/${TARGET_BRANCH}" --sort=-v:refname \
                        --count=1 --format='%(refname:short)' 'refs/tags/v[0-9]*' 2>/dev/null || true)
        if [ -z "$ETIQUETTE" ]; then
            echo -e "${RED}[maj]${NC} aucune etiquette vX.Y.Z de la CI dans origin/${TARGET_BRANCH} : rien de valide a deployer." >&2
            echo -e "  La CI n'etiquette que main (job auto-tag). Pour deployer quand meme la tete : --sans-etiquette." >&2
            exit 1
        fi
        echo -e "  derniere version validee par la CI : ${CYAN}${ETIQUETTE}${NC}"
        run git merge --ff-only "${ETIQUETTE}^{commit}"
    fi

    # Patch A08-NEW-01 (OWASP A08 Data Integrity) : verification signature GPG
    # du commit HEAD apres git pull. Empeche le deploiement de code non signe
    # (compromission remote, MITM sur git, push malicieux).
    #
    # MODE PAR DEFAUT : warning si non signe (ne bloque pas - retrocompat
    # avec les setups dev sans GPG). Pour activer la verification STRICTE
    # (recommandee en prod), set MAJ_REQUIRE_SIGNED=1.
    if git verify-commit HEAD >/dev/null 2>&1; then
        echo -e "  ${GREEN}OK${NC} signature GPG du HEAD valide"
    else
        if [ "${MAJ_REQUIRE_SIGNED:-0}" = "1" ]; then
            echo -e "${RED}[maj]${NC} HEAD non signe GPG ou signature invalide (mode strict MAJ_REQUIRE_SIGNED=1)." >&2
            echo -e "  Configurer git config commit.gpgsign true + cle GPG du committer." >&2
            echo -e "  Pour bypass temporaire : unset MAJ_REQUIRE_SIGNED puis relancer." >&2
            exit 1
        fi
        echo -e "  ${YELLOW}!${NC} HEAD non signe GPG (mode permissif - set MAJ_REQUIRE_SIGNED=1 pour exiger)."
    fi

    # ── maj.sh vient peut-etre de se mettre a jour LUI-MEME ─────────────────
    #
    # `git pull` remplace le fichier par un NOUVEL inode ; bash garde ouvert
    # l'ANCIEN et le lit jusqu'au bout. Sans relance, une nouvelle etape de ce
    # script ne s'execute qu'a la mise a jour SUIVANTE — c'est ainsi que
    # l'installation des paquets PHP (etape 5a) aurait manque son premier tour.
    # On se relance donc sur la version tiree, sans re-tirer, une seule fois
    # (MAJ_REEXEC empeche toute boucle). Placee APRES la verification GPG :
    # on ne relance que ce qu'on a accepte d'executer.
    if [ "$DRY_RUN" -eq 0 ] && [ -z "${MAJ_REEXEC:-}" ]; then
        SELF_APRES=$(sha256sum "${SCRIPT_DIR}/maj.sh" | cut -d' ' -f1)
        if [ "$SELF_AVANT" != "$SELF_APRES" ]; then
            echo -e "  ${YELLOW}!${NC} maj.sh a change : relance sur la nouvelle version"
            exec env MAJ_REEXEC=1 bash "${SCRIPT_DIR}/maj.sh" --no-pull "${ORIG_ARGS[@]}"
        fi
    fi
else
    echo -e "${GREEN}[maj 1/5]${NC} git pull SKIP (--no-pull)"
fi

# ── Le commit EN PLACE porte-t-il une etiquette de la CI ? ──────────────────
# VERIFIER apres le geste, pas croire la commande : un `merge --ff-only` vers
# une etiquette ANTERIEURE ne recule pas, il laisse HEAD ou il etait — par
# exemple sur une tete tiree avant ce controle, ou sur des commits locaux. Et
# `--no-pull` deploie HEAD tel quel. Dans les deux cas, on ne construit ni ne
# redemarre un commit que la CI n'a pas valide.
if [ "$SANS_ETIQUETTE" -eq 0 ] && [ "$DRY_RUN" -eq 0 ]; then
    ETIQUETTE_HEAD=$(git tag --points-at HEAD --list 'v[0-9]*' 2>/dev/null || true)
    if [ -z "$ETIQUETTE_HEAD" ]; then
        echo -e "${RED}[maj]${NC} le commit en place ($(git rev-parse --short HEAD)) ne porte AUCUNE etiquette de la CI." >&2
        echo -e "  Il n'a pas (encore) passe toutes les portes, ou il est en avance sur la derniere version validee." >&2
        echo -e "  Rien n'a ete construit ni redemarre. Pour le deployer sciemment : ./maj.sh --sans-etiquette" >&2
        exit 1
    fi
    echo -e "  ${GREEN}OK${NC} commit en place etiquete par la CI : $(echo "$ETIQUETTE_HEAD" | tr '\n' ' ')"
fi

# ── Etape 2 : env-merge ──────────────────────────────────────────────────────
echo -e "${GREEN}[maj 2/5]${NC} Sync srv-docker.env vs example..."
if [ ! -f "${ENV_FILE}" ]; then
    echo -e "${RED}[maj]${NC} ${ENV_FILE} absent. Copier d'abord : cp srv-docker.env.example srv-docker.env" >&2
    exit 1
fi
# Apres git pull, le bit executable n'est pas toujours conserve (umask, FS
# Windows-mounted). On le re-applique avant l'appel pour eviter le crash.
chmod +x "${SCRIPT_DIR}/scripts/env-merge.sh" 2>/dev/null || true
if [ "$DRY_RUN" -eq 1 ]; then
    run bash "${SCRIPT_DIR}/scripts/env-merge.sh" --dry-run
else
    bash "${SCRIPT_DIR}/scripts/env-merge.sh"
fi

# ── Etape 2b : le fichier des secrets, comme start.sh le laisse ──────────────
# (audit 2026-11-24, INF-17) start.sh remettait srv-docker.env en 600 et
# signalait les secrets laisses a leur valeur d'exemple ; maj.sh — le geste de
# toutes les mises a jour — ne faisait ni l'un ni l'autre. Un fichier recopie
# ou restaure en 644 le restait. Les secrets par defaut sont SIGNALES sans
# bloquer : maj.sh tourne sans terminal, et refuser ici laisserait une mise a
# jour a moitie faite.
if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${CYAN}  [dry-run]${NC} chmod 600 ${ENV_FILE}"
elif chmod 600 "${ENV_FILE}" 2>/dev/null; then
    echo -e "  ${GREEN}OK${NC} srv-docker.env -> chmod 600 (proprietaire uniquement)"
else
    echo -e "  ${YELLOW}!${NC} srv-docker.env -> chmod 600 impossible (systeme de fichiers ?)"
fi
source "${SCRIPT_DIR}/scripts/secrets-par-defaut.sh"
SECRETS_DEFAUT=$(secrets_par_defaut "${ENV_FILE}")
if [ -n "$SECRETS_DEFAUT" ]; then
    echo -e "  ${RED}✗ DANGER${NC} secrets encore a leur valeur d'exemple : ${SECRETS_DEFAUT//$'\n'/ }"
    echo -e "    → les remplacer dans ${YELLOW}srv-docker.env${NC} (openssl rand -hex 32), puis relancer ./maj.sh"
fi

# ── Etape 2c : SECRET_KEY doit etre 64 caracteres hexadecimaux ───────────────
# (audit n°2, L3-02 / L5-03) Le backend et le portail REFUSENT desormais de
# chiffrer sous une SECRET_KEY qui n'est pas exactement 64 caracteres
# hexadecimaux (32 octets) : avant, une telle cle chiffrait sous une cle nulle
# ou tronquee. La LECTURE reste possible, donc rien ne casse au demarrage —
# mais apres cette mise a jour, ajouter un serveur ou changer un mot de passe
# echouerait. Mieux vaut le dire ICI, avant toute construction, que le
# decouvrir au premier geste. La valeur d'exemple est deja signalee plus haut.
# Procedure : OPERATIONS.md, rotation de SECRET_KEY (rechiffrer_secrets.py).
# `MAJ_SECRET_KEY_NON_CONFORME=1` assume l'ecart et laisse passer.
SECRET_KEY_ACTUELLE=$(grep -m1 '^SECRET_KEY=' "${ENV_FILE}" 2>/dev/null | cut -d'=' -f2- || true)
SECRET_KEY_ACTUELLE=${SECRET_KEY_ACTUELLE%\"}; SECRET_KEY_ACTUELLE=${SECRET_KEY_ACTUELLE#\"}
SECRET_KEY_ACTUELLE=${SECRET_KEY_ACTUELLE%\'}; SECRET_KEY_ACTUELLE=${SECRET_KEY_ACTUELLE#\'}
if [ -n "$SECRET_KEY_ACTUELLE" ] \
   && ! printf '%s\n' "$SECRETS_DEFAUT" | grep -qx 'SECRET_KEY' \
   && ! [[ "$SECRET_KEY_ACTUELLE" =~ ^[0-9a-fA-F]{64}$ ]]; then
    echo -e "  ${RED}✗${NC} SECRET_KEY n'est pas une chaine de 64 caracteres hexadecimaux (${#SECRET_KEY_ACTUELLE} caracteres)."
    echo -e "    Apres cette mise a jour, aucun nouveau secret ne pourrait etre chiffre."
    echo -e "    → faire la rotation decrite dans ${YELLOW}OPERATIONS.md${NC} (nouvelle cle : openssl rand -hex 32,"
    echo -e "      ancienne dans OLD_SECRET_KEY, puis backend/rechiffrer_secrets.py --appliquer)"
    if [ "${MAJ_SECRET_KEY_NON_CONFORME:-0}" = 1 ]; then
        echo -e "  ${YELLOW}!${NC} MAJ_SECRET_KEY_NON_CONFORME=1 : ecart assume, la mise a jour continue."
    elif [ "$DRY_RUN" -eq 1 ]; then
        echo -e "${CYAN}  [dry-run]${NC} la mise a jour REELLE s'arreterait ici."
    else
        echo -e "${RED}[maj]${NC} Mise a jour arretee avant toute construction (MAJ_SECRET_KEY_NON_CONFORME=1 pour passer outre)." >&2
        exit 3
    fi
fi

# ── Etape 3 : rebuild Docker ─────────────────────────────────────────────────
if [ "$DO_BUILD" -eq 1 ]; then
    echo -e "${GREEN}[maj 3/5]${NC} docker compose build..."
    # `--pull` : SANS LUI, LES CORRECTIFS DES IMAGES DE BASE N'ARRIVENT JAMAIS.
    # `docker compose build` reutilise l'image de base deja presente sur l'hote :
    # `php:8.4-apache` et `python:3.13-slim` restaient figes au jour du premier
    # build. Mesure du 2026-10-21 : image en service PHP 8.4.25 contre 8.4.27 publie,
    # et Trivy y relevait 16 failles critiques + 206 hautes corrigeables — 0 apres
    # reconstruction avec --pull.
    run ${DC} --env-file "${ENV_FILE}" build --pull
else
    echo -e "${GREEN}[maj 3/5]${NC} docker build SKIP (--no-build)"
fi

# ── Etape 3b : l'image de la base — dump VERIFIE avant tout changement ───────
#
# Audit 2026-10-21. Un changement d'image MySQL (9.2.0 -> 9.7 LTS) convertit le
# dossier de donnees au premier demarrage : IRREVERSIBLE. `up -d` le ferait en
# silence. On retelecharge l'image visee (les correctifs de la LTS arrivent ainsi),
# puis, si elle differe de celle en service, on fait un dump COMPLET et on le
# verifie. S'il echoue, la mise a jour S'ARRETE ici, avant que la base ne change.
echo -e "${GREEN}[maj 3b]${NC} Image de la base de donnees..."
IMG_DB=$(grep -m1 -E '^[[:space:]]+image:[[:space:]]*mysql:' "${SCRIPT_DIR}/docker-compose.yml" | awk '{print $2}' || true)
if [ -z "$IMG_DB" ]; then
    echo -e "${RED}[maj]${NC} image de la base introuvable dans docker-compose.yml : arret par precaution." >&2
    exit 1
fi
run ${DC} --env-file "${ENV_FILE}" pull db || \
    echo -e "  ${YELLOW}!${NC} pull de ${IMG_DB} impossible - comparaison avec l'image locale"
source "${SCRIPT_DIR}/scripts/sauvegarde-avant-changement-db.sh"
if ! sauvegarde_si_image_db_change rootwarden_db "$IMG_DB" "${SCRIPT_DIR}/backups" "$DRY_RUN"; then
    echo -e "${RED}[maj]${NC} Sauvegarde de la base IMPOSSIBLE : mise a jour interrompue AVANT tout changement." >&2
    exit 1
fi

# ── Etape 4 : Migrations DB ──────────────────────────────────────────────────
echo -e "${GREEN}[maj 4/5]${NC} Migrations DB..."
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
echo -e "${GREEN}[maj 5/5]${NC} docker compose up -d..."
PROFILE_FLAG=""
DEBUG_MODE=$(grep -m1 "^DEBUG_MODE=" "${ENV_FILE}" 2>/dev/null | cut -d'=' -f2- || true)
if [ "${DEBUG_MODE}" = "true" ]; then
    PROFILE_FLAG="--profile preprod"
    echo -e "  ${YELLOW}DEBUG_MODE=true${NC} -> profile preprod active"
fi
# ── Le numero de version, DERIVE, avant que les conteneurs se recreent ───────
# `git pull` (etape 1) vient de changer le compte de commits : c'est donc ICI
# que le numero devient juste, et pas avant. Le fichier n'est plus suivi par
# git — c'est ce script qui le pose, et le montage de fichier EXIGE qu'il
# existe avant le `up`.
"${SCRIPT_DIR:-.}/scripts/ecrire-version.sh" || true

run ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} up -d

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
source "${SCRIPT_DIR}/scripts/compte-operations-composer.sh"
if conteneur_en_marche rootwarden_laravel; then
    echo -e "${GREEN}[maj 5a]${NC} Paquets PHP (composer.lock)..."
    # Les options viennent de laravel/options-composer.sh, execute DANS le
    # conteneur (son APP_ENV, son .env) : le meme predicat que l'entrypoint.
    # `--no-dev` en production (audit 2026-11-24, INF-14). Le script est lu
    # sur l'HOTE et passe par l'entree standard : il marche aussi avec un
    # conteneur demarre avant son arrivee.
    COMPOSER_OPTS=$(docker exec -i -w /var/www/html rootwarden_laravel sh -s \
                        < "${SCRIPT_DIR}/laravel/options-composer.sh" 2>/dev/null || true)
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
            if ! ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} restart laravel >/dev/null 2>&1; then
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
    if ! ${DC} --env-file "${ENV_FILE}" ${PROFILE_FLAG} restart python >/dev/null 2>&1; then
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
# on suffixe le nom avec la date du bootstrap : 'proxy-internal-legacy-bootstrap-YYYYMMDD'.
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
    API_KEY_ENV=$(grep -m1 "^API_KEY=" "${ENV_FILE}" 2>/dev/null | cut -d'=' -f2- || true)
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
            LEGACY_NAME="proxy-internal-legacy-bootstrap-${BOOTSTRAP_DATE}"
            # Compte les lignes existantes pour info (rappel rotation)
            AK_TOTAL=$(echo 'SELECT COUNT(*) FROM api_keys;' | mysql_racine -N -B 2>/dev/null || true)
            echo -e "${GREEN}[maj 5c]${NC} Aucune cle active ne matche l'env API_KEY (${AK_TOTAL:-?} ligne(s) en base) -> bootstrap ${LEGACY_NAME}..."
            # INSERT IGNORE protege contre le cas (rare) ou le meme bootstrap a deja tourne aujourd'hui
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

# ── Etape 6 : check anciennete des cles API (rappel rotation) ───────────────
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

if [ "$DRY_RUN" -eq 0 ]; then
    echo ""
    if [ "${#ECHECS_MAJ[@]}" -gt 0 ]; then
        echo -e "${RED}[maj] TERMINE AVEC ${#ECHECS_MAJ[@]} ECHEC(S)${NC} :"
        for e in "${ECHECS_MAJ[@]}"; do echo -e "  ${RED}-${NC} $e"; done
        exit 1
    fi
    echo -e "${GREEN}[maj] OK${NC}. Verifier l'etat : ${YELLOW}docker ps${NC} ou ${YELLOW}./start.sh logs${NC}"
fi
