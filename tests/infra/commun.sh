#!/usr/bin/env bash
# commun.sh - Outillage partage des epreuves d'infrastructure (tests/infra/).
#
# Fichier a SOURCER par chaque epreuve : il ne lance rien par lui-meme.
#
# ── LE FAUX `docker` EXECUTE CE QUE LE VRAI EXECUTERAIT ─────────────────────
#
# Un faux qui se contenterait de journaliser ses arguments ne prouverait rien
# sur ce qui tourne DANS le conteneur. Celui-ci rejoue, sur l'hote et dans un
# environnement vide, la commande que `docker exec` lancerait : un
# `sh -c '<script>'` est donc REELLEMENT interprete, avec l'environnement que
# porterait le conteneur (`conteneur_env NOM=valeur`), et `mysql`/`mysqldump`
# y sont des faux qui consignent ce qu'ils recoivent. On mesure ainsi deux
# choses distinctes :
#   - la ligne de commande de l'HOTE (`docker.argv`) — ce que `ps` montre ;
#   - ce que `mysql` recoit vraiment (`mysql.journal`) — mot de passe compris.
#
# Rien ici ne parle a un vrai demon Docker : aucune epreuve ne peut toucher un
# conteneur en service.

set -euo pipefail

RACINE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
T="$(mktemp -d "${TMPDIR:-/tmp}/rw-infra.XXXXXX")"
# T vient de mktemp : c'est le seul chemin que ce nettoyage peut viser.
trap 'rm -rf -- "$T"' EXIT
ECHECS=0

reussit() { printf '   ok   %s\n' "$*"; }
echoue()  { printf '   ECHEC %s\n' "$*"; ECHECS=$((ECHECS + 1)); }

# verifie "<libelle>" <commande...> : la commande doit reussir.
verifie() {
    local libelle="$1"; shift
    if "$@"; then reussit "$libelle"; else echoue "$libelle"; fi
}

# refute "<libelle>" <commande...> : la commande doit ECHOUER.
refute() {
    local libelle="$1"; shift
    if "$@"; then echoue "$libelle"; else reussit "$libelle"; fi
}

# contient <fichier> <motif fixe> / absent <fichier> <motif fixe>
contient() { [ -f "$1" ] && grep -qF -- "$2" "$1"; }
absent()   { [ ! -f "$1" ] || ! grep -qF -- "$2" "$1"; }

bilan() {
    if [ "$ECHECS" -gt 0 ]; then
        printf '   => %d verification(s) en echec\n' "$ECHECS"
        exit 1
    fi
}

# ── Le faux `docker` ─────────────────────────────────────────────────────────
#
# conteneur_env NOM=valeur   : variable portee par le conteneur `rootwarden_db`
# FAUX_PS                    : noms affiches par `docker ps` (un par ligne)
#
# La BASE a un etat, dans des fichiers que `up` fait evoluer comme le vrai :
# base_en_service <version>  : volume et conteneur `rootwarden_db` de cette version
# base_sans_conteneur        : apres `./stop.sh` — le volume reste
# base_arretee               : conteneur present, arrete
# conversions                : une ligne par conversion faite par `up`, avec « avec-dump »
#                              ou « SANS-DUMP » (un dump valide existait-il A CE MOMENT ?)
# docker.head                : le commit en place dans $T/install a chaque appel de docker
# FAUX_BUILD=ko, FAUX_UP=ko  : la construction / le demarrage echoue
# FAUX_SANTE_PYTHON, FAUX_SANTE_LARAVEL : « etat|sante|redemarrages|code », apres `up`
# mysql.reponses             : lignes « motif-ERE<TAB>sortie », la premiere qui
#                              correspond a la requete recue est imprimee
installe_faux_docker() {
    mkdir -p "$T/bin" "$T/conteneur/bin"
    : > "$T/docker.argv"; : > "$T/mysql.journal"; : > "$T/conteneur/env"
    : > "$T/mysql.reponses"
    mkdir -p "$T/etat"; : > "$T/conversions"; : > "$T/docker.head"
    cat > "$T/bin/docker" <<'FAUX'
#!/usr/bin/env bash
set -uo pipefail
T="__T__"
printf '%s\n' "$*" >> "$T/docker.argv"
[ ! -d "$T/install/.git" ] || printf '%s %s\n' "$(git -C "$T/install" rev-parse HEAD)" "$*" >> "$T/docker.head"
E="$T/etat"
lit() { cat "$E/$1" 2>/dev/null || true; }
version_de() { local v="${1##*:}"; [ "$v" != 9.7 ] || v=9.7.4; printf '%s' "$v"; }
case "${1:-}" in
    compose)
        [ "${2:-}" = "version" ] && { echo "Docker Compose version v2.99.0-faux"; exit 0; }
        shift; dossier="$PWD"; fichier=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --project-directory) dossier="$2"; shift 2 ;;
                -f) [ -n "$fichier" ] || fichier="$2"; shift 2 ;;
                --env-file|--profile|-p) shift 2 ;;
                *) break ;;
            esac
        done
        fichier="${fichier:-$dossier/docker-compose.yml}"
        case "${1:-}" in
            build)
                # Le contexte vient du dossier du projet : on note ce qu'il contient.
                echo "$dossier" >> "$T/build.dossiers"
                cp "$dossier/journal.txt" "$T/build.journal" 2>/dev/null || true
                [ "${FAUX_BUILD:-ok}" = ok ] || { echo neuve-a-moitie > "$E/image-python"; exit 17; }
                echo construite > "$E/image-python" ;;
            up)
                [ "${FAUX_UP:-ok}" = ok ] || exit 1
                visee=$(version_de "$(sed -nE 's/^ +image: *(mysql:[0-9.]+).*/\1/p' "$fichier" | head -n 1)")
                donnees=$(lit volume)
                if [ -n "$donnees" ] && [ "${donnees%.*}" != "${visee%.*}" ]; then
                    dump=SANS-DUMP
                    for d in "$T"/install/backups*/*.sql.gz; do
                        if [ -s "$d" ] && [ "$(zcat "$d" 2>/dev/null | grep -c 'CREATE TABLE' || true)" -gt 0 ]; then dump=avec-dump; fi
                    done
                    echo "$donnees -> $visee $dump" >> "$T/conversions"
                fi
                echo "$visee" > "$E/volume"; echo "$visee" > "$E/conteneur"
                rm -f -- "$T/etat/arretee"; echo oui > "$E/demarre" ;;
        esac
        exit 0 ;;
    ps) printf '%s\n' ${FAUX_PS:-}; exit 0 ;;
    volume)
        [ "${2:-}" != ls ] || { [ -z "$(lit volume)" ] || echo rootwarden_db_data; }
        exit 0 ;;
    pull) exit 0 ;;
    start) rm -f -- "$T/etat/arretee"; exit 0 ;;
    tag)
        # Magasin containerd : une image dont une construction a repris le nom
        # n'est plus adressable par son identifiant (mesure sur un vrai docker).
        case "$2" in sha256:*) echo "Error response from daemon: No such image: $2" >&2; exit 1 ;; esac
        case "$3" in *python*)
            nom_image() { case "$1" in *avant-maj*) echo image-python-copie ;; *) echo image-python ;; esac; }
            [ -s "$E/$(nom_image "$2")" ] || exit 1
            cp "$E/$(nom_image "$2")" "$E/$(nom_image "$3")" ;;
        esac
        exit 0 ;;
    image)
        [ "${2:-}" = inspect ] || exit 0
        case "$5" in
            mysql:*)
                case "$4" in
                    *.Id*) echo "sha256:mysql-$(version_de "$5")" ;;
                    *) echo "MYSQL_VERSION=$(version_de "$5")-1.el9" ;;
                esac ;;
            rootwarden-python) echo "sha256:python-$(lit image-python)" ;;
            rootwarden-laravel) echo "sha256:laravel" ;;
            *) exit 1 ;;
        esac
        exit 0 ;;
    inspect)
        format=""; [ "${2:-}" != -f ] || { format="$3"; shift 2; }
        case "${2:-}" in
            rootwarden_db)
                c=$(lit conteneur); [ -n "$c" ] || exit 1
                case "$format" in
                    *RestartCount*) echo "running|healthy|0|0" ;;
                    *State.Running*) if [ -e "$E/arretee" ]; then echo false; else echo true; fi ;;
                    *Config.Image*) echo "mysql:$c" ;;
                    *Config.Env*) echo "MYSQL_VERSION=$c-1.el9" ;;
                    *) echo "sha256:mysql-$c" ;;
                esac ;;
            rootwarden_python|rootwarden_laravel)
                [ -e "$E/demarre" ] || exit 1
                case "$format" in
                    *RestartCount*)
                        if [ "$2" = rootwarden_python ]; then echo "${FAUX_SANTE_PYTHON:-running|healthy|0|0}"
                        else echo "${FAUX_SANTE_LARAVEL:-running|healthy|0|0}"; fi ;;
                    *Config.Image*) echo "${2/_/-}" ;;
                esac ;;
            *) exit 1 ;;
        esac
        exit 0 ;;
    run)
        case "$*" in
            *mysql_upgrade_history*)
                printf '{"file_format":"1","upgrade_history":[{"date":"2026-01-01 00:00:00","version":"%s","maturity":"LTS","initialize":true}]}\n' "$(lit volume)" ;;
            *) echo "sha256:conteneur-temporaire" ;;
        esac
        exit 0 ;;
    exec)
        shift
        envs=()
        while [ $# -gt 0 ]; do
            case "$1" in
                -i|-t|-it) shift ;;
                -w) shift 2 ;;
                -e|--env)
                    # `-e NOM` sans valeur : comme le vrai docker, la valeur
                    # est prise dans l'environnement du CLIENT.
                    if [[ "$2" == *=* ]]; then envs+=("$2")
                    elif [ -n "${!2+x}" ]; then envs+=("$2=${!2}"); fi
                    shift 2 ;;
                -*) shift ;;
                *) break ;;
            esac
        done
        shift   # le nom du conteneur
        mapfile -t envc < "$T/conteneur/env"
        exec env -i PATH="$T/conteneur/bin:/usr/bin:/bin" FAUX_T="$T" \
            "${envc[@]}" "${envs[@]}" "$@" ;;
    *) exit 0 ;;
esac
FAUX
    sed -i "s|__T__|$T|" "$T/bin/docker"

    # `mysql` et `mysqldump` du conteneur : ils consignent argv, MYSQL_PWD et
    # l'entree standard, puis repondent selon mysql.reponses.
    cat > "$T/conteneur/bin/mysql" <<'FAUX'
#!/usr/bin/env bash
set -uo pipefail
T="$FAUX_T"
requete=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    [ "${args[$i]}" = "-e" ] && requete="${args[$((i + 1))]}"
done
[ -z "$requete" ] && [ ! -t 0 ] && requete="$(cat)"
{
    printf 'ARGV %s\n' "$*"
    printf 'MYSQL_PWD=%s\n' "${MYSQL_PWD-<absent>}"
    printf 'SQL %s\n' "$(printf '%s' "$requete" | tr '\n' ' ')"
} >> "$T/mysql.journal"
while IFS=$'\t' read -r motif sortie; do
    [ -n "$motif" ] || continue
    if printf '%s' "$requete" | grep -qE -- "$motif"; then
        printf '%b\n' "$sortie"
        exit 0
    fi
done < "$T/mysql.reponses"
exit 0
FAUX
    cat > "$T/conteneur/bin/mysqldump" <<'FAUX'
#!/usr/bin/env bash
set -uo pipefail
T="$FAUX_T"
[ ! -e "$T/etat/dump-ko" ] || exit 2
{ printf 'DUMP %s\n' "$*"; printf 'MYSQL_PWD=%s\n' "${MYSQL_PWD-<absent>}"; } >> "$T/mysql.journal"
# Assez de contenu pour depasser un tampon de tube (64 Kio) : un lecteur qui
# s'arrete tot (`grep -q`) provoque alors un SIGPIPE chez l'ecrivain.
echo "CREATE TABLE \`t\` (id INT);"
for i in $(seq 1 4000); do echo "INSERT INTO \`t\` VALUES ($i); -- remplissage de l'epreuve"; done
FAUX
    chmod +x "$T/bin/docker" "$T/conteneur/bin/mysql" "$T/conteneur/bin/mysqldump"
    PATH="$T/bin:$PATH"
    export PATH
}

conteneur_env() { printf '%s\n' "$1" >> "$T/conteneur/env"; }
reponse_mysql() { printf '%s\t%s\n' "$1" "$2" >> "$T/mysql.reponses"; }

base_en_service()     { echo "$1" > "$T/etat/volume"; echo "$1" > "$T/etat/conteneur"; echo oui > "$T/etat/demarre"; echo d-origine > "$T/etat/image-python"; }
base_sans_conteneur() { : > "$T/etat/conteneur"; rm -f -- "$T/etat/demarre"; }
base_arretee()        { : > "$T/etat/arretee"; }

# Un mot de passe qui casse toute citation naive ET qui laisse une trace s'il
# est interprete par un shell : place entre apostrophes par l'hote
# (`MYSQL_PWD='…'`), ses deux apostrophes se REFERMENT de part et d'autre de la
# substitution, qui s'execute alors dans le shell du conteneur.
mot_de_passe_piege() {
    printf "%s" "p'a ss\$(touch $T/INJECTE)'x"
}

# ── Un depot amont et une installation, pour jouer maj.sh ────────────────────
#
# prepare_depot_maj : $T/amont.git (nu, branche main) et $T/install (clone),
# portant maj.sh et les scripts qu'il appelle, tels qu'ils sont dans CE depot.
# Le commit initial est etiquete v9.0.1 comme le ferait auto-tag.
# srv-docker.env est cree dans l'installation (non suivi, comme en vrai).
prepare_depot_maj() {
    local src="$T/source"
    rm -rf -- "$src" "$T/amont.git" "$T/install"
    mkdir -p "$src/scripts" "$src/laravel"
    cp "$RACINE/maj.sh" "$RACINE/start.sh" "$RACINE/stop.sh" "$RACINE/docker-compose.yml" \
       "$RACINE/srv-docker.env.example" "$RACINE/VERSION-JALON" "$src/"
    cp "$RACINE"/scripts/*.sh "$src/scripts/"
    [ ! -f "$RACINE/laravel/options-composer.sh" ] || cp "$RACINE/laravel/options-composer.sh" "$src/laravel/"
    printf 'srv-docker.env\nsrv-docker.env.bak.*\n.update_channel\nlaravel/version.txt\nbackups/\n*.sql.gz\n' > "$src/.gitignore"
    git -C "$src" init -q -b main
    git -C "$src" -c user.name=e -c user.email=e@example.invalid add -A
    git -C "$src" -c user.name=e -c user.email=e@example.invalid commit -q -m "version initiale"
    git -C "$src" -c user.name=e -c user.email=e@example.invalid tag -a v9.0.1 -m v9.0.1
    git clone -q --bare "$src" "$T/amont.git"
    git clone -q "$T/amont.git" "$T/install"
    cp "$RACINE/srv-docker.env.example" "$T/install/srv-docker.env"
    secrets_valides
    chmod 644 "$T/install/srv-docker.env"
}

# secrets_valides : ceux d'une installation en service. Avec les valeurs d'exemple le
# backend ne demarre pas, et maj.sh comme start.sh refusent.
secrets_valides() {
    sed -i -E "s/^SECRET_KEY=.*/SECRET_KEY=$(printf 'ab%.0s' {1..32})/; s/^(API_KEY|DB_PASSWORD|MYSQL_ROOT_PASSWORD)=.*/\\1=valeur-propre-a-l-installation/" \
        "$T/install/srv-docker.env"
}

# commit_amont "<message>" [etiquette] : un commit de plus sur l'amont.
commit_amont() {
    local src="$T/source"
    echo "$1" >> "$src/journal.txt"
    git -C "$src" -c user.name=e -c user.email=e@example.invalid add journal.txt
    git -C "$src" -c user.name=e -c user.email=e@example.invalid commit -q -m "$1"
    [ -z "${2:-}" ] || git -C "$src" -c user.name=e -c user.email=e@example.invalid tag -a "$2" -m "$2"
    git -C "$src" push -q --tags "$T/amont.git" main
}

# joue_maj [options...] : lance maj.sh de l'installation, non interactif.
joue_maj() {
    ( cd "$T/install" && RW_PAS_ATTENTE=0 bash ./maj.sh --release "$@" < /dev/null ) > "$T/maj.sortie" 2>&1
}

# joue_start [options...] : idem pour start.sh.
joue_start() {
    ( cd "$T/install" && RW_PAS_ATTENTE=0 bash ./start.sh "$@" < /dev/null ) > "$T/start.sortie" 2>&1
}
