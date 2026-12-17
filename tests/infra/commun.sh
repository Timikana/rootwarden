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
# mysql.reponses             : lignes « motif-ERE<TAB>sortie », la premiere qui
#                              correspond a la requete recue est imprimee
installe_faux_docker() {
    mkdir -p "$T/bin" "$T/conteneur/bin"
    : > "$T/docker.argv"; : > "$T/mysql.journal"; : > "$T/conteneur/env"
    : > "$T/mysql.reponses"
    cat > "$T/bin/docker" <<'FAUX'
#!/usr/bin/env bash
set -uo pipefail
T="__T__"
printf '%s\n' "$*" >> "$T/docker.argv"
case "${1:-}" in
    compose)
        [ "${2:-}" = "version" ] && { echo "Docker Compose version v2.99.0-faux"; exit 0; }
        exit 0 ;;
    ps) printf '%s\n' ${FAUX_PS:-}; exit 0 ;;
    inspect|image) exit 1 ;;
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

# Un mot de passe qui casse toute citation naive ET qui laisse une trace s'il
# est interprete par un shell : place entre apostrophes par l'hote
# (`MYSQL_PWD='…'`), ses deux apostrophes se REFERMENT de part et d'autre de la
# substitution, qui s'execute alors dans le shell du conteneur.
mot_de_passe_piege() {
    printf "%s" "p'a ss\$(touch $T/INJECTE)'x"
}
