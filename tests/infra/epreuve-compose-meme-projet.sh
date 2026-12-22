#!/usr/bin/env bash
# Audit n°2, L7-21 et mutant M57 : start.sh, stop.sh et maj.sh parlent au MEME
# projet compose — meme fichier d'environnement, memes fichiers de durcissement.
#
#   - stop.sh lancait `down` sans `--env-file` ni les fichiers du durcissement ;
#   - `drapeaux_compose_durci` (scripts/compose-durci.sh) n'etait mesure par
#     aucune epreuve : un `return 0` inconditionnel (M57) restait vert.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj
I="$T/install"
sed -i -E 's/^(SECRET_KEY|API_KEY|DB_PASSWORD|MYSQL_ROOT_PASSWORD)=.*/\1=valeur-propre-a-l-installation/' "$I/srv-docker.env"

# Les lignes `compose ... <verbe>` du faux docker, une par appel.
lignes() { grep -E "^compose .*\b$1\b" "$T/docker.argv" || true; }
joue() { : > "$T/docker.argv"; ( cd "$I" && bash "./$1" "${@:2}" < /dev/null ) > "$T/sortie" 2>&1; }

for durci in false true; do
    sed -i '/^COMPOSE_DURCI=/d' "$I/srv-docker.env"
    echo "COMPOSE_DURCI=${durci}" >> "$I/srv-docker.env"

    joue start.sh -d && rc=0 || rc=$?
    lignes up > "$T/up"
    verifie "durci=${durci} : start.sh demande up (rc=${rc})" test -s "$T/up"
    joue stop.sh && rc=0 || rc=$?
    lignes down > "$T/down"
    verifie "durci=${durci} : stop.sh demande down (rc=${rc})" test -s "$T/down"

    for v in up down; do
        verifie "durci=${durci} : ${v} porte --env-file srv-docker.env" \
            grep -qE -- "--env-file [^ ]*srv-docker\.env( |$)" "$T/$v"
        if [ "$durci" = true ]; then
            verifie "durci=true : ${v} porte docker-compose.prod.yml" grep -qF 'docker-compose.prod.yml' "$T/$v"
            verifie "durci=true : ${v} garde la base docker-compose.yml" grep -qE -- '-f [^ ]*/docker-compose\.yml' "$T/$v"
        else
            refute "durci=false : ${v} sans docker-compose.prod.yml" grep -qF 'docker-compose.prod.yml' "$T/$v"
        fi
    done
    # Le geste d'arret vise EXACTEMENT les fichiers du demarrage.
    f_up=$( { grep -oE -- '-f [^ ]+' "$T/up" || true; } | sort | tr '\n' ' ')
    f_down=$( { grep -oE -- '-f [^ ]+' "$T/down" || true; } | sort | tr '\n' ' ')
    verifie "durci=${durci} : stop.sh vise les fichiers de start.sh (« ${f_down} » / « ${f_up} »)" \
        test "$f_up" = "$f_down"
done

# Sans srv-docker.env : stop.sh arrete quand meme (rien a interpoler).
rm -f -- "$I/srv-docker.env"
joue stop.sh && rc=0 || rc=$?
verifie "sans srv-docker.env : stop.sh rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "sans srv-docker.env : down demande" test -n "$(lignes down)"
refute "sans srv-docker.env : pas de --env-file vers un fichier absent" grep -q -- '--env-file' "$T/docker.argv"

# La fonction elle-meme, sur ses entrees limites.
. "$RACINE/scripts/compose-durci.sh"
d="$T/durci"; mkdir -p "$d"
for v in 'true' '"true"' "'TRUE'" ' true'; do
    printf 'COMPOSE_DURCI=%s\n' "$v" > "$d/env"
    verifie "COMPOSE_DURCI=${v} : durcissement actif" test -n "$(drapeaux_compose_durci "$d/env" "$d")"
done
for v in 'false' '' 'oui' '1'; do
    printf 'COMPOSE_DURCI=%s\n' "$v" > "$d/env"
    verifie "COMPOSE_DURCI=${v} : aucun drapeau" test -z "$(drapeaux_compose_durci "$d/env" "$d")"
done
verifie "fichier d'environnement absent : aucun drapeau" test -z "$(drapeaux_compose_durci "$d/absent" "$d")"
printf 'COMPOSE_DURCI=true\n' > "$d/env"; : > "$d/docker-compose.override.yml"
verifie "override present : inclus ENTRE la base et le durci" \
    test "$(drapeaux_compose_durci "$d/env" "$d")" = "-f $d/docker-compose.yml -f $d/docker-compose.override.yml -f $d/docker-compose.prod.yml"
bilan
