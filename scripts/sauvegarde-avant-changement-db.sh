#!/usr/bin/env bash
# sauvegarde-avant-changement-db.sh - Dump COMPLET de la base avant qu'elle change de version.
#
# Fichier a SOURCER (`maj.sh`, `start.sh`), avec scripts/secrets-par-defaut.sh :
# il ne definit que des fonctions.
#
# Audit 2026-10-21. Passer d'une serie MySQL a une autre (9.2 -> 9.7 LTS) convertit le
# dossier de donnees au premier demarrage : c'est IRREVERSIBLE, on ne revient pas en
# arriere. `docker compose up -d` le ferait en silence des que l'image change. Ces
# fonctions comparent la version des donnees a l'image VISEE et, si la serie differe,
# produisent et VERIFIENT un dump avant de laisser faire.
#
# Tout script qui lance `up` passe par ici : `maj.sh` seul ne suffisait pas, un
# `./start.sh -d` apres un `maj.sh` arrete convertissait la base sans dump.
#
# Le mot de passe root n'apparait JAMAIS sur la ligne de commande de l'hote : il est lu
# dans l'environnement DU CONTENEUR (`$MYSQL_ROOT_PASSWORD`), entre apostrophes.

# dossier_inscriptible <dossier> [simulation] : prouve l'ecriture en ecrivant. Le dossier est
# cree en 700 : un dump porte toute la base.
dossier_inscriptible() {
    local dossier="$1" essai
    if [ "${2:-0}" = 1 ]; then
        if [ -d "$dossier" ]; then [ -w "$dossier" ]; else [ -w "$(dirname "$dossier")" ]; fi
        return
    fi
    ( umask 077; mkdir -p "$dossier" ) 2>/dev/null || return 1
    essai=$(mktemp "${dossier}/.essai.XXXXXX" 2>/dev/null) || return 1
    if ! echo essai 2>/dev/null > "$essai"; then rm -f -- "$essai"; return 1; fi
    rm -f -- "$essai"
}

explique_dossier() {
    echo "  base : ecriture impossible dans ${1} (utilisateur $(id -un 2>/dev/null || id -u))."
    echo "    Liberer de l'espace, ou rendre le dossier a cet utilisateur : sudo chown $(id -u) '${1}'"
}
explique_retrogradation() {
    echo "  base : les donnees sont en MySQL ${VERSION_DONNEES} et le code demande ${VERSION_VISEE} :"
    echo "    une version anterieure ne sait pas les lire. La base n'a pas ete touchee."
    echo "    Revenir a la version du code qui demande MySQL ${VERSION_DONNEES}, ou restaurer dans une base"
    echo "    vide le dump pris avant la conversion (${1}/)."
}

# image_de_la_base <racine> <commande compose...> : l'image que `up` donnerait au service `db`,
# surcharges comprises. Repli : la ligne `image: mysql:` de docker-compose.yml.
image_de_la_base() {
    local racine="$1" images; shift
    images=$("$@" config --images db 2>/dev/null || true)
    if [ -n "$images" ] && [ "$(wc -l <<< "$images")" -eq 1 ]; then printf '%s\n' "$images"; return 0; fi
    grep -m1 -E '^[[:space:]]+image:[[:space:]]*mysql:' "${racine}/docker-compose.yml" 2>/dev/null | awk '{print $2}' || true
}

# volume_de_la_base <fichier_env> : `<projet>_db_data`, le projet etant celui de compose.
volume_de_la_base() {
    local projet="${COMPOSE_PROJECT_NAME:-}"
    [ -n "$projet" ] || [ -z "${1:-}" ] || projet=$(valeur_env "$1" COMPOSE_PROJECT_NAME)
    printf '%s' "${RW_VOLUME_BASE:-${projet:-rootwarden}_db_data}"
}

# « 9.7.4.1-1.el9 » -> « 9.7.4 » ; rien si ce n'est pas un numero de version.
_version_courte() { grep -oE '^[0-9]+\.[0-9]+(\.[0-9]+)?' <<< "$1" || true; }
_serie() { grep -oE '^[0-9]+\.[0-9]+' <<< "$1" || true; }
# La variable MYSQL_VERSION que porte l'image, et le conteneur qui en vient.
_mysql_version() { sed -n 's/^MYSQL_VERSION=//p' | head -n 1; }

# etat_base <conteneur> <image visee> <volume> <simulation>
# Pose ETAT_BASE (neuve | identique | correctif | conversion | retrogradation | a_comparer),
# SOURCE_BASE (conteneur | volume), VERSION_DONNEES et VERSION_VISEE. 1 = impossible a etablir.
etat_base() {
    local conteneur="$1" image="$2" volume="$3" simulation="${4:-0}" vols id_vise id_actuel nom releve
    ETAT_BASE=""; SOURCE_BASE=conteneur; VERSION_DONNEES=""; VERSION_VISEE=""
    if ! docker inspect "$conteneur" >/dev/null 2>&1; then
        # Conteneur absent n'est PAS « installation neuve » : `./stop.sh` retire
        # le conteneur et garde les donnees dans le volume.
        if ! vols=$(docker volume ls -q 2>/dev/null); then
            echo "  base : docker ne repond pas (docker volume ls) - etat de la base inconnu" >&2
            return 1
        fi
        if ! grep -qx -- "$volume" <<< "$vols"; then ETAT_BASE=neuve; return 0; fi
        SOURCE_BASE=volume
    fi

    id_vise=$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null || true)
    if [ -z "$id_vise" ]; then
        if [ "$simulation" = 1 ]; then ETAT_BASE=a_comparer; return 0; fi
        echo "  base : telechargement de ${image}..."
        docker pull "$image" >/dev/null 2>&1 || true
        id_vise=$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null || true)
        if [ -z "$id_vise" ]; then
            echo "  base : image ${image} introuvable et non telechargeable - impossible de comparer" >&2
            return 1
        fi
    fi

    if [ "$SOURCE_BASE" = conteneur ]; then
        id_actuel=$(docker inspect -f '{{.Image}}' "$conteneur")
        if [ "$id_actuel" = "$id_vise" ]; then ETAT_BASE=identique; return 0; fi
        nom=$(docker inspect -f '{{.Config.Image}}' "$conteneur")
        VERSION_DONNEES=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$conteneur" 2>/dev/null | _mysql_version || true)
        [ -n "$VERSION_DONNEES" ] || VERSION_DONNEES=${nom##*:}
    else
        # Le serveur note chaque version dans mysql_upgrade_history. Lecture seule, sans reseau.
        if ! releve=$(docker run --rm --network none -v "${volume}:/donnees:ro" --entrypoint sh "$image" -c \
                '[ -f /donnees/mysql.ibd ] || { echo VIDE; exit 0; }; cat /donnees/mysql_upgrade_history 2>/dev/null || cat /donnees/mysql_upgrade_info 2>/dev/null || true' 2>/dev/null); then
            echo "  base : lecture du volume ${volume} impossible - version des donnees inconnue" >&2
            return 1
        fi
        if [ "$releve" = VIDE ]; then ETAT_BASE=neuve; return 0; fi
        VERSION_DONNEES=$( { grep -oE '"version" *: *"[0-9.]+' <<< "$releve" || true; } | tail -n 1 | sed 's/.*"//')
        [ -n "$VERSION_DONNEES" ] || VERSION_DONNEES=$releve
    fi
    VERSION_VISEE=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$image" 2>/dev/null | _mysql_version || true)
    [ -n "$VERSION_VISEE" ] || VERSION_VISEE=${image##*:}
    VERSION_DONNEES=$(_version_courte "$VERSION_DONNEES"); VERSION_VISEE=$(_version_courte "$VERSION_VISEE")

    local serie_donnees serie_visee
    serie_donnees=$(_serie "$VERSION_DONNEES"); serie_visee=$(_serie "$VERSION_VISEE")
    if [ -z "$serie_donnees" ] || [ -z "$serie_visee" ]; then
        ETAT_BASE=conversion    # version illisible : on suppose le pire
    elif [ "$serie_donnees" = "$serie_visee" ]; then
        ETAT_BASE=correctif
        if [ "$SOURCE_BASE" = volume ] && [ "$VERSION_DONNEES" = "$VERSION_VISEE" ]; then ETAT_BASE=identique; fi
    elif [ "$(printf '%s\n' "$serie_donnees" "$serie_visee" | sort -V | tail -n 1)" = "$serie_donnees" ]; then
        ETAT_BASE=retrogradation
    else
        ETAT_BASE=conversion
    fi
    return 0
}

# _attend_requete <conteneur> : une requete AUTHENTIFIEE, pas un ping.
_attend_requete() {
    local debut=$SECONDS
    until docker exec "$1" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -N -e "SELECT 1"' >/dev/null 2>&1; do
        [ "$((SECONDS - debut))" -lt "${RW_ATTENTE_BASE:-180}" ] || return 1
        sleep "${RW_PAS_ATTENTE:-2}"
    done
}

# _dump_verifie <conteneur> <fichier>
_dump_verifie() {
    local conteneur="$1" fichier="$2" rc_dump=0 n_tables
    # Le code de retour de mysqldump est lu DANS la sous-coquille : apres elle,
    # PIPESTATUS ne decrit plus le tube.
    ( umask 077
      docker exec "$conteneur" sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump -uroot \
          --single-transaction --set-gtid-purged=OFF --routines --triggers --events --all-databases' | gzip > "${fichier}.partiel"
      exit "${PIPESTATUS[0]}" ) || rc_dump=$?
    # VERIFIER le dump, pas croire la commande : archive lisible ET contenu reel.
    # Ecrit dans `.partiel`, renomme SEULEMENT apres verification : un echec ne peut
    # ni laisser un dump tronque sous le nom final, ni ecraser un dump valide portant
    # le meme horodatage (mesure du 2026-10-21 : deux lancements dans la meme seconde).
    #
    # Le contenu se COMPTE (`grep -c` lit tout), il ne se cherche pas par
    # `zcat | grep -q` : grep -q s'arrete a la premiere table, zcat meurt de
    # SIGPIPE, et sous `pipefail` (maj.sh) un dump VALIDE de plus de 64 Kio serait
    # declare invalide (audit 2026-11-24, INF-17).
    n_tables=$(zcat "${fichier}.partiel" 2>/dev/null | grep -c 'CREATE TABLE' || true)
    if [ "$rc_dump" != "0" ] || ! gzip -t "${fichier}.partiel" 2>/dev/null \
       || ! [[ "$n_tables" =~ ^[1-9][0-9]*$ ]]; then
        echo "  base : ⛔ dump INVALIDE (${fichier}) - la base n'a pas change" >&2
        rm -f -- "${fichier}.partiel"
        return 1
    fi
    chmod 600 "${fichier}.partiel"
    mv -f -- "${fichier}.partiel" "$fichier"
    echo "  base : dump verifie -> ${fichier} ($(du -h "$fichier" | cut -f1), ${n_tables} tables)"
}

# _dump_du_volume <volume> <version> <fichier> <fichier_env> : aucun conteneur de base. On
# ouvre les donnees avec LEUR version, dans un conteneur temporaire sans reseau, le
# temps du dump, puis on l'arrete proprement (une conversion exige un arret propre).
_dump_du_volume() {
    local volume="$1" version="$2" fichier="$3" fichier_env="$4"
    if [ -z "$version" ] || [ -z "$fichier_env" ]; then
        echo "  base : version des donnees illisible dans le volume ${volume} - dump impossible." >&2
        echo "    Demarrer la base avec son ancienne version, puis relancer." >&2
        return 1
    fi
    (
        nom="rootwarden_db_sauvegarde_$$"
        trap 'docker stop -t 300 "$nom" >/dev/null 2>&1 || true' EXIT
        trap 'exit 130' INT TERM
        MYSQL_ROOT_PASSWORD=$(valeur_env "$fichier_env" MYSQL_ROOT_PASSWORD)
        export MYSQL_ROOT_PASSWORD
        echo "  base : conteneur absent, donnees en ${version} - ouverture temporaire avec mysql:${version}..."
        if ! docker run -d --rm --name "$nom" --network none -e MYSQL_ROOT_PASSWORD \
                -v "${volume}:/var/lib/mysql" "mysql:${version}" >/dev/null; then
            echo "  base : mysql:${version} ne demarre pas - dump impossible" >&2
            exit 1
        fi
        if ! _attend_requete "$nom"; then
            echo "  base : pas de reponse avec le mot de passe root de srv-docker.env - dump impossible" >&2
            exit 1
        fi
        _dump_verifie "$nom" "$fichier" || exit 1
    )
}

# sauvegarde_si_image_db_change <conteneur> <image visee> <dossier> [simulation] [fichier_env]
# Retour : 0 = rien a faire, ou dump verifie ; 1 = NE PAS continuer.
# CONVERSION_BASE=1 quand `up` va convertir les donnees ; DUMP_BASE = le dump pris.
sauvegarde_si_image_db_change() {
    local conteneur="$1" image="$2" dossier="$3" simulation="${4:-0}" fichier_env="${5:-}"
    local volume fichier en_marche
    CONVERSION_BASE=0; DUMP_BASE=""
    volume=$(volume_de_la_base "$fichier_env")
    etat_base "$conteneur" "$image" "$volume" "$simulation" || return 1

    case "$ETAT_BASE" in
        neuve)      echo "  base : aucune donnee (installation neuve) - rien a sauvegarder"; return 0 ;;
        identique)  echo "  base : version inchangee - pas de sauvegarde necessaire"; return 0 ;;
        a_comparer) echo "  [dry-run] ${image} sera telechargee puis comparee a la base en place"; return 0 ;;
        retrogradation) explique_retrogradation "$dossier" >&2; return 1 ;;
    esac

    fichier="${dossier}/avant-changement-image-db_$(date +%Y%m%d_%H%M%S).sql.gz"
    en_marche=0
    if [ "$SOURCE_BASE" = conteneur ] \
       && [ "$(docker inspect -f '{{.State.Running}}' "$conteneur" 2>/dev/null || true)" = "true" ]; then
        en_marche=1
    fi

    if [ "$ETAT_BASE" = correctif ]; then
        # Meme serie : le retour arriere reste possible. Le dump est un confort,
        # il ne doit pas empecher un demarrage.
        echo "  base : correctif de la meme serie (${VERSION_DONNEES} -> ${VERSION_VISEE})"
        if [ "$simulation" = 1 ]; then echo "  [dry-run] dump vers ${fichier}"; return 0; fi
        if [ "$en_marche" = 0 ]; then return 0; fi
        if dossier_inscriptible "$dossier" && _dump_verifie "$conteneur" "$fichier"; then
            DUMP_BASE=$fichier
        else
            echo "  base : ! pas de dump (${dossier}) - sans consequence ici, a corriger avant un changement de serie" >&2
        fi
        return 0
    fi

    echo "  base : MySQL ${VERSION_DONNEES:-(version inconnue)} -> ${VERSION_VISEE:-${image}} - la conversion des donnees sera IRREVERSIBLE"
    if [ "$simulation" = "1" ]; then
        if ! dossier_inscriptible "$dossier" 1; then
            explique_dossier "$dossier" >&2
            return 1
        fi
        echo "  [dry-run] dump complet vers ${fichier}"
        CONVERSION_BASE=1
        return 0
    fi
    if ! dossier_inscriptible "$dossier"; then
        explique_dossier "$dossier" >&2
        return 1
    fi
    if [ "$SOURCE_BASE" = volume ]; then
        _dump_du_volume "$volume" "$VERSION_DONNEES" "$fichier" "$fichier_env" || return 1
    else
        if [ "$en_marche" = 0 ]; then
            # Le conteneur existant porte encore l'ANCIENNE image : le relancer ne convertit rien.
            echo "  base : ${conteneur} est arrete - demarrage, le temps du dump"
            if ! docker start "$conteneur" >/dev/null || ! _attend_requete "$conteneur"; then
                echo "  base : ${conteneur} ne repond pas - dump impossible (docker logs --tail 50 ${conteneur})" >&2
                return 1
            fi
        fi
        _dump_verifie "$conteneur" "$fichier" || return 1
    fi
    CONVERSION_BASE=1; DUMP_BASE=$fichier
    return 0
}

# attend_conversion <delai> : apres `up -d db`, la conversion d'une grosse base depasse le
# delai du controle de sante, et `up -d` abandonnerait avec le portail arrete.
attend_conversion() {
    echo "  base : conversion en cours, attente jusqu'a ${1} s..."
    if ! attend_sante rootwarden_db "$1" patient; then
        echo "  base : ${CAUSE_SANTE} - journal : docker logs --tail 50 rootwarden_db" >&2
        return 1
    fi
    echo "  base : prete"
}
