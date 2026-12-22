#!/usr/bin/env bash
# pin-docker-digests.sh - Recupere les digests SHA-256 des images de base
# Docker, les ecrit dans .docker-digests et, sur demande, remplace les FROM
# des Dockerfiles pour epingler par digest (Patch A06-NEW-02 OWASP A06).
#
# Usage :
#   ./scripts/pin-docker-digests.sh --lister  # imprime les images, sans reseau
#   ./scripts/pin-docker-digests.sh           # ecrit .docker-digests
#   ./scripts/pin-docker-digests.sh --apply   # patche aussi les Dockerfiles
#
# ⚖ C'EST UN ARBITRAGE, PAS LE REGLAGE PAR DEFAUT. Un digest garantit le meme
# bit exact a chaque construction ; il FIGE aussi l'image de base, alors que
# maj.sh construit avec `build --pull` pour en recevoir les correctifs. Voir
# OPERATIONS.md §4 et l'en-tete de backend/Dockerfile.
#
# ⛔ LA LISTE DES IMAGES EST DERIVEE (audit 2026-11-24, INF-12). Elle etait
# ecrite a la main et s'etait perimee : `mysql:9.2.0` apres le passage a 9.7,
# ni `python:3.11-slim` (mock-opencve) ni `debian:bookworm-slim` (test-server).
# Elle vient desormais des `FROM` des Dockerfiles suivis par git (hors
# `_deprecated/`, hors references a un etage ou a un ARG) et des `image:` de
# docker-compose.yml. Une image ajoutee y entre sans qu'on y pense.

set -euo pipefail

# Une option inconnue arrete le script AVANT tout geste (audit n°2, L7-01) :
# `--aply` tirait les images et reecrivait .docker-digests sans rien dire.
case "${1:-}" in
    ""|--lister|--apply) ;;
    *) echo "[pin-digests] option inconnue : '${1}' (attendu : --lister | --apply). Rien n'a ete fait." >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || { echo "[pin-digests] un seul argument attendu. Rien n'a ete fait." >&2; exit 2; }

RACINE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$RACINE"

# images_utilisees : une image par ligne, triee, sans doublon.
images_utilisees() {
    local df
    {
        git ls-files '*Dockerfile' | grep -v '_deprecated/' | while IFS= read -r df; do
            # Un FROM qui nomme un etage precedent (`AS x`) n'est pas une image.
            awk '
                toupper($1) == "FROM" {
                    img = $2
                    if (img ~ /^--/) img = $3          # FROM --platform=... image
                    if (img !~ /\$/ && !(img in etages)) print img
                    for (i = 1; i <= NF; i++) if (toupper($i) == "AS") etages[$(i+1)] = 1
                }' "$df"
        done
        awk '$1 == "image:" && $2 !~ /\$/ { print $2 }' docker-compose.yml
    } | sort -u
}

mapfile -t IMAGES < <(images_utilisees)
if [ "${#IMAGES[@]}" -eq 0 ]; then
    echo "[pin-digests] AUCUNE image trouvee — la derivation a echoue." >&2
    exit 1
fi

if [ "${1:-}" = "--lister" ]; then
    printf '%s\n' "${IMAGES[@]}"
    exit 0
fi

DIGEST_FILE=".docker-digests"
: > "${DIGEST_FILE}"

echo "[pin-digests] Pull + extract digest pour chaque image..."
for img in "${IMAGES[@]}"; do
    echo "  - ${img}"
    docker pull "${img}" >/dev/null
    digest=$(docker image inspect "${img}" --format '{{index .RepoDigests 0}}' | cut -d@ -f2)
    echo "${img%@*}@${digest}" >> "${DIGEST_FILE}"
done

echo "[pin-digests] OK : ${DIGEST_FILE} ecrit."
cat "${DIGEST_FILE}"

if [ "${1:-}" = "--apply" ]; then
    # La liste des Dockerfiles est derivee de la meme facon (mesure du
    # 2026-09-08 : la liste ecrite a la main en oubliait trois sur cinq).
    mapfile -t DOCKERFILES < <(git ls-files '*Dockerfile' | grep -v '_deprecated/')
    if [ "${#DOCKERFILES[@]}" -eq 0 ]; then
        echo "[pin-digests] AUCUN Dockerfile trouve — la derivation a echoue." >&2
        exit 1
    fi
    echo "[pin-digests] ${#DOCKERFILES[@]} Dockerfile(s) : ${DOCKERFILES[*]}"
    while IFS= read -r full; do
        img="${full%@*}"
        for df in "${DOCKERFILES[@]}"; do
            if grep -q "FROM ${img}\b" "$df"; then
                sed -i "s|FROM ${img}\b|FROM ${full}|g" "$df"
                echo "  - patched $df : ${img}"
            fi
        done
    done < "${DIGEST_FILE}"
    echo "[pin-digests] Les image: de docker-compose.yml ne sont PAS reecrites :"
    echo "              leurs digests sont dans ${DIGEST_FILE}."
    echo "[pin-digests] Verifier git diff puis commit."
fi
