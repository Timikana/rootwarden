#!/usr/bin/env bash
# Audit 2026-11-24, INF-12 et INF-13 : la liste des images de base est
# derivee (pin-docker-digests.sh), le commentaire du Dockerfile backend dit
# l'arbitrage reel, et le mock OpenCVE ne tourne plus en root.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
S="$RACINE/scripts/pin-docker-digests.sh"

# ── INF-12 : pin-docker-digests.sh ───────────────────────────────────────────
# ⚠ L'ancien script n'a pas de --lister et TELECHARGE des sa premiere ligne :
# on ne le lance que s'il declare le mode sans reseau.
if grep -q -- '--lister' "$S"; then
    bash "$S" --lister > "$T/images" 2> "$T/images.err" || true
else
    : > "$T/images"
fi
verifie "pin-docker-digests.sh --lister liste des images sans reseau" test -s "$T/images"
# Releve INDEPENDANT : chaque FROM des Dockerfiles suivis, et l'image mysql du compose.
git -C "$RACINE" ls-files '*Dockerfile' | grep -v '_deprecated/' > "$T/dockerfiles"
verifie "temoin : des Dockerfiles suivis sont lus ($(wc -l < "$T/dockerfiles"))" test -s "$T/dockerfiles"
while IFS= read -r df; do
    awk 'toupper($1) == "FROM" && $2 !~ /\$/ && $2 != "builder" { print $2 }' "$RACINE/$df"
done < "$T/dockerfiles" | sort -u > "$T/attendues"
awk '$1 == "image:" && $2 ~ /^mysql:/ { print $2 }' "$RACINE/docker-compose.yml" >> "$T/attendues"
# 4 depuis que le mock OpenCVE partage la base du backend (audit n°2, L7-28).
verifie "temoin : au moins 4 images attendues ($(wc -l < "$T/attendues"))" test "$(wc -l < "$T/attendues")" -ge 4
while IFS= read -r img; do
    verifie "la liste derivee contient ${img}" grep -qxF -- "$img" "$T/images"
done < "$T/attendues"
refute "la liste ne cite plus mysql:9.2.0 (perimee)" grep -qx 'mysql:9.2.0' "$T/images"
refute "la liste ne contient aucune reference a un ARG" grep -q '\$' "$T/images"

# ── INF-12 : le commentaire du Dockerfile backend ne promet plus un digest ───
refute "backend/Dockerfile : plus de TODO d'epinglage jamais fait" \
    grep -qE 'TODO.*(digest|pinned)' "$RACINE/backend/Dockerfile"
verifie "backend/Dockerfile : l'arbitrage build --pull est ecrit" \
    grep -q 'build --pull' "$RACINE/backend/Dockerfile"

# ── INF-13 : mock-opencve ────────────────────────────────────────────────────
M="$RACINE/mock-opencve/Dockerfile"
verifie "mock-opencve : un USER non root est declare" \
    bash -c 'u=$(awk "toupper(\$1)==\"USER\"{v=\$2} END{print v}" "$1"); [ -n "$u" ] && [ "$u" != root ] && [ "$u" != 0 ]' _ "$M"
verifie "mock-opencve : flask en version fixe" grep -qE 'pip install .*flask==[0-9]' "$M"
refute "mock-opencve : aucun paquet pip sans version" \
    bash -c 'grep -E "pip install" "$1" | tr " " "\n" | grep -vE "^(RUN|pip|install|--no-cache-dir|\\\\|&&|)$" | grep -v "==" | grep -q .' _ "$M"

# ── Audit n°2, L7-28 / L7-30 : une seule version de Python ───────────────────
# Le backend fixe la version ; le mock OpenCVE (3.11) et la cible de ruff
# (py312) etaient restes en arriere.
py_back=$(awk 'toupper($1) == "FROM" && $2 ~ /^python:/ { sub(/^python:/, "", $2); sub(/-.*/, "", $2); print $2; exit }' "$RACINE/backend/Dockerfile")
verifie "temoin : version Python du backend lue (${py_back:-aucune})" test -n "$py_back"
py_mock=$(awk 'toupper($1) == "FROM" && $2 ~ /^python:/ { sub(/^python:/, "", $2); sub(/-.*/, "", $2); print $2; exit }' "$M")
verifie "mock-opencve : meme Python que le backend (${py_mock} / ${py_back})" test "$py_mock" = "$py_back"
cible=$(sed -nE 's/^target-version *= *"py([0-9])([0-9]+)".*/\1.\2/p' "$RACINE/backend/ruff.toml")
verifie "ruff.toml : target-version = Python du backend (${cible:-aucune} / ${py_back})" test "$cible" = "$py_back"
# FLASK_ENV est sans effet depuis Flask 2.3 et l'application tourne sous hypercorn.
refute "docker-compose.yml : pas de FLASK_ENV (sans effet)" grep -qE '^[^#]*FLASK_ENV' "$RACINE/docker-compose.yml"
refute "chart Helm : pas de FLASK_ENV (sans effet)" grep -rqE '^[^#]*FLASK_ENV' "$RACINE/deploy/kubernetes/helm"

bilan
