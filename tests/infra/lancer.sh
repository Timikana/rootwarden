#!/usr/bin/env bash
# lancer.sh - Joue les epreuves d'infrastructure de tests/infra/.
#
#   tests/infra/lancer.sh            toutes les epreuves
#   tests/infra/lancer.sh compose    celles dont le nom contient « compose »
#
# Les epreuves portent sur ce qu'aucune autre suite ne voit : les scripts
# d'exploitation (maj.sh, start.sh, scripts/*.sh), docker-compose.yml, le chart
# Helm et la CI. Aucune ne parle a un conteneur en service : `docker` y est un
# faux (commun.sh), sauf `docker compose config` et `docker build` vers un
# dossier local, qui ne demarrent rien.
#
# Prerequis : bash, git, docker compose (pour `config`), docker buildx, helm.
# Un prerequis ABSENT fait ECHOUER l'epreuve concernee : une epreuve qui se
# saute toute seule se lit « vert » sans avoir rien mesure.
set -euo pipefail

ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
filtre="${1:-}"
n=0; echecs=0; noms_echecs=()
for e in "$ICI"/epreuve-*.sh; do
    [ -e "$e" ] || continue
    nom="$(basename "$e" .sh)"
    [ -z "$filtre" ] || [[ "$nom" == *"$filtre"* ]] || continue
    n=$((n + 1))
    echo "== ${nom}"
    if bash "$e"; then :; else echecs=$((echecs + 1)); noms_echecs+=("$nom"); fi
done
if [ "$n" -eq 0 ]; then
    echo "aucune epreuve trouvee (filtre : '${filtre}') — rien n'a ete mesure" >&2
    exit 1
fi
echo
echo "${n} epreuve(s), ${echecs} en echec"
if [ "$echecs" -gt 0 ]; then
    printf '  - %s\n' "${noms_echecs[@]}"
    exit 1
fi
