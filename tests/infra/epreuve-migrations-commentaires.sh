#!/usr/bin/env bash
# Audit 2026-11-24, INF-18 : aucune migration ne porte de `;` dans un
# commentaire `--`. Le runner (backend/db_migrate.py) decoupe sur `;` AVANT
# de retirer les commentaires : un `;` en commentaire coupe un statement en
# deux. 057 l'affirmait (« Pas de point-virgule en commentaire ») et en
# portait un, ligne 7.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
D="$RACINE/mysql/migrations"
MOTIF='^[[:space:]]*--.*;'
n=$(ls "$D"/*.sql | wc -l)
verifie "temoin : ${n} migrations lues" test "$n" -ge 50
grep -nE "$MOTIF" "$D"/*.sql > "$T/fautes" || true
if [ -s "$T/fautes" ]; then
    echoue "point-virgule dans un commentaire de migration :"
    sed "s|$D/|          |" "$T/fautes"
else
    reussit "aucune migration n'a de point-virgule dans un commentaire --"
fi
printf -- '-- une demande est creee ;\nSELECT 1;\n' > "$T/temoin.sql"
verifie "temoin : le motif reconnait la forme fautive" grep -qE "$MOTIF" "$T/temoin.sql"
refute "temoin : le motif ignore un ; d'instruction" grep -qE "$MOTIF" <(printf 'SELECT 1; -- fin\n')
bilan
