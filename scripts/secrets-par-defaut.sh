#!/usr/bin/env bash
# secrets-par-defaut.sh - Les secrets de srv-docker.env laisses a leur valeur d'exemple.
#
# Fichier a SOURCER (`start.sh`, `maj.sh`) : il ne definit qu'une fonction, et
# ne pose aucune option du shell appelant.
#
# Une seule liste pour les deux scripts : `start.sh` la verifiait seul, et
# `maj.sh` — le geste de TOUTES les mises a jour — redemarrait les conteneurs
# sans rien dire d'un SECRET_KEY reste a « CHANGEZ_MOI » (audit 2026-11-24,
# INF-17). Les valeurs sont celles de srv-docker.env.example.
#
# secrets_par_defaut <fichier_env> : imprime, une par ligne, les cles dont la
# valeur est encore celle de l'exemple ; ne rend jamais d'echec (c'est un
# releve). Une cle absente n'est pas signalee ici : env-merge.sh l'ajoute.

secrets_par_defaut() {
    local fichier="$1" cle defaut valeur
    while IFS='|' read -r cle defaut; do
        # `grep -m1` + `|| true` : une cle absente n'est pas une erreur, y
        # compris sous `set -o pipefail`.
        valeur=$(grep -m1 "^${cle}=" "$fichier" 2>/dev/null | cut -d'=' -f2- || true)
        [ "$valeur" = "$defaut" ] && printf '%s\n' "$cle"
    done <<'LISTE'
SECRET_KEY|CHANGEZ_MOI_openssl_rand_hex_32
API_KEY|CHANGEZ_MOI_openssl_rand_hex_32
DB_PASSWORD|CHANGEZ_MOI_mot_de_passe_bdd
MYSQL_ROOT_PASSWORD|CHANGEZ_MOI_mot_de_passe_root_mysql
LISTE
    return 0
}
