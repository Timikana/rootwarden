#!/usr/bin/env bash
# attendre-sante.sh - Attendre qu'un conteneur soit REELLEMENT en service.
#
# Fichier a SOURCER (`maj.sh`, `start.sh`) : il ne definit que des fonctions.
#
# `docker restart` et `up -d` rendent 0 pour un conteneur qui meurt aussitot :
# seul son etat, lu APRES, dit s'il fonctionne.

# attend_sante <conteneur> <delai en s> [patient]
#   0 = « healthy » (ou, sans controle de sante, en marche et stable) ;
#   1 = non : CAUSE_SANTE dit pourquoi.
# `patient` : « unhealthy » n'arrete pas l'attente — MySQL l'est pendant une
# longue conversion de ses donnees, puis redevient sain.
CAUSE_SANTE=""
attend_sante() {
    local conteneur="$1" delai="$2" patient="${3:-}" debut=$SECONDS stable=0
    local ligne statut sante redemarrages code depart=""
    CAUSE_SANTE=""
    while :; do
        ligne=$(docker inspect -f '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}aucun{{end}}|{{.RestartCount}}|{{.State.ExitCode}}' \
                    "$conteneur" 2>/dev/null || true)
        if [ -z "$ligne" ]; then CAUSE_SANTE="conteneur absent"; return 1; fi
        IFS='|' read -r statut sante redemarrages code <<< "$ligne"
        [ -n "$depart" ] || depart=$redemarrages
        case "$statut" in
            running)
                [ "$sante" != healthy ] || return 0
                if [ "$sante" = unhealthy ] && [ -z "$patient" ]; then
                    CAUSE_SANTE="controle de sante en echec (unhealthy)"; return 1
                fi
                # Sans controle de sante : en marche, et sans redemarrage, 10 s de suite.
                if [ "$sante" = aucun ] && [ "$redemarrages" = "$depart" ]; then
                    stable=$((stable + 1))
                    [ "$stable" -lt 5 ] || return 0
                fi ;;
            exited|dead|created|paused)
                CAUSE_SANTE="conteneur ${statut} (code ${code})"; return 1 ;;
        esac
        if [ "$((redemarrages - depart))" -ge 3 ]; then
            CAUSE_SANTE="redemarre en boucle (dernier code ${code})"; return 1
        fi
        if [ "$((SECONDS - debut))" -ge "$delai" ]; then
            CAUSE_SANTE="toujours « ${statut}/${sante} » apres ${delai} s"; return 1
        fi
        sleep "${RW_PAS_ATTENTE:-2}"
    done
}
