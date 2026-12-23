#!/usr/bin/env bash
# Audit n°3 : « [maj] OK » n'est rendu que si `python` et `laravel` sont REELLEMENT
# en service. `docker restart` et `up -d` rendent 0 pour un conteneur qui meurt.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

# cas <libelle> <etat python> <etat laravel> <attendu : ok|echec> [motif attendu]
cas() {
    joue() { FAUX_SANTE_PYTHON="$2" FAUX_SANTE_LARAVEL="$3" MAJ_ATTENTE_SANTE="${DELAI:-60}" joue_maj --no-pull; }
    joue "$@" && rc=0 || rc=$?
    if [ "$4" = ok ]; then
        verifie "$1 : rc=0 (vu ${rc}) et « [maj] OK »" test "$rc" -eq 0 -a "$(grep -c '\[maj\] OK' "$T/maj.sortie")" -eq 1
    else
        verifie "$1 : rc non nul (vu ${rc}), sans « [maj] OK »" test "$rc" -ne 0 -a "$(grep -c '\[maj\] OK' "$T/maj.sortie")" -eq 0
        verifie "$1 : la cause est dite" grep -q -- "$5" "$T/maj.sortie"
        verifie "$1 : la commande des journaux est donnee" grep -q 'docker logs --tail 100 rootwarden_' "$T/maj.sortie"
    fi
}
S='running|healthy|0|0'
cas "les deux sains"             "$S" "$S" ok
cas "python unhealthy"           'running|unhealthy|0|0' "$S" echec "python n'est pas en service : controle de sante en echec"
cas "laravel unhealthy"          "$S" 'running|unhealthy|0|0' echec "laravel n'est pas en service"
cas "python arrete"              'exited|unhealthy|0|1' "$S" echec 'conteneur exited (code 1)'
DELAI=1 cas "python ne finit pas de demarrer" 'running|starting|0|0' "$S" echec 'toujours « running/starting » apres 1 s'
cas "sans controle de sante, stable" 'running|aucun|0|0' "$S" ok
cas "sans controle de sante, arrete" 'exited|aucun|0|3' "$S" echec 'conteneur exited (code 3)'

# Un backend qui meurt a l'import : le compteur de redemarrages monte a chaque lecture.
. "$RACINE/scripts/attendre-sante.sh"
echo 0 > "$T/n"
docker() { local n; n=$(($(cat "$T/n") + 1)); echo "$n" > "$T/n"; echo "restarting|starting|$n|1"; }
RW_PAS_ATTENTE=0 attend_sante boucle 60 && rc=0 || rc=$?
verifie "redemarrage en boucle : detecte sans attendre le delai (rc=${rc}, « ${CAUSE_SANTE} »)" \
    test "$rc" -eq 1 -a "$CAUSE_SANTE" = "redemarre en boucle (dernier code 1)"
# Pendant une conversion, MySQL est « unhealthy » puis revient.
echo 0 > "$T/n"
docker() { local n; n=$(($(cat "$T/n") + 1)); echo "$n" > "$T/n"; if [ "$n" -lt 4 ]; then echo 'running|unhealthy|0|0'; else echo 'running|healthy|0|0'; fi; }
RW_PAS_ATTENTE=0 attend_sante base 60 patient && rc=0 || rc=$?
verifie "attente patiente (conversion) : unhealthy puis healthy est un succes (rc=${rc})" test "$rc" -eq 0
docker() { return 1; }
attend_sante absent 60 && rc=0 || rc=$?
verifie "conteneur absent : echec immediat (rc=${rc})" test "$rc" -eq 1 -a "$CAUSE_SANTE" = "conteneur absent"
unset -f docker

MAJ_ATTENTE_SANTE=bientot joue_maj --no-pull && rc=0 || rc=$?
verifie "MAJ_ATTENTE_SANTE illisible : refus avant tout geste (rc=${rc})" test "$rc" -eq 2

# ── Les trois services ont un controle de sante, et celui du portail suit SSL_MODE ──
VRAI_DOCKER=$(PATH="${PATH#"$T/bin:"}" command -v docker || true)
mkdir -p "$T/c"; cp "$RACINE/docker-compose.yml" "$RACINE/docker-compose.prod.yml" "$T/c/"; cp "$RACINE/srv-docker.env.example" "$T/c/srv-docker.env"
"$VRAI_DOCKER" compose --project-directory "$T/c" -f "$T/c/docker-compose.yml" -f "$T/c/docker-compose.prod.yml" \
    --env-file "$T/c/srv-docker.env" config --format json > "$T/config.json" 2>/dev/null || true
for s in python laravel db; do
    verifie "compose : ${s} a un controle de sante" \
        python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["services"][sys.argv[2]]["healthcheck"]["test"]' "$T/config.json" "$s"
done
# La sonde du portail est EXECUTEE, avec un curl qui repond comme Apache dans les deux modes.
sonde=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["services"]["laravel"]["healthcheck"]["test"][1])' "$T/config.json" | sed 's/\$\$/$/g')
mkdir -p "$T/curl"
cat > "$T/curl/curl" <<'FAUX'
#!/usr/bin/env bash
# TLS actif : 443 sert l'application, 80 redirige. Desactive : 80 sert, 443 ne parle pas TLS.
case "$SSL_MODE:$*" in
    disabled:*https://localhost:443/up*) exit 35 ;;
    disabled:*http://localhost:80/up*) exit "${APPLI:-0}" ;;
    *https://localhost:443/up*) exit "${APPLI:-0}" ;;
    *) exit 0 ;;   # la redirection : `curl -f` la prend pour un succes
esac
FAUX
chmod +x "$T/curl/curl"
for mode in auto disabled ""; do
    verifie "sonde du portail, SSL_MODE='${mode}', application en marche : sain" env PATH="$T/curl:$PATH" SSL_MODE="$mode" sh -c "$sonde"
    refute "sonde du portail, SSL_MODE='${mode}', application morte : pas sain" env PATH="$T/curl:$PATH" SSL_MODE="$mode" APPLI=22 sh -c "$sonde"
done
bilan
