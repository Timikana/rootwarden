#!/usr/bin/env bash
# Audit n°3 : maj.sh et start.sh refusent les secrets avec lesquels le backend ne
# demarre pas. La regle vit deux fois (backend/config.py et
# scripts/secrets-par-defaut.sh) : cette epreuve fait REPONDRE les deux sur les
# memes fichiers, pour qu'elles ne divergent pas.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
. "$RACINE/scripts/secrets-par-defaut.sh"

HEX64=$(printf 'ab%.0s' {1..32}); HEX32=$(printf 'ab%.0s' {1..16})

# cas "<libelle>" <attendu : accepte|refuse> <lignes du fichier...>
cas() {
    local libelle="$1" attendu="$2" script backend; shift 2
    printf '%s\n' "$@" > "$T/env"
    if [ -n "$(secrets_refuses "$T/env")" ]; then script=refuse; else script=accepte; fi
    # config.py n'emploie que la bibliotheque standard : on l'importe pour de vrai,
    # avec l'environnement que compose lui donnerait.
    if ( set -a; . "$T/env"; cd "$RACINE/backend" && env -i PATH="$PATH" \
            ${SECRET_KEY+SECRET_KEY="$SECRET_KEY"} ${API_KEY+API_KEY="$API_KEY"} \
            ${DB_PASSWORD+DB_PASSWORD="$DB_PASSWORD"} ${DEBUG_MODE+DEBUG_MODE="$DEBUG_MODE"} \
            PYTHONDONTWRITEBYTECODE=1 python3 -c 'import config' ) > "$T/config.sortie" 2>&1
    then backend=accepte; else backend=refuse; fi
    verifie "${libelle} : attendu ${attendu}, backend ${backend}, scripts ${script}" \
        test "$script/$backend" = "$attendu/$attendu"
}
B=(API_KEY=cle-api DB_PASSWORD=mdp)
cas "64 hex"                         accepte "SECRET_KEY=$HEX64" "${B[@]}"
cas "32 hex (non conforme, lue)"     accepte "SECRET_KEY=$HEX32" "${B[@]}"
cas "phrase de 40 caracteres"        accepte "SECRET_KEY=une-phrase-longue-mais-non-hexadecimale1" "${B[@]}"
cas "64 hex entre guillemets"        accepte "SECRET_KEY=\"$HEX64\"" "${B[@]}"
cas "SECRET_KEY vide"                refuse  "SECRET_KEY=" "${B[@]}"
cas "SECRET_KEY absente"             refuse  "${B[@]}"
cas "SECRET_KEY d'exemple"           refuse  "SECRET_KEY=CHANGEZ_MOI_openssl_rand_hex_32" "${B[@]}"
cas "SECRET_KEY d'exemple, minuscules" refuse "SECRET_KEY=changez_moi_une_autre_valeur_d_exemple" "${B[@]}"
cas "SECRET_KEY de 31 caracteres"    refuse  "SECRET_KEY=${HEX32:1}" "${B[@]}"
cas "derniere ligne vide l'emporte"  refuse  "SECRET_KEY=$HEX64" "SECRET_KEY=" "${B[@]}"
cas "derniere ligne valide l'emporte" accepte "SECRET_KEY=courte" "SECRET_KEY=$HEX64" "${B[@]}"
cas "API_KEY vide"                   refuse  "SECRET_KEY=$HEX64" "API_KEY=" DB_PASSWORD=mdp
cas "API_KEY d'exemple"              refuse  "SECRET_KEY=$HEX64" API_KEY=CHANGEZ_MOI_openssl_rand_hex_32 DB_PASSWORD=mdp
cas "DB_PASSWORD absent"             refuse  "SECRET_KEY=$HEX64" API_KEY=cle-api
cas "DB_PASSWORD par defaut"         refuse  "SECRET_KEY=$HEX64" API_KEY=cle-api DB_PASSWORD=rootwarden_password
cas "debug, cle courte"              accepte SECRET_KEY=courte "${B[@]}" DEBUG_MODE=true
cas "debug, valeurs d'exemple"       accepte SECRET_KEY=CHANGEZ_MOI_x API_KEY=CHANGEZ_MOI_x DEBUG_MODE=True
cas "debug, SECRET_KEY vide"         refuse  "SECRET_KEY=" "${B[@]}" DEBUG_MODE=true

# valeur_env lit comme compose : guillemets, commentaire de fin, fin de ligne Windows.
printf 'A="x y" # note\nB=val # note\nC=a#b\nD=  esp  \nE=dos\r\nexport F=exp\n' > "$T/env"
for c in "A|x y" "B|val" "C|a#b" "D|esp" "E|dos" "F|exp" "ABSENTE|"; do
    verifie "valeur_env ${c%%|*} : « $(valeur_env "$T/env" "${c%%|*}") »" test "$(valeur_env "$T/env" "${c%%|*}")" = "${c#*|}"
done

# ── start.sh applique le meme refus, mais laisse arreter et lire les journaux ──
installe_faux_docker
prepare_depot_maj
ENVF="$T/install/srv-docker.env"
for cle in "" courte CHANGEZ_MOI_openssl_rand_hex_32; do
    sed -i "s/^SECRET_KEY=.*/SECRET_KEY=${cle}/" "$ENVF"
    : > "$T/docker.argv"
    joue_start -d && rc=0 || rc=$?
    verifie "start.sh, SECRET_KEY='${cle}' : refuse (rc=${rc})" test "$rc" -eq 3
    verifie "start.sh, SECRET_KEY='${cle}' : la cle est nommee" grep -q -- '- SECRET_KEY : ' "$T/start.sortie"
    refute "start.sh, SECRET_KEY='${cle}' : aucun conteneur lance" grep -qE '^compose .*\bup\b' "$T/docker.argv"
done
sed -i "s/^SECRET_KEY=.*/SECRET_KEY=courte/" "$ENVF"
joue_start logs && rc=0 || rc=$?
verifie "start.sh logs reste possible avec une cle refusee (rc=${rc})" test "$rc" -eq 0
joue_start down && rc=0 || rc=$?
verifie "start.sh down reste possible avec une cle refusee (rc=${rc})" test "$rc" -eq 0
sed -i "s/^SECRET_KEY=.*/SECRET_KEY=${HEX32}/" "$ENVF"
joue_start -d && rc=0 || rc=$?
verifie "start.sh, cle non conforme mais lue par le backend : demarre (rc=${rc})" test "$rc" -eq 0
bilan
