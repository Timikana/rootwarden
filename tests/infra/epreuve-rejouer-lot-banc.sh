#!/usr/bin/env bash
# Audit n°2, L7-23 : scripts/rejouer-lot.sh refuse une pile qui n'est pas un
# banc d'essai AVANT tout geste — demarrage du profil preprod, remise a zero
# des compteurs de connexion de TOUS les comptes.
#
# Le script est joue tel quel (copie dans une racine jetable), avec le faux
# docker de commun.sh et une couche qui repond a `docker inspect` par
# l'environnement du portail choisi par le cas. Une option inconnue (`--zzz`)
# arrete le script juste APRES ses prealables : rc=2 et « option inconnue »
# prouvent que la garde a laisse passer, sans qu'aucune suite ne soit jouee.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker

R="$T/racine"
mkdir -p "$R/scripts" "$R/tests/e2e" "$R/laravel"
cp "$RACINE/scripts/rejouer-lot.sh" "$R/scripts/"
cp "$RACINE/tests/e2e/lib-identifiants.mjs" "$R/tests/e2e/"
mkdir -p "$T/bin2"
cat > "$T/bin2/docker" <<FAUX
#!/usr/bin/env bash
if [ "\${1:-}" = inspect ]; then
    printf '%s\n' "\$*" >> "$T/docker.argv"
    [ "\${FAUX_PORTAIL:-absent}" = absent ] && exit 1
    printf '%b' "\$FAUX_PORTAIL"; exit 0
fi
exec "$T/bin/docker" "\$@"
FAUX
# Banc d'essai ABSENT de `docker ps` : si la garde laisse passer, le script
# demande `compose ... up` (au faux docker) — c'est le geste que l'on guette.
# `sleep` est neutralise : le script attend 8 s apres ce demarrage.
printf '#!/bin/sh\nexit 0\n' > "$T/bin2/sleep"
chmod +x "$T/bin2/docker" "$T/bin2/sleep"

# Le script interroge `node` des son premier prealable (identifiants du banc).
# Sur un runner, node n'est pas dans /usr/bin : sans son repertoire dans le
# PATH, le script s'arretait AVANT la garde et l'epreuve ne mesurait rien.
_node=$(command -v node) || { echo "   ECHEC node introuvable : l'epreuve ne peut rien mesurer"; exit 1; }
DIR_NODE=$(dirname "$_node")

# joue <env-du-conteneur|absent> [contenu de laravel/.env]
joue() {
    : > "$T/docker.argv"
    rm -f -- "$R/laravel/.env"
    [ $# -lt 2 ] || printf '%b' "$2" > "$R/laravel/.env"
    env -i PATH="$T/bin2:$T/bin:$DIR_NODE:/usr/bin:/bin" HOME="$T" FAUX_PS= \
        FAUX_PORTAIL="$1" LOT_JOURNAUX="$T/journaux" E2E_BANC_FICHIER="$T/absent.env" \
        E2E_TEST_PASS=x E2E_TOTP_RW_TEST_USER=x E2E_TOTP_RW_TEST_ADMIN=x \
        E2E_TOTP_RW_TEST_SUPER=x E2E_PROD_NOM=x E2E_PROD_IP=192.0.2.1 \
        bash "$R/scripts/rejouer-lot.sh" --zzz < /dev/null > "$T/sortie" 2>&1 && rc=0 || rc=$?
}
gestes() { grep -E '^(compose|exec)' "$T/docker.argv" || true; }

refuse() {   # libelle, puis les arguments de joue
    local lib="$1"; shift
    joue "$@"
    verifie "${lib} : refuse (rc=${rc})" test "$rc" -eq 1
    verifie "${lib} : le refus est enonce" grep -q "N'EST PAS UN BANC\|absent ou illisible" "$T/sortie"
    verifie "${lib} : aucun geste (ni compose, ni exec : $(gestes | tr '\n' ' '))" test -z "$(gestes)"
    verifie "${lib} : temoin, le portail a bien ete interroge" grep -q '^inspect' "$T/docker.argv"
}
passe() {
    local lib="$1"; shift
    joue "$@"
    verifie "${lib} : la garde laisse passer (rc=${rc}, attendu 2 sur --zzz)" test "$rc" -eq 2
    verifie "${lib} : arrete sur l'option, apres les prealables" grep -q 'option inconnue : --zzz' "$T/sortie"
    verifie "${lib} : temoin, le geste guette a bien lieu (compose up du banc)" grep -qE '^compose .*preprod.* up' "$T/docker.argv"
}

refuse "portail absent"                    absent
refuse "production, sans drapeau"          'APP_ENV=production\nPATH=/usr/bin\n'
refuse "drapeau de banc pose en production" 'APP_ENV=production\nRW_COMPTES_DE_BANC=1\n'
refuse "drapeau a 0"                       'RW_COMPTES_DE_BANC=0\n'
refuse "drapeau a false"                   'RW_COMPTES_DE_BANC=false\n'
refuse "drapeau absent, APP_ENV=local"     'APP_ENV=local\n'
refuse "production dans laravel/.env"      'RW_COMPTES_DE_BANC=1\n' 'APP_ENV=production\n'
passe  "banc : drapeau dans le conteneur"  'RW_COMPTES_DE_BANC=1\nAPP_ENV=banc\n'
passe  "banc : drapeau, APP_ENV dans .env" 'RW_COMPTES_DE_BANC=1\n' 'APP_ENV=local\n'
passe  "banc : drapeau dans laravel/.env"  'PATH=/usr/bin\n' 'APP_ENV=local\nRW_COMPTES_DE_BANC=true\n'
# Le conteneur l'emporte sur .env, comme pour Laravel.
refuse "conteneur en production, .env en local" 'APP_ENV=production\nRW_COMPTES_DE_BANC=1\n' 'APP_ENV=local\n'
bilan
