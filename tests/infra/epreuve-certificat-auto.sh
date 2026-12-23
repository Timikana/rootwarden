#!/usr/bin/env bash
# Audit n°3, P6-17 : laravel/certificat-auto.sh. Le certificat auto-signe durait
# un an sans jamais etre renouvele, alors que HSTS dure un an : un poste qui
# l'avait accepte ne pouvait plus entrer le jour de l'echeance.
# Un certificat que l'exploitant a pose n'est JAMAIS remplace.
# Joue dans l'image du portail (son openssl, son date), sans reseau.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
IMAGE=$(sed -n 's/^FROM \([^ ]*\).*/\1/p' "$RACINE/laravel/Dockerfile" | head -n 1)

cat > "$T/dedans.sh" <<'SH'
export SERVER_NAME=srv-prod CERT_INFO=/C=FR/O=MonOrganisation/CN=srv-prod
S=$CERT_INFO
cd "$(mktemp -d)"
# pose <sujet> <jours ecoules> <jours restants> [options openssl...]
pose() {
    s=$1 a=$2 b=$3; shift 3
    openssl req -x509 -nodes -newkey rsa:2048 -keyout c.pem -out c.crt -subj "$s" \
        -not_before "$(date -u -d "-$a days" +%Y%m%d%H%M%SZ)" -not_after "$(date -u -d "+$b days" +%Y%m%d%H%M%SZ)" "$@" 2>/dev/null
}
# joue <nom> <mode> : « nom|code|change ou garde|mots du message »
joue() {
    avant=$(cat c.crt c.pem 2>/dev/null | sha256sum)
    message=$(sh /certificat-auto.sh "$2" c.crt c.pem 2>&1); rc=$?
    etat=garde; [ "$avant" = "$(cat c.crt c.pem 2>/dev/null | sha256sum)" ] || etat=change
    paire=paire; [ "$(openssl x509 -in c.crt -noout -pubkey)" = "$(openssl pkey -in c.pem -pubout 2>/dev/null)" ] || paire=DEPAREILLEE
    echo "$1|$rc|$etat|$paire|$(echo "$message" | tr '\n' ' ')"
}
joue absent auto
openssl x509 -in c.crt -noout -ext subjectAltName | grep -q DNS:srv-prod && echo "san-nom|ok"
stat -c 'droits-cle|%a' c.pem
joue rejoue auto
pose "$S" 325 40;                                      joue ancien-40j auto
pose "$S" 355 10;                                      joue ancien-10j auto
pose "$S" 370 -5;                                      joue ancien-expire auto
pose "$S" 355 10 -addext 'nsComment=RootWarden - certificat automatique'; joue marque-10j auto
pose /O=Autre/CN=srv-prod 355 10;                      joue autre-sujet auto
pose "$S" 80 10;                                       joue autre-duree auto
# Signe par une autorite : jamais le notre, meme sujet et meme duree.
openssl req -x509 -nodes -newkey rsa:2048 -keyout ac.pem -out ac.crt -subj /CN=Autorite 2>/dev/null
pose "$S" 355 10 -CA ac.crt -CAkey ac.pem;             joue signe-par-une-ac auto
pose "$S" 355 10;                                      joue fourni-10j fourni
pose "$S" 10 355;                                      joue fourni-355j fourni
# Renouvellement impossible (openssl refuse le sujet) : l'ancien reste en service.
pose "$S" 355 10 -addext 'nsComment=RootWarden - certificat automatique'
CERT_INFO=illisible; export CERT_INFO;                 joue echec auto
ls | grep neuf && echo "reste|neuf"
export SERVER_NAME=192.0.2.10 CERT_INFO=/CN=x; rm -f c.crt c.pem; joue adresse auto
openssl x509 -in c.crt -noout -ext subjectAltName | grep -q 'IP Address:192.0.2.10' && echo "san-ip|ok"
SH
docker run --rm --network none -v "$T/dedans.sh:/dedans.sh:ro" \
    -v "$RACINE/laravel/certificat-auto.sh:/certificat-auto.sh:ro" --entrypoint sh "$IMAGE" /dedans.sh > "$T/sortie" 2>"$T/erreurs" || true

attendu() { verifie "$1 : $2 (vu « $(grep "^$1|" "$T/sortie" | cut -c1-150) »)" grep -qE "^$1\|$2" "$T/sortie"; }
attendu absent          '10\|change\|paire'
attendu san-nom         ok
attendu san-ip          ok
attendu droits-cle      600
attendu rejoue          '0\|garde\|paire\| *$'
attendu ancien-40j      '0\|garde.*Il sera remplace'
attendu ancien-10j      '10\|change\|paire.*RENOUVELE'
attendu ancien-expire   '10\|change\|paire.*RENOUVELE'
attendu marque-10j      '10\|change\|paire.*RENOUVELE'
attendu autre-sujet     '0\|garde.*ne le remplace pas'
attendu autre-duree     '0\|garde.*ne le remplace pas'
attendu signe-par-une-ac '0\|garde.*ne le remplace pas'
attendu fourni-10j      '0\|garde.*ne le remplace pas'
attendu fourni-355j     '0\|garde\|paire\| *$'
attendu echec           '0\|garde\|paire.*ECHOUE'
refute "aucun fichier de travail oublie" grep -q '^reste|' "$T/sortie"
bilan
