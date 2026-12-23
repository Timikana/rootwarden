#!/bin/sh
# certificat-auto.sh - Le certificat TLS du portail : le generer, le renouveler, ou prevenir.
#
#   rootwarden-certificat-auto auto   <certificat> <cle>   SSL_MODE=auto
#   rootwarden-certificat-auto fourni <certificat>         SSL_MODE=custom : previent, ne touche a rien
#
# Appele par l'entrypoint au demarrage, puis une fois par jour : un certificat
# expire bloque les navigateurs qui ont retenu HSTS, sans contournement possible.
#
# Seul un certificat genere ICI est remplace. Celui que l'exploitant aurait pose
# sous le meme nom ne donne lieu qu'a un avertissement.
#
# Sortie : 0 rien de change, 10 certificat (re)genere, 1 aucun certificat utilisable.
set -u

PREVENIR_JOURS=60
RENOUVELER_JOURS=15
MARQUE="RootWarden - certificat automatique"

mode="${1:-}"; crt="${2:-}"; cle="${3:-}"
nom="${SERVER_NAME:-localhost}"
sujet="${CERT_INFO:-/C=FR/ST=IDF/L=Paris/O=RootWarden/OU=IT/CN=${nom}}"

dit() { echo "[laravel] $*" >&2; }
expire_sous() { ! openssl x509 -in "$crt" -noout -checkend "$(($1 * 86400))" >/dev/null 2>&1; }
echeance() { openssl x509 -in "$crt" -noout -enddate 2>/dev/null | cut -d= -f2; }

genere() {
    # Une adresse ou un nom : sans SAN, un navigateur refuse le certificat meme
    # une fois place dans son magasin de confiance.
    case "$nom" in
        *:*) san="IP:$nom" ;;
        *[!0-9.]*) san="DNS:$nom" ;;
        *) san="IP:$nom" ;;
    esac
    # A cote puis renomme : un echec laisse l'ancien en service.
    if ! openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "${cle}.neuf" -out "${crt}.neuf" -subj "$sujet" \
            -addext "subjectAltName=${san}" -addext "nsComment=${MARQUE}" 2>/dev/null; then
        rm -f -- "${cle}.neuf" "${crt}.neuf"
        return 1
    fi
    chmod 600 "${cle}.neuf"
    mv -f -- "${cle}.neuf" "$cle" && mv -f -- "${crt}.neuf" "$crt"
}

# genere_ici : la marque, ou — pour ceux d'avant la marque — auto-signe, d'une
# duree de 365 jours exactement, et au sujet que l'entrypoint donnerait.
genere_ici() {
    texte=$(openssl x509 -in "$crt" -noout -text 2>/dev/null) || return 1
    case "$texte" in *"$MARQUE"*) return 0 ;; esac
    s=$(openssl x509 -in "$crt" -noout -subject -nameopt compat 2>/dev/null | sed 's/^subject= *//')
    e=$(openssl x509 -in "$crt" -noout -issuer -nameopt compat 2>/dev/null | sed 's/^issuer= *//')
    [ -n "$s" ] && [ "$s" = "$e" ] && [ "/${s#/}" = "/${sujet#/}" ] || return 1
    debut=$(date -d "$(openssl x509 -in "$crt" -noout -startdate | cut -d= -f2)" +%s 2>/dev/null) || return 1
    fin=$(date -d "$(echeance)" +%s 2>/dev/null) || return 1
    [ "$((fin - debut))" -eq 31536000 ]
}

case "$mode" in
    fourni)
        if expire_sous "$PREVENIR_JOURS"; then
            dit "⚠ le certificat fourni ($crt) expire le $(echeance). RootWarden ne le remplace pas : a renouveler avant cette date."
        fi
        exit 0 ;;
    auto) ;;
    *) dit "certificat-auto.sh : mode inconnu '${mode}'"; exit 1 ;;
esac

if [ ! -f "$crt" ] || [ ! -f "$cle" ]; then
    dit "certificat auto-signe absent, generation : ${crt}"
    genere || { dit "ERREUR : generation du certificat impossible (${crt})"; exit 1; }
    exit 10
fi
if ! expire_sous "$PREVENIR_JOURS"; then exit 0; fi
if ! genere_ici; then
    dit "⚠ le certificat ${crt} expire le $(echeance). RootWarden ne l'a pas genere, il ne le remplace pas : a renouveler avant cette date."
    exit 0
fi
if ! expire_sous "$RENOUVELER_JOURS"; then
    dit "⚠ le certificat auto-signe ${crt} expire le $(echeance). Il sera remplace ${RENOUVELER_JOURS} jours avant :"
    dit "  les postes qui l'ont dans leur magasin de confiance devront recevoir le nouveau (OPERATIONS.md, « Certificat du portail »)."
    exit 0
fi
ancienne=$(echeance)
if ! genere; then
    dit "⚠ le certificat auto-signe expire le ${ancienne} et son renouvellement a ECHOUE (dossier non inscriptible ?)"
    exit 0
fi
dit "⚠ certificat auto-signe RENOUVELE (l'ancien expirait le ${ancienne}), nouvelle echeance : $(echeance)."
dit "  Les postes qui avaient l'ancien dans leur magasin de confiance doivent recevoir ${crt}."
exit 10
