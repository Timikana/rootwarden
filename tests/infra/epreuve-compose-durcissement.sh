#!/usr/bin/env bash
# Audit n°2, L7-10 : mutants survivants du compose et des images.
#   M39b  `no-new-privileges:false` sur un service      -> restait vert
#   M42   la base publiee sur 3306 de l'hote             -> restait vert
#   M34   `ENV SECRET_KEY=...` dans une image            -> restait vert
#   M35   le backend lance hypercorn en root, sans gosu  -> restait vert
#   M59   certfile et keyfile retires de hypercorn_config -> restait vert
#
# Le compose est lu tel que Docker Compose le RESOUT (`config --format json`,
# qui ne demarre rien), profil preprod compris, durci ou non.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

mkdir -p "$T/c"
cp "$RACINE/docker-compose.yml" "$RACINE/docker-compose.prod.yml" "$T/c/"
cp "$RACINE/srv-docker.env.example" "$T/c/srv-docker.env"
( cd "$T/c" && docker compose --env-file srv-docker.env --profile preprod config --format json ) > "$T/base.json" 2> "$T/base.err"
( cd "$T/c" && docker compose --env-file srv-docker.env --profile preprod \
    -f docker-compose.yml -f docker-compose.prod.yml config --format json ) > "$T/durci.json" 2> "$T/durci.err"

python3 - "$T/base.json" "$T/durci.json" > "$T/verdicts" <<'PY'
import json, sys
def dit(ok, libelle): print(('OK' if ok else 'ECHEC') + '\t' + libelle)
# Le serveur SSH de BANC (profil preprod) execute sudo pour les tests de
# deploiement : no-new-privileges l'en empecherait. Il n'est jamais demarre
# hors du profil preprod (verifie ci-dessous).
SANS_NNP = {'test-server'}
# Seul le portail publie des ports sur l'hote.
PUBLIE = {'laravel'}
for nom_cfg, chemin in (('base', sys.argv[1]), ('durci', sys.argv[2])):
    services = json.load(open(chemin))['services']
    dit(len(services) >= 5, f'{nom_cfg} : temoin, {len(services)} services lus (profil preprod compris)')
    for nom, s in services.items():
        so = s.get('security_opt') or []
        if nom in SANS_NNP:
            dit(s.get('profiles') == ['preprod'], f'{nom_cfg} : {nom} (sans no-new-privileges) reste confine au profil preprod')
        else:
            dit('no-new-privileges:true' in so and not any(o.startswith('no-new-privileges:false') for o in so),
                f'{nom_cfg} : {nom} porte no-new-privileges:true ({so})')
        ports = [p for p in s.get('ports', []) if p.get('published')]
        if nom in PUBLIE:
            dit(len(ports) > 0, f'{nom_cfg} : temoin, {nom} publie bien ses ports ({[p["published"] for p in ports]})')
        else:
            dit(not ports, f'{nom_cfg} : {nom} ne publie aucun port sur l\'hote ({[p["published"] for p in ports]})')
PY
while IFS=$'\t' read -r verdict libelle; do
    if [ "$verdict" = OK ]; then reussit "$libelle"; else echoue "$libelle"; fi
done < "$T/verdicts"
verifie "temoin : compose a rendu les deux configurations" test -s "$T/base.json" -a -s "$T/durci.json"

# ── M34 : aucun secret fige dans une image ──────────────────────────────────
# ENV et ARG survivent dans l'image (`docker history`, `docker inspect`) : un
# secret y serait lisible par quiconque tire l'image.
git -C "$RACINE" ls-files '*Dockerfile' '*.Dockerfile' | grep -v '_deprecated/' > "$T/dockerfiles"
verifie "temoin : des Dockerfiles sont lus ($(wc -l < "$T/dockerfiles"))" test "$(wc -l < "$T/dockerfiles")" -ge 4
while IFS= read -r df; do
    awk -v f="$df" 'toupper($1) == "ENV" || toupper($1) == "ARG" {
        for (i = 2; i <= NF; i++) { n = $i; sub(/=.*/, "", n); print f ": " toupper($1) " " n }
    }' "$RACINE/$df"
done < "$T/dockerfiles" > "$T/variables"
verifie "temoin : des ENV/ARG sont lus ($(wc -l < "$T/variables"))" test -s "$T/variables"
refute "aucun ENV/ARG d'image ne porte un secret ($(grep -E ' (ENV|ARG) [A-Z_]*(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|HMAC|PRIVATE)' "$T/variables" | tr '\n' ' '))" \
    grep -qE ' (ENV|ARG) [A-Z_]*(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|HMAC|PRIVATE)' "$T/variables"

# ── M35 : lance en root, le backend DESCEND vers rootwarden ──────────────────
# L'entrypoint REEL est joue dans un conteneur jetable (alpine, sans reseau,
# /app en tmpfs) avec des faux `id`, `gosu`, `chown`, `chmod`, `openssl`,
# `hypercorn` qui consignent leurs arguments. Le regime « root » est celui
# que rend le faux `id -u` : le conteneur lui-meme tourne sous l'uid courant.
E="$T/entrypoint"; mkdir -p "$E/bin"
for outil in gosu chown chmod hypercorn; do
    printf '#!/bin/sh\necho "%s $*" >> /e/journal\n' "$outil" > "$E/bin/$outil"
done
printf '#!/bin/sh\n[ "$1" = "-u" ] && echo "$FAUX_UID"\n' > "$E/bin/id"
printf '#!/bin/sh\nexit 0\n' > "$E/bin/openssl"
chmod +x "$E/bin/"*
for uid in 0 999; do
    : > "$E/journal"
    docker run --rm --network none -u "$(id -u):$(id -g)" --tmpfs /app:mode=1777 \
        -e PATH=/e/bin:/usr/bin:/bin -e FAUX_UID="$uid" -w /app \
        -v "$E:/e" -v "$RACINE/backend/entrypoint.sh:/entrypoint.sh:ro" alpine:3 \
        sh -c 'mkdir -p /app/ssl && : > /app/ssl/srv-docker.pem && : > /app/ssl/srv-docker-key.pem && exec sh /entrypoint.sh' \
        > "$E/sortie" 2>&1 && rc=0 || rc=$?
    grep -E '^(gosu|hypercorn) ' "$E/journal" > "$E/lance" || true
    verifie "uid ${uid} : hypercorn est lance une fois (rc=${rc}, $(wc -l < "$E/lance"))" test "$(wc -l < "$E/lance")" -eq 1
    if [ "$uid" = 0 ]; then
        verifie "uid 0 : hypercorn passe par « gosu rootwarden » ($(cat "$E/lance"))" grep -qE '^gosu rootwarden hypercorn ' "$E/lance"
        verifie "uid 0 : les dossiers montes sont rendus a rootwarden" grep -qE '^chown -R rootwarden:rootwarden ' "$E/journal"
    else
        verifie "uid 999 : hypercorn direct, sans gosu ($(cat "$E/lance"))" grep -qE '^hypercorn -c file:hypercorn_config.py server:app$' "$E/lance"
        refute "uid 999 : aucun chown tente" grep -q '^chown' "$E/journal"
    fi
done

# ── M59 : le backend sert en TLS, sur le certificat que l'entrypoint produit ─
# Le portail parle au backend en https://python:5000 : sans certfile/keyfile,
# hypercorn servirait en clair et le portail ne le joindrait plus.
# La configuration est EXECUTEE (runpy),
# pas lue par motif.
python3 - "$RACINE/backend/hypercorn_config.py" > "$T/hypercorn" <<'PY2'
import runpy, sys
c = runpy.run_path(sys.argv[1])
print(c.get('certfile') or '', c.get('keyfile') or '', ' '.join(c.get('bind') or []), sep='\n')
PY2
mapfile -t HC < "$T/hypercorn"
verifie "hypercorn : certfile = certificat de l'entrypoint (vu « ${HC[0]:-} »)" test "${HC[0]:-}" = ssl/srv-docker.pem
verifie "hypercorn : keyfile = cle de l'entrypoint (vu « ${HC[1]:-} »)" test "${HC[1]:-}" = ssl/srv-docker-key.pem
verifie "temoin : l'entrypoint produit bien ces deux fichiers" \
    bash -c 'grep -q "/app/ssl/srv-docker.pem" "$1" && grep -q "/app/ssl/srv-docker-key.pem" "$1"' _ "$RACINE/backend/entrypoint.sh"
bilan
