#!/usr/bin/env bash
# Audit 2026-11-24, INF-5 : chaque conteneur ne recoit que les secrets qu'il lit,
# dans docker-compose.yml comme dans le chart Helm — et rien d'utile n'est retire.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

# Qui LIT quoi (inventaire : laravel/ hors vendor et tests, backend/ hors tests,
# entrypoints, gabarits Apache). « - » = aucun conteneur.
MATRICE="
SECRET_KEY:laravel,python
API_KEY:laravel,python
AUDIT_HMAC_KEY:laravel,python
DB_PASSWORD:laravel,python
MAIL_SMTP_PASSWORD:laravel,python
MYSQL_ROOT_PASSWORD:db
OLD_SECRET_KEY:laravel,python
ENCRYPTION_KEY:python
OPENCVE_PASSWORD:python
OPENCVE_TOKEN:python
NVD_API_KEY:python
TICKETING_TOKEN:python
TICKETING_APP_TOKEN:python
CHATOPS_SLACK_SIGNING_SECRET:python
CHATOPS_TOKEN:python
WEBHOOK_SECRET:python
DOCKER_REGISTRY_TOKENS:python
TEST_SERVER_ROOT_PASSWORD:-
TEST_SERVER_USER_PASSWORD:-
INIT_SUPERADMIN_PASSWORD:-
"

# ── 1. Docker Compose ───────────────────────────────────────────────────────
command -v docker >/dev/null && docker compose version >/dev/null 2>&1 \
    || { echoue "docker compose absent : epreuve impossible"; bilan; }
mkdir -p "$T/compose"
cp "$RACINE/docker-compose.yml" "$T/compose/"
# Fichier FACTICE : l'exemple, puis chaque secret a une valeur reconnaissable
# (la derniere definition l'emporte ; le temoin plus bas le verifie).
cp "$RACINE/srv-docker.env.example" "$T/compose/srv-docker.env"
while IFS=: read -r cle _; do
    [ -n "$cle" ] && printf '%s=VALEUR-%s\n' "$cle" "$cle" >> "$T/compose/srv-docker.env"
done <<< "$MATRICE"
docker compose -f "$T/compose/docker-compose.yml" --env-file "$T/compose/srv-docker.env" \
    --profile preprod config --format json > "$T/compose.json" 2> "$T/compose.err" \
    || { echoue "docker compose config a echoue"; sed 's/^/          /' "$T/compose.err"; bilan; }

python3 - "$T/compose.json" "$MATRICE" "$T/compose/srv-docker.env" > "$T/compose.verdict" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
matrice = dict(l.split(':', 1) for l in sys.argv[2].split() if l)
services = ('laravel', 'python', 'db')
env = {s: d['services'][s].get('environment') or {} for s in services}
for cle, lecteurs in matrice.items():
    lecteurs = [] if lecteurs == '-' else lecteurs.split(',')
    for s in services:
        v = env[s].get(cle)
        if s in lecteurs:
            ok = v == f'VALEUR-{cle}'
            print(('ok ' if ok else 'KO '), f'{s} RECOIT {cle}', '' if ok else f'(vu : {v!r})')
        else:
            ok = v in (None, '')
            print(('ok ' if ok else 'KO '), f'{s} ne recoit PAS {cle}', '' if ok else '(valeur presente)')
# Rien d'utile retire : toute cle NON secrete du fichier arrive identique aux trois.
cles = {l.split('=', 1)[0] for l in open(sys.argv[3]) if '=' in l and not l.lstrip().startswith('#')}
perdues = [(c, s) for c in sorted(cles - set(matrice)) for s in services
           if env[s].get(c) != env['laravel'].get(c) or c not in env[s]]
print('ok ' if not perdues else 'KO ', 'aucun reglage non secret retire',
      '' if not perdues else perdues[:10])
print('ok ' if len(cles - set(matrice)) > 40 else 'KO ',
      f'temoin : {len(cles - set(matrice))} reglages non secrets compares')
PY
while read -r etat reste; do
    if [ "$etat" = "ok" ]; then reussit "compose : $reste"; else echoue "compose : $reste"; fi
done < "$T/compose.verdict"

# ── 2. Chart Helm ───────────────────────────────────────────────────────────
HELM="$(command -v helm || echo "$HOME/.local/bin/helm")"
[ -x "$HELM" ] || { echoue "helm absent : epreuve impossible"; bilan; }
C="$RACINE/deploy/kubernetes/helm/rootwarden"
for gabarit in db laravel python; do
    "$HELM" template rw "$C" --set imageTag=ci --show-only "templates/${gabarit}.yaml" > "$T/helm-${gabarit}.yaml"
done
refute "helm db : plus d'envFrom (le Secret entier)" grep -qE '^ *envFrom:' "$T/helm-db.yaml"
verifie "helm laravel : garde envFrom (ses reglages)" grep -qE '^ *envFrom:' "$T/helm-laravel.yaml"
while IFS=: read -r cle lecteurs; do
    [ -n "$cle" ] || continue
    for s in laravel python; do
        vide="            - { name: ${cle}, value: \"\" }"
        if [[ ",${lecteurs}," == *",${s},"* ]]; then
            refute "helm ${s} RECOIT ${cle}" grep -qxF -- "$vide" "$T/helm-${s}.yaml"
        else
            verifie "helm ${s} ne recoit PAS ${cle}" grep -qxF -- "$vide" "$T/helm-${s}.yaml"
        fi
    done
    if [[ ",${lecteurs}," == *",db,"* ]]; then
        verifie "helm db RECOIT ${cle}" grep -q "key: ${cle}$" "$T/helm-db.yaml"
    else
        refute "helm db ne recoit PAS ${cle}" grep -q "key: ${cle}$" "$T/helm-db.yaml"
    fi
done <<< "$MATRICE"
verifie "helm python ne recoit PAS APP_KEY (cle du portail)" \
    grep -qxF '            - { name: APP_KEY, value: "" }' "$T/helm-python.yaml"
for cle in MYSQL_DATABASE MYSQL_USER MYSQL_PASSWORD; do
    verifie "helm db RECOIT ${cle}" grep -q "key: ${cle}$" "$T/helm-db.yaml"
done

bilan
