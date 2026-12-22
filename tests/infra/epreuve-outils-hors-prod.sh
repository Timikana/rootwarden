#!/usr/bin/env bash
# Audit 2026-11-24, INF-14 : les outils de developpement n'entrent pas en
# production — pytest/pytest-cov hors de l'image du backend, `composer install
# --no-dev` en production — et requirements.in suit requirements.txt.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
B="$RACINE/backend"

# ── 1. Python : requirements.txt sans outils de test ─────────────────────────
noms() { sed -e 's/#.*//' -e 's/[<>=!~;[ ].*//' "$1" | tr 'A-Z_' 'a-z-' | grep -v '^$' | sort -u; }
noms "$B/requirements.txt" > "$T/txt"
verifie "temoin : requirements.txt lu ($(wc -l < "$T/txt") paquets)" test "$(wc -l < "$T/txt")" -ge 10
for outil in pytest pytest-cov ruff coverage; do
    refute "requirements.txt (image de production) ne porte pas ${outil}" grep -qx "$outil" "$T/txt"
done
verifie "requirements-dev.txt existe" test -f "$B/requirements-dev.txt"
for outil in pytest pytest-cov ruff; do
    verifie "requirements-dev.txt fixe ${outil}" grep -qE "^${outil}==[0-9]" "$B/requirements-dev.txt"
done
noms "$B/requirements.in" > "$T/in"
verifie "requirements.in et requirements.txt nomment les memes paquets ($(comm -3 "$T/in" "$T/txt" | tr -d '\t' | tr '\n' ' '))" \
    cmp -s "$T/in" "$T/txt"

# ── 2. Le Dockerfile n'installe les outils QUE sur demande ───────────────────
verifie "Dockerfile : ARG OUTILS_TEST=0 par defaut" grep -qx 'ARG OUTILS_TEST=0' "$B/Dockerfile"
grep -n 'requirements-dev' "$B/Dockerfile" | grep 'pip install' > "$T/dev" || true
verifie "Dockerfile : requirements-dev.txt est installe quelque part (temoin)" test -s "$T/dev"
refute "Dockerfile : toute installation de requirements-dev.txt est conditionnee a OUTILS_TEST" \
    grep -v 'OUTILS_TEST' "$T/dev"
# Le compose transmet la variable de srv-docker.env a la construction.
mkdir -p "$T/compose"
cp "$RACINE/docker-compose.yml" "$T/compose/"
cp "$RACINE/srv-docker.env.example" "$T/compose/srv-docker.env"
( cd "$T/compose" && docker compose --env-file srv-docker.env config --format json ) > "$T/c0.json" 2> "$T/c0.err"
sed -i 's/^OUTILS_TEST=.*/OUTILS_TEST=1/' "$T/compose/srv-docker.env"
( cd "$T/compose" && docker compose --env-file srv-docker.env config --format json ) > "$T/c1.json" 2> "$T/c1.err"
arg() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["services"]["python"]["build"].get("args",{}).get("OUTILS_TEST","<absent>"))' "$1"; }
verifie "compose : image de production par defaut (OUTILS_TEST=$(arg "$T/c0.json"))" test "$(arg "$T/c0.json")" = "0"
verifie "compose : OUTILS_TEST=1 dans srv-docker.env arrive a la construction" test "$(arg "$T/c1.json")" = "1"

# ── 3. Le predicat composer ──────────────────────────────────────────────────
P="$RACINE/laravel/options-composer.sh"
opts() {   # opts <dossier> [VAR=valeur...] : sortie du predicat, environnement maitrise
    local d="$1"; shift
    ( cd "$d" && env -i PATH=/usr/bin:/bin "$@" sh "$P" )
}
mkdir -p "$T/sans-env" "$T/env-prod" "$T/env-local"
printf 'APP_NAME=x\nAPP_ENV=production\n' > "$T/env-prod/.env"
printf 'APP_ENV="local"\n' > "$T/env-local/.env"
cas() {    # cas "<libelle>" <attendu: dev|nodev> <dossier> [VAR=valeur...]
    local libelle="$1" attendu="$2"; shift 2
    local o; o=$(opts "$@" 2>&1 || true)
    if [ "$attendu" = nodev ]; then verifie "$libelle -> --no-dev ($o)" grep -q -- '--no-dev' <<< "$o"
    else verifie "$libelle -> dependances de dev gardees ($o)" bash -c '[[ "$1" == *--no-interaction* && "$1" != *--no-dev* ]]' _ "$o"; fi
}
cas "APP_ENV=production (environnement)"      nodev "$T/sans-env" APP_ENV=production
cas "APP_ENV=local (environnement)"           dev   "$T/sans-env" APP_ENV=local
cas "APP_ENV=staging (valeur inconnue)"       nodev "$T/sans-env" APP_ENV=staging
cas ".env APP_ENV=production"                 nodev "$T/env-prod"
cas ".env APP_ENV=\"local\" (entre guillemets)" dev  "$T/env-local"
cas "pas de .env, DEBUG_MODE=true"            dev   "$T/sans-env" DEBUG_MODE=true
cas "pas de .env, pas de DEBUG_MODE"          nodev "$T/sans-env"
cas "l'environnement prime sur le .env"       dev   "$T/env-prod" APP_ENV=local

# ── 4. L'entrypoint ET maj.sh passent par le predicat ────────────────────────
E="$RACINE/laravel/docker-entrypoint.sh"
verifie "entrypoint : options lues dans options-composer.sh" grep -q 'sh ./options-composer.sh' "$E"
refute "entrypoint : plus de composer install aux options en dur" \
    grep -qE '^\s*composer install --' "$E"
installe_faux_docker
cat > "$T/conteneur/bin/composer" <<'FAUX'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAUX_T/composer.journal"
echo "Nothing to install, update or remove"
FAUX
chmod +x "$T/conteneur/bin/composer"
prepare_depot_maj
conteneur_env APP_ENV=production
FAUX_PS=rootwarden_laravel joue_maj && rc=0 || rc=$?
verifie "maj.sh (APP_ENV=production) va au bout (rc=${rc})" test "$rc" -eq 0
verifie "maj.sh (APP_ENV=production) : composer --dry-run avec --no-dev" \
    grep -q -- 'install --dry-run .*--no-dev' "$T/composer.journal"
: > "$T/conteneur/env"; : > "$T/composer.journal"
conteneur_env APP_ENV=local
FAUX_PS=rootwarden_laravel joue_maj && rc=0 || rc=$?
verifie "maj.sh (APP_ENV=local) : composer appele (temoin)" grep -q -- 'install --dry-run' "$T/composer.journal"
refute "maj.sh (APP_ENV=local) : dependances de dev gardees" grep -q -- '--no-dev' "$T/composer.journal"

bilan
