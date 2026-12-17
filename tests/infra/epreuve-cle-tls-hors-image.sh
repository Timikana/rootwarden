#!/usr/bin/env bash
# Audit 2026-11-24, INF-8 : aucune cle privee n'entre dans l'image du backend —
# ni copiee depuis ./backend/ssl par le contexte de construction, ni generee
# dans une couche. La cle est produite au demarrage, y compris sous Kubernetes.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

# ── 1. Le contexte de construction, MESURE par BuildKit ──────────────────────
# Un contexte jetable avec la VRAIE backend/.dockerignore et ce que l'entrypoint
# laisse dans ./backend apres un demarrage. `FROM scratch` + sortie vers un
# dossier local : aucune image creee, aucun telechargement.
docker buildx version >/dev/null 2>&1 || { echoue "docker buildx absent : epreuve impossible"; bilan; }
mkdir -p "$T/ctx/ssl" "$T/ctx/platform_ssh" "$T/ctx/routes" "$T/df"
cp "$RACINE/backend/.dockerignore" "$T/ctx/"
echo 'cle'  > "$T/ctx/ssl/srv-docker-key.pem"
echo 'cert' > "$T/ctx/ssl/srv-docker.pem"
echo 'cle'  > "$T/ctx/platform_ssh/id_ed25519"
echo 'cle'  > "$T/ctx/egaree.key"
echo 'code' > "$T/ctx/server.py"
echo 'code' > "$T/ctx/routes/ssh.py"
printf 'FROM scratch\nCOPY ./ /ctx/\n' > "$T/df/Dockerfile"
if docker buildx build -q -f "$T/df/Dockerfile" --output "type=local,dest=$T/out" "$T/ctx" > "$T/build.log" 2>&1; then
    reussit "construction de mesure : rc=0"
else
    echoue "construction de mesure impossible"; sed 's/^/          /' "$T/build.log"; bilan
fi
verifie "temoin : le code entre dans l'image (server.py)" test -f "$T/out/ctx/server.py"
verifie "temoin : les sous-dossiers de code entrent (routes/)" test -f "$T/out/ctx/routes/ssh.py"
refute "ssl/ (cle TLS de l'entrypoint) n'entre PAS dans l'image" test -e "$T/out/ctx/ssl/srv-docker-key.pem"
refute "platform_ssh/ n'entre PAS dans l'image" test -e "$T/out/ctx/platform_ssh/id_ed25519"
refute "un *.key egare n'entre PAS dans l'image" test -e "$T/out/ctx/egaree.key"

# ── 2. Aucune cle generee dans une couche ────────────────────────────────────
refute "backend/Dockerfile ne genere plus de cle (openssl req dans un RUN)" \
    grep -qE '^[^#]*openssl[[:space:]]+req' "$RACINE/backend/Dockerfile"
verifie "l'entrypoint genere la paire si elle est absente" \
    grep -q 'if \[ ! -f /app/ssl/srv-docker.pem \] || \[ ! -f /app/ssl/srv-docker-key.pem \]' "$RACINE/backend/entrypoint.sh"

# ── 3. Kubernetes : racine en lecture seule, donc /app/ssl inscriptible ──────
HELM="$(command -v helm || echo "$HOME/.local/bin/helm")"
[ -x "$HELM" ] || { echoue "helm absent : epreuve impossible"; bilan; }
"$HELM" template rw "$RACINE/deploy/kubernetes/helm/rootwarden" --set imageTag=ci \
    --show-only templates/python.yaml > "$T/python.yaml"
verifie "temoin : la racine du backend est en lecture seule" grep -q 'readOnlyRootFilesystem: true' "$T/python.yaml"
verifie "un volume inscriptible est monte sur /app/ssl" grep -q 'name: ssl, mountPath: /app/ssl' "$T/python.yaml"

bilan
