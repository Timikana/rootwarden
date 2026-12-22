#!/usr/bin/env bash
# Audit 2026-11-24, INF-16 : un Ingress active sans Secret TLS est REFUSE au
# rendu (il etait produit en HTTP clair, sans un mot), sauf choix ecrit
# ingress.allowInsecure=true.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
HELM="$(command -v helm || echo "$HOME/.local/bin/helm")"
[ -x "$HELM" ] || { echoue "helm absent : epreuve impossible"; bilan; }
C="$RACINE/deploy/kubernetes/helm/rootwarden"
rend() { "$HELM" template rw "$C" --set imageTag=t --set ingress.enabled=true \
             --set ingress.host=rw.example.com "$@" --show-only templates/ingress.yaml; }

rend > "$T/sans.yaml" 2> "$T/sans.err" && rc=0 || rc=$?
verifie "sans tlsSecret : le rendu ECHOUE (rc=${rc})" test "$rc" -ne 0
verifie "sans tlsSecret : le refus nomme ingress.tlsSecret" contient "$T/sans.err" "ingress.tlsSecret est requis"
refute "sans tlsSecret : aucun Ingress produit" grep -q 'kind: Ingress' "$T/sans.yaml"

rend --set ingress.tlsSecret=rw-tls > "$T/tls.yaml" 2> "$T/tls.err" && rc=0 || rc=$?
verifie "avec tlsSecret : rendu (rc=${rc})" test "$rc" -eq 0
verifie "avec tlsSecret : bloc tls avec le Secret" grep -q 'secretName: rw-tls' "$T/tls.yaml"

rend --set ingress.allowInsecure=true > "$T/clair.yaml" 2> "$T/clair.err" && rc=0 || rc=$?
verifie "allowInsecure=true : rendu accepte, sciemment (rc=${rc})" test "$rc" -eq 0
verifie "allowInsecure=true : c'est bien un Ingress (temoin)" grep -q 'kind: Ingress' "$T/clair.yaml"
refute "allowInsecure=true : sans bloc tls" grep -q 'tls:' "$T/clair.yaml"

"$HELM" template rw "$C" --set imageTag=t > "$T/defaut.yaml" 2> "$T/defaut.err" && rc=0 || rc=$?
verifie "valeurs par defaut (Ingress desactive) : rendu inchange (rc=${rc})" test "$rc" -eq 0
verifie "values.yaml documente allowInsecure: false" grep -qE '^  allowInsecure: false' "$C/values.yaml"
bilan
