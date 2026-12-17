#!/usr/bin/env bash
# Audit 2026-11-24, INF-6 / INF-7 : le chart, rendu avec ses valeurs PAR DEFAUT,
# isole la base et le backend, ne monte pas le jeton du compte de service et
# applique le profil seccomp du moteur.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

HELM="$(command -v helm || echo "$HOME/.local/bin/helm")"
[ -x "$HELM" ] || { echoue "helm absent : epreuve impossible"; bilan; }
C="$RACINE/deploy/kubernetes/helm/rootwarden"

"$HELM" template rw "$C" --set imageTag=ci > "$T/rendu.yaml"
n_pol=$(grep -c '^kind: NetworkPolicy$' "$T/rendu.yaml" || true)
verifie "par defaut : deux NetworkPolicy (base, backend) — vu ${n_pol}" test "$n_pol" -eq 2
# Sans politique rendue, --show-only echoue : le fichier vide fait alors echouer
# les verifications suivantes au lieu d'interrompre l'epreuve.
"$HELM" template rw "$C" --set imageTag=ci --show-only templates/networkpolicy.yaml \
    > "$T/pol.yaml" 2> "$T/pol.err" || : > "$T/pol.yaml"
verifie "la base a une politique de SORTIE" grep -q 'policyTypes: \["Ingress", "Egress"\]' "$T/pol.yaml"
verifie "sa seule sortie est le DNS (53)" grep -q 'port: 53, protocol: UDP' "$T/pol.yaml"
n_eg=$(grep -c '^  egress:' "$T/pol.yaml" || true)
verifie "une seule regle de sortie (la base) : backend non bride — vu ${n_eg}" test "$n_eg" -eq 1
"$HELM" template rw "$C" --set imageTag=ci --set networkPolicy.enabled=false > "$T/sans.yaml"
refute "networkPolicy.enabled=false les retire (l'option reste)" grep -q '^kind: NetworkPolicy$' "$T/sans.yaml"

for gabarit in db laravel python; do
    "$HELM" template rw "$C" --set imageTag=ci --show-only "templates/${gabarit}.yaml" > "$T/${gabarit}.yaml"
    verifie "${gabarit} : automountServiceAccountToken: false" \
        grep -qxF '      automountServiceAccountToken: false' "$T/${gabarit}.yaml"
    verifie "${gabarit} : seccompProfile RuntimeDefault au niveau du pod" \
        grep -qxF '          type: RuntimeDefault' "$T/${gabarit}.yaml"
done

bilan
