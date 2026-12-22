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

# ── Audit n°2, L7-05 : profil « restricted » des Pod Security Standards ─────
# Lu en STRUCTURE sur le rendu par defaut : chaque conteneur ET chaque init.
"$HELM" template rw "$C" --set imageTag=ci > "$T/tout.yaml"
node "$RACINE/tests/infra/lit-yaml.js" --tous "$T/tout.yaml" > "$T/tout.json"
python3 - "$T/tout.json" > "$T/pss" <<'PY2'
import json, sys
docs = json.load(open(sys.argv[1]))
def dit(ok, libelle): print(('OK' if ok else 'ECHEC') + '\t' + libelle)
pods = [(d['metadata']['name'], d['spec']['template']['spec']) for d in docs
        if d.get('kind') in ('Deployment', 'StatefulSet', 'DaemonSet', 'Job')]
dit(len(pods) == 3, f'temoin : 3 charges de travail lues (vu {len(pods)})')
n = 0
for nom, spec in pods:
    psc = spec.get('securityContext') or {}
    dit(psc.get('runAsNonRoot') is True, f'{nom} : runAsNonRoot au niveau du pod')
    dit((psc.get('seccompProfile') or {}).get('type') == 'RuntimeDefault', f'{nom} : seccomp RuntimeDefault')
    for cle in ('hostNetwork', 'hostPID', 'hostIPC'):
        dit(not spec.get(cle), f'{nom} : pas de {cle}')
    dit(not any('hostPath' in v for v in spec.get('volumes', [])), f'{nom} : aucun volume hostPath')
    for c in spec.get('initContainers', []) + spec.get('containers', []):
        n += 1
        sc = c.get('securityContext') or {}
        cn = f"{nom}/{c['name']}"
        dit(sc.get('allowPrivilegeEscalation') is False, f'{cn} : allowPrivilegeEscalation false')
        dit(sc.get('privileged') is not True, f'{cn} : non privilegie')
        caps = sc.get('capabilities') or {}
        dit('ALL' in (caps.get('drop') or []), f'{cn} : capabilities drop ALL')
        ajout = set(caps.get('add') or [])
        dit(ajout <= {'NET_BIND_SERVICE'}, f'{cn} : aucune capacite ajoutee hors NET_BIND_SERVICE (vu {sorted(ajout)})')
        non_root = sc.get('runAsNonRoot', psc.get('runAsNonRoot'))
        uid = sc.get('runAsUser', psc.get('runAsUser'))
        dit(non_root is True and uid != 0, f'{cn} : non-root (runAsNonRoot={non_root}, runAsUser={uid})')
        if nom in ('python', 'db'):
            dit(sc.get('readOnlyRootFilesystem') is True, f'{cn} : racine en lecture seule')
dit(n >= 4, f'temoin : {n} conteneurs lus (4 attendus : laravel, attend-db, python, mysql)')
# La base ne SORT que vers le DNS : chaque port de chaque regle de sortie est 53.
for d in docs:
    if d.get('kind') == 'NetworkPolicy' and 'Egress' in d['spec'].get('policyTypes', []):
        ports = [p.get('port') for r in d['spec'].get('egress', []) for p in r.get('ports', [])]
        dit(ports and all(p == 53 for p in ports), f"NetworkPolicy {d['metadata']['name']} : sortie vers 53 seulement (vu {ports})")
        dit(all(r.get('ports') for r in d['spec'].get('egress', [])), f"NetworkPolicy {d['metadata']['name']} : aucune regle de sortie sans port")
PY2
while IFS=$'\t' read -r verdict libelle; do
    if [ "$verdict" = OK ]; then reussit "$libelle"; else echoue "$libelle"; fi
done < "$T/pss"
verifie "temoin : des verdicts PSS ont ete produits" test -s "$T/pss"
# L'option de premiere installation reste disponible, et elle seule rend du root.
"$HELM" template rw "$C" --set imageTag=ci --set python.initDroitsVolumes=true --show-only templates/python.yaml > "$T/init.yaml"
verifie "python.initDroitsVolumes=true rend l'init droits-volumes" grep -q 'name: droits-volumes' "$T/init.yaml"
refute "par defaut : aucune init droits-volumes" grep -q 'name: droits-volumes' "$T/tout.yaml"
# Proxies de confiance (lot portail, audit n°2 L4-07) : la valeur du chart
# arrive au portail ; vide, rien n'est rendu et srv-docker.env decide.
"$HELM" template rw "$C" --set imageTag=ci --set laravel.trustedProxies=192.0.2.0/24 --show-only templates/laravel.yaml > "$T/proxies.yaml"
verifie "laravel.trustedProxies rend TRUSTED_PROXIES au portail" grep -qF 'name: TRUSTED_PROXIES, value: "192.0.2.0/24"' "$T/proxies.yaml"
refute "par defaut : TRUSTED_PROXIES non rendu (srv-docker.env decide)" grep -q 'TRUSTED_PROXIES' "$T/tout.yaml"

bilan
