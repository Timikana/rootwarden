#!/usr/bin/env bash
# Audit n°3, P6-18 : un pod lit ses variables au demarrage. Apres preparer.sh, un
# `helm upgrade` doit recreer le portail et le backend si une valeur a change, et
# ne rien recreer sinon. Le Secret est servi par une fausse API Kubernetes locale.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
HELM="$(command -v helm || echo "$HOME/.local/bin/helm")"
[ -x "$HELM" ] || { echoue "helm absent : epreuve impossible"; bilan; }
C="$RACINE/deploy/kubernetes/helm/rootwarden"
cat > "$T/api.py" <<'PY'
import http.server,json,sys,base64
VAL=sys.argv[2]; PORT=sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def do_GET(self):
        p=self.path.split('?')[0]
        r=lambda n,ns,k:{'name':n,'singularName':'','namespaced':ns,'kind':k,'verbs':['get','list','create','patch','delete']}
        d={'/version':{'major':'1','minor':'34','gitVersion':'v1.34.0'},
           '/api':{'kind':'APIVersions','versions':['v1']},
           '/apis':{'kind':'APIGroupList','apiVersion':'v1','groups':[{'name':g,'versions':[{'groupVersion':g+'/v1','version':'v1'}],'preferredVersion':{'groupVersion':g+'/v1','version':'v1'}} for g in('apps','networking.k8s.io')]},
           '/api/v1':{'kind':'APIResourceList','groupVersion':'v1','resources':[r('secrets',True,'Secret'),r('services',True,'Service'),r('persistentvolumeclaims',True,'PersistentVolumeClaim')]},
           '/apis/apps/v1':{'kind':'APIResourceList','groupVersion':'apps/v1','resources':[r('deployments',True,'Deployment'),r('statefulsets',True,'StatefulSet')]},
           '/apis/networking.k8s.io/v1':{'kind':'APIResourceList','groupVersion':'networking.k8s.io/v1','resources':[r('networkpolicies',True,'NetworkPolicy'),r('ingresses',True,'Ingress')]},
           '/api/v1/namespaces/essai/secrets/rootwarden-env':{'apiVersion':'v1','kind':'Secret','metadata':{'name':'rootwarden-env','namespace':'essai'},'data':{'SECRET_KEY':base64.b64encode(VAL.encode()).decode()}}}.get(p)
        self.send_response(200 if d else 404); self.send_header('Content-Type','application/json'); self.end_headers()
        self.wfile.write(json.dumps(d or {'kind':'Status','apiVersion':'v1','status':'Failure','reason':'NotFound','code':404}).encode())
s=http.server.HTTPServer(('127.0.0.1',0),H)
open(PORT,'w').write(str(s.server_port))
s.serve_forever()
PY

# empreintes <valeur du secret> : « deploiement empreinte », tels que rendus.
empreintes() {
    rm -f -- "$T/port"
    python3 -I "$T/api.py" "$T/port" "$1" & local api=$! rc=0 i
    for i in $(seq 1 50); do [ -s "$T/port" ] && break; sleep 0.1; done
    cat > "$T/kubeconfig" <<K
apiVersion: v1
kind: Config
clusters: [{name: m, cluster: {server: "http://127.0.0.1:$(cat "$T/port")"}}]
contexts: [{name: m, context: {cluster: m, user: m}}]
current-context: m
users: [{name: m, user: {}}]
K
    "$HELM" --kubeconfig "$T/kubeconfig" template rw "$C" -n essai --set imageTag=ci \
        --dry-run=server --disable-openapi-validation > "$T/rendu.yaml" 2> "$T/rendu.err" || rc=$?
    kill "$api" 2>/dev/null; wait "$api" 2>/dev/null || true
    [ "$rc" -eq 0 ] || { cat "$T/rendu.err" >&2; return 1; }
    awk '/^kind:/{k=$2} /^  name:/{n=$2} /empreinte-secret:/{print k, n, $2}' "$T/rendu.yaml"
}
un=$(empreintes un); encore=$(empreintes un); deux=$(empreintes deux)
verifie "le portail et le backend portent l'empreinte du Secret ($(wc -l <<< "$un") pods)" \
    test "$(cut -d' ' -f1,2 <<< "$un" | sort | tr '\n' ';')" = "Deployment laravel;Deployment python;"
refute "l'empreinte est calculee, pas « inconnue »" grep -q inconnue <<< "$un"
verifie "Secret inchange : rien a recreer" test "$un" = "$encore"
refute "Secret change : les pods sont recrees" test "$un" = "$deux"
refute "aucune valeur du Secret dans le rendu" grep -qE "dW4=|ZGV1eA==" "$T/rendu.yaml"
verifie "hors cluster : le rendu passe encore" \
    bash -c '"$1" template rw "$2" --set imageTag=ci | grep -q "empreinte-secret: \"inconnue\""' _ "$HELM" "$C"
bilan
