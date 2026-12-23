{{- define "rw.etiquettes" -}}
app.kubernetes.io/name: rootwarden
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "rw.selecteur" -}}
app.kubernetes.io/name: rootwarden
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .composant }}
{{- end -}}

{{- define "rw.image" -}}
{{- $img := index .root.Values.images .nom -}}
{{- $tag := $img.tag | default .root.Values.imageTag -}}
{{- if not $tag -}}{{- fail (printf "images.%s.tag ou imageTag est requis" .nom) -}}{{- end -}}
{{- printf "%s:%s" $img.repository $tag -}}
{{- end -}}

{{/*
Un pod lit ses variables au demarrage seulement. L'empreinte du Secret, relue au
`helm upgrade`, change quand preparer.sh a change une valeur : les pods sont alors
recrees. « inconnue » hors d'un cluster (helm template, GitOps) : les relancer par
`kubectl rollout restart` (docs/KUBERNETES.md).
*/}}
{{- define "rw.empreinte-secret" -}}
{{- $secret := lookup "v1" "Secret" .Release.Namespace .Values.envSecret -}}
{{- if $secret }}{{ $secret.data | toJson | sha256sum }}{{ else }}inconnue{{ end -}}
{{- end -}}

{{/*
Profil « restricted » des Pod Security Standards (audit n°2, L7-05) : non-root,
sans elevation, sans AUCUNE capacite, seccomp du moteur. Le seul ajout que le
profil admet est NET_BIND_SERVICE ; tout autre ajout fait ECHOUER le rendu.
*/}}
{{- define "rw.securite" -}}
{{- range .ajout }}
{{- if ne . "NET_BIND_SERVICE" }}{{ fail (printf "capacite %s interdite par le profil restricted" .) }}{{ end }}
{{- end -}}
allowPrivilegeEscalation: false
runAsNonRoot: true
{{- with .utilisateur }}
runAsUser: {{ . }}
runAsGroup: {{ . }}
{{- end }}
{{- if .lectureSeule }}
readOnlyRootFilesystem: true
{{- end }}
seccompProfile:
  type: RuntimeDefault
capabilities:
  drop: ["ALL"]
  {{- with .ajout }}
  add: {{ toJson . }}
  {{- end }}
{{- end -}}

{{/*
Chaque conteneur ne recoit que les secrets qu'il lit (audit 2026-11-24, INF-5).
Le Secret `envSecret` porte TOUT srv-docker.env : `envFrom` le deversait entier
dans les trois conteneurs. MySQL recoit desormais une liste d'INCLUSION (db.yaml) ;
le portail et le backend gardent `envFrom` — ils lisent des dizaines de reglages —
mais les secrets qu'ils ne lisent pas y sont ECRASES A VIDE (`env` prime sur
`envFrom`). Memes listes que docker-compose.yml ; inventaire du 2026-12-17.
*/}}
{{- define "rw.secrets.racine-mysql" -}}MYSQL_ROOT_PASSWORD{{- end -}}
{{- define "rw.secrets.banc" -}}TEST_SERVER_ROOT_PASSWORD TEST_SERVER_USER_PASSWORD INIT_SUPERADMIN_PASSWORD{{- end -}}
{{- define "rw.secrets.backend-seul" -}}ENCRYPTION_KEY OPENCVE_PASSWORD OPENCVE_TOKEN NVD_API_KEY TICKETING_TOKEN TICKETING_APP_TOKEN CHATOPS_SLACK_SIGNING_SECRET CHATOPS_TOKEN WEBHOOK_SECRET DOCKER_REGISTRY_TOKENS{{- end -}}
{{- define "rw.secrets.portail-seul" -}}APP_KEY{{- end -}}

{{/* Entrees `env` qui ecrasent a vide les noms donnes (liste separee par des espaces). */}}
{{- define "rw.env-vides" -}}
{{- range (splitList " " .) }}
- { name: {{ . }}, value: "" }
{{- end }}
{{- end -}}

{{/*
Reglages communs aux trois pods (audit 2026-11-24, INF-7). Aucun conteneur ne
parle a l'API Kubernetes : le jeton du compte de service n'a rien a faire dans
le pod, ou une execution de code le recuperait. Le profil seccomp par defaut
du moteur est celui que Docker applique deja aux memes images sous Compose.
*/}}
{{/*
Au niveau du pod : `runAsNonRoot` et, si un utilisateur est donne, l'utilisateur,
son groupe et `fsGroup` — c'est fsGroup qui rend les volumes inscriptibles par
cet utilisateur, a la place des `chown` faits en root. `OnRootMismatch` : les
droits ne sont refaits que si la racine du volume ne correspond pas, donc les
fichiers que l'application a crees (la cle privee de la plateforme, en 0600)
gardent leur mode.
*/}}
{{- define "rw.pod-securite" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  {{- with .utilisateur }}
  runAsUser: {{ . }}
  runAsGroup: {{ . }}
  fsGroup: {{ . }}
  fsGroupChangePolicy: OnRootMismatch
  {{- end }}
  {{- with .sysctls }}
  sysctls: {{ toJson . }}
  {{- end }}
  seccompProfile:
    type: RuntimeDefault
{{- end -}}
