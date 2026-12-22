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

{{/* Sans capacites, sans elevation : comme docker-compose.prod.yml. */}}
{{- define "rw.securite" -}}
allowPrivilegeEscalation: false
capabilities:
  drop: ["ALL"]
  add: {{ toJson .ajout }}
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
{{- define "rw.secrets.backend-seul" -}}OLD_SECRET_KEY ENCRYPTION_KEY OPENCVE_PASSWORD OPENCVE_TOKEN NVD_API_KEY TICKETING_TOKEN TICKETING_APP_TOKEN CHATOPS_SLACK_SIGNING_SECRET CHATOPS_TOKEN WEBHOOK_SECRET DOCKER_REGISTRY_TOKENS{{- end -}}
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
{{- define "rw.pod-securite" -}}
automountServiceAccountToken: false
securityContext:
  seccompProfile:
    type: RuntimeDefault
{{- end -}}
