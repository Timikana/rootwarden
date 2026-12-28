# RootWarden sur Kubernetes

RootWarden s'installe de deux façons, qui coexistent :

| | Docker Compose | Kubernetes |
|---|---|---|
| Fichiers | `docker-compose.yml`, `maj.sh` | `deploy/kubernetes/` |
| Code | monté depuis le disque | dans les images |
| Configuration | `srv-docker.env` | le même fichier, converti en Secret |
| Mise à jour | `./maj.sh --release` | nouvelles images, `helm upgrade` |

Rien de ce qui suit ne change le fonctionnement sous Docker Compose.

## Ce qui est déployé

- `db` : MySQL 9.7 (StatefulSet, un volume de 10 Gi par défaut). `mysql/init.sql` est joué au
  premier démarrage, volume vide.
- `python` : le backend (Hypercorn, 4 workers). Racine en lecture seule, comme
  `docker-compose.prod.yml`. Deux volumes conservés même après `helm uninstall` :
  `rootwarden-platform-ssh` (la paire de clés de la plateforme) et `rootwarden-backups`.
- `laravel` : le portail (Apache). HTTPS sur le port 443, avec un certificat auto-signé, un
  certificat fourni, ou derrière un Ingress qui termine le TLS.

Les Services s'appellent `db`, `python` et `laravel`, comme les services Compose :
`DB_HOST=db` et `BACKEND_INTERNAL_URL=https://python:5000` restent valables.

## Installer

Outils : `docker`, `kubectl`, `helm` (v3 ou v4), et un registre d'images joignable par le cluster.

```sh
# 1. Images (étiquette par défaut : le commit court)
REGISTRE=registry.example.com/rootwarden/ POUSSER=1 deploy/kubernetes/construire-images.sh v1.0.0

# 2. Secret et ConfigMap, depuis le fichier d'environnement de Docker Compose
deploy/kubernetes/preparer.sh /chemin/vers/srv-docker.env rootwarden

# 3. Chart
helm upgrade --install rw deploy/kubernetes/helm/rootwarden -n rootwarden \
  --set imageTag=v1.0.0 \
  --set images.laravel.repository=registry.example.com/rootwarden/rootwarden-laravel \
  --set images.python.repository=registry.example.com/rootwarden/rootwarden-python

# 4. Premier compte (installation neuve) : le mot de passe s'affiche une seule fois
kubectl -n rootwarden exec deploy/laravel -- php artisan rootwarden:premier-compte
```

`preparer.sh` résout les renvois du fichier (`MYSQL_DATABASE=${DB_NAME}`) comme Docker Compose,
car `kubectl` ne le fait pas. Il ajoute une `APP_KEY` : celle du fichier si elle y est, sinon celle
du Secret existant, sinon une nouvelle. Relancer le script ne change donc jamais la clé : en changer
déconnecterait tout le monde et rendrait illisible ce que Laravel a chiffré.

Adapter `APP_URL` et `LARAVEL_HTTPS_PORT` à l'adresse publique du portail (port 443 derrière un
Ingress).

## Changer un réglage ou un secret

Un pod lit ses variables au démarrage. Modifier le Secret seul ne change rien aux pods en service.

```sh
# 1. Mettre le Secret à jour depuis le fichier modifié
deploy/kubernetes/preparer.sh /chemin/vers/srv-docker.env rootwarden

# 2. Recréer les pods qui le lisent
kubectl -n rootwarden rollout restart deployment/python deployment/laravel

# 3. Vérifier
kubectl -n rootwarden rollout status deployment/python
kubectl -n rootwarden rollout status deployment/laravel
```

- `helm upgrade` fait l'étape 2 tout seul : le chart porte une empreinte du Secret, et recrée
  `python` et `laravel` si une valeur a changé. Avec un outil GitOps qui rend le chart hors du
  cluster, l'empreinte vaut « inconnue » : faites toujours l'étape 2.
- La base n'est pas recréée. `MYSQL_*` ne sert qu'à sa première initialisation : changer
  `DB_PASSWORD` demande aussi de changer le mot de passe du compte dans MySQL.
- Retour arrière : remettre l'ancienne valeur dans le fichier, puis refaire les trois étapes.

**Certificat auto-signé** (`sslMode: auto`) : il vit dans le pod. Chaque nouveau pod en génère un
autre. Pour un certificat stable, utilisez `sslMode: custom` avec `laravel.tlsSecret`, ou un Ingress.
Un certificat fourni n'est pas renouvelé par RootWarden : le portail avertit dans son journal 60 jours
avant l'échéance.

## Exposer le portail

Sans Ingress : `kubectl -n rootwarden port-forward svc/laravel 8443:443`.

Avec ingress-nginx, le portail servant HTTPS :

```yaml
ingress:
  enabled: true
  className: nginx
  host: rootwarden.example.com
  tlsSecret: rootwarden-tls
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-buffering: "off"      # flux en direct (SSE)
    nginx.ingress.kubernetes.io/proxy-read-timeout: "900"   # BACKEND_TIMEOUT_FLUX
```

**Proxies de confiance** : derrière l'Ingress, toutes les requêtes arrivent de l'adresse du
contrôleur. Renseigner `laravel.trustedProxies` (ou `TRUSTED_PROXIES` dans `srv-docker.env`) avec
le réseau des pods du contrôleur d'Ingress, par exemple `--set laravel.trustedProxies=192.0.2.0/24`.
Sans lui, les compteurs par adresse (connexion, second facteur, réinitialisation) deviennent
globaux et les journaux portent l'adresse du relais. Vide par défaut : un portail exposé
directement ne doit croire aucun `X-Forwarded-For`.

`ingress.tlsSecret` est **requis** : sans lui, `helm template`/`install` échoue au lieu de
rendre un Ingress en HTTP clair. Seul `ingress.allowInsecure=true` lève ce refus — à réserver
au TLS terminé *avant* l'Ingress (répartiteur externe).

`laravel.sslMode=disabled` sert le portail en HTTP. À réserver au cas où l'Ingress termine le TLS
et où le trafic interne au cluster est considéré comme sûr.

## Réseau

- Le backend ouvre des sessions SSH vers les machines du parc : ses pods doivent les joindre
  (port 22, ou le port de chaque machine). Ne pas lui imposer de règle de sortie qui le bloque.
- `networkPolicy.enabled` (**actif par défaut**) limite la base au portail et au backend, et le
  backend au portail, comme le réseau `internal` de Docker Compose. La base ne sort que vers le DNS.
  Le portail et le backend gardent leur sortie libre (SSH vers le parc, OpenCVE, NVD, suivi de sécurité Debian, SMTP,
  webhooks, ticketing, HIBP : adresses et ports configurables). Sans greffon réseau qui applique
  les NetworkPolicy, elles sont créées et restent sans effet.
- Les pods ne montent pas le jeton du compte de service (`automountServiceAccountToken: false`) et
  tournent sous le profil seccomp `RuntimeDefault`.

## Profil restricted

Les trois pods satisfont le profil **restricted** des Pod Security Standards (audit n°2, L7-05) :
l'espace de noms peut porter `pod-security.kubernetes.io/enforce: restricted`.

| Pod | Utilisateur | Racine en lecture seule | Particularité |
|---|---|---|---|
| `python` | 999 (`rootwarden`) | oui | l'entrypoint ne fait ni `chown` ni `gosu` quand il démarre déjà non-root |
| `db` | 999 (`mysql`) | oui | `/var/run/mysqld` et `/tmp` en `emptyDir` |
| `laravel` | 33 (`www-data`) | non | sysctl `net.ipv4.ip_unprivileged_port_start=0` pour écouter sur 80/443 sans capacité |

Pour chaque conteneur : `runAsNonRoot`, `allowPrivilegeEscalation: false`, toutes les capacités
retirées (`drop: [ALL]`), seccomp `RuntimeDefault`. Les volumes reçoivent le groupe du pod
(`fsGroup`, `fsGroupChangePolicy: OnRootMismatch`).

- **Image du portail** : le code appartient à root et n'est pas inscriptible par `www-data`. Seuls
  `storage/`, `bootstrap/cache/`, le vhost généré et `/var/www/certs` le sont. Sa racine n'est
  pas en lecture seule : l'entrypoint écrit le vhost et le certificat au démarrage.
- **Le sysctl** `net.ipv4.ip_unprivileged_port_start` fait partie des sysctls « sûrs » (Kubernetes
  ≥ 1.22). Un cluster qui le refuse ne démarre pas le pod `laravel` : l'événement le nomme.
- **`python.initDroitsVolumes`** (défaut `false`) ajoute un conteneur d'initialisation **root** qui
  remet les droits des volumes. Il sort du profil restricted : à réserver à un volume que `fsGroup`
  ne suffit pas à rendre inscriptible. Si la racine du volume `rootwarden-platform-ssh` n'appartient
  pas à 999, le backend l'écrit en avertissement et continue : la clé privée, elle, est toujours en
  mode 600.
- **Premier compte** : l'image tourne déjà en `www-data`, d'où le `kubectl exec ... php artisan`
  sans `runuser` (qui exigerait root).
- Sous Docker Compose, rien ne change : le portail y démarre en root (il remet les droits des
  dossiers montés depuis l'hôte, puis Apache sert en `www-data`), le backend descend vers
  `rootwarden` par `gosu`.

## Plusieurs replicas

- **Backend** : le planificateur prend un verrou MySQL (`GET_LOCK`). Un seul processus exécute les
  tâches planifiées, quel que soit le nombre de workers ou de pods. Mais la paire de clés et les
  sauvegardes sont sur des volumes ReadWriteOnce : au-delà d'un replica, il faut un stockage
  ReadWriteMany.
- **Portail** : les sessions sont des fichiers dans le pod (`SESSION_DRIVER=file`). Plusieurs
  replicas demandent un pilote de session partagé (`database`, `redis`) ou l'affinité de session
  sur l'Ingress.

## Sauvegarder

- La base : le volume `donnees-db-0`, ou les dumps du backend dans `rootwarden-backups`.
- **La paire de clés de la plateforme** : le volume `rootwarden-platform-ssh`. La perdre coupe
  l'accès aux machines dont les mots de passe ont été effacés. Une copie, en clair, à ranger hors
  du cluster :

  ```sh
  ( umask 077; kubectl -n rootwarden exec deploy/python -c python -- tar -cf - -C /app platform_ssh > cles-plateforme.tar )
  tar -tf cles-plateforme.tar     # doit lister rootwarden_ed25519 et rootwarden_ed25519.pub
  ```
- **Le fichier `srv-docker.env`** et l'`APP_KEY` du Secret : sans `SECRET_KEY`, les secrets de la base
  sont illisibles.

## Essai local (kind)

```sh
deploy/kubernetes/kind/essai-local.sh /chemin/vers/srv-docker.env
```

Crée le cluster `rootwarden` s'il n'existe pas, construit et charge les images (sans registre),
prépare l'espace de noms et installe le chart. Le fichier doit porter de vrais secrets : le script
refuse les `CHANGEZ_MOI` de l'exemple.

## Ce que la CI vérifie

Le job « Chart Helm » lance `helm lint`. Il valide aussi le rendu de trois variantes contre le
schéma Kubernetes (`kubeconform`) : défaut ; Ingress et règles réseau ; certificat fourni et deux
replicas. Il vérifie enfin la résolution du fichier d'environnement. Ce job bloque l'étiquetage
automatique.
