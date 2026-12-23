# RootWarden — Guide d'exploitation

Tout ce qu'il faut savoir pour déployer, mettre à jour et opérer RootWarden en prod. Procédures dérivées des audits OWASP 2026-05-19 (branche `security/owasp-audit-2026-05`).

---

## 0. Deux frontends à exploiter, pas un

Pendant la migration vers Laravel, **deux conteneurs servent une interface** contre la même
base et le même backend :

| conteneur | port | rôle |
|---|---|---|
| `rootwarden_laravel` | **8444** | le portage, la cible |
| `rootwarden_php` | **8443** | l'ancien portail, déprécié partie par partie |

**Conséquences pour l'exploitation :**

- **une mise à jour rebâtit les deux.** Ne pas conclure qu'un portail va bien parce que
  l'autre répond ;
- **aucune migration de schéma côté Laravel.** La base appartient au backend Python et
  évolue par `mysql/migrations/*.sql`, appliquées par `db_migrate.py`. Ne jamais lancer
  `php artisan migrate` ;
- **après un déploiement du portage** : `php artisan view:clear && php artisan view:cache`
  dans `rootwarden_laravel`. Sans le cache de vues, Blade recompile à chaque requête (2 à
  4,6 s contre 0,21 s) ;
- **ne pas ajouter `config:cache` ni `route:cache`** pendant la migration : ils figeraient
  des valeurs encore en mouvement ;
- `laravel/.env` est généré au premier démarrage (`APP_KEY`) et **n'est pas versionné**. Toute
  variable nouvelle passe par `srv-docker.env.example`, que `./maj.sh` fusionne ;
- l'ancien portail (`legacy/`) est retiré du dépôt ; son dernier état est conservé par le tag
  `legacy-final`.

**État et suite des opérations : [ROADMAP.md](ROADMAP.md).** Il porte aussi les décisions en
attente, dont **le rétroportage vers `main` de `v1.37.16` et `v1.37.17`, deux correctifs de
sécurité qui n'existent que sur la branche de migration**, et une **vulnérabilité présente en
production** sur le chemin d'enrôlement 2FA.

---

## 1. Déploiement initial

```bash
git clone <repo>
cd Gestion_SSH_KEY
cp srv-docker.env.example srv-docker.env
# Editer srv-docker.env : SECRET_KEY (obligatoire), API_KEY (obligatoire),
# DB_PASSWORD, OPENCVE_*, etc.

./start.sh                 # premier boot
```

L'`env-merge.sh` (intégré à `start.sh` et `maj.sh`) **génère automatiquement** :
- `AUDIT_HMAC_KEY` (32 octets hex) via `openssl rand -hex 32` si vide

→ Aucun secret crypto à générer manuellement.

---

## 2. Mise à jour (`./maj.sh`)

Tout est automatisé en 5 étapes :

| Étape | Action | Patch sécu associé |
|---|---|---|
| 1 | avance (`merge --ff-only`) jusqu'à la dernière étiquette `vX.Y.Z` posée par la CI (`auto-tag`), refuse un commit sans étiquette ; verify GPG (permissif par défaut, strict via `MAJ_REQUIRE_SIGNED=1`) | A08-NEW-01, INF-2 |
| 2 | `env-merge.sh` : ajoute les nouvelles vars + auto-gen crypto (`AUDIT_HMAC_KEY` seulement à l'installation neuve, voir §7) ; une option inconnue arrête `maj.sh` sans rien faire | A02-NEW-03, audit n°2 L7-01/L7-09 |
| 2b | `srv-docker.env` remis en 600 ; les secrets restés à leur valeur d'exemple sont signalés (sans bloquer, comme le fait `start.sh` qui, lui, demande confirmation) | INF-17 |
| 3 | `docker compose build` (outils de test du backend seulement si `OUTILS_TEST=1`) + entrypoint PHP fait `composer install` si vendor manquant — `--no-dev` en production (`laravel/options-composer.sh`, partagé avec l'étape 5a) | composer.lock, INF-14 |
| 4 | `db_migrate.py` joue les migrations en attente | migration runner |
| 5 | `docker compose up -d --force-recreate` + clear OPcache | UX |

Le verdict final compte les échecs : une migration en échec ou un redémarrage de `laravel` ou du
backend qui échoue ne laissent plus afficher « OK » (audit n°2, L7-02).

**Après la mise à jour qui intègre l'audit n°2** : le cookie de session prend le préfixe
`__Host-` quand il est `Secure` ; chacun se reconnecte **une fois**. Les sessions ont aussi une
durée absolue (`SESSION_ABSOLUTE_LIFETIME`, 720 min par défaut) ; une session ouverte avant la
mise à jour démarre la sienne au premier passage, elle n'est pas fermée.

### Canal beta / release (v1.37+)

`maj.sh` propose le canal de mise à jour : **release** (branche `main`, stable) ou
**beta** (branche `beta`, nouveautés en avant-première). Choix mémorisé dans
`.update_channel`.

**Seul un commit étiqueté par la CI est déployé** (audit 2026-11-24, INF-2). Le job `auto-tag`
pose `vX.Y.Z` sur `main` après toutes les portes ; `maj.sh` avance jusqu'à la dernière de ces
étiquettes et refuse de construire un commit qui n'en porte pas. La CI tourne aussi sur `beta`,
mais `auto-tag` ne l'étiquette pas : suivre le canal beta demande `--sans-etiquette`
(ou `MAJ_SANS_ETIQUETTE=1`).

```bash
./maj.sh                                # mode normal (propose le canal si interactif)
./maj.sh --beta                         # force le canal beta (branche beta)
./maj.sh --release                      # force le canal release (branche main)
./maj.sh --no-pull                      # skip git pull (deploy local, HEAD doit etre etiquete)
./maj.sh --dry-run                      # affiche sans exécuter
./maj.sh --sans-etiquette               # deploie la TETE de la branche, validee par la CI ou non
MAJ_REQUIRE_SIGNED=1 ./maj.sh           # strict : refuse les commits non-signés GPG
```

> ⚠️ La branche `main` est actuellement en **bêta** (features v1.24→v1.37 validées
> en dev seulement). Tester en pré-production avant usage critique.

### Migrations & features récentes (v1.24 → v1.37)

- **Migrations 052 → 061** appliquées automatiquement par l'étape 4 (`db_migrate.py`) :
  `config_drift`, `tasks`, `cve_findings`(EPSS/KEV), `machine_groups(_members)`,
  `maintenance_windows`, `approval_requests`, `command_log`, `chatops_users`,
  `tickets`, `docker_inventory`.
- **Features opt-in** (OFF par défaut, à activer dans `srv-docker.env` si besoin,
  récupérées via `env-merge.sh`) :
  `APPROVAL_ENABLED` (4-eyes), `CHATOPS_ENABLED` + `CHATOPS_SLACK_SIGNING_SECRET`/`CHATOPS_TOKEN`,
  `TICKETING_ENABLED` + `TICKETING_PROVIDER/URL/...`, `DOCKER_REGISTRY_TOKENS` (registres privés).
- Si `git pull` échoue avec **« dubious ownership »** (dépôt possédé par un autre user) :
  `git config --global --add safe.directory /srv/rootwarden` (ou `--system` pour tous les users).

### Si verify-commit GPG échoue avec `MAJ_REQUIRE_SIGNED=1`

Soit configurer GPG localement :
```bash
gpg --gen-key
git config --global user.signingkey <KEY_ID>
git config --global commit.gpgsign true
```

Soit accepter temporairement : `unset MAJ_REQUIRE_SIGNED` puis relancer.

---

## 3. Hardening prod (`docker-compose.prod.yml`)

S'active par `COMPOSE_DURCI=true` dans `srv-docker.env` : `start.sh`, `stop.sh` et `maj.sh` passent
alors `-f docker-compose.yml [-f docker-compose.override.yml] -f docker-compose.prod.yml` à chaque
commande compose (`scripts/compose-durci.sh`, mesuré par `tests/infra/epreuve-compose-meme-projet.sh`).

Apporte :
- `cap_drop: ALL` sur `python`, `db` et `laravel`, avec les seules capacités que leurs entrypoints
  emploient (détail et raison de chacune dans le fichier) ;
- `python` : racine en lecture seule, `tmpfs` pour `/tmp` et `/var/run`.

Déjà actif sans lui : `no-new-privileges:true` sur chaque service (le serveur SSH de banc du profil
`preprod` excepté), aucun port publié hors du portail (base et backend sur le réseau interne
seulement) — mesuré par `tests/infra/epreuve-compose-durcissement.sh`. Le portail démarre en root
sous Compose (il remet les droits des dossiers montés, puis Apache sert en `www-data`) ; l'image
Kubernetes, elle, tourne en `www-data` (docs/KUBERNETES.md, « Profil restricted »).

---

## 4. Digest pinning des images Docker (recommandé prod)

Optionnel : protège contre un re-push du registre, **au prix des correctifs** —
par défaut les images de base suivent leur étiquette et `maj.sh` les retélécharge
(`build --pull`) ; un digest les fige jusqu'au prochain épinglage. C'est un
arbitrage de l'exploitant, pas le réglage par défaut.

```bash
./scripts/pin-docker-digests.sh --lister # images utilisées, sans réseau
./scripts/pin-docker-digests.sh          # télécharge et écrit .docker-digests
./scripts/pin-docker-digests.sh --apply  # patche aussi les FROM des Dockerfiles
```

La liste des images est **dérivée** des `FROM` des Dockerfiles suivis et des
`image:` de `docker-compose.yml` (elle était écrite à la main, et citait encore
`mysql:9.2.0` après le passage à 9.7). Les `image:` du compose sont relevées
dans `.docker-digests` mais pas réécrites. À ré-exécuter à chaque correctif amont
(après test de régression).

---

## 5. Dépendances Python : versions fixes, hashes à venir

État (audit n°2, L7-08, L8-02, L8-09) :

- `backend/requirements.txt` fixe en `==` chaque dépendance **directe**, et seulement celles que le
  code importe (ou lance : `hypercorn`). `tests/infra/epreuve-dependances-python.sh` le vérifie
  par lecture des imports (module `ast`) : un paquet déclaré et jamais importé, ou un module tiers
  importé et non déclaré, la fait échouer.
- Les dépendances **transitives** ne sont pas encore fixées, et il n'y a pas de hashes. Les
  générer demande le réseau ; la procédure :

```bash
# Après toute modification de requirements.in :
docker run --rm -v "$(pwd)/backend:/io" -w /io python:3.13-slim sh -c \
  'pip install pip-tools && pip-compile --generate-hashes --output-file=requirements.txt requirements.in'
```

  Puis, dans `backend/Dockerfile`, `pip install --require-hashes -r requirements.txt`. Avec
  `--require-hashes`, **chaque** paquet (transitif compris) doit porter son hash : ne pas activer
  l'option sur un fichier qui n'en porte que pour une partie.
- `requirements-dev.txt` (pytest, pytest-cov, ruff, pyyaml) n'entre pas dans l'image de production.

---

## 6. Workflow patch sécurité

1. **Branche dédiée** : `git checkout -b security/<topic>` — JAMAIS sur main
2. **1 commit par finding** (commit message inclut l'ID OWASP : `fix(A03-CMD-01): ...`)
3. **Test Puppeteer non-regression** (login, admin, scan CVE, audit_verify)
4. **Push + ouvrir PR** sur GitHub
5. **Review humaine obligatoire** avant merge
6. **NE JAMAIS merger automatiquement** (règle absolue)

---

## 7. Vérification d'intégrité (journal d'audit)

Portail : **Journal d'audit → Vérifier** (rôle superadmin). Le même verdict en JSON :
`GET /journal-audit/verifier` (session superadmin, permission `can_admin_portal`).

```json
{"success": true, "integre": true, "total": 103, "scellees": 103, "orphelines": 0,
 "tete": "3f9a…", "erreur": null}
```

- `orphelines` : lignes hors chaîne (`self_hash` nul), écrites avant le scellement. Elles ne
  rendent pas le verdict faux ; `POST /journal-audit/sceller` les rattache.
- `erreur` nomme la **première** ligne fautive : `CHAINON_ROMPU` (son `prev_hash` n'est pas
  l'empreinte de la ligne précédente) ou `EMPREINTE_ALTEREE` (son contenu ne donne plus son
  `self_hash`).

`integre: false` n'a pas qu'une cause (« BROKEN » dans les anciennes versions). Avant de conclure à
une modification en base :

1. **La clé a-t-elle changé ?** `AUDIT_HMAC_KEY`, ou `SECRET_KEY` si la première est vide (voir
   « Clé du journal d'audit »). Une clé changée rend `EMPREINTE_ALTEREE` dès la **première**
   ligne scellée.
2. **La purge de rétention n'est plus une cause normale.** Elle passe par une **ancre de purge
   signée** (migration 072, table `user_logs_anchors`) et la vérification repart de l'ancre.
   Rétention : `AUDIT_LOG_RETENTION_DAYS`, à défaut `LOG_RETENTION_DAYS`. Un `CHAINON_ROMPU`
   après une purge est donc anormal (ligne supprimée hors de la purge, ou ancre altérée). Sur une
   version antérieure à l'audit n°2, la purge rompait la chaîne.
3. Sinon : une ligne a été modifiée ou supprimée en base. **Investigation immédiate** ; conserver
   un dump de la table `user_logs` avant tout geste.

### Clé du journal d'audit

La chaîne est signée par HMAC-SHA256 avec la **première clé non vide** de cette cascade, la même
côté portail (`JournalAudit::cle()`) et côté backend (`audit_chain._cle()`) :

1. `AUDIT_HMAC_KEY` (**recommandée**) ;
2. sinon `SECRET_KEY` ;
3. sinon **aucune** : la ligne est écrite hors chaîne et une erreur est journalisée. Le littéral
   public `rootwarden-audit-default` ne signe plus rien ; les lignes qu'il a signées autrefois se
   vérifient encore, et le verdict le signale (`cle_par_defaut`, bandeau sur la page).

Lignes legacy (signées par SHA-256 sans clé) : acceptées seulement jusqu'à une borne, figée en base
par la migration 071 ; `AUDIT_SHA256_MAX_ID` l'emporte sur elle. Une ligne au-delà de la borne sans
HMAC valide est déclarée altérée.

`scripts/env-merge.sh` (appelé par `maj.sh`) applique cette règle (audit n°2, L7-09) :

- **installation neuve** (volume de base absent) : `AUDIT_HMAC_KEY` est générée
  (`openssl rand -hex 32`), puis relue ;
- **installation existante** avec `AUDIT_HMAC_KEY` vide : **rien n'est écrit**, une alerte
  renvoie ici. Générer une clé neuve à ce moment rendrait illisibles toutes les lignes déjà
  scellées (elles le sont avec `SECRET_KEY`) ;
- une valeur déjà posée n'est jamais modifiée.

**Séparer la clé du journal de `SECRET_KEY` sur une installation existante**, sans casser la
chaîne :

1. Copier la valeur **actuelle** de `SECRET_KEY` dans `AUDIT_HMAC_KEY` (même valeur : la chaîne
   continue à l'identique).
2. Redémarrer par `./start.sh -d` (pas par `docker compose up -d` : `start.sh` sauvegarde la base si
   sa version MySQL change). Si c'est `./maj.sh` qui a demandé la rotation, ne pas redémarrer ici :
   suivre « Rotation de `SECRET_KEY` », où un seul `./maj.sh` applique tout.
3. Vérifier : `integre: true` (section précédente).

`SECRET_KEY` peut ensuite tourner sans toucher au journal. Changer `AUDIT_HMAC_KEY` elle-même
pour une **autre** valeur rend la chaîne existante invérifiable : ni le portail ni le backend ne
savent aujourd'hui vérifier avec deux clés.

### Rotation de `SECRET_KEY`

`SECRET_KEY` chiffre des secrets **des deux côtés**, et chaque côté a son outil de rechiffrement :

| Secrets | Colonnes | Outil |
|---|---|---|
| Exploitation (lus par le backend, écrits par le backend ou le portail) | `machines.password`, `machines.root_password`, `supervision_config.tls_psk_value`, `supervision_config.telegraf_output_token`, `wazuh_config.registration_password`, `wazuh_config.api_password` | `backend/rechiffrer_secrets.py` |
| Second facteur (portail, dérivation `rootwarden-totp`) | `users.totp_secret` | `php artisan rootwarden:rechiffrer-totp` |

Les deux côtés **relisent** sous `OLD_SECRET_KEY` et n'**écrivent** que sous `SECRET_KEY`. Tant que
les deux outils n'ont pas tout rechiffré, retirer `OLD_SECRET_KEY` rend ces secrets illisibles :
serveurs injoignables, supervision cassée, **comptes privés de leur second facteur**.

1. **Avant tout** : séparer la clé du journal (ci-dessus), sinon la rotation casse la vérification
   du journal.
2. Sauvegarde de la base : page `/sauvegardes` du portail (backend `POST /admin/backups`, dump dans
   `backups/`), ou un `mysqldump` (les dumps ne sont pas chiffrés : les ranger hors du serveur,
   en mode 600).
3. Dans `srv-docker.env` : `OLD_SECRET_KEY=<valeur actuelle de SECRET_KEY>`, puis
   `SECRET_KEY=<nouvelle>` (`openssl rand -hex 32`, 64 caractères hexadécimaux). Si `OLD_SECRET_KEY`
   porte déjà une valeur, une rotation précédente n'est pas terminée : la finir d'abord (étapes 4 à
   6), sinon ses secrets sont perdus. Puis appliquer, par **un seul** de ces gestes :
   - une mise à jour est en attente, ou `maj.sh` a refusé la clé : `./maj.sh`, **sans redémarrer
     avant**. Les conteneurs gardent l'ancienne clé jusqu'à ce que la nouvelle version, qui sait
     relire les secrets des deux côtés, la prenne ;
   - sinon : `./start.sh -d`.

   Les deux sauvegardent la base dans `backups-maj/` avant une conversion MySQL 9.2 → 9.7, et
   s'arrêtent si ce dump est impossible. Ne pas passer par `docker compose up -d` : il convertirait
   la base sans dump.
4. Backend : `docker exec rootwarden_python python rechiffrer_secrets.py` (simulation), puis
   `--appliquer`. Une seconde simulation doit annoncer 0 à rechiffrer et 0 illisible pour chaque
   table.
5. Portail : `docker exec -u www-data rootwarden_laravel php artisan rootwarden:rechiffrer-totp`
   (simulation), puis `--appliquer`. Même critère : une seconde simulation annonce 0 à rechiffrer.
   Code de sortie 2 = au moins un compte illisible, nommé par son id : sa valeur n'est pas
   touchée ; ce compte devra se réinscrire au second facteur. Code 3 = `SECRET_KEY` non conforme,
   rien n'est écrit.
6. `OLD_SECRET_KEY` vide, puis `./start.sh -d` — seulement quand les deux simulations annoncent 0.

**Ce que `maj.sh` et `start.sh` acceptent** (audit n°3). `SECRET_KEY` vide, laissée à sa valeur
d'exemple ou de moins de 32 caractères : refus, sans échappatoire, le backend ne démarrerait pas.
Au moins 32 caractères mais pas 64 hexadécimaux : `start.sh` démarre (les secrets se lisent),
`maj.sh` refuse, sauf `MAJ_SECRET_KEY_NON_CONFORME=1` ; aucun nouveau secret ne peut alors être
chiffré tant que la rotation n'est pas faite. Dans tous ces refus, le code et les conteneurs en
place n'ont pas changé.

---

## 8. Kill-switch d'urgence (compromission suspectée)

### Service account compromis (clé Ed25519 plateforme volée)

```bash
# Via API (superadmin only) :
curl -k -b cookies.txt -X POST \
  -H "Content-Type: application/json" \
  -d '{"machine_ids":[1,2,3],"reason":"key_compromise_2026-05-20"}' \
  https://localhost:8443/api_proxy.php/revoke_service_account

# Réponse : userdel + sudoers retiré sur chaque machine, BDD mise à jour.
```

### Régénération clé plateforme

```bash
curl -k -b cookies.txt -X POST \
  https://localhost:8443/api_proxy.php/regenerate_platform_key

# Puis redéployer le service account sur chaque machine via /deploy_service_account
```

L'ancienne paire est **archivée** dans `platform_ssh/archive/`, hors du chemin
d'authentification, puis détruite après `PLATFORM_KEY_ARCHIVE_DAYS` jours. La
purge tourne à chaque rotation et par l'ordonnanceur.

| `PLATFORM_KEY_ARCHIVE_DAYS` | effet |
|---|---|
| absent ou vide | 30 jours |
| entier positif | sa valeur |
| `0` | purge **désactivée** (compatibilité) ; une alerte est journalisée à chaque passage |
| négatif ou illisible | 30 jours, avec un avertissement |

### Clé plateforme sur le compte root (`PLATFORM_KEY_SUR_ROOT`)

`/deploy_platform_key` posait aussi la clé plateforme dans
`/root/.ssh/authorized_keys`. Cette copie permettait une connexion root directe,
et la révocation du compte de service ne la retirait pas. Aucune connexion du
produit ne l'emploie.

- **`0` (défaut, ou variable absente)** : la clé n'est plus posée sur `/root`.
  Le compte SSH de connexion et le compte de service reçoivent toujours la leur.
  Si le compte de connexion est `root`, il la reçoit comme avant.
- **`1`** : ancien comportement, pour un parc qui en dépendrait. Seule la
  valeur `1` exacte l'active.
- Le résultat est journalisé dans les deux cas.
- **Les copies déjà posées par une version précédente ne sont pas retirées.**
  Pour les enlever, il faut supprimer la ligne de la clé plateforme dans
  `/root/.ssh/authorized_keys` de chaque machine, après avoir vérifié qu'aucun
  outil externe ne s'en sert.

`env-merge.sh` (appelé par `maj.sh` et `start.sh`) signale ce changement quand
il ajoute la variable à une installation existante.

---

## 9. Step-up authentification (re-2FA)

Les actions sensibles exigent une re-vérification TOTP fraîche (15 min) :
- `delete_user`
- `update_permissions`

**Côté UI** : automatique. Un modal demande le code 2FA quand l'utilisateur clique sur l'action. Voir [legacy/js/utils.js](legacy/js/utils.js) (`window.rwOpenStepUpModal`).

**Côté API** : si tu appelles `/adm/api/delete_user.php` sans step-up, tu reçois :
```json
HTTP 403
{"success": false, "step_up_required": true, "action": "delete_user"}
```
Tu dois alors POST `/auth/step_up_verify.php` avec le code TOTP puis retry.

---

## 10. Logs

| Source | Fichier | Scrubber A09-04 |
|---|---|---|
| Backend Python | `backend/logs/server.log` | ✅ |
| Déploiements SSH | `backend/logs/deployment.log` | ✅ (via configure_servers.py) |
| Iptables | `backend/logs/iptables.log` | ✅ |
| APT updates | `backend/logs/update_servers.log` | ✅ |
| Portail | `laravel/storage/logs/laravel.log` | (Laravel) |
| Audit (DB) | table `user_logs` | HMAC-SHA256 chained |

### Forwarding GELF (optionnel)

Centraliser hors container vers Graylog :
```bash
# srv-docker.env :
GRAYLOG_HOST=graylog.lan
GRAYLOG_PORT=12201

# graypy n'est PAS dans l'image (pip non plus : retiré du runtime) :
# l'ajouter à backend/requirements.txt, en version fixe, puis
./maj.sh                       # reconstruit l'image du backend
```

---

## 11. CVE scan — modes

| Mode | Source | Vitesse | Précision |
|---|---|---|---|
| **fast** | OpenCVE seul | ⚡ rapide | 😕 beaucoup de faux+ |
| **hybrid** (défaut) | NVD direct pour système + OpenCVE pour paquets + filtre version | 🐢 lent | 🎯 bonne |
| **precise** | NVD direct partout | 🐌 très lent | 🎯🎯 max |

Pour accélérer : récupérer une clé NVD gratuite sur https://nvd.nist.gov/developers/request-an-api-key et la mettre dans `NVD_API_KEY` (passe de 5 req/30s à 50 req/30s).

---

## 12. Rate-limits

| Quoi | Limite | Patch |
|---|---|---|
| Login échoué par IP | 5 / 10 min | A07 v1.17 |
| Login échoué par user | lockout croissant | A07 v1.17 |
| 2FA par session | 5 / minute | A07-01 |
| 2FA par IP | 10 / 10 min | A07-NEW-01 |
| Reset password / IP | 3 / heure | A07 v1.17 |
| Cron schedule min interval | 10 minutes | A04-INSEC-N1 |
| CVE scan par user | 60 s entre 2 scans | A04-INSEC-N2 |
| Step-up 2FA / session | 5 / minute | A04-INSEC-N4 |

---

## 13. En-têtes HTTP de sécurité

Posés par Apache pour **toute** réponse du portail (`laravel/apache-securite.conf`, `always` :
y compris les erreurs qu'Apache produit lui-même). Mesurés sur l'image par
`tests/infra/epreuve-entetes-http.sh`, et en CI sur le conteneur démarré (job « Build Docker
images »).

| En-tête | Valeur |
|---|---|
| `Strict-Transport-Security` | `max-age=31536000` (HTTPS seulement) |
| `Cache-Control` | `no-store, max-age=0` sauf statiques (`/css/`, `/js/`, `/img/`, `/icones/`, `favicon.ico`, `robots.txt`) |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; …; base-uri 'none'; frame-ancestors 'none'; form-action 'self'` |
| `Content-Security-Policy-Report-Only` | la même sans `'unsafe-inline'` |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | toutes les fonctions sensibles à `()`, `fullscreen=(self)` |
| `Cross-Origin-Opener-Policy` / `Cross-Origin-Resource-Policy` | `same-origin` |
| `X-Permitted-Cross-Domain-Policies` | `none` |

Réglages (`srv-docker.env`) :

- `HSTS_MAX_AGE` (défaut 31536000, un an). Une valeur non numérique revient au défaut ; sous un an,
  l'entrypoint avertit. À baisser **avant** une bascule HTTPS incertaine : un navigateur garde la
  valeur reçue.
- `HSTS_SOUS_DOMAINES=true` ajoute `includeSubDomains` (défaut `false` : il engagerait des hôtes que
  ce portail ne sert pas). Pas de `preload`.

Écarts assumés :

- `style-src 'unsafe-inline'` : six attributs `style=` dans trois vues, et un `<style>` dans la vue
  PDF. La ligne Report-Only porte la cible.
- **Aucun point de collecte** (`report-uri` / `report-to`) : le portail n'a pas de route pour le
  recevoir. La ligne Report-Only ne remonte donc rien tant qu'il n'existe pas (dépendance côté
  portail).
- Pas de `Clear-Site-Data` à la déconnexion (propre à une route, à poser côté portail), ni de COEP.
- Apache : `LimitRequestBody 16777216` (16 Mio), `Timeout 300`, `SSLSessionTickets off`,
  `ServerTokens Prod`, `mod_status` et `mod_autoindex` désactivés ; PHP en
  `php.ini-production` (`expose_php`, `display_errors` coupés).

---

## 14. Checklist déploiement prod (récap)

- [ ] `srv-docker.env` rempli (SECRET_KEY + API_KEY au minimum)
- [ ] `AUDIT_HMAC_KEY` posée : générée à l'installation neuve, sinon voir « Clé du journal d'audit »
- [ ] `docker-compose.prod.yml` inclus dans le up : `-f docker-compose.yml -f docker-compose.prod.yml`
- [ ] Login + 2FA superadmin testé
- [ ] Journal d'audit → Vérifier : `integre: true`
- [ ] `cve_test_connection` retourne `success: true`
- [ ] (optionnel) GPG signing configuré + `MAJ_REQUIRE_SIGNED=1`
- [ ] (optionnel) Digest pinning Docker via `pin-docker-digests.sh --apply`
- [ ] (optionnel) `pip-compile --generate-hashes` pour requirements lock (§5)
- [ ] (optionnel) GELF forwarding `GRAYLOG_HOST/PORT` configurés
- [ ] CI verte : bandit, semgrep, pip-audit, gitleaks, trivy, semgrep custom rules

---

## 15. Gestes distants : comportements et limites à connaître

### Déploiement (`POST /deploy`) : un verrou par processus

Un second déploiement lancé pendant qu'un premier tourne est refusé (`409`,
« Un déploiement est déjà en cours. ») au lieu de tronquer le même
`deployment.log` et de configurer les mêmes machines en parallèle.

**Le verrou vaut par processus.** Le backend tourne avec 4 workers Hypercorn
(`backend/hypercorn_config.py`). Deux requêtes servies par deux workers
différents ne se voient pas : deux déploiements simultanés restent possibles.
Il faut donc éviter de lancer deux déploiements en même temps depuis deux
onglets ou deux comptes.

### Clés SSH DSA (`ssh-dss`)

OpenSSH refuse DSA par défaut depuis la 7.0 et ne le compile plus depuis la
9.8. Le portail refuse d'enregistrer une clé DSA, et le backend applique la même
règle.

- **Une nouvelle clé DSA n'est jamais posée.**
- **Une clé DSA déjà présente** dans `authorized_keys` est conservée, avec une
  alerte dans le journal du déploiement. Rien n'est retiré.
- Si la présence ne peut pas être vérifiée, par exemple si la sonde échoue, la
  clé n'est pas écrite.
- Une ligne dont le préfixe annonce un algorithme et dont le contenu en porte
  un autre est refusée. sshd l'ignorait déjà.

Il faut faire remplacer ces clés par des clés Ed25519. Le journal du
déploiement nomme les comptes concernés.

### Audit sshd : ce que la lecture voit et ne voit pas

- L'audit lit `sshd_config` comme sshd :
  - mots-clés insensibles à la casse, forme `Mot=valeur` acceptée ;
  - `Include` développé à sa place ;
  - la première occurrence l'emporte ;
  - la lecture de la configuration globale s'arrête au premier `Match`.
- **Ce n'est pas `sshd -T`.** La configuration effective n'est pas demandée à
  sshd : il faudrait root et un contexte de connexion. Un `Match` placé dans un
  fichier inclus n'arrête la lecture que de ce fichier.
- **La correction automatique et l'activation/désactivation d'une directive ne
  touchent que la section globale**, en tête de section. Les blocs `Match` ne
  sont jamais modifiés : une valeur plus faible dans un bloc `Match` reste à
  corriger à la main.

### Politique sudo « lecture des journaux » (`read_logs`) : une liste fermée

Le préréglage `read_logs` contenait des jokers (`*`). Une ligne sudoers avec
joker accepte des arguments supplémentaires, donc d'autres fichiers. Il n'autorise plus que :

- `cat`, `tail`, `tail -n 200` et `tail -f` sur `/var/log/syslog`, `messages`,
  `auth.log`, `kern.log`, `daemon.log` et `dpkg.log` ;
- `journalctl --no-pager`, seul ou avec `-n 200`, `-b` ou `-k`.

Aucune autre option ni aucun autre fichier. `less` reste exclu (`!sh`). **Un
fichier sudoers déjà posé par une version précédente garde ses jokers jusqu'au
prochain déploiement de la politique** : il faut redéployer les politiques
`read_logs` après la mise à jour.

---

## Références internes

- [CONTRIBUTING-SECURITY.md](CONTRIBUTING-SECURITY.md) — conventions code sécurité
- [.semgrep/rules-rootwarden.yml](.semgrep/rules-rootwarden.yml) — règles custom CI
- [CHANGELOG.md](CHANGELOG.md) — historique versions

---

Dernière mise à jour : 2026-12-22 (audit n°2 : §5, §7, clé du journal, rotation de `SECRET_KEY`, §8 clé plateforme, §13, §15).
