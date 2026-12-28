# RootWarden — Guide d'exploitation

Installer, mettre à jour, sauvegarder et dépanner RootWarden sous Docker Compose. Pour Kubernetes :
[docs/KUBERNETES.md](docs/KUBERNETES.md).

**En cas d'urgence** : [clé de plateforme volée](#8-kill-switch-durgence-compromission-suspectée) ·
[mise à jour ratée](#17-retour-arrière-après-une-mise-à-jour) ·
[restaurer une sauvegarde](#18-restaurer-une-sauvegarde) ·
[droits MySQL manquants](#19-droits-du-compte-mysql).

---

## 0. Repères

| Conteneur | Rôle | Publié sur l'hôte |
|---|---|---|
| `rootwarden_laravel` | le portail (Apache, Laravel) | `8443` en HTTPS ; `8080` redirige vers HTTPS |
| `rootwarden_python` | le backend, qui joint les serveurs en SSH | non |
| `rootwarden_db` | MySQL | non |

- **Un seul fichier de réglages** : `srv-docker.env`. Pour appliquer un changement :
  `./start.sh -d`, jamais `docker compose up -d` seul. Sans `--env-file`, Compose ignore les ports, le
  durcissement et le profil que ce fichier choisit. Il convertirait aussi la base sans sauvegarde
  lors d'un changement de version de MySQL.
- **Le schéma de la base** évolue par `mysql/migrations/*.sql`, jouées par le backend
  (`db_migrate.py`) à chaque démarrage et par `./maj.sh`. Ne lancez jamais `php artisan migrate`.
- **Le cache des vues** est refait à chaque démarrage du portail. N'ajoutez ni `config:cache`, ni
  `route:cache`, ni `optimize` : les réglages seraient figés, et une mise à jour ne les vide pas.
- `laravel/.env` est créé au premier démarrage, en mode production, avec son `APP_KEY`. Il n'est pas
  versionné.
- L'ancien portail (`legacy/`) n'existe plus ; son dernier état est à l'étiquette `legacy-final`.

---

## 1. Déploiement initial

1. Récupérer le code et préparer le fichier de réglages :

   ```bash
   git clone https://github.com/Timikana/rootwarden.git
   cd rootwarden
   cp srv-docker.env.example srv-docker.env
   chmod 600 srv-docker.env
   ```

2. Dans `srv-docker.env`, remplacer chaque `CHANGEZ_MOI…` :
   - `SECRET_KEY` et `API_KEY` : une valeur différente chacune, `openssl rand -hex 32` ;
   - `DB_PASSWORD` et `MYSQL_ROOT_PASSWORD` : `openssl rand -base64 24` ;
   - `SERVER_NAME` : le nom ou l'adresse que les postes utilisent pour joindre le portail.

   `AUDIT_HMAC_KEY` est la seule clé générée pour vous, au premier démarrage.

3. Démarrer : `./start.sh -d`. Le script refuse une clé vide, d'exemple ou trop courte.
4. Créer le premier compte. Son mot de passe s'affiche **une seule fois** :

   ```bash
   docker exec -u www-data rootwarden_laravel php artisan rootwarden:premier-compte
   ```

5. Se connecter sur `https://<SERVER_NAME>:8443`, changer ce mot de passe et enrôler le second
   facteur.
6. Désigner dès maintenant un **second approbateur** (§8) et sauvegarder les volumes (§16).

**Vérifier** : `docker ps` montre les trois conteneurs `healthy`, et
`docker exec rootwarden_python python /app/db_migrate.py --status` ne montre aucune migration en
attente.

---

## 2. Mise à jour (`./maj.sh`)

1. Simuler : `./maj.sh --check`. Rien n'est modifié ; code de sortie 3 si la mise à jour serait
   refusée.
2. Mettre à jour : `./maj.sh`.
3. Vérifier : `[maj] OK` veut dire que le backend et le portail répondent. Sinon, le script sort en
   erreur, avec la cause et la commande des journaux.

| Étape | Ce que fait `maj.sh` | Un échec laisse |
|---|---|---|
| 1 | cherche la dernière version étiquetée par la CI, contrôle sa signature (exigée avec `MAJ_REQUIRE_SIGNED=1`) et la copie à part | rien n'a changé |
| 2 | contrôle les secrets, l'état de la base, la place et les droits pour le dump | rien n'a changé |
| 3 | construit les images depuis la copie | rien n'a changé |
| 4 | sauvegarde la base dans `backups-maj/` si sa version de MySQL change | rien n'a changé |
| 5 | bascule le code, ajoute les nouveaux réglages (`env-merge.sh`), joue les migrations, `up -d`, met à jour les paquets PHP, redémarre le backend | le nouveau code est en place : corriger, puis relancer |
| 6 | attend que `python` et `laravel` répondent (300 s chacun, `MAJ_ATTENTE_SANTE`) | idem |

La mise à jour ne convient pas ? Voir le [retour arrière](#17-retour-arrière-après-une-mise-à-jour).
Le cas de la première mise à jour vers ce mécanisme et celui d'un historique réécrit sont dans le
[README](README.md#mettre-à-jour).

### Options

```bash
./maj.sh --release                      # canal release (branche main), le défaut
./maj.sh --beta                         # canal beta (branche beta)
./maj.sh --no-pull                      # déploie le code en place, sans git
./maj.sh --no-build                     # ne reconstruit pas les images
./maj.sh --check                        # simulation (aussi : --dry-run)
./maj.sh --sans-etiquette               # déploie la tête de la branche, validée par la CI ou non
MAJ_REQUIRE_SIGNED=1 ./maj.sh           # refuse un commit non signé GPG
```

Le canal choisi est retenu dans `.update_channel` après une mise à jour réussie. La CI n'étiquette que
`main` : le canal beta demande donc `--sans-etiquette`. Une option inconnue arrête le script sans rien
faire.

- **« dubious ownership »** (dépôt possédé par un autre compte) :
  `git config --global --add safe.directory "$PWD"`.
- **Signature exigée et absente** : `unset MAJ_REQUIRE_SIGNED`, puis relancer, ou attendre une version
  signée.

### Fonctions à activer dans `srv-docker.env`

| Réglage | Défaut | Effet |
|---|---|---|
| `APPROVAL_ENABLED` | **`true`** | deux administrateurs pour les gestes sensibles (§8) |
| `BACKUP_ENABLED` | `false` | sauvegarde quotidienne de la base |
| `CHATOPS_ENABLED` | `false` | approbations depuis Slack ou Teams |
| `TICKETING_ENABLED` | `false` | tickets transmis à un outil externe |
| `MAIL_ENABLED`, `MAIL_MAILER=smtp` | éteints | courriels du backend, courriels du portail |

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

#### Valeurs illisibles après une rotation

`rechiffrer_secrets.py` sort en code 2 et nomme chaque valeur (table, colonne, id). Il ne la modifie
pas. Il essaie la nouvelle clé, puis l'ancienne sous toutes ses lectures : si l'ancienne n'était pas
64 caractères hexadécimaux, le portail et le backend ne la lisaient pas pareil, et l'outil connaît les
deux lectures. Ce qui reste a été chiffré sous une clé que vous n'avez plus.

1. Vérifier que `OLD_SECRET_KEY` est bien la clé **juste avant** celle-ci, sans espace ni guillemet
   ajouté. Une clé plus ancienne retrouvée dans une copie de `srv-docker.env` peut y être mise à la
   place, le temps de relancer l'outil.
2. Sinon, saisir de nouveau la valeur :

   | Table | Où la saisir |
   |---|---|
   | `machines` | page **Serveurs** : mot de passe SSH, mot de passe root |
   | `supervision_config` | page **Supervision** : clé PSK Zabbix. Le jeton Telegraf ne se saisit pas à l'écran : `POST /supervision/config` (docs/API.md) |
   | `wazuh_config` | page **Wazuh** : mots de passe d'enrôlement et de l'API |
   | `users.totp_secret` | page **Comptes** : réinitialiser le second facteur ; la personne l'enrôle à sa prochaine connexion |

3. Relancer la simulation : elle doit annoncer 0 illisible avant de vider `OLD_SECRET_KEY`.

Une autre chose dépend de la clé : le jeton de rappel posé sur les machines par les planifications de
mise à jour de sécurité antérieures à l'audit n°3. Enregistrez de nouveau ces planifications (page
**Mises à jour**).

---

## 8. Kill-switch d'urgence (compromission suspectée)

### Avant l'urgence : désigner un second approbateur

`APPROVAL_ENABLED=true` par défaut. Faire tourner la clé de plateforme ou supprimer le compte
d'administration exige l'accord d'un **second** administrateur, même pour un superadmin. Avec un seul
compte habilité, ces deux gestes sont refusés.

1. Page **Comptes** : créer un second compte, rôle administrateur ou superadmin, pour une autre
   personne.
2. S'il est administrateur, page **Accès & permissions** : lui accorder « Administrer le portail ».
3. Vérifier que cette personne se connecte et ouvre la page **Approbations**.

En dernier recours, si personne ne peut approuver : `APPROVAL_ENABLED=false` dans `srv-docker.env`,
`./start.sh -d`, faire le geste, puis remettre `true` et relancer `./start.sh -d`.

### Clé SSH de la plateforme volée

Une rotation remplace la clé que RootWarden **emploie**. Elle ne retire pas l'ancienne des machines :
c'est l'étape 5 qui ferme l'accès au voleur.

1. « Faire tourner la clé de plateforme » (superadmin, page **Clé de plateforme**). Une demande part en
   approbation : **rien n'est encore fait**.
2. Le second administrateur l'approuve (page **Approbations**, sous 24 h). Revenir sur la page et
   refaire le même geste : il s'exécute. La nouvelle clé est posée et vérifiée sur chaque machine avant
   que l'ancienne cesse de servir.
3. Si la rotation est **refusée**, rien n'a changé : l'écran nomme les machines en cause. Pour chacune,
   au choix : la rétablir, enregistrer ses mots de passe SSH et root, ou l'archiver. Puis reprendre à
   l'étape 1 (une nouvelle approbation est demandée).
4. Pour les machines annoncées « à redéployer » : « Déployer », puis « Tester la connexion ».
5. Retirer l'ancienne clé, machine par machine. Page **Utilisateurs distants** : « Scanner la
   machine », ouvrir les clés du compte SSH, puis « Retirer » celle dont l'empreinte est l'ancienne.
   Faire de même pour `root` s'il la porte. Le compte `rootwarden` n'a plus que la nouvelle depuis
   la rotation, sauf si l'écran a signalé une ancienne clé restante. L'empreinte à chercher, sur l'hôte :

   ```bash
   docker exec -u rootwarden rootwarden_python sh -c 'cat /app/platform_ssh/archive/*.pub' | ssh-keygen -lf -
   ```

6. Vérifier : un nouveau scan ne montre plus cette empreinte, et la page **Journal d'audit** porte la
   ligne `regenerate_platform_key` avec les deux empreintes.

**Retour arrière**, tant que l'archive existe (30 jours) et que l'ancienne clé est encore sur les
machines. Ne le faites pas si la clé a été volée.

```bash
docker exec -u rootwarden rootwarden_python ls -l /app/platform_ssh/archive    # noter <date>, ex. 20260115T093000
docker exec -u rootwarden rootwarden_python sh -c 'cd /app/platform_ssh && mkdir -m 700 -p ecartee &&
  mv rootwarden_ed25519 rootwarden_ed25519.pub ecartee/ &&
  cp -p archive/rootwarden_ed25519.<date> rootwarden_ed25519 &&
  cp -p archive/rootwarden_ed25519.<date>.pub rootwarden_ed25519.pub'
echo 'UPDATE machines SET platform_key_deployed = TRUE;' | docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot "$MYSQL_DATABASE"'
docker restart rootwarden_python
```

La rotation avait marqué la clé comme non déployée partout, d'où la ligne SQL. Vérifiez ensuite
chaque machine par « Tester la connexion » : celles qui n'avaient pas la clé répondent « refusée », à
redéployer.

### Supprimer le compte d'administration d'une machine

Page **Clé de plateforme**, « Supprimer le compte d'administration » (superadmin, avec un motif) :
retire les droits sudo du compte `rootwarden`, puis le compte. Même double validation que ci-dessus.
La clé de plateforme reste autorisée pour le compte SSH : ce geste ne répond pas à un vol de clé.

### Archive de l'ancienne clé

L'ancienne paire est **archivée** dans `platform_ssh/archive/`, hors du chemin
d'authentification, puis détruite après `PLATFORM_KEY_ARCHIVE_DAYS` jours. La
purge tourne à chaque rotation et par l'ordonnanceur. L'archive est dans le **même volume** que la clé
active : elle ne remplace pas une sauvegarde (§16).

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

## 9. Code demandé avant un geste sensible

Certains gestes demandent un code du second facteur, même en session ouverte. Il vaut 15 minutes, pour
ce geste et cette session seulement :

- supprimer ou anonymiser un compte, effacer ses propres données ;
- changer le mot de passe, le rôle, le second facteur ou l'accès sudo d'un autre compte, lui envoyer un
  lien d'accès ;
- créer ou importer un administrateur ;
- accorder une permission, permanente ou temporaire ;
- poser une clé SSH pour un compte ;
- déployer, retirer ou rétablir une politique sudo ou SFTP ;
- créer une clé d'API, associer un identifiant ChatOps.

Les gestes qui retirent un droit n'en demandent pas.

**Dans le portail** : la fenêtre s'ouvre seule. Dix essais en dix minutes par compte
(`STEP_UP_TENTATIVES`).

**Depuis un script** : la route répond `403` et nomme l'action :

```json
{"success": false, "step_up_required": true, "action": "policy_sudo_deploy", "message": "…"}
```

Le script envoie alors le code à `POST /profil/step-up` (champs `action` et `code`, jeton CSRF et cookie de
session du portail), puis refait l'appel. Une clé d'API n'a pas de second facteur : elle s'adresse au
backend directement, selon sa portée (docs/API.md).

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

### Correctifs publiés par Debian

Debian corrige une faille sans changer la version amont du paquet : `curl 7.88.1-10+deb12u5` contient des correctifs que
curl 7.88.1 n'a pas. NVD ne connaît que la version amont. Le scan lit donc, dans les trois modes, le
[suivi de sécurité de Debian](https://security-tracker.debian.org/) :

| Ce que dit Debian de la version installée | Effet |
|---|---|
| corrigée, ou jamais touchée | la CVE n'est pas signalée |
| encore vulnérable | la CVE est signalée, même si NVD ne l'aurait pas retenue |
| rien, ou jugée sans importance | comme avant : NVD décide |

Seuls les paquets de Debian sont concernés. Ubuntu, les dérivés et les paquets d'un dépôt tiers (Docker, PostgreSQL,
nginx.org, Zabbix…) gardent la comparaison avec NVD. Pour une version que Debian ne suit plus (Debian 11), seule une
partie des CVE corrigées est reconnue ; le scan le dit.

- Le backend télécharge 18 Mo, au plus une fois par `DEBIAN_TRACKER_TTL` (6 h), et en garde environ 1,3 Mo en base
  (table `debian_securite`, reconstructible).
- Site injoignable : les données déjà en base servent. S'il n'y en a pas, le scan se fait sans et l'annonce.
- Serveur sans accès à Internet : poser `DEBIAN_TRACKER_URL` vers un miroir, ou `DEBIAN_TRACKER_ENABLED=false`.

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
| Code avant un geste sensible (§9), par compte | 10 / 10 minutes | A04-INSEC-N4 |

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
- [ ] `COMPOSE_DURCI=true` dans `srv-docker.env`, puis `./start.sh -d` (§3)
- [ ] Premier compte créé, connexion et second facteur testés (§1)
- [ ] Second approbateur désigné et testé (§8)
- [ ] `BACKUP_ENABLED=true`, et les volumes copiés hors du serveur (§16)
- [ ] Une restauration essayée au moins une fois sur une machine à part (§18)
- [ ] Journal d'audit → Vérifier : `integre: true`
- [ ] `cve_test_connection` retourne `success: true`
- [ ] (optionnel) GPG signing configuré + `MAJ_REQUIRE_SIGNED=1`
- [ ] (optionnel) Digest pinning Docker via `pin-docker-digests.sh --apply`
- [ ] (optionnel) `pip-compile --generate-hashes` pour requirements lock (§5)
- [ ] (optionnel) GELF forwarding `GRAYLOG_HOST/PORT` configurés
- [ ] CI verte : bandit, semgrep, pip-audit, gitleaks, trivy, semgrep custom rules

---

## 15. Gestes distants : comportements et limites à connaître

### Déploiement (`POST /deploy`) : un seul à la fois

Un second déploiement lancé pendant qu'un premier tourne est refusé (`409`,
« Un déploiement est déjà en cours. »). Le verrou est pris en base : il vaut pour
tous les processus du backend.

La fin du journal donne le résultat : réussi, partiel ou en échec, avec les
machines et les comptes en cause. L'écran le reprend au-dessus du journal.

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

## 16. Ce qu'il faut sauvegarder

| Quoi | Où | Perte |
|---|---|---|
| La base | volume `rootwarden_db_data` | tout : comptes, serveurs, journal |
| **Les clés SSH de la plateforme** | volume `rootwarden_platform_ssh_keys` | l'accès aux machines dont le mot de passe a été effacé |
| `srv-docker.env` | racine du dépôt | sans `SECRET_KEY`, les secrets de la base sont illisibles, même avec un dump |
| `laravel/.env` | dépôt | `APP_KEY` : les sessions ouvertes |
| `certs/` | dépôt | votre certificat, en `SSL_MODE=custom` |

La sauvegarde automatique (`BACKUP_ENABLED=true`) ne couvre que **la base**, dans `backups/`, sur le
même serveur. Les autres lignes sont à copier par vous.

1. La base : page **Sauvegardes** → « Créer une sauvegarde », ou :

   ```bash
   docker exec -u rootwarden rootwarden_python python /app/db_backup.py
   docker exec rootwarden_python python /app/db_backup.py --etat     # sortie 1 : échec ou retard
   ```

2. Les clés de la plateforme et les réglages, dans un dossier à part :

   ```bash
   umask 077; mkdir -p ../sauvegarde-rootwarden
   docker cp rootwarden_python:/app/platform_ssh - > ../sauvegarde-rootwarden/cles-plateforme.tar
   docker cp rootwarden_python:/app/backups - > ../sauvegarde-rootwarden/dumps.tar
   cp srv-docker.env ../sauvegarde-rootwarden/
   docker cp rootwarden_laravel:/var/www/html/.env ../sauvegarde-rootwarden/laravel.env
   ```

3. Vérifier : `tar -tf ../sauvegarde-rootwarden/cles-plateforme.tar` liste `rootwarden_ed25519` et
   `rootwarden_ed25519.pub`.
4. Ranger ce dossier **chiffré**, hors du serveur : il contient une clé privée et tous les secrets.
   Refaire l'étape 2 après chaque rotation de la clé de plateforme ou de `SECRET_KEY`.

**Remettre les clés de la plateforme** (volume perdu, nouveau serveur) :

```bash
docker stop rootwarden_python
docker run --rm -i --network none -v rootwarden_platform_ssh_keys:/platform_ssh \
  --entrypoint tar mysql:9.7 -xpf - -C / < ../sauvegarde-rootwarden/cles-plateforme.tar
docker start rootwarden_python
```

Vérifier : page **Clé de plateforme** → « Tester la connexion » sur une machine. L'image `mysql:9.7`
est déjà sur le serveur ; elle ne sert ici que pour son `tar`.

`scripts/migrer-vers-vm.sh`, qui recopie une installation de développement vers une VM, emporte aussi
ce volume.

---

## 17. Retour arrière après une mise à jour

`./maj.sh` qui s'arrête **avant** la bascule n'a rien changé : il n'y a rien à défaire. Il le dit.

### La version de MySQL n'a pas changé

Les migrations ne se défont pas, mais elles ajoutent : l'ancien code fonctionne en général sur la base
à jour.

1. Sauvegarder la base (§16).
2. Revenir au code d'avant. `maj.sh` affiche les deux versions ; `git reflog -5` les retrouve :

   ```bash
   git reset --keep <version d'avant>        # ex. v2.0.140
   ./maj.sh --no-pull
   ```

3. Vérifier : `[maj] OK`, puis se connecter.
4. Si l'ancien code ne supporte pas la nouvelle base, restaurer la sauvegarde prise avant la mise à
   jour (§18).

Le prochain `./maj.sh` remettra la dernière version. Attendez le correctif avant de le relancer.

### MySQL est passé de 9.2 à 9.7

La conversion est irréversible : MySQL 9.2 ne sait pas lire les données de 9.7. Le retour passe par le
dump pris juste avant, dans `backups-maj/`. **Tout ce qui a été écrit depuis est perdu.**

1. Vérifier le dump, et en garder une copie ailleurs. Le compte de tables doit dépasser 60 :

   ```bash
   DUMP=$(ls -t backups-maj/avant-changement-image-db_*.sql.gz | head -n 1); echo "$DUMP"
   gzip -t "$DUMP" && zcat "$DUMP" | grep -c 'CREATE TABLE'
   ```

2. Si la base 9.7 répond, la sauvegarder aussi (§16) : c'est la seule trace des écritures récentes.
3. Revenir au code d'avant, conteneurs arrêtés :

   ```bash
   ./stop.sh
   git reset --keep <version d'avant>        # ex. v2.0.140
   grep 'image: mysql' docker-compose.yml    # doit montrer mysql:9.2.0
   ```

4. **Supprimer la base convertie.** Sans retour : ne le faites qu'après l'étape 1.

   ```bash
   docker volume rm rootwarden_db_data
   ```

5. Recréer une base vide, seule, et attendre qu'elle réponde :

   ```bash
   docker compose --env-file srv-docker.env up -d db
   until docker exec rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -h127.0.0.1 -e "SELECT 1"' >/dev/null 2>&1; do sleep 3; done
   ```

6. Recharger le dump :

   ```bash
   zcat "$DUMP" | docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot'
   echo 'FLUSH PRIVILEGES;' | docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot'
   ```

7. Redémarrer le reste : `./maj.sh --no-pull`.
8. Vérifier : se connecter, puis **Journal d'audit → Vérifier l'intégrité**.

L'étape 5 est le seul cas où `docker compose up` s'emploie directement : la base est vide.

---

## 18. Restaurer une sauvegarde

La restauration **remplace** la base. Une seule opération à la fois : les autres sont refusées.

**Depuis le portail** (superadmin) : page **Sauvegardes** → « Contrôler », puis « Restaurer ». Une
sauvegarde de sécurité est prise juste avant. Si l'écran dit « issue inconnue », ne relancez pas :
attendez la fin de l'opération affichée.

**Sans le portail** :

1. Choisir la sauvegarde, et la copier hors du conteneur :

   ```bash
   docker exec rootwarden_python ls -l /app/backups
   F=rootwarden_backup_AAAAMMJJ_HHMMSS.sql.gz
   ( umask 077; docker cp "rootwarden_python:/app/backups/$F" "../$F" ) && gzip -t "../$F"
   ```

2. Arrêter ce qui écrit dans la base : `docker stop rootwarden_laravel rootwarden_python`.
3. Charger la sauvegarde. L'option sur les clés étrangères est nécessaire : les tables y sont dans
   l'ordre alphabétique.

   ```bash
   zcat "../$F" | docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot \
     --default-character-set=utf8mb4 --init-command="SET FOREIGN_KEY_CHECKS=0" "$MYSQL_DATABASE"'
   ```

4. Redémarrer : `docker start rootwarden_python rootwarden_laravel`. Le backend rejoue les migrations
   plus récentes que la sauvegarde.
5. Vérifier : `docker exec rootwarden_python python /app/db_migrate.py --status` ne montre rien en
   attente ; se connecter ; **Journal d'audit → Vérifier l'intégrité**.

Une sauvegarde ne se lit qu'avec la `SECRET_KEY` de son époque. Si elle a tourné depuis, mettre
l'ancienne dans `OLD_SECRET_KEY` et refaire les étapes 4 et 5 de la rotation (§7).

Un dump de `backups-maj/` contient **tout** le serveur MySQL, comptes compris : il se recharge selon le
§17, pas ici.

---

## 19. Droits du compte MySQL

Le compte applicatif (`DB_USER`) a tous les droits sur **sa** base, et aucun sur le reste. Une base
renommée par une ancienne version de `scripts/migrate-db-rename.sh` a reçu une liste plus courte :
des migrations échouent (`REFERENCES command denied`), et la restauration aussi (`DROP command
denied`). Le journal du backend nomme alors le droit qui manque.

1. Rendre les droits :

   ```bash
   docker exec rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot \
     -e "GRANT ALL PRIVILEGES ON \`$MYSQL_DATABASE\`.* TO \"$MYSQL_USER\"@\"%\""'
   ```

2. Rejouer les migrations : `docker restart rootwarden_python`.
3. Vérifier : `docker exec rootwarden_python python /app/db_migrate.py --status`.

**Une base créée en v1.11.0** s'arrêtait à la migration 041 (`Unknown column 'created_at'`). C'est
corrigé : la mise à jour suffit.

---

## 20. Certificat du portail

| `SSL_MODE` | Certificat | Renouvellement |
|---|---|---|
| `auto` | auto-signé, un an, dans `certs/<SERVER_NAME>.crt` | automatique, 15 jours avant l'échéance |
| `custom` | le vôtre (`SSL_CERT_PATH`, `SSL_KEY_PATH`) | **par vous** |
| `disabled` | aucun : un frontal termine le TLS | sur le frontal |

Le portail contrôle la date à son démarrage, puis chaque jour. Il avertit dans son journal 60 jours
avant l'échéance. Il ne remplace jamais un certificat qu'il n'a pas généré.

Un certificat expiré bloque les navigateurs qui ont retenu HSTS : ils n'offrent plus de passer outre.
Un certificat auto-signé renouvelé est un **nouveau** certificat : les postes qui avaient l'ancien dans
leur magasin de confiance doivent recevoir le nouveau. Prévoyez-le dès l'avertissement, ou utilisez un
certificat de votre autorité.

- **Lire l'échéance** :

  ```bash
  docker exec rootwarden_laravel sh -c 'openssl x509 -in "/var/www/certs/$SERVER_NAME.crt" -noout -enddate -fingerprint -sha256'
  docker logs rootwarden_laravel 2>&1 | grep -i certificat
  ```

- **Renouveler l'auto-signé à la date de votre choix** : l'écarter, puis redémarrer le portail.

  ```bash
  docker exec rootwarden_laravel sh -c 'cd /var/www/certs && mkdir -p anciens && mv "$SERVER_NAME.crt" "$SERVER_NAME.pem" anciens/'
  docker restart rootwarden_laravel
  ```

  Retour arrière : remettre les deux fichiers de `certs/anciens/`, puis redémarrer.

- **Remplacer un certificat fourni** : copier les nouveaux fichiers sous les mêmes noms dans `certs/`,
  puis `docker exec rootwarden_laravel apache2ctl -k graceful`.

---

## Références internes

- [CONTRIBUTING-SECURITY.md](CONTRIBUTING-SECURITY.md) — conventions code sécurité
- [.semgrep/rules-rootwarden.yml](.semgrep/rules-rootwarden.yml) — règles custom CI
- [CHANGELOG.md](CHANGELOG.md) — historique versions

---

Dernière mise à jour : 2026-12-23 (audit n°3 : §0 à §2, §7 à §9, §16 à §20).
