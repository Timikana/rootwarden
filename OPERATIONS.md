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
| 2 | `env-merge.sh` : ajoute les nouvelles vars + auto-gen crypto | A02-NEW-03 |
| 2b | `srv-docker.env` remis en 600 ; les secrets restés à leur valeur d'exemple sont signalés (sans bloquer, comme le fait `start.sh` qui, lui, demande confirmation) | INF-17 |
| 3 | `docker compose build` (outils de test du backend seulement si `OUTILS_TEST=1`) + entrypoint PHP fait `composer install` si vendor manquant — `--no-dev` en production (`laravel/options-composer.sh`, partagé avec l'étape 5a) | composer.lock, INF-14 |
| 4 | `db_migrate.py` joue les migrations en attente | migration runner |
| 5 | `docker compose up -d --force-recreate` + clear OPcache | UX |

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

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

Apporte (vs dev) :
- Retire bind-mounts `./backend:/app` et `./www:/var/www/html` (utilise l'image baked)
- `cap_drop: ALL` + caps minimales pour Apache (NET_BIND_SERVICE, CHOWN, SETUID, SETGID, DAC_OVERRIDE)
- `read_only: true` filesystem + `tmpfs` pour `/tmp`, `/var/run`, `/var/log/apache2`
- Python en uid 1000 (non-root)
- Cookie `Secure` enforced, MySQL pas exposé hors network Docker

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

## 5. Lock de dépendances Python avec hashes

```bash
# Une seule fois ou après modification de requirements.in :
docker run --rm -v $(pwd)/backend:/io -w /io python:3.13-slim sh -c \
  'pip install pip-tools && pip-compile --generate-hashes --output-file=requirements.txt requirements.in'

git add backend/requirements.txt && git commit -m 'chore: pip lockfile + hashes'
```

Puis dans `backend/Dockerfile`, remplacer :
```
RUN pip install -r requirements.txt
```
par :
```
RUN pip install --require-hashes -r requirements.txt
```

Protection contre typosquat sur PyPI.

---

## 6. Workflow patch sécurité

1. **Branche dédiée** : `git checkout -b security/<topic>` — JAMAIS sur main
2. **1 commit par finding** (commit message inclut l'ID OWASP : `fix(A03-CMD-01): ...`)
3. **Test Puppeteer non-regression** (login, admin, scan CVE, audit_verify)
4. **Push + ouvrir PR** sur GitHub
5. **Review humaine obligatoire** avant merge
6. **NE JAMAIS merger automatiquement** (règle absolue)

---

## 7. Vérification d'intégrité (audit log)

```bash
# Via UI : Administration → Diagnostic → "Vérifier la chaîne d'audit"
# Ou via API :
curl -k -b cookies.txt https://localhost:8443/adm/api/audit_verify.php
# {"success":true,"integrity":"OK","total":103,"sealed":103,...}
```

Si `integrity: "BROKEN"` → un attaquant a UPDATE des lignes user_logs en BDD directement. **Investigation immédiate**.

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

## 13. Headers HTTP sécurité

Tous appliqués sur `verify.php`, `login.php`, `reset_password.php`, `forgot_password.php` :
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `X-XSS-Protection: 1; mode=block`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-XXX' 'unsafe-inline'; ...` (CSP3 ignore `unsafe-inline` si nonce présent)

---

## 14. Checklist déploiement prod (récap)

- [ ] `srv-docker.env` rempli (SECRET_KEY + API_KEY au minimum)
- [ ] `./maj.sh` exécuté → `AUDIT_HMAC_KEY` auto-généré
- [ ] `docker-compose.prod.yml` inclus dans le up : `-f docker-compose.yml -f docker-compose.prod.yml`
- [ ] Login + 2FA superadmin testé
- [ ] `audit_verify` retourne `integrity: OK`
- [ ] `cve_test_connection` retourne `success: true`
- [ ] (optionnel) GPG signing configuré + `MAJ_REQUIRE_SIGNED=1`
- [ ] (optionnel) Digest pinning Docker via `pin-docker-digests.sh --apply`
- [ ] (optionnel) `pip-compile --generate-hashes` pour requirements lock
- [ ] (optionnel) GELF forwarding `GRAYLOG_HOST/PORT` configurés
- [ ] CI verte : bandit, semgrep, pip-audit, gitleaks, trivy, semgrep custom rules

---

## Références internes

- [CONTRIBUTING-SECURITY.md](CONTRIBUTING-SECURITY.md) — conventions code sécurité
- [.semgrep/rules-rootwarden.yml](.semgrep/rules-rootwarden.yml) — règles custom CI
- [CHANGELOG.md](CHANGELOG.md) — historique versions

---

Dernière mise à jour : 2026-05-19 (audit OWASP Top 10 + vagues 1/2/3).
