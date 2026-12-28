# API Reference - RootWarden

> Toutes les routes (sauf `/test` et `/chatops/command`) exigent le header `X-API-KEY`.  
> Le portail appelle l'API par sa passerelle, `/api/gateway/<route>`, qui ajoute la cle, l'identite et
> les droits de la session. `/api_proxy.php` n'existe plus.

---

## Routes ajoutées v1.24 → v1.37

Blueprints récents (auth : `@require_api_key` + `@require_role`/`@require_permission`/`@require_machine_access`).

| Méthode & route | Rôle min | Description |
|---|---|---|
| `POST /drift/scan` · `/drift/scan_all` · `GET /drift/results` | 2 | Détection de dérive de config (sudo/sshd/fail2ban) |
| `GET /tasks/list` · `/tasks/stats` | 2 | Centre de tâches de fond |
| `POST /cve_reprioritize` | machine | Ré-enrichit EPSS/KEV du dernier scan (sans SSH) |
| `GET/POST /groups` · `PUT/DELETE /groups/<id>` · `GET /groups/<id>/members` · `POST /groups/<id>/run` | 2 | Groupes dynamiques/statiques + actions de masse |
| `GET/POST /maintenance/windows` · `PUT/DELETE …/<id>` · `GET /maintenance/check` | 2 (check: machine) | Fenêtres de maintenance |
| `GET /approvals` · `POST /approvals/<id>/approve|reject` · `GET /approvals/stats` | 2 | Workflow 4-eyes (approve ≠ demandeur) |
| `GET /command_log` · `/command_log/contexts` | 2 | Journal des commandes (bastion) |
| `POST /chatops/command` | signature/jeton | Endpoint ChatOps entrant (public via `/chatops/webhook` du portail) |
| `GET/POST/DELETE /chatops/users` | 2 | Mapping chat ↔ utilisateur. Sans effet tant que le titulaire du compte ne l'a pas confirmé |
| `GET/POST /tickets` | 2 | Ticketing ITSM (CVE → ticket) |
| `GET /search?q=` | 2 | Recherche globale (serveurs/users/CVE/tickets/audit) |
| `POST /docker/scan` · `/docker/scan_all` · `GET /docker/results` | machine / 2 | Inventaire & veille conteneurs Docker |
| `POST /admin/backups/verify` · `/admin/backups/restore` | 2 / **3** | Test d'intégrité + restauration de backup (restore = superadmin) |

---

## Authentification

| Header | Description |
|--------|-------------|
| `X-API-KEY` | Cle API (obligatoire sauf `/test`) |
| `X-User-ID` | ID utilisateur (injecte par la passerelle du portail) |
| `X-User-Role` | Role : 1=user, 2=admin, 3=superadmin |

**Codes communs :**
- `401` - API key manquante ou invalide
- `403` - Permission insuffisante ou acces machine refuse
- `409` - Refuse dans l'etat actuel : autre operation en cours, garde de securite, approbateur manquant
- `202` - `pending_approval: true` : demande creee, **rien n'est encore fait**. Refaire le meme appel apres
  l'approbation d'un second administrateur
- `500` - Erreur serveur

### Echec, ou issue inconnue

Une action sur une machine peut finir de trois facons. Un client doit les distinguer, et tester
`incertain` **avant** `success` :

| Reponse | Sens | Que faire |
|---|---|---|
| `200`, `success: true` | fait | - |
| `502`, `success: false` | la machine a refuse ou echoue, ou n'a pas pu etre jointe | lire `message`, corriger, relancer |
| `504`, `success: false`, `incertain: true` | la demande est partie, la reponse n'est pas arrivee a temps : l'action se poursuit peut-etre | **verifier l'etat de la machine avant de relancer** |

La passerelle du portail suit la meme regle : `502` si le backend n'a pas pu etre joint (rien n'est
parti), `504` avec `incertain: true` si son delai est depasse (`BACKEND_TIMEOUT`, 120 s ;
`BACKEND_TIMEOUT_FLUX`, 900 s, pour les flux). Avant l'audit n°3, les gestes sur les services et
fail2ban rendaient `200` avec `success: false` pour un echec.

---

## 1. Monitoring (7 routes)

### `GET /test`
Health check. Aucune authentification requise.

```json
// Response 200
{ "success": true, "message": "Serveur Flask fonctionne correctement !" }
```

---

### `GET /list_machines`
Liste les machines (hors archived). Filtree par `user_machine_access` pour role < 2.

```json
// Response 200
{
  "success": true,
  "machines": [
    { "id": 1, "name": "srv-web", "ip": "10.0.0.1", "port": 22, "user": "admin", "online_status": "ONLINE" }
  ]
}
```

---

### `POST /server_status`
Verifie si un serveur est joignable (TCP socket).

```json
// Request
{ "ip": "10.0.0.1", "port": 22 }

// Response 200
{ "success": true, "ip": "10.0.0.1", "status": "online" }
```

---

### `POST /linux_version`
Recupere la version OS via SSH (`/etc/os-release`).

```json
// Request
{ "machine_id": 1 }

// Response 200
{ "success": true, "machine_id": 1, "version": "Debian GNU/Linux 12 (bookworm)" }
```
- `400` - machine_id manquant ou invalide
- `404` - Machine introuvable

---

### `POST /last_reboot`
Dernier redemarrage et flag reboot-required.

```json
// Request
{ "machine_id": 1 }

// Response 200
{ "success": true, "last_reboot": "2026-04-01 08:30:00", "reboot_required": false }
```

---

### `GET /filter_servers`
Filtre les machines par criteres. Resultats filtres par access pour role < 2.

| Parametre | Type | Description |
|-----------|------|-------------|
| `environment` | string | PROD, DEV, TEST, OTHER |
| `criticality` | string | CRITIQUE, NON CRITIQUE |
| `networkType` | string | INTERNE, EXTERNE |
| `tag` | string | Tag personnalise |

```json
// Response 200
{ "success": true, "machines": [{ "id": 1, "name": "srv-web", "ip": "...", "environment": "PROD", ... }] }
```

---

### `GET /cve_trends`
Tendances CVE des 30 derniers jours (agreges par jour).

```json
// Response 200
{
  "success": true,
  "trends": [
    { "day": "2026-04-01", "total": 45, "critical": 2, "high": 10, "medium": 33 }
  ]
}
```

---

## 2. SSH & Deploiement (12 routes)

### `POST /deploy`
Lance `configure_servers.py` en arriere-plan. Verifie l'acces machine pour role < 2.

```json
// Request
{ "machines": [1, 2, 3] }

// Response 200
{ "success": true, "message": "Deploiement lance avec succes." }
```
- `400` - Aucune machine selectionnee
- `403` - Acces refuse a une machine
- `409` - Un deploiement est deja en cours (verrou en base, commun a tous les processus : voir OPERATIONS.md §15)

---

### `GET /logs`
Stream SSE temps reel du fichier `deployment.log`.

```
Content-Type: text/event-stream

data: [2026-04-04] Deploying keys to srv-web...
data: [2026-04-04] OK - 3 users deployed
data: [Fin du flux de logs]
```

---

### `POST /preflight_check`
Verification pre-deploiement : connectivite SSH, OS, espace disque, users manquants.

```json
// Request
{ "machines": [1, 2] }

// Response 200
{
  "success": true,
  "users_with_keys": 5,
  "results": [
    {
      "machine_id": 1, "name": "srv-web", "ip": "10.0.0.1",
      "ssh_ok": true, "auth_method": "keypair",
      "os_version": "Debian 12", "disk_free": "15G",
      "errors": [], "warnings": ["User 'jean' n'existe pas sur ce serveur"]
    }
  ]
}
```

---

### `GET /platform_key`
Retourne la cle publique Ed25519 de la plateforme.

```json
// Response 200
{ "success": true, "public_key": "ssh-ed25519 AAAA... rootwarden-platform" }

// Response 404
{ "success": false, "message": "Keypair non generee" }
```

---

### `POST /deploy_platform_key`
Deploie la pubkey plateforme sur les serveurs (connexion forcee par password).

```json
// Request
{ "machine_ids": [1, 2] }

// Response 200
{
  "success": true,
  "results": [
    { "machine_id": 1, "name": "srv-web", "success": true, "message": "Cle deployee et testee OK", "auth_method": "keypair" }
  ]
}
```

---

### `POST /test_platform_key`
Teste la connexion keypair sur un serveur (sans password).

```json
// Request
{ "machine_id": 1 }

// Response 200
{ "success": true, "auth_method": "keypair", "message": "Connexion keypair OK" }
```

---

### `POST /remove_ssh_password`
Supprime le password SSH d'un serveur (apres validation keypair).

```json
// Request
{ "machine_id": 1 }

// Response 200
{ "success": true, "message": "Password SSH supprime pour srv-web" }
```
- `400` - Keypair non deployee

---

### `POST /reenter_ssh_password`
Re-saisit un password SSH (rollback apres suppression).

```json
// Request
{ "machine_id": 1, "password": "new_secure_password" }

// Response 200
{ "success": true, "message": "Password SSH restaure" }
```

---

### `POST /regenerate_platform_key`
Fait tourner la clé de plateforme. La nouvelle clé est ajoutée à côté de l'ancienne sur chaque machine, puis
vérifiée par une connexion. L'ancienne n'est retirée du service qu'ensuite.

- `200` - rotation faite. `machines_pretes` : la nouvelle clé y est vérifiée ; `a_redeployer` : machines à
  reprendre par mot de passe ; `ancienne_cle_restante` : machines où l'ancienne clé n'a pas pu être retirée du
  compte de service.
- `202` `pending_approval` - un second administrateur doit valider, puis il faut refaire l'appel.
- `409` `approbateur_manquant` - aucun autre compte ne peut approuver.
- `409` `rotation_refusee` - une machine sans mot de passe enregistré n'accepte pas la nouvelle clé (`machines`
  donne le nom et le motif). Rien n'a changé.
- `409` - un autre geste sur la clé de plateforme est en cours.

---

### `POST /deploy_service_account`
Deploie le compte admin distant `rootwarden` sur les serveurs selectionnes.
Cree l'utilisateur Linux, deploie la keypair, installe sudo si absent,
configure sudoers NOPASSWD:ALL, valide et teste.

```json
// Request
{ "machine_ids": [1, 2] }

// Response 200
{
  "success": true,
  "results": [
    { "machine_id": 1, "name": "srv-web", "success": true, "message": "Compte rootwarden deploye et teste OK (sudo root)" }
  ]
}
```
- `500` - Keypair plateforme non generee

---

### `POST /scan_server_users`
Scanne les utilisateurs Linux presents sur un serveur distant.

```json
// Request
{ "machine_id": 1 }

// Response 200
{
  "success": true, "machine_id": 1, "machine_name": "srv-web",
  "users": [
    { "name": "root", "home": "/root", "shell": "/bin/bash", "keys_count": 0, "has_platform_key": false, "rootwarden_keys": [], "excluded": false },
    { "name": "jean", "home": "/home/jean", "shell": "/bin/bash", "keys_count": 2, "has_platform_key": true, "rootwarden_keys": ["jean@rootwarden"], "excluded": false }
  ]
}
```

---

### `POST /remove_user_keys`
Supprime les cles SSH d'un utilisateur distant. Decorateur `@require_machine_access`.

```json
// Request
{ "machine_id": 1, "username": "jean", "mode": "rootwarden_only" }
// mode: "all" (vide authorized_keys) ou "rootwarden_only" (sed /rootwarden/d)

// Response 200
{ "success": true, "message": "Cles RootWarden de 'jean' supprimees" }
```

---

### `POST /delete_remote_user`
Supprime un utilisateur Linux (`userdel`). Decorateur `@require_machine_access`.
**Protections** : root, daemon, www-data, nobody, et l'utilisateur SSH de connexion sont bloques.

```json
// Request
{ "machine_id": 1, "username": "ancien_user", "remove_home": true }

// Response 200
{ "success": true, "message": "Utilisateur 'ancien_user' supprime de srv-web" }
```
- `400` - Utilisateur systeme protege ou user SSH de connexion

---

## 3. CVE (16 routes)

### `POST /cve_scan`
Lance un scan CVE sur un ou plusieurs serveurs. Retourne un flux JSON-lines. Le statut HTTP est `200`
des que le flux s'ouvre : le verdict est dans la **derniere** ligne de chaque machine.

```json
// Request
{ "machine_id": 1, "min_cvss": 7.0 }
// machine_id peut etre un int ou un [int]

// Response (stream text/plain)
{"type": "progress", "machine_id": 1, "message": "Scanning packages..."}
{"type": "finding", "machine_id": 1, "cve_id": "CVE-2024-1234", "cvss": 9.8, "severity": "CRITICAL"}
{"type": "done", "machine_id": 1, "scan_id": 12, "total_findings": 42, "status": "completed",
 "incomplete": false, "sources_failed": [], "timed_out": false,
 "debian_fixed": 412, "debian_status": "ok"}
{"type": "error", "machine_id": 2, "message": "..."}
```

`incomplete: true` (`status: "failed"`) : une source n'a pas repondu (`sources_failed`) ou le temps est
depasse (`timed_out`). Le scan n'est pas pris comme resultat de la machine, et « 0 CVE » n'y veut rien
dire. Un flux qui se termine sans `done` ni `error` pour une machine est un scan sans verdict.

`debian_fixed` compte les signalements ecartes parce que la version installee est deja corrigee par Debian.
`debian_status` vaut `ok`, `termine` (version que Debian ne suit plus), `indisponible` (donnees jamais lues), ou `null`
(pas une Debian, ou `DEBIAN_TRACKER_ENABLED=false`).

---

### `POST /cve_scan_all`
Scanne TOUS les serveurs.

```json
// Request
{ "min_cvss": 7.0 }
```

---

### `GET /cve_results?machine_id=1`
Resultats du dernier scan pour un serveur.

```json
// Response 200
{ "success": true, "scan": { "id": 5, "scan_date": "...", "cve_count": 42 }, "findings": [...] }
```

---

### `GET /cve_history?machine_id=1&limit=10`
Historique des scans (max 50).

---

### `GET /cve_compare?machine_id=1`
Compare 2 scans CVE. Sans `scan1`/`scan2`, compare les 2 plus recents.

| Parametre | Type | Description |
|-----------|------|-------------|
| `machine_id` | int | Obligatoire |
| `scan1` | int | ID du scan ancien (optionnel) |
| `scan2` | int | ID du scan recent (optionnel) |

```json
// Response 200
{
  "success": true,
  "added": [{ "cve_id": "CVE-2026-001", "cvss_score": 8.5 }],
  "removed": [{ "cve_id": "CVE-2025-999", "cvss_score": 7.1 }],
  "added_count": 3, "removed_count": 1, "unchanged": 38
}
```

---

### `GET /cve_test_connection`
Teste la connectivite avec l'instance OpenCVE.

```json
// Response 200
{ "success": true, "message": "OK", "url": "https://app.opencve.io" }
```

---

### `GET /cve_schedules` | `POST /cve_schedules` | `PUT /cve_schedules/<id>` | `DELETE /cve_schedules/<id>`
CRUD des planifications de scans CVE.

```json
// POST Request
{ "name": "Scan nightly", "cron_expression": "0 3 * * *", "min_cvss": 7.0, "target_type": "all" }
// target_type: "all", "tag", "machines"
// target_value: "" (all), "production" (tag), "1,2,3" (machine IDs)

// POST Response 200
{ "success": true, "id": 1 }
```

---

### `GET /cve_whitelist` | `POST /cve_whitelist` | `DELETE /cve_whitelist/<id>`
CRUD des CVE en liste blanche (faux positifs).

```json
// POST Request
{ "cve_id": "CVE-2024-1234", "reason": "Faux positif confirme", "machine_id": null, "expires_at": "2026-12-31" }

// POST Response 200
{ "success": true, "id": 1 }
```

---

### `GET /cve_remediation` | `POST /cve_remediation` | `GET /cve_remediation/stats`
Suivi de remediation CVE.

```json
// POST Request
{ "cve_id": "CVE-2024-1234", "machine_id": 1, "status": "in_progress", "assigned_to": 2, "deadline": "2026-05-01" }
// status: "open", "in_progress", "resolved", "accepted", "wont_fix"

// GET /cve_remediation/stats Response 200
{ "success": true, "stats": { "open": 5, "in_progress": 2, "resolved": 10, "overdue": 1 } }
```

---

## 4. Iptables (7 routes)

### `POST /iptables`
Lit (`action: "get"`) ou applique (`action: "apply"`) les regles iptables.

```json
// Request (get)
{ "action": "get", "server_ip": "10.0.0.1", "ssh_user": "admin", "ssh_password": "encrypted", "root_password": "encrypted" }

// Response 200
{
  "success": true, "current_rules_v4": "...", "current_rules_v6": "...", "file_rules_v4": "...", "file_rules_v6": "...",
  "chemin": { "source": "192.0.2.10", "destination": "192.0.2.20", "interface": "eth0", "port": 22, "famille": 4, "traduite": false },
  "retour": { "possible": true, "motif": null, "famille": null }
}
```

- `chemin` : par ou RootWarden arrive sur la machine. Un champ `null` n'a pas pu etre lu. `traduite` :
  l'adresse ou le port change en route.
- `retour` : pourra-t-on revenir a l'etat en place ? Sinon, `motif` vaut `etat_vide`, `ferme` (ces regles
  coupent SSH), `indecidable` (rien ne prouve que SSH reste ouvert) ou `illisible`.
- `502` - Une lecture a echoue ; `famille` dit laquelle (avant : `200` et des champs vides). Une machine
  sans IPv6 n'est pas un echec.

---

### `POST /iptables-validate`
Validation dry-run (`iptables-restore --test`). Ne dit rien de l'acces SSH : c'est l'application qui le juge.

```json
// Request
{ "server_ip": "10.0.0.1", "ssh_user": "admin", "ssh_password": "encrypted", "root_password": "encrypted", "rules_v4": "*filter\n..." }

// Response 200
{ "success": true, "message": "Regles valides.", "output": "..." }
```

---

### `POST /iptables-apply`
Applique les regles, apres archivage de l'etat en place dans l'historique. Corps : `action: "apply"`,
`rules_v4`, `rules_v6`, `change_reason`. `POST /iptables` avec `action: "apply"`, `/iptables-restore` et
`/iptables-rollback` suivent le meme chemin et rendent les memes champs.

```json
// Response 200
{ "success": true, "message": "...", "archive": true, "retour": { "possible": true, "motif": null, "famille": null } }
```

- `archive: false` avec `archive_motif` (`etat_precedent_vide`, `echec_archivage`) : applique, mais aucune
  version n'a ete gardee pour revenir en arriere.
- `409` avec `ssh_ouvert` et `famille` - Refuse : les regles coupent l'acces SSH de RootWarden (`false`), ou
  rien ne prouve qu'elles le laissent (`null`). Rien n'a ete change.
- `409` avec `applique: false` - `/etc/iptables` absent : installer `iptables-persistent`.
- `502` avec `applique: false` - Lecture impossible avant l'application. Rien n'a ete change.

---

### `POST /iptables-restore`
Restaure les regles depuis la BDD. `404` : aucune copie ; `409` : copie vide, ou refus de la garde SSH.

---

### `GET /iptables-history?server_id=1`
Historique des modifications (20 dernieres).

---

### `POST /iptables-rollback`
Restaure une version anterieure.

```json
// Request
{ "history_id": 5 }
```

---

### `GET /iptables-logs`
Stream SSE temps reel du fichier `iptables.log`.

---

## 5. Mises a jour Linux (11 routes)

### `POST /update`
Mise a jour APT complete en streaming. Decorateur `@require_machine_access`. Un depot qui ne repond pas
arrete la mise a jour et le dit ; `/security_updates` installe ce qu'elle peut, puis finit en erreur.

```json
// Request
{ "machine_id": 1 }
// Response: stream text/plain
```

---

### `POST /security_updates`
Mises a jour de securite uniquement. Decorateur `@require_machine_access`.

---

### `POST /update_zabbix`
Met a jour l'agent Zabbix en streaming.

```json
// Request
{ "machine_ids": [1, 2], "zabbix_version": "7.0" }
```

---

### `POST /apt_update`
Mise a jour APT avec methode configurable.

```json
// Request
{ "machine_id": 1, "method": "security", "exclusions": ["php", "docker"] }
// method: "full", "security", "specific"
```

---

### `POST /custom_update`
Installation de paquets specifiques avec exclusions.

---

### `POST /schedule_advanced_security_update`
Planifie la mise a jour des paquets en cron (`/etc/cron.d/auto_security_update_advanced`) et
inscrit sa date dans `machines.maj_secu_date`.

```json
// Request
{ "machine_id": 1, "date": "2026-04-10", "time": "03:00", "repeat": "weekly" }
// repeat: "none", "daily", "weekly", "monthly"
```

`/schedule_update` et `/schedule_advanced_update` sont retirees (2026-11-16). Les fichiers
qu'elles ont poses se lisent et se retirent par `POST /scheduled_updates` et
`POST /scheduled_updates/remove`.

---

### `POST /dry_run_update`
Simulation de mise a jour (apt-get -s upgrade). Decorateur `@require_machine_access`.

---

### `GET /update-logs`
Stream SSE temps reel du fichier `update_servers.log`.

---

## 6. Administration (7 routes)

### `GET /admin/backups` | `POST /admin/backups`
Gestion des sauvegardes BDD.

```json
// GET Response 200 ; `en_cours` decrit l'operation qui tourne, ou null
{ "success": true, "backups": [{ "filename": "rootwarden_backup_20260404_100000.sql.gz", "size_mb": 1.2, "created_at": "..." }], "en_cours": null }

// POST Response 200
{ "success": true, "filename": "rootwarden_backup_20260404_100000.sql.gz" }
```

Une seule sauvegarde ou restauration a la fois, pour tous les processus : la seconde recoit `409`.

- `GET /admin/backups/etat` - Etat de la sauvegarde automatique.
- `POST /admin/backups/verify` `{ "filename": "..." }` - Empreinte et lisibilite, sans rien rejouer.
- `POST /admin/backups/restore` `{ "filename": "..." }` - Superadmin. Remplace la base, apres une sauvegarde de
  securite. Depuis le portail, demande un code recent du second facteur. `409` avec `empreinte_absente: true` : le fichier n'a pas d'empreinte ; le restaurer quand meme
  demande `sans_empreinte: true`.

---

### `POST /server_lifecycle`
Change le statut lifecycle d'un serveur.

```json
// Request
{ "machine_id": 1, "lifecycle_status": "retiring", "retire_date": "2026-06-01" }
// lifecycle_status: "active", "retiring", "archived"
```

---

### `POST /exclude_user`
Exclut un utilisateur de la synchronisation SSH sur un serveur.

```json
// Request
{ "machine_id": 1, "username": "service_account", "reason": "Compte de service" }
```

---

### `GET /admin/temp_permissions` | `POST /admin/temp_permissions` | `DELETE /admin/temp_permissions/<id>`
CRUD des permissions temporaires.

```json
// POST Request
{ "user_id": 10, "permission": "can_deploy_keys", "hours": 24, "machine_id": null, "reason": "Intervention urgente" }
// hours: 1 a 720 (30 jours)

// POST Response 200
{ "success": true, "message": "Permission 'can_deploy_keys' accordee pour 24h" }

// GET Response 200
{
  "success": true,
  "permissions": [
    {
      "id": 1, "user_id": 10, "user_name": "jean", "permission": "can_deploy_keys",
      "machine_id": null, "machine_name": null, "granted_by": 2, "granted_by_name": "superadmin",
      "reason": "Intervention urgente", "expires_at": "2026-04-05T10:00:00", "created_at": "..."
    }
  ]
}
```

---

## 7. Fail2ban (19 routes)

Sur une machine : `502` = echec, avec son motif ; `409` = refus (adresse d'administration protegee, avec
`garde: "anti-coupure"`, ou reglage fixe par un fichier `jail.d/*.local` de la machine) ; `504` avec
`incertain: true` = issue inconnue.

### `POST /fail2ban/status`
Statut Fail2ban sur un serveur (installe, running, jails).

```json
// Request
{"machine_id": 1}

// Response 200
{"success": true, "installed": true, "running": true, "jails": [{"name": "sshd", "banned_count": 3}]}
```

---

### `POST /fail2ban/jail`
Detail d'une jail (config + IPs bannies).

```json
// Request
{"machine_id": 1, "jail": "sshd"}

// Response 200
{"success": true, "jail": "sshd", "currently_banned": 3, "banned_ips": ["1.2.3.4"], "config": {"maxretry": 5, "bantime": 600, "findtime": 600}}
```

---

### `POST /fail2ban/install`
Installe Fail2ban sur un serveur.

---

### `POST /fail2ban/ban`
Bannir une IP sur une jail. Necessite `can_manage_fail2ban`.

```json
// Request
{"machine_id": 1, "jail": "sshd", "ip": "1.2.3.4"}
```

---

### `POST /fail2ban/unban`
Debannir une IP sur une jail.

---

### `POST /fail2ban/unban_all`
Debannir toutes les IPs d'une jail. Rend `debannies`, le nombre constate en relisant la jail. `502` s'il en
reste.

---

### `POST /fail2ban/restart`
Redemarrer le service Fail2ban.

---

### `POST /fail2ban/config`
Lire le fichier jail.local.

---

### `GET /fail2ban/history?server_id=N`
Historique des bans/unbans depuis la BDD.

---

### `POST /fail2ban/services`
Detecter les services installes (SSH, FTP, Apache, Nginx, Mail).

---

### `POST /fail2ban/enable_jail`
Activer une jail avec configuration (maxretry, bantime, findtime).

```json
// Request
{"machine_id": 1, "jail": "sshd", "maxretry": 5, "bantime": 3600, "findtime": 600}
```

---

### `POST /fail2ban/disable_jail`
Desactiver une jail.

---

### `POST /fail2ban/whitelist`
Gerer la whitelist (ajouter/supprimer IP de ignoreip).

```json
// Request
{"machine_id": 1, "action": "add", "ip": "10.0.0.1"}
```

---

### `POST /fail2ban/ban_all_servers`
Bannir une IP sur tous les serveurs ou fail2ban est actif. Necessite role admin (2+). Rend un flux
JSON-lines ; les refus restent en JSON (`400` saisie, `409` aucun serveur avec fail2ban actif).

```json
// Request
{"ip": "203.0.113.10", "jail": "sshd"}

// Response 200 (stream text/plain, une ligne par evenement)
{"type": "debut", "server": "srv-prod"}
{"type": "resultat", "server": "srv-prod", "success": true}
{"type": "debut", "server": "srv-web"}
{"type": "resultat", "server": "srv-web", "success": false, "error": "..."}
{"type": "fin", "success": false, "message": "203.0.113.10 banni sur 1/2 serveurs", "total": 2, "reussis": 1}
```

Un flux sans ligne `fin` a ete interrompu : les machines sans ligne `resultat` sont dans un etat inconnu.

---

### `POST /fail2ban/install_all`
Installer Fail2ban sur tous les serveurs. Necessite role admin (2+). Meme flux que `ban_all_servers`.

---

### `POST /fail2ban/logs`
Lire les logs Fail2ban recents d'un serveur.

---

### `GET /fail2ban/stats?server_id=N`
Statistiques de bans par jour (7 derniers jours).

---

### `POST /fail2ban/template`
Obtenir un template de configuration jail (permissive/moderate/strict).

---

### `POST /fail2ban/geoip`
Geolocalisation d'une IP (via `ipwho.is` en HTTPS, cache 1h borne a 1024 entrees).
Role 2 et permission `can_manage_fail2ban` requis.

**Eteinte par defaut** (`GEOIP_ENABLED=false`) : la reponse vaut alors
`countryCode: "OFF"` et aucune requete ne sort. Une adresse privee, de bouclage ou
reservee rend `countryCode: "LO"` sans appel. Activer la fonction envoie l'adresse
(donnee personnelle) a un service tiers : voir `srv-docker.env.example`.

```json
// Request
{"ip": "203.0.113.10"}

// Response 200
{"success": true, "country": "...", "countryCode": "..", "ip": "203.0.113.10"}
```

`countryCode: "??"` : le service n'a pas su repondre (erreur, reponse non 200 ou
non reussie). Une IP invalide rend 400.

---

## Routes streaming (SSE / JSON-lines)

| Route | Format | Description |
|-------|--------|-------------|
| `GET /logs` | text/event-stream | Logs deploiement SSH |
| `GET /update-logs` | text/event-stream | Logs mises a jour APT |
| `GET /iptables-logs` | text/event-stream | Logs iptables |
| `POST /cve_scan` | text/plain (JSON-lines) | Progression scan CVE |
| `POST /cve_scan_all` | text/plain (JSON-lines) | Progression scan CVE (tous) |
| `POST /update` | text/plain | Sortie APT en temps reel |
| `POST /security_updates` | text/plain | Sortie APT securite |
| `POST /dry_run_update` | text/plain | Simulation APT |
| `POST /update_zabbix` | text/plain (JSON-lines) | Mise a jour agent Zabbix |
| `POST /fail2ban/ban_all_servers` · `/fail2ban/install_all` | text/plain (JSON-lines) | Une machine apres l'autre : `debut`, `resultat`, `fin` |

Le statut `200` d'un flux dit qu'il s'est ouvert, pas que l'action a reussi. Lisez sa derniere ligne.

---

## 8. Services (8 routes)

Demarrer, arreter, redemarrer, activer, desactiver :

- `403` - Unite protegee. L'identite reelle est demandee a systemd : un alias ne contourne pas la
  protection. Certaines unites reseau demandent le role 2.
- `502` - Le geste a echoue, avec la sortie de systemctl (`200` et `success: false` avant l'audit n°3).
- `504` avec `incertain: true` - systemd poursuit le geste : relever l'etat avant de recommencer.

### `POST /services/list`
Liste tous les services systemd d'un serveur.

```json
// Request
{"machine_id": 1}

// Response 200
{"success": true, "services": [{"name": "nginx", "active": "active", "sub": "running", "enabled": "enabled", "description": "A high performance web server", "category": "web", "protected": false}]}
```

---

### `POST /services/status`
Detail d'un service (PID, memoire, uptime).

---

### `POST /services/start`
Demarrer un service. Bloque si service protege.

---

### `POST /services/stop`
Arreter un service. Bloque si service protege.

---

### `POST /services/restart`
Redemarrer un service. Bloque si service protege.

---

### `POST /services/enable`
Activer un service au boot.

---

### `POST /services/disable`
Desactiver un service au boot.

---

### `POST /services/logs`
Lire les logs journalctl d'un service.

```json
// Request
{"machine_id": 1, "service": "nginx", "lines": 100}

// Response 200
{"success": true, "logs": "Apr 10 12:00:00 srv nginx[1234]: ..."}
```
