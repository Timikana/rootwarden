---
type: incident-playbook
layer: transverse
tags: [ops]
last_reviewed: 2026-12-23
---

# Incident - `docker compose down -v` accidentel

`-v` supprime la base (`db_data`) et les clés SSH de la plateforme (`platform_ssh_keys`).

1. Remettre d'abord les clés de la plateforme depuis leur copie (`OPERATIONS.md` §16) : le backend en générerait d'autres à son démarrage.
2. `./start.sh -d`, puis restaurer la base (`OPERATIONS.md` §18).
3. Sans copie des clés : redéployer la nouvelle clé sur chaque serveur. Ceux dont le mot de passe a été effacé sont à reprendre à la main.
