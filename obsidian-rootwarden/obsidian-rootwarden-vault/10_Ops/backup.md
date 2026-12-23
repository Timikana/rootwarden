---
type: ops
layer: transverse
tags: [ops, db]
last_reviewed: 2026-12-23
---

# Backup

`BACKUP_ENABLED=true` + rétention configurable. Moteur : [[04_Fichiers/backend-db_backup]] (pure Python + gzip). Planifié via [[04_Fichiers/backend-scheduler]]. Volume host `./backups:/app/backups`.

⚠️ Ne couvre que la base. À copier aussi : le volume `rootwarden_platform_ssh_keys` et `srv-docker.env` (`OPERATIONS.md` §16).
