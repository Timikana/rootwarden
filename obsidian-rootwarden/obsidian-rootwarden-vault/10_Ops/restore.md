---
type: ops
layer: transverse
tags: [ops, db]
last_reviewed: 2026-12-23
---

# Restore

Depuis le portail : page Sauvegardes, « Contrôler » puis « Restaurer » (superadmin). Sans le portail : `OPERATIONS.md` §18.

⚠️ `mysql` a besoin de `--init-command="SET FOREIGN_KEY_CHECKS=0"` : les tables du dump sont dans l'ordre alphabétique.

Après restauration, vérifier [[08_DB/tables/user_logs|hash chain]] : elle doit être intacte.
