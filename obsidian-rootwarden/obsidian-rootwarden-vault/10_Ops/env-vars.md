---
type: ops
layer: transverse
tags: [ops, security]
last_reviewed: 2026-12-23
---

# env-vars

| Variable | Rôle |
|---|---|
| `SECRET_KEY` | AES/Sodium (hex 64) |
| `OLD_SECRET_KEY` | Le temps d'une rotation (`OPERATIONS.md` §7) |
| `API_KEY` | Legacy fallback (vidable une fois [[02_Domaines/api-keys|api_keys]] peuplée) |
| `DB_*` | MySQL credentials |
| `OPENCVE_*` | Cloud ou on-prem (Bearer token) |
| `MAIL_SMTP_*` | STARTTLS 587 ou SSL 465 |
| `SESSION_LIFETIME` | Minutes sans activité (120) |
| `SESSION_ABSOLUTE_LIFETIME` | Durée maximale d'une session, en minutes (720) |
| `HIBP_ENABLED` | `true` pour opt-in |
| `SSL_MODE` | auto / custom / disabled |
| `LOG_LEVEL` | debug / info, en minuscules |
| `DEBUG_MODE` | ⚠️ jamais prod |

Source : [[04_Fichiers/srv-docker-env-example]] · [[04_Fichiers/backend-config]].
