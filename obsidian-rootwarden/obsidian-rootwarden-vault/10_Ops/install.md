---
type: ops
layer: transverse
tags: [ops]
last_reviewed: 2026-12-23
---

# Install

```bash
cp srv-docker.env.example srv-docker.env
chmod 600 srv-docker.env
# SERVER_NAME, et une valeur unique pour chaque CHANGEZ_MOI (openssl rand -hex 32)
./start.sh -d
docker exec -u www-data rootwarden_laravel php artisan rootwarden:premier-compte
```

Le mot de passe s'affiche une seule fois ; il est à changer à la première connexion. Procédure complète : `OPERATIONS.md` §1.

## Voir aussi

- [[04_Fichiers/start-sh]] · [[04_Fichiers/srv-docker-env-example]]
