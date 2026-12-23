---
type: ops
layer: transverse
tags: [ops, ci]
last_reviewed: 2026-12-23
---

# Deploy prod

`./maj.sh --check`, puis `./maj.sh`. Pour appliquer un changement de `srv-docker.env` : `./start.sh -d`.

Jamais de `docker compose up -d` seul : sans `--env-file` il ignore les ports et le durcissement, et il convertit la base sans sauvegarde quand la version de MySQL change.

Étapes, retour arrière, restauration : `OPERATIONS.md` §2, §17 et §18.

## Voir aussi

- [[07_CI-CD/release-flow]] · [[10_Ops/install]]
