#!/usr/bin/env bash
# Audit 2026-11-24, INF-2 : maj.sh ne deploie qu'un commit que la CI a etiquete
# (job auto-tag), sauf `--sans-etiquette`.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj
A=$(git -C "$T/install" rev-parse HEAD)

# ── 1. L'amont avance SANS etiquette (CI rouge ou pas finie) ─────────────────
commit_amont "commit non valide"
B=$(git -C "$T/source" rev-parse HEAD)
joue_maj && rc=0 || rc=$?
verifie "tete non etiquetee : maj.sh reste sur la derniere version validee (rc=${rc})" test "$rc" -eq 0
verifie "tete non etiquetee : HEAD n'a PAS avance" test "$(git -C "$T/install" rev-parse HEAD)" = "$A"
verifie "la version validee est annoncee" contient "$T/maj.sortie" "derniere version validee par la CI"

# ── 2. La CI etiquette ce commit : maj.sh avance ─────────────────────────────
git -C "$T/source" -c user.name=e -c user.email=e@example.invalid tag -a v9.0.2 -m v9.0.2 "$B"
git -C "$T/source" push -q --tags "$T/amont.git" main
joue_maj && rc=0 || rc=$?
verifie "tete etiquetee : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "tete etiquetee : HEAD avance jusqu'a v9.0.2" test "$(git -C "$T/install" rev-parse HEAD)" = "$B"

# ── 3. HEAD en avance sur toute etiquette (deja tire avant ce controle) ──────
commit_amont "encore un commit non valide"
C=$(git -C "$T/source" rev-parse HEAD)
git -C "$T/install" fetch -q origin main && git -C "$T/install" merge -q --ff-only origin/main
: > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "HEAD sans etiquette : maj.sh REFUSE (rc non nul, vu ${rc})" test "$rc" -ne 0
verifie "HEAD sans etiquette : le refus le dit" contient "$T/maj.sortie" "ne porte AUCUNE etiquette de la CI"
verifie "HEAD sans etiquette : rien n'a ete construit" absent "$T/docker.argv" " build "

# ── 4. --sans-etiquette : le geste explicite deploie la tete ─────────────────
git -C "$T/install" reset -q --hard "$B"
: > "$T/docker.argv"
joue_maj --sans-etiquette && rc=0 || rc=$?
verifie "--sans-etiquette : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "--sans-etiquette : HEAD suit la tete non etiquetee" test "$(git -C "$T/install" rev-parse HEAD)" = "$C"
verifie "--sans-etiquette : la construction a lieu" contient "$T/docker.argv" " build "

# ── 5. La CI tourne aussi sur beta ───────────────────────────────────────────
verifie "ci.yml : push sur beta declenche la CI" grep -qE '^    branches: \[main, beta\]' "$RACINE/.github/workflows/ci.yml"

bilan
