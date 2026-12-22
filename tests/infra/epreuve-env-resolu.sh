#!/usr/bin/env bash
# Audit n°2, L7-04 : deploy/kubernetes/env-resolu.py resout un env_file COMME
# DOCKER COMPOSE. La reference n'est pas recopiee ici : c'est `docker compose
# config` lui-meme (rien n'est demarre), lu sur le MEME fichier.
#   - `'ab$Bcd'` reste `ab$Bcd` (il devenait `ab`, avec rc=0) ;
#   - `${VAR-def}` ne vaut `def` que si VAR est ABSENTE (il etait traite comme
#     `${VAR:-def}`) ;
#   - une variable inconnue fait ECHOUER le script (un secret tronque ne part
#     plus en silence dans un Secret Kubernetes).
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
RESOUT="$RACINE/deploy/kubernetes/env-resolu.py"

cat > "$T/e.env" <<'ENV'
# commentaire
BASE=rw
MDP_APOS='ab$Bcd'
MDP_DOLLAR2=ab$$cd
REF=${BASE}_x
VIDE=
DEF1=${VIDE:-d}
DEF2=${VIDE-d}
ABS1=${ABSENTE_EPREUVE_ENV-d}
GUIL="a b $BASE"
GUIL_ESC="x\$y"
COMMENT=val # commentaire
PLUS=${BASE:+oui}
PLUS2=${VIDE:+oui}
PLUS3=${VIDE+oui}
APOS_HASH='a #b'
DIESE=a#b
export EXPORTEE=e
ENV
printf 'services:\n  s:\n    image: alpine:3\n    env_file: e.env\n' > "$T/c.yml"

# La reference : Compose. Il re-echappe `$` en `$$` dans sa sortie : on defait.
if ! ( cd "$T" && env -u ABSENTE_EPREUVE_ENV docker compose -f c.yml config --format json ) > "$T/compose.json" 2> "$T/compose.err"; then
    echoue "docker compose config indisponible : $(head -c 200 "$T/compose.err")"
    bilan
fi
python3 - "$T/compose.json" > "$T/attendu" <<'PY'
import json, sys
env = json.load(open(sys.argv[1]))['services']['s']['environment']
for k in sorted(env):
    print(f"{k}={(env[k] or '').replace('$$', '$')}")
PY
env -u ABSENTE_EPREUVE_ENV python3 -I "$RESOUT" "$T/e.env" > "$T/obtenu.brut" 2> "$T/obtenu.err" && rc=0 || rc=$?
verifie "env-resolu : rc=0 sur un fichier sans variable inconnue (vu ${rc} : $(head -c 160 "$T/obtenu.err"))" test "$rc" -eq 0
sort "$T/obtenu.brut" > "$T/obtenu"
verifie "temoin : Compose a rendu les 17 variables" test "$(wc -l < "$T/attendu")" -eq 17
verifie "temoin : Compose garde bien ab\$Bcd entre apostrophes" grep -qx 'MDP_APOS=ab$Bcd' "$T/attendu"
while IFS= read -r ligne; do
    cle="${ligne%%=*}"
    verifie "${cle} : comme Compose (attendu « ${ligne#*=} », vu « $(grep -m1 "^${cle}=" "$T/obtenu" | cut -d= -f2-) »)" \
        grep -qxF -- "$ligne" "$T/obtenu"
done < "$T/attendu"
verifie "aucune variable de plus que Compose" test "$(wc -l < "$T/obtenu")" -eq "$(wc -l < "$T/attendu")"

# ── Variable inconnue : erreur nommee, rien sur la sortie standard ───────────
printf "MDP=ab\$Bcd\n" > "$T/inconnue.env"
env -u Bcd python3 -I "$RESOUT" "$T/inconnue.env" > "$T/inc.out" 2> "$T/inc.err" && rc=0 || rc=$?
verifie "variable inconnue : rc non nul (vu ${rc})" test "$rc" -ne 0
verifie "variable inconnue : la cle et la variable sont nommees" grep -q 'MDP -> \$Bcd' "$T/inc.err"
verifie "variable inconnue : aucun Secret partiel sur la sortie" test ! -s "$T/inc.out"

# ── Valeur multiligne et guillemet non referme : erreurs, pas de sortie ──────
printf 'A="l1\\nl2"\n' > "$T/nl.env"
python3 -I "$RESOUT" "$T/nl.env" > "$T/nl.out" 2>/dev/null && rc=0 || rc=$?
verifie "valeur multiligne : refusee (rc=${rc})" test "$rc" -ne 0 -a ! -s "$T/nl.out"
printf "A='ouvert\n" > "$T/q.env"
python3 -I "$RESOUT" "$T/q.env" > "$T/q.out" 2>/dev/null && rc=0 || rc=$?
verifie "guillemet non referme : refuse (rc=${rc})" test "$rc" -ne 0 -a ! -s "$T/q.out"

# ── L'exemple livre se resout entierement ────────────────────────────────────
python3 -I "$RESOUT" "$RACINE/srv-docker.env.example" > "$T/ex.out" 2> "$T/ex.err" && rc=0 || rc=$?
verifie "srv-docker.env.example se resout sans variable inconnue (rc=${rc} : $(head -c 200 "$T/ex.err"))" test "$rc" -eq 0
verifie "srv-docker.env.example : MYSQL_DATABASE resolu depuis DB_NAME" \
    bash -c 'test "$(grep "^MYSQL_DATABASE=" "$1" | cut -d= -f2-)" = "$(grep "^DB_NAME=" "$1" | cut -d= -f2-)"' _ "$T/ex.out"

bilan
