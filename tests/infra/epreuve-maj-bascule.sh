#!/usr/bin/env bash
# Audit n°3 : le code servi (./laravel et ./backend sont MONTES dans les conteneurs)
# ne change qu'apres TOUS les controles bloquants, et un arret laisse l'installation
# telle qu'elle etait — modifications locales comprises. `docker.head` note le commit
# en place a chaque appel de docker.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
I="$T/install"
tete() { git -C "$I" rev-parse HEAD; }
gsrc() { git -C "$T/source" -c user.name=e -c user.email=e@example.invalid "$@"; }
depart() {
    prepare_depot_maj
    base_en_service 9.7.4
    : > "$T/docker.argv"; : > "$T/docker.head"; : > "$T/build.dossiers"
    DEPART=$(tete)
}
# Aucun reste : ni copie de preparation, ni arbre modifie.
propre() { test ! -e "$I/.git/maj-preparation" -a -z "$(git -C "$I" status --porcelain)"; }

# ── 1. Mise a jour ordinaire : construction depuis la copie, puis bascule ────
depart; commit_amont "nouvelle version" v9.0.2
joue_maj && rc=0 || rc=$?
verifie "mise a jour ordinaire : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "ordinaire : HEAD = v9.0.2" test "$(tete)" = "$(git -C "$I" rev-parse 'v9.0.2^{commit}')"
verifie "ordinaire : construction avec l'ANCIEN code encore servi" grep -qE "^$DEPART compose .* build --pull" "$T/docker.head"
verifie "ordinaire : l'image est construite sur la NOUVELLE version" contient "$T/build.journal" "nouvelle version"
verifie "ordinaire : aucun reste" propre
verifie "ordinaire : les services sont lances depuis l'installation, pas depuis la copie" \
    bash -c 'grep " up -d" "$1" | grep -vq -- maj-preparation' _ "$T/docker.argv"

# ── 2. Construction en echec : rien n'a change, images d'origine remises ─────
depart; commit_amont "version qui ne se construit pas" v9.0.2
FAUX_BUILD=ko joue_maj && rc=0 || rc=$?
verifie "construction en echec : rc non nul (vu ${rc})" test "$rc" -ne 0
refute "construction en echec : le nouveau code n'a JAMAIS ete en place" grep -qv "^$DEPART " "$T/docker.head"
verifie "construction en echec : HEAD inchange, aucun reste" test "$(tete)" = "$DEPART"
verifie "construction en echec : aucun reste" propre
verifie "construction en echec : le message dit que rien n'a change" contient "$T/maj.sortie" "rien n'a change"
verifie "construction en echec : l'image d'origine a repris son nom (vu $(cat "$T/etat/image-python"))" \
    test "$(cat "$T/etat/image-python")" = d-origine
refute "construction en echec : aucun conteneur relance" grep -qE '^compose .*\b(up|restart)\b' "$T/docker.argv"

# ── 3. env-merge en echec, apres la bascule : retour automatique ─────────────
depart
printf '#!/bin/bash\necho "[env-merge] panne de l epreuve" >&2\nexit 1\n' > "$T/source/scripts/env-merge.sh"
gsrc commit -qam "env-merge casse"; gsrc tag -a v9.0.2 -m x; gsrc push -q --tags "$T/amont.git" main
echo "reglage local" >> "$I/start.sh"
joue_maj && rc=0 || rc=$?
verifie "env-merge en echec : rc non nul (vu ${rc})" test "$rc" -ne 0
verifie "env-merge en echec : retour au commit de depart" test "$(tete)" = "$DEPART"
verifie "env-merge en echec : le retour est annonce" contient "$T/maj.sortie" "retour au code de depart"
verifie "env-merge en echec : la modification locale est intacte" test "$(tail -n 1 "$I/start.sh")" = "reglage local"
refute "env-merge en echec : aucun conteneur relance" grep -qE '^compose .*\b(up|restart)\b' "$T/docker.argv"

# ── 4. Echec APRES la bascule des conteneurs : pas de retour, etat enonce ────
depart; commit_amont "v" v9.0.2
FAUX_UP=ko joue_maj && rc=0 || rc=$?
verifie "up en echec : rc non nul (vu ${rc})" test "$rc" -ne 0
verifie "up en echec : le message dit que le nouveau code EST en place" contient "$T/maj.sortie" "est EN PLACE"

# ── 5. Modifications locales ─────────────────────────────────────────────────
depart
printf 'paquet==1\n' > "$T/source/requirements.txt"; echo "a retirer" > "$T/source/vieux.txt"; gsrc add -A
gsrc commit -qm "fichiers"; gsrc tag -a v9.0.2 -m x; gsrc push -q --tags "$T/amont.git" main; joue_maj
DEPART=$(tete)
echo "paquet-local==2" >> "$I/requirements.txt"; mv "$I/vieux.txt" "$T/vieux.txt"
echo 'services: {}' > "$I/docker-compose.override.yml"
commit_amont "suite" v9.0.3
# Ce que la construction voit, releve par un docker qui regarde le contexte.
cat > "$T/bin/tar" <<FAUX
#!/usr/bin/env bash
/usr/bin/env -i PATH=/usr/bin:/bin tar "\$@"; rc=\$?
cp .git/maj-preparation/requirements.txt "$T/vu-requirements" 2>/dev/null
[ -e .git/maj-preparation/vieux.txt ] && : > "$T/vu-vieux"
exit \$rc
FAUX
chmod +x "$T/bin/tar"
joue_maj && rc=0 || rc=$?
rm -f -- "$T/bin/tar"
verifie "modification locale sans conflit : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "modification locale : conservee dans l'arbre" contient "$I/requirements.txt" "paquet-local==2"
verifie "modification locale : presente dans l'image construite" contient "$T/vu-requirements" "paquet-local==2"
refute "fichier retire localement : absent de l'image construite" test -e "$T/vu-vieux"
verifie "surcharge compose locale : prise en compte a la construction" \
    grep -qE '^compose .*docker-compose\.override\.yml .* build' "$T/docker.argv"
verifie "l'index du depot n'est pas touche" git -C "$I" diff --cached --quiet
DEPART=$(tete); echo "local" >> "$I/journal.txt"; commit_amont "touche journal.txt" v9.0.4; : > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "modification en conflit : refus (rc=${rc}) avant construction" test "$rc" -ne 0 -a -z "$(grep ' build ' "$T/docker.argv")"
verifie "modification en conflit : le fichier est nomme" grep -qx '      journal.txt' "$T/maj.sortie"
verifie "modification en conflit : rien de perdu" test "$(tail -n 1 "$I/journal.txt")" = local -a "$(tete)" = "$DEPART"

# ── 6. Canal beta ────────────────────────────────────────────────────────────
depart
gsrc checkout -q -b beta; echo "CODE BETA" >> "$T/source/journal.txt"; gsrc add -A; gsrc commit -qm "beta non validee"
gsrc push -q "$T/amont.git" beta; BETA=$(gsrc rev-parse HEAD); gsrc checkout -q main
# Un clone limite a main, comme `git clone --single-branch` : origin/beta n'y existe pas.
git -C "$I" config remote.origin.fetch '+refs/heads/main:refs/remotes/origin/main'
beta() { ( cd "$I" && RW_PAS_ATTENTE=0 bash ./maj.sh "$@" < /dev/null ) > "$T/maj.sortie" 2>&1; }
beta --beta && rc=0 || rc=$?
verifie "--beta non etiquetee : refus (rc=${rc})" test "$rc" -ne 0
refute "--beta non etiquetee : la tete n'a JAMAIS ete servie" grep -qv "^$DEPART " "$T/docker.head"
verifie "--beta non etiquetee : toujours sur main" test "$(git -C "$I" symbolic-ref --short HEAD) $(tete)" = "main $DEPART"
verifie "--beta refusee : le canal n'est pas memorise" test ! -e "$I/.update_channel"
beta && rc=0 || rc=$?
verifie "lancement suivant sans option : canal release, rc=0 (vu ${rc})" test "$rc" -eq 0 -a "$(cat "$I/.update_channel")" = release
beta --beta --sans-etiquette && rc=0 || rc=$?
verifie "--beta --sans-etiquette : deployee sciemment (rc=${rc})" test "$rc" -eq 0 -a "$(tete)" = "$BETA"
verifie "--beta deployee : canal memorise" test "$(cat "$I/.update_channel")" = beta
beta --release && rc=0 || rc=$?
verifie "retour --release : rc=0 (vu ${rc}), code de main" test "$rc" -eq 0 -a "$(tete)" = "$DEPART"
rm -f -- "$I/.update_channel"; git -C "$T/amont.git" branch -q -D beta
beta --beta && rc=0 || rc=$?
verifie "--beta, branche absente du depot : refus explique (rc=${rc})" grep -q -- 'maj.sh --release' "$T/maj.sortie"

# ── 7. Signature exigee : refusee avant que le code soit servi ou execute ────
depart; commit_amont "non signee" v9.0.2
MAJ_REQUIRE_SIGNED=1 joue_maj && rc=0 || rc=$?
verifie "MAJ_REQUIRE_SIGNED=1, commit non signe : refus (rc=${rc}), code inchange" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"

# ── 8. Deux maj.sh a la fois ; restes d'un maj.sh tue ────────────────────────
mkdir "$I/.git/maj-preparation"; echo "$$" > "$I/.git/maj-preparation/.pid"
joue_maj && rc=0 || rc=$?
verifie "maj.sh deja en cours : refus (rc=${rc})" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"
verifie "maj.sh deja en cours : sa copie n'est pas effacee" test -e "$I/.git/maj-preparation/.pid"
bash -c 'echo $$' > "$I/.git/maj-preparation/.pid"
joue_maj && rc=0 || rc=$?
verifie "restes d'un maj.sh tue : repris (rc=${rc})" test "$rc" -eq 0 -a ! -e "$I/.git/maj-preparation"

# ── 9. maj.sh se met a jour lui-meme : la NOUVELLE version s'execute ─────────
depart
sed -i 's/^set -euo pipefail$/&\necho "NOUVEAU-MAJ-EXECUTE depuis $0"/' "$T/source/maj.sh"
gsrc commit -qam "maj.sh change"; gsrc tag -a v9.0.2 -m x; gsrc push -q --tags "$T/amont.git" main
joue_maj && rc=0 || rc=$?
verifie "maj.sh nouveau : execute des cette mise a jour (rc=${rc})" test "$rc" -eq 0 -a "$(grep -c NOUVEAU-MAJ-EXECUTE "$T/maj.sortie")" -eq 1

# ── 10. La PREMIERE mise a jour : lancee par l'ANCIEN maj.sh ─────────────────
# Reduit a ce que fait celui de v2.0.119 : il tire la TETE, sans les etiquettes, PUIS
# se relance en --no-pull. Le nouveau doit retirer le code le temps des controles.
ancien() {
    prepare_depot_maj; base_en_service 9.2.0; conteneur_env MYSQL_ROOT_PASSWORD=x
    gsrc rm -q --cached maj.sh; cp "$T/source/maj.sh" "$T/nouveau-maj.sh"
    cat > "$T/source/maj.sh" <<'ANCIEN'
#!/bin/bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"; cd "$SCRIPT_DIR"; ORIG_ARGS=("$@")
git pull -q --ff-only origin main
exec env MAJ_REEXEC=1 bash "$SCRIPT_DIR/maj.sh" --no-pull "${ORIG_ARGS[@]}"
ANCIEN
    gsrc add maj.sh; gsrc commit -qm "installation avec l'ancien maj.sh"; gsrc push -q "$T/amont.git" main
    git -C "$I" pull -q origin main; DEPART=$(tete)
    cp "$T/nouveau-maj.sh" "$T/source/maj.sh"; gsrc commit -qam "nouveau maj.sh"; gsrc tag -a v9.0.2 -m x
    gsrc push -q --tags "$T/amont.git" main
    : > "$T/docker.argv"; : > "$T/docker.head"; : > "$T/conversions"
}
ancien; joue_maj && rc=0 || rc=$?
verifie "ancien maj.sh, tout va bien : rc=0 (vu ${rc}), HEAD = v9.0.2" test "$rc" -eq 0 -a "$(tete)" = "$(git -C "$I" rev-parse 'v9.0.2^{commit}')"
verifie "ancien maj.sh : base convertie AVEC dump" grep -qx '9.2.0 -> 9.7.4 avec-dump' "$T/conversions"
verifie "ancien maj.sh : construction avec le code d'origine remis en service" grep -qE "^$DEPART compose .* build --pull" "$T/docker.head"
ancien; commit_amont "tete que la CI n'a pas validee"; joue_maj && rc=0 || rc=$?
verifie "ancien maj.sh, tete non validee : seule la version etiquetee est deployee (rc=${rc})" \
    test "$rc" -eq 0 -a "$(tete)" = "$(git -C "$I" rev-parse 'v9.0.2^{commit}')"
ancien; sed -i 's/^SECRET_KEY=.*/SECRET_KEY=/' "$I/srv-docker.env"; joue_maj && rc=0 || rc=$?
verifie "ancien maj.sh, cle vide : refus (rc=${rc}), retour au code d'origine" test "$rc" -eq 3 -a "$(tete)" = "$DEPART"
ancien; echo "reglage local" >> "$I/start.sh"; FAUX_BUILD=ko joue_maj && rc=0 || rc=$?
verifie "ancien maj.sh, construction en echec : code d'origine (rc=${rc})" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"
verifie "ancien maj.sh, construction en echec : modification locale intacte" test "$(tail -n 1 "$I/start.sh")" = "reglage local"

# ── 11. --check ne modifie rien, meme quand il refuserait ────────────────────
depart; commit_amont "v" v9.0.2; git -C "$I" fetch -q --tags origin; avant=$(cd "$I" && git status --porcelain --ignored | sort; git -C "$I" for-each-ref)
joue_maj --check && rc=0 || rc=$?
verifie "--check : rc=0 (vu ${rc}), la bascule est annoncee" grep -q 'dry-run.* git : ' "$T/maj.sortie"
verifie "--check : ni fichier, ni reference, ni commit modifie" test "$avant" = "$(cd "$I" && git status --porcelain --ignored | sort; git -C "$I" for-each-ref)"
refute "--check : ni construction, ni demarrage" grep -qE '^compose .*\b(build|up|restart|pull)\b' "$T/docker.argv"
bilan
