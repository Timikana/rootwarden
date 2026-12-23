#!/usr/bin/env bash
# Audit n°3 : historique du depot reecrit, ou etiquettes locales divergentes. maj.sh
# s'arretait sur une erreur git brute. Il explique, ne touche a rien, et la marche a
# suivre qu'il affiche FONCTIONNE : elle est jouee ici telle qu'elle est imprimee.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
I="$T/install"
tete() { git -C "$I" rev-parse HEAD; }
# reecrit : l'amont repart d'un commit sans parent, avec les MEMES noms d'etiquettes.
reecrit() {
    mkdir "$T/neuf$1"; git -C "$T/source" archive HEAD | tar -x -C "$T/neuf$1"; echo "histoire reecrite" >> "$T/neuf$1/journal.txt"
    git -C "$T/neuf$1" init -q -b main; git -C "$T/neuf$1" add -A
    git -C "$T/neuf$1" -c user.name=e -c user.email=e@example.invalid commit -qm "histoire reecrite"
    git -C "$T/neuf$1" -c user.name=e -c user.email=e@example.invalid tag -a v9.0.1 -m x
    git -C "$T/neuf$1" push -qf "$T/amont.git" main --tags
}
etat() { git -C "$I" for-each-ref 'refs/heads' 'refs/tags'; tete; git -C "$I" status --porcelain; }

# ── 1. Historique reecrit ────────────────────────────────────────────────────
prepare_depot_maj; base_en_service 9.2.0; conteneur_env MYSQL_ROOT_PASSWORD=x; DEPART=$(tete)
reecrit 1
echo "reglage local" >> "$I/stop.sh"
avant=$(etat); : > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "historique reecrit : arret (rc=${rc})" test "$rc" -ne 0
verifie "historique reecrit : dit en clair" contient "$T/maj.sortie" "a ete REECRIT"
refute "historique reecrit : pas d'erreur git brute" grep -qiE 'fatal|unrelated|sans relation' "$T/maj.sortie"
verifie "historique reecrit : branches, etiquettes, code et modifications locales intacts" test "$(etat)" = "$avant"
refute "historique reecrit : rien n'est construit" grep -q ' build ' "$T/docker.argv"

# Les commandes 2, 3 et 5 telles qu'imprimees (4 : le docker est faux).
sed -nE 's/^ +([235])\. (git [^ ]+ .*)$/\2/p' "$T/maj.sortie" | sed -E 's/ {3,}.*$//' > "$T/marche.sh"
verifie "la marche a suivre porte ses trois commandes git" test "$(wc -l < "$T/marche.sh")" -eq 3
verifie "la marche a suivre s'execute sans erreur" bash -c 'cd "$1" && bash -e "$2"' _ "$I" "$T/marche.sh"
verifie "apres la marche : le code est la version etiquetee" test "$(tete)" = "$(git -C "$T/amont.git" rev-parse 'v9.0.1^{commit}')"
verifie "apres la marche : la modification locale est conservee" test "$(tail -n 1 "$I/stop.sh")" = "reglage local"
verifie "apres la marche : l'ancien code reste sous avant-maj" test "$(git -C "$I" rev-parse avant-maj)" = "$DEPART"
joue_maj && rc=0 || rc=$?
verifie "puis maj.sh : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "puis maj.sh : base convertie AVEC dump" grep -qx '9.2.0 -> 9.7.4 avec-dump' "$T/conversions"

# ── 2. Etiquette locale divergente, historique commun ────────────────────────
prepare_depot_maj; DEPART=$(tete)
git -C "$I" -c user.name=e -c user.email=e@example.invalid tag -a v9.0.2 -m "posee a la main"
commit_amont "nouvelle version" v9.0.2
joue_maj && rc=0 || rc=$?
verifie "etiquette divergente : arret (rc=${rc}), code inchange" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"
verifie "etiquette divergente : elle est nommee" grep -qE 'celles du depot : v9\.0\.2 *$' "$T/maj.sortie"
cmd=$(sed -nE 's/^ +(git fetch --force --tags origin) && .*/\1/p' "$T/maj.sortie")
verifie "etiquette divergente : la commande est donnee" test -n "$cmd"
( cd "$I" && $cmd ) > /dev/null 2>&1; joue_maj && rc=0 || rc=$?
verifie "apres la commande donnee : mise a jour faite (rc=${rc})" test "$rc" -eq 0 -a "$(tete)" = "$(git -C "$T/source" rev-parse HEAD)"

# ── 3. Commits locaux que le depot n'a pas ───────────────────────────────────
prepare_depot_maj
echo x > "$I/local.txt"; git -C "$I" add local.txt; git -C "$I" -c user.name=e -c user.email=e@example.invalid commit -qm "correctif maison"
DEPART=$(tete); commit_amont "suite" v9.0.2
joue_maj && rc=0 || rc=$?
verifie "commit local : arret (rc=${rc}), rien d'ecarte" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"
verifie "commit local : il est nomme" contient "$T/maj.sortie" "correctif maison"

# ── 4. Depot distant injoignable ─────────────────────────────────────────────
git -C "$I" remote set-url origin "$T/nulle-part.git"
joue_maj && rc=0 || rc=$?
verifie "depot injoignable : arret (rc=${rc}), code inchange" test "$rc" -ne 0 -a "$(tete)" = "$DEPART"
bilan
