#!/usr/bin/env bash
# Audit n°3 : aucune conversion MySQL 9.2 -> 9.7 sans dump valide, par AUCUN chemin
# (maj.sh, start.sh, apres un arret, apres un maj.sh arrete), y compris pour un
# operateur qui ne peut pas ecrire dans backups/ (uid 999). Le faux docker note
# dans `conversions` si un dump valide existait AU MOMENT ou `up` convertit.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
conteneur_env MYSQL_ROOT_PASSWORD=racine-de-l-epreuve

I="$T/install"
tete() { git -C "$I" rev-parse HEAD; }
dumps() { find "$I" -name 'avant-changement-image-db_*.sql.gz' | wc -l; }
sans_dump() { grep -q SANS-DUMP "$T/conversions"; }
convertie_avec_dump() { grep -qx '9.2.0 -> 9.7.4 avec-dump' "$T/conversions" && ! sans_dump; }
# depart <base> : une installation neuve du faux depot, avec cette base.
depart() {
    chmod -R u+w "$T/install/backups" "$T/install/backups-maj" 2>/dev/null || true
    prepare_depot_maj
    : > "$T/conversions"; : > "$T/docker.argv"; : > "$T/docker.head"; : > "$T/mysql.journal"
    rm -f -- "$T/etat/dump-ko" "$T/etat/arretee" "$T/etat/volume" "$T/etat/conteneur" "$T/etat/demarre"
    [ -z "${1:-}" ] || base_en_service "$1"
    # L'etat reel : l'entrypoint du backend a donne backups/ a un autre utilisateur.
    mkdir "$I/backups"; chmod 555 "$I/backups"
    commit_amont "nouvelle version" v9.0.2
}

# ── 1. maj.sh, base en 9.2, dossier backups/ non inscriptible ────────────────
depart 9.2.0
[ "$(id -u)" -eq 0 ] || refute "temoin : backups/ n'est pas inscriptible par l'operateur" test -w "$I/backups"
joue_maj && rc=0 || rc=$?
verifie "maj.sh, 9.2 -> 9.7 : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "maj.sh, 9.2 -> 9.7 : convertie, dump valide avant" convertie_avec_dump
# MySQL 9.7 refuserait de relire un dump qui porte les GTID du serveur qui l'a ecrit.
verifie "maj.sh : dump sans GTID" grep -qE '^DUMP .*--set-gtid-purged=OFF' "$T/mysql.journal"
verifie "maj.sh : le dump est annonce a la fin" contient "$T/maj.sortie" "Dump de la base d'avant"
verifie "maj.sh : dossier des dumps en 700, dump en 600" \
    test "$(stat -c %a "$I/backups-maj") $(stat -c %a "$I"/backups-maj/*.sql.gz)" = "700 600"
verifie "maj.sh : la base est relancee seule d'abord, puis le reste" \
    bash -c 'grep -oE "\bup -d.*" "$1" | tr "\n" ";" | grep -qx "up -d db;up -d;"' _ "$T/docker.argv"
verifie "maj.sh : le dump precede la bascule du code" \
    bash -c 'grep -m1 mysqldump "$1" | grep -q "^$2 "' _ "$T/docker.head" "$(git -C "$I" rev-parse v9.0.1^{commit})"

# ── 2. Rejouee, base deja en 9.7 : rien n'est demande ni sauvegarde ──────────
n=$(dumps); : > "$T/mysql.journal"
commit_amont "version suivante" v9.0.3
joue_maj && rc=0 || rc=$?
verifie "maj.sh, base deja en 9.7 : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "maj.sh, base deja en 9.7 : aucun dump de plus" test "$(dumps)" -eq "$n"
refute "maj.sh, base deja en 9.7 : mysqldump jamais appele" grep -q DUMP "$T/mysql.journal"
joue_start -d && rc=0 || rc=$?
verifie "start.sh, base deja en 9.7 : demarre (rc=${rc}), aucun dump" test "$rc" -eq 0 -a "$(dumps)" -eq "$n"

# ── 3. Installation neuve : rien n'est demande ───────────────────────────────
depart
joue_start -d && rc=0 || rc=$?
verifie "start.sh, installation neuve : rc=0 (vu ${rc}), aucun dump" test "$rc" -eq 0 -a "$(dumps)" -eq 0
depart
joue_maj && rc=0 || rc=$?
verifie "maj.sh, installation neuve : rc=0 (vu ${rc}), aucun dump" test "$rc" -eq 0 -a "$(dumps)" -eq 0

# ── 4. start.sh quand le code demande deja 9.7 et que la base est en 9.2 ─────
# (maj.sh arrete par une version anterieure, `git pull` a la main, rotation...)
depart 9.2.0
joue_start -d && rc=0 || rc=$?
verifie "start.sh, 9.2 -> 9.7 : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "start.sh, 9.2 -> 9.7 : convertie, dump valide avant" convertie_avec_dump

depart 9.2.0; base_arretee
joue_start -d && rc=0 || rc=$?
verifie "start.sh, base arretee : relancee pour le dump, puis convertie (rc=${rc})" convertie_avec_dump
verifie "start.sh, base arretee : c'est l'ancien conteneur qui est relance" grep -qx 'start rootwarden_db' "$T/docker.argv"

# Apres ./stop.sh : le conteneur n'existe plus, les donnees si.
depart 9.2.0; base_sans_conteneur
joue_start -d && rc=0 || rc=$?
verifie "start.sh apres stop.sh : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "start.sh apres stop.sh : convertie, dump valide avant" convertie_avec_dump
verifie "start.sh apres stop.sh : donnees ouvertes avec LEUR version, sans reseau" \
    grep -qE '^run -d --rm --name [^ ]+ --network none .*rootwarden_db_data:/var/lib/mysql mysql:9\.2\.0$' "$T/docker.argv"
verifie "start.sh apres stop.sh : le conteneur temporaire est arrete avant up" \
    bash -c 'awk "/^stop -t/{s=NR} / up -d db/{u=NR} END{exit !(s && s<u)}" "$1"' _ "$T/docker.argv"
refute "start.sh apres stop.sh : mot de passe root absent de la ligne de commande" \
    grep -q 'valeur-propre-a-l-installation' "$T/docker.argv"
depart 9.7.4; base_sans_conteneur
joue_start -d && rc=0 || rc=$?
verifie "start.sh apres stop.sh, donnees en 9.7 : demarre sans dump (rc=${rc})" test "$rc" -eq 0 -a "$(dumps)" -eq 0

# ── 5. Dump impossible : la base n'est PAS convertie, le code ne bouge pas ───
for chemin in maj start; do
    depart 9.2.0; : > "$T/etat/dump-ko"; avant=$(tete)
    if [ "$chemin" = maj ]; then joue_maj && rc=0 || rc=$?; else joue_start -d && rc=0 || rc=$?; fi
    verifie "${chemin}.sh, mysqldump en echec : arret (rc=${rc})" test "$rc" -ne 0
    verifie "${chemin}.sh, mysqldump en echec : base non convertie" test ! -s "$T/conversions"
    verifie "${chemin}.sh, mysqldump en echec : le code n'a pas change" test "$(tete)" = "$avant"
    verifie "${chemin}.sh, mysqldump en echec : aucun fichier laisse pour un dump" test "$(dumps)" -eq 0
done
if [ "$(id -u)" -ne 0 ]; then
    for chemin in maj start; do
        depart 9.2.0; mkdir -p "$I/backups-maj"; chmod 555 "$I/backups-maj"; avant=$(tete)
        if [ "$chemin" = maj ]; then joue_maj && rc=0 || rc=$?; s="$T/maj.sortie"; else joue_start -d && rc=0 || rc=$?; s="$T/start.sortie"; fi
        verifie "${chemin}.sh, dossier des dumps non inscriptible : arret (rc=${rc})" test "$rc" -ne 0
        verifie "${chemin}.sh, dossier non inscriptible : la commande de remede est donnee" contient "$s" "sudo chown"
        verifie "${chemin}.sh, dossier non inscriptible : ni conversion ni changement de code" test ! -s "$T/conversions" -a "$(tete)" = "$avant"
        refute "${chemin}.sh, dossier non inscriptible : dit AVANT toute construction" grep -q ' build ' "$T/docker.argv"
    done
fi

# ── 6. maj.sh arrete sur la cle, puis start.sh : le scenario de l'audit ──────
depart 9.2.0
sed -i 's/^SECRET_KEY=.*/SECRET_KEY=0123456789abcdef0123456789abcdef/' "$I/srv-docker.env"
joue_maj && rc=0 || rc=$?
verifie "cle de 32 hex, base en 9.2 : maj.sh s'arrete (rc=${rc}), base intacte" test "$rc" -eq 3 -a ! -s "$T/conversions"
joue_start -d && rc=0 || rc=$?
verifie "puis start.sh : jamais de conversion sans dump (rc=${rc})" test ! "$(grep -c SANS-DUMP "$T/conversions")" -gt 0

# ── 7. Correctif de la meme serie (9.7.2 -> 9.7.4) : ne bloque jamais ────────
depart 9.7.2; : > "$T/etat/dump-ko"
joue_start -d && rc=0 || rc=$?
verifie "correctif 9.7.2 -> 9.7.4, dump impossible : demarre quand meme (rc=${rc})" test "$rc" -eq 0
# ── 8. Retour a une serie anterieure : MySQL ne saurait pas lire les donnees ─
depart 10.1.0
joue_start -d && rc=0 || rc=$?
verifie "donnees plus recentes que le code : arret avant de toucher la base (rc=${rc})" test "$rc" -ne 0
refute "donnees plus recentes : aucun conteneur lance" grep -qE '^compose .*\bup\b' "$T/docker.argv"

# ── 9. L'image de la base est lue comme compose la lit (surcharge comprise) ──
. "$RACINE/scripts/sauvegarde-avant-changement-db.sh"
VRAI_DOCKER=$(PATH="${PATH#"$T/bin:"}" command -v docker || true)
mkdir -p "$T/lu"; cp "$RACINE/docker-compose.yml" "$RACINE/srv-docker.env.example" "$T/lu/"; cp "$RACINE/srv-docker.env.example" "$T/lu/srv-docker.env"
lue=$(image_de_la_base "$T/lu" "$VRAI_DOCKER" compose --project-directory "$T/lu" -f "$T/lu/docker-compose.yml" --env-file "$T/lu/srv-docker.env")
verifie "image de la base lue par compose : mysql:9.7 (vu « ${lue} »)" test "$lue" = mysql:9.7
printf 'services:\n  db:\n    image: miroir.example.invalid/mysql:9.7\n' > "$T/lu/surcharge.yml"
lue=$(image_de_la_base "$T/lu" "$VRAI_DOCKER" compose --project-directory "$T/lu" -f "$T/lu/docker-compose.yml" -f "$T/lu/surcharge.yml" --env-file "$T/lu/srv-docker.env")
verifie "image de la base surchargee : celle de la surcharge (vu « ${lue} »)" test "$lue" = miroir.example.invalid/mysql:9.7
lue=$(image_de_la_base "$T/lu" false)
verifie "compose muet : repli sur docker-compose.yml (vu « ${lue} »)" test "$lue" = mysql:9.7
chmod -R u+w "$I/backups" "$I/backups-maj" 2>/dev/null || true
bilan
