#!/usr/bin/env bash
# Audit 2026-11-24, INF-4 : scripts/migrate-db-rename.sh
#   - ne cree JAMAIS le compte applicatif avec le mot de passe publie par defaut ;
#   - ecrit sa sauvegarde en 0600 ;
#   - ne supprime l'ancienne base qu'apres comparaison des lignes TABLE PAR TABLE
#     et confirmation par le nom de la base.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

# Prepare un projet jetable et les reponses du faux MySQL.
#   $1 = lignes de la table `b` dans la NOUVELLE base (7 = copie fidele)
prepare() {
    installe_faux_docker
    rm -rf -- "$T/projet"; mkdir -p "$T/projet/scripts"
    cp "$RACINE/scripts/migrate-db-rename.sh" "$T/projet/scripts/"
    conteneur_env "MYSQL_ROOT_PASSWORD=inutilise-ici"
    reponse_mysql "SCHEMA_NAME='ssh_key_management'" 'SCHEMA_NAME\nssh_key_management'
    reponse_mysql 'COUNT\(\*\) FROM information_schema.TABLES' 'COUNT(*)\n2'
    reponse_mysql 'SELECT TABLE_NAME FROM information_schema.TABLES' 'a\nb'
    reponse_mysql 'FROM `ssh_key_management`.`a`' '5'
    reponse_mysql 'FROM `rootwarden`.`a`' '5'
    reponse_mysql 'FROM `ssh_key_management`.`b`' '7'
    reponse_mysql 'FROM `rootwarden`.`b`' "$1"
    # L'ancien compte `ssh_user` est ABSENT : aucune regle ne le renvoie.
}

# joue "<saisies clavier>" [VAR=valeur...] : lance le script depuis le projet.
joue() {
    local saisies="$1"; shift
    ( cd "$T/projet" && printf '%b' "$saisies" | env "$@" FAUX_PS=rootwarden_db MYSQL_ROOT_PASSWORD=mdp-racine-epreuve \
        bash scripts/migrate-db-rename.sh ) > "$T/sortie" 2>&1
}

# ── 1. Pas de mot de passe applicatif disponible : refus AVANT tout geste ────
prepare 7
if joue 'oui\nssh_key_management\n' -u DB_PASSWORD; then
    echoue "sans DB_PASSWORD : le script aurait du refuser (rc=0)"
else
    reussit "sans DB_PASSWORD : refus (rc non nul)"
fi
# Le refus doit etre CELUI-LA, pas un autre arret (conteneur introuvable...).
verifie "sans DB_PASSWORD : le refus nomme DB_PASSWORD" contient "$T/sortie" "Renseignez DB_PASSWORD"
verifie "sans DB_PASSWORD : aucun CREATE USER envoye" absent "$T/mysql.journal" "CREATE USER"
verifie "sans DB_PASSWORD : le mot de passe publie n'est jamais utilise" absent "$T/mysql.journal" "rootwarden_password"
verifie "sans DB_PASSWORD : rien n'a ete cree ni supprime" absent "$T/mysql.journal" "CREATE DATABASE"

# ── 2. Mot de passe lu dans srv-docker.env, copie FIDELE, confirmation donnee ─
prepare 7
printf 'DB_PASSWORD=%s\n' "mdp'app-epreuve" > "$T/projet/srv-docker.env"
if joue 'oui\nssh_key_management\n' -u DB_PASSWORD; then
    reussit "copie fidele : rc=0"
else
    echoue "copie fidele : rc non nul"; sed 's/^/          /' "$T/sortie"
fi
verifie "le compte est cree avec le mot de passe de srv-docker.env, echappe" \
    contient "$T/mysql.journal" "IDENTIFIED BY 'mdp''app-epreuve'"
verifie "lignes identiques + nom retape : l'ancienne base est supprimee" \
    contient "$T/mysql.journal" 'DROP DATABASE `ssh_key_management`'
sauvegarde=$(ls "$T/projet/backups/"pre_rename_*.sql.gz 2>/dev/null | head -n 1 || true)
verifie "la sauvegarde existe" test -n "$sauvegarde"
verifie "la sauvegarde est en 0600 (elle contient toute la base)" \
    test "$(stat -c '%a' "${sauvegarde:-/nonexistent}" 2>/dev/null)" = "600"
verifie "le mot de passe root ne passe pas dans argv de docker" \
    absent "$T/docker.argv" "mdp-racine-epreuve"

# Audit n°3, P6-07 : sans REFERENCES ni DROP, les migrations a cle etrangere et la
# restauration echouaient. Et MySQL 9.7 refuse de relire un dump qui porte ses GTID :
# la copie s'arretait, muette, en laissant une base vide.
verifie "le compte recoit tous les droits sur SA base" \
    contient "$T/mysql.journal" 'GRANT ALL PRIVILEGES ON `rootwarden`.* TO '"'rootwarden_user'@'%'"
refute "aucun droit accorde hors de cette base" contient "$T/mysql.journal" 'ON *.*'
verifie "deux dumps, sauvegarde et copie" test "$(grep -c '^DUMP' "$T/mysql.journal")" -eq 2
refute "aucun dump ne porte de GTID" grep -E '^DUMP' <(grep -vF -- '--set-gtid-purged=OFF' "$T/mysql.journal")

# ── 2 bis. Base deja renommee : les droits trop courts sont signales ─────────
deja_faite() {
    installe_faux_docker
    reponse_mysql "SCHEMA_NAME='rootwarden'" 'SCHEMA_NAME\nrootwarden'
    reponse_mysql 'SHOW GRANTS' "$1"
    joue '' || true
}
deja_faite 'GRANT SELECT, CREATE, ALTER ON `rootwarden`.* TO `rootwarden_user`@`%`'
verifie "droits trop courts : le GRANT a lancer est affiche" contient "$T/sortie" 'GRANT ALL PRIVILEGES ON `rootwarden`.*'
refute "droits trop courts : rien n'est accorde d'office" grep -q '^SQL GRANT' "$T/mysql.journal"
deja_faite 'GRANT ALL PRIVILEGES ON `rootwarden`.* TO `rootwarden_user`@`%`'
verifie "temoin droits complets : rien a faire" contient "$T/sortie" "Rien a faire"
refute "temoin droits complets : aucune alerte" contient "$T/sortie" "Il manque des droits"

# ── 3. Une table a perdu des lignes : l'ancienne base est CONSERVEE ──────────
prepare 6
if joue 'oui\nssh_key_management\n' DB_PASSWORD=mdp-app; then
    echoue "copie tronquee : le script aurait du s'arreter (rc=0)"
else
    reussit "copie tronquee : arret (rc non nul)"
fi
verifie "copie tronquee : AUCUN DROP DATABASE" absent "$T/mysql.journal" "DROP DATABASE"
verifie "copie tronquee : l'ecart est nomme" contient "$T/sortie" "b	7"

# ── 4. Copie fidele mais confirmation differente : base conservee ────────────
prepare 7
joue 'oui\nnon\n' DB_PASSWORD=mdp-app || true
verifie "confirmation refusee : AUCUN DROP DATABASE" absent "$T/mysql.journal" "DROP DATABASE"
verifie "confirmation refusee : la conservation est annoncee" contient "$T/sortie" "CONSERVEE"

bilan
