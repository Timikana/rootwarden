#!/bin/bash
# =============================================================================
# migrate-db-rename.sh - Migration de ssh_key_management vers rootwarden
# =============================================================================
#
# Ce script migre une installation existante :
#   - Renomme la base de données : ssh_key_management → rootwarden
#   - Renomme l'utilisateur MySQL : ssh_user → rootwarden_user
#
# Prerequis :
#   - Les conteneurs Docker doivent etre en cours d'execution
#   - Le mot de passe root MySQL est requis
#
# Usage :
#   chmod +x scripts/migrate-db-rename.sh
#   ./scripts/migrate-db-rename.sh
#
# Le script est idempotent : il detecte si la migration a deja ete faite.
# =============================================================================

set -euo pipefail
# Ce script ne prend AUCUNE option : un argument est une faute, pas un reglage
# ignore (audit n°2, L7-01).
if [ "$#" -gt 0 ]; then
    echo "migrate-db-rename.sh ne prend aucune option (recu : $*). Rien n'a ete fait." >&2
    exit 2
fi
# Le dump de sauvegarde contient toute la base (hashes, secrets chiffres) : il
# etait cree en 0644, lisible par tout compte de l'hote (audit 2026-11-24, INF-4).
umask 077

# ── Configuration ────────────────────────────────────────────────────────────
CONTAINER="rootwarden_db"
OLD_DB="ssh_key_management"
NEW_DB="rootwarden"
OLD_USER="ssh_user"
NEW_USER="rootwarden_user"
BACKUP_DIR="./backups"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
BACKUP_FILE="${BACKUP_DIR}/pre_rename_${TIMESTAMP}.sql.gz"
ENV_FILE="$(cd "$(dirname "$0")/.." && pwd)/srv-docker.env"

# Les droits d'une installation neuve (l'image mysql les accorde a MYSQL_USER). Une
# liste plus courte, sans REFERENCES ni DROP, arretait les migrations qui posent
# une cle etrangere et la restauration d'une sauvegarde.
GRANT_COMPTE="GRANT ALL PRIVILEGES ON \`${NEW_DB}\`.* TO '${NEW_USER}'@'%';"

# ── Couleurs ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ── Verification des prerequis ───────────────────────────────────────────────
echo ""
echo "============================================"
echo "  RootWarden - Migration base de donnees"
echo "  ssh_key_management → rootwarden"
echo "  ssh_user → rootwarden_user"
echo "============================================"
echo ""

# Verifier que le conteneur tourne. Le releve de `docker ps` est lu EN ENTIER
# avant d'etre filtre : sous `pipefail`, `docker ps | grep -q` peut tuer docker
# (SIGPIPE) et faire echouer le tube a tort (audit n°2, L7-22).
NOMS_CONTENEURS=$(docker ps --format '{{.Names}}' 2>/dev/null || true)
if ! grep -qx -- "${CONTAINER}" <<< "${NOMS_CONTENEURS}"; then
    # Fallback : ancien nom de conteneur
    if grep -qx 'gestion_ssh_key_db' <<< "${NOMS_CONTENEURS}"; then
        CONTAINER="gestion_ssh_key_db"
        warn "Conteneur detecte avec l'ancien nom : ${CONTAINER}"
    else
        error "Le conteneur MySQL n'est pas en cours d'execution. Lancez : ./start.sh -d"
    fi
fi

# Demander le mot de passe root MySQL
if [ -n "${MYSQL_ROOT_PASSWORD:-}" ]; then
    ROOT_PASS="$MYSQL_ROOT_PASSWORD"
    info "Mot de passe root lu depuis MYSQL_ROOT_PASSWORD"
else
    echo -n "Mot de passe root MySQL : "
    read -rs ROOT_PASS
    echo ""
fi

# Fonctions helper pour executer du SQL.
#
# Audit 2026-11-24, INF-3 : le mot de passe passait en `-p"…"` sur la ligne de
# commande de l'hote (visible dans `ps` pendant toute la migration, dump
# compris). Il voyage desormais dans l'ENVIRONNEMENT du client docker
# (`-e MYSQL_PWD` sans valeur : docker la reprend dans l'environnement du
# client), jamais dans argv, et sans aucune couche de citation a casser. Le
# SQL passe par l'entree standard.
docker_mysql() {
    MYSQL_PWD="${ROOT_PASS}" docker exec -i -e MYSQL_PWD "$CONTAINER" "$@"
}

mysql_exec() {
    printf '%s\n' "$1" | docker_mysql mysql -u root 2>/dev/null
}

mysql_exec_db() {
    printf '%s\n' "$2" | docker_mysql mysql -u root "$1" 2>/dev/null
}

# Une seule valeur, sans en-tete.
mysql_val() {
    printf '%s\n' "$1" | docker_mysql mysql -u root -N -B 2>/dev/null
}

# Nombre de lignes EXACT de chaque table d'une base : « table<TAB>lignes ».
# information_schema.TABLES.TABLE_ROWS n'est qu'une estimation sous InnoDB :
# on compte vraiment, table par table.
comptes_par_table() {
    local base="$1" t
    mysql_val "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='${OLD_DB}' AND TABLE_TYPE='BASE TABLE' ORDER BY TABLE_NAME;" \
        | while IFS= read -r t; do
            [ -n "$t" ] || continue
            printf '%s\t%s\n' "$t" "$(mysql_val "SELECT COUNT(*) FROM \`${base}\`.\`${t//\`/\`\`}\`;")"
        done
}

# ── Detection de l'etat actuel ───────────────────────────────────────────────
info "Detection de l'etat actuel..."

HAS_OLD_DB=$(mysql_exec "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='${OLD_DB}';" | grep -c "${OLD_DB}" || true)
HAS_NEW_DB=$(mysql_exec "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='${NEW_DB}';" | grep -c "${NEW_DB}" || true)

if [ "$HAS_OLD_DB" -eq 0 ] && [ "$HAS_NEW_DB" -gt 0 ]; then
    info "La base '${NEW_DB}' existe deja et '${OLD_DB}' n'existe pas."
    info "Migration deja effectuee. Rien a faire."
    # Les versions precedentes de ce script accordaient une liste trop courte.
    DROITS=$(mysql_val "SHOW GRANTS FOR '${NEW_USER}'@'%';" | grep -F "ON \`${NEW_DB}\`.*" || true)
    if [ -n "$DROITS" ] && ! grep -qE 'ALL PRIVILEGES|REFERENCES.*DROP|DROP.*REFERENCES' <<< "$DROITS"; then
        warn "Il manque des droits au compte '${NEW_USER}' : des migrations et la restauration echoueront."
        echo "  A lancer une fois dans mysql, en root :"
        echo "    ${GRANT_COMPTE}"
        echo "  Commande complete : OPERATIONS.md, « Droits du compte MySQL »."
    fi
    exit 0
fi

if [ "$HAS_OLD_DB" -eq 0 ] && [ "$HAS_NEW_DB" -eq 0 ]; then
    error "Aucune base '${OLD_DB}' ni '${NEW_DB}' trouvee. Installation corrompue ?"
fi

if [ "$HAS_OLD_DB" -gt 0 ] && [ "$HAS_NEW_DB" -gt 0 ]; then
    error "Les deux bases '${OLD_DB}' et '${NEW_DB}' existent. Resolution manuelle requise."
fi

info "Base '${OLD_DB}' detectee - migration necessaire."

# ── Mot de passe du compte applicatif, AVANT tout geste ──────────────────────
# Audit 2026-11-24, INF-4 : sans ancien compte a renommer, le script CREAIT
# '${NEW_USER}' avec `${DB_PASSWORD:-rootwarden_password}` — un mot de passe
# PUBLIE dans ce depot des que la variable n'etait pas exportee (et elle ne
# l'est jamais : srv-docker.env n'etait pas lu). On le lit desormais dans
# l'environnement OU dans srv-docker.env, sans valeur par defaut, et on refuse
# AVANT d'avoir touche a quoi que ce soit.
HAS_OLD_USER=$(mysql_exec "SELECT User FROM mysql.user WHERE User='${OLD_USER}';" | grep -c "${OLD_USER}" || true)
if [ "$HAS_OLD_USER" -eq 0 ]; then
    DB_PASS="${DB_PASSWORD:-}"
    if [ -z "$DB_PASS" ] && [ -f "$ENV_FILE" ]; then
        DB_PASS=$(grep -m1 '^DB_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)
    fi
    case "$DB_PASS" in
        ""|rootwarden_password|CHANGEZ_MOI*)
            error "L'utilisateur '${OLD_USER}' est absent : '${NEW_USER}' doit etre CREE, et aucun mot de passe sur n'est disponible. Renseignez DB_PASSWORD (environnement ou ${ENV_FILE}) avec la valeur de srv-docker.env, puis relancez. Rien n'a ete modifie." ;;
    esac
fi

# ── Confirmation ─────────────────────────────────────────────────────────────
echo ""
warn "Cette operation va :"
echo "  1. Sauvegarder ${OLD_DB} dans ${BACKUP_FILE}"
echo "  2. Creer la base ${NEW_DB}"
echo "  3. Copier toutes les tables de ${OLD_DB} vers ${NEW_DB}"
echo "  4. Renommer l'utilisateur ${OLD_USER} en ${NEW_USER}"
echo "  5. Supprimer l'ancienne base ${OLD_DB}"
echo ""
echo -n "Continuer ? (oui/non) : "
read -r CONFIRM
if [ "$CONFIRM" != "oui" ]; then
    info "Migration annulee."
    exit 0
fi

# ── Etape 1 : Backup ────────────────────────────────────────────────────────
info "Etape 1/5 - Sauvegarde de ${OLD_DB}..."
mkdir -p "$BACKUP_DIR"
# `--set-gtid-purged=OFF` : MySQL 9.7 numerote ses transactions, et un dump qui
# porte ces numeros est refuse par le serveur qui vient de le produire.
docker_mysql mysqldump -u root --single-transaction --set-gtid-purged=OFF --routines --triggers "${OLD_DB}" </dev/null | gzip > "${BACKUP_FILE}"
# VERIFIER le dump, pas croire la commande : c'est la seule voie de retour une
# fois l'ancienne base supprimee. (`grep -c` lit tout : un `grep -q` en fin de
# tube ferait echouer zcat par SIGPIPE sous pipefail.)
if ! gzip -t "${BACKUP_FILE}" 2>/dev/null \
   || [ "$(zcat "${BACKUP_FILE}" | grep -c 'CREATE TABLE' || true)" -eq 0 ]; then
    error "Sauvegarde ${BACKUP_FILE} INVALIDE (archive illisible ou sans table) - arret, rien n'a ete modifie."
fi
BACKUP_SIZE=$(du -h "${BACKUP_FILE}" | cut -f1)
info "Backup cree : ${BACKUP_FILE} (${BACKUP_SIZE})"

# ── Etape 2 : Creer la nouvelle base ────────────────────────────────────────
info "Etape 2/5 - Creation de la base ${NEW_DB}..."
mysql_exec "CREATE DATABASE ${NEW_DB} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"

# ── Etape 3 : Copier les tables ─────────────────────────────────────────────
info "Etape 3/5 - Copie des tables de ${OLD_DB} vers ${NEW_DB}..."
if ! docker_mysql mysqldump -u root --single-transaction --set-gtid-purged=OFF --routines --triggers "${OLD_DB}" </dev/null \
    | docker_mysql mysql -u root "${NEW_DB}"; then
    error "La copie a echoue (cause ci-dessus). ${OLD_DB} est intacte. Supprimez ${NEW_DB} (copie partielle), corrigez, puis relancez."
fi

# Verifier le nombre de tables
OLD_COUNT=$(mysql_exec_db "${OLD_DB}" "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='${OLD_DB}';" | tail -1)
NEW_COUNT=$(mysql_exec_db "${NEW_DB}" "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='${NEW_DB}';" | tail -1)
info "Tables copiees : ${OLD_COUNT} (source) → ${NEW_COUNT} (destination)"

if [ "$OLD_COUNT" != "$NEW_COUNT" ]; then
    error "Le nombre de tables ne correspond pas ! Restaurez depuis ${BACKUP_FILE}"
fi

# ── Etape 4 : Renommer l'utilisateur MySQL ──────────────────────────────────
info "Etape 4/5 - Renommage utilisateur ${OLD_USER} → ${NEW_USER}..."

# L'existence de l'ancien compte a ete lue AVANT la confirmation (HAS_OLD_USER).
if [ "$HAS_OLD_USER" -gt 0 ]; then
    mysql_exec "RENAME USER '${OLD_USER}'@'%' TO '${NEW_USER}'@'%';"
    mysql_exec "REVOKE ALL PRIVILEGES ON ${OLD_DB}.* FROM '${NEW_USER}'@'%';" 2>/dev/null || true
    mysql_exec "${GRANT_COMPTE}"
    mysql_exec "FLUSH PRIVILEGES;"
    info "Utilisateur renomme et privileges mis a jour."
else
    warn "Utilisateur '${OLD_USER}' non trouve - creation de '${NEW_USER}'..."
    # DB_PASS a ete lu et refuse s'il manquait, AVANT la confirmation. Il est
    # echappe pour un litteral SQL entre apostrophes (\ puis ').
    DB_PASS_SQL="${DB_PASS//\\/\\\\}"
    DB_PASS_SQL="${DB_PASS_SQL//\'/\'\'}"
    mysql_exec "CREATE USER '${NEW_USER}'@'%' IDENTIFIED BY '${DB_PASS_SQL}';"
    mysql_exec "${GRANT_COMPTE}"
    mysql_exec "FLUSH PRIVILEGES;"
    info "Utilisateur '${NEW_USER}' cree."
fi

# ── Etape 5 : Supprimer l'ancienne base ─────────────────────────────────────
# Audit 2026-11-24, INF-4 : le DROP n'etait precede que d'une comparaison du
# NOMBRE de tables. Une copie tronquee (import interrompu, table vide) le
# passait. On compare desormais le nombre de lignes EXACT de chaque table, puis
# l'exploitant doit retaper le nom de la base. Tout ecart : l'ancienne base est
# CONSERVEE.
info "Etape 5/5 - Verification table par table avant suppression de ${OLD_DB}..."
comptes_par_table "${OLD_DB}" > "${BACKUP_DIR}/.comptes_${OLD_DB}_${TIMESTAMP}"
comptes_par_table "${NEW_DB}" > "${BACKUP_DIR}/.comptes_${NEW_DB}_${TIMESTAMP}"
ECARTS=$(diff "${BACKUP_DIR}/.comptes_${OLD_DB}_${TIMESTAMP}" "${BACKUP_DIR}/.comptes_${NEW_DB}_${TIMESTAMP}" || true)
N_TABLES_COMPTEES=$(grep -c . "${BACKUP_DIR}/.comptes_${OLD_DB}_${TIMESTAMP}" || true)
rm -f -- "${BACKUP_DIR}/.comptes_${OLD_DB}_${TIMESTAMP}" "${BACKUP_DIR}/.comptes_${NEW_DB}_${TIMESTAMP}"
if [ -n "$ECARTS" ] || [ "${N_TABLES_COMPTEES:-0}" != "$OLD_COUNT" ]; then
    echo "$ECARTS"
    error "Les nombres de lignes different entre ${OLD_DB} et ${NEW_DB} (ou des tables n'ont pas pu etre comptees). ${OLD_DB} est CONSERVEE. L'application ecrivait-elle pendant la copie ? Arretez laravel et python, supprimez ${NEW_DB} et relancez. Sauvegarde : ${BACKUP_FILE}"
fi
info "${N_TABLES_COMPTEES} table(s), nombres de lignes identiques."
echo -n "Pour SUPPRIMER definitivement ${OLD_DB}, tapez son nom : "
read -r CONFIRM_DROP
if [ "$CONFIRM_DROP" != "${OLD_DB}" ]; then
    warn "Saisie differente : ${OLD_DB} est CONSERVEE. A supprimer plus tard a la main si besoin."
else
    mysql_exec "DROP DATABASE \`${OLD_DB}\`;"
    info "Base '${OLD_DB}' supprimee."
fi

# ── Resume ───────────────────────────────────────────────────────────────────
echo ""
echo "============================================"
echo -e "  ${GREEN}Migration terminee avec succes${NC}"
echo "============================================"
echo ""
echo "  Base de donnees : ${OLD_DB} → ${NEW_DB}"
echo "  Utilisateur     : ${OLD_USER} → ${NEW_USER}"
echo "  Backup          : ${BACKUP_FILE}"
echo "  Tables migrees  : ${NEW_COUNT}"
echo ""
echo "  N'oubliez pas de mettre a jour srv-docker.env :"
echo "    DB_NAME=rootwarden"
echo "    DB_USER=rootwarden_user"
echo ""
