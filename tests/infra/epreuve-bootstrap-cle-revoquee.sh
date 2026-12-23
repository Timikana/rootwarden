#!/usr/bin/env bash
# Audit n°2, L7-03 : scripts/bootstrap-legacy-api-key.sh ne reinsere JAMAIS une
# cle d'API revoquee (meme regle que maj.sh 5c et backend/bootstrap_api_key.py).
# L7-22 : le controle « rootwarden_db tourne » tient sous pipefail, meme avec un
# long releve de `docker ps`.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
mkdir -p "$T/proj/scripts"
cp "$RACINE/scripts/bootstrap-legacy-api-key.sh" "$T/proj/scripts/"
printf 'API_KEY=cle-de-l-epreuve\n' > "$T/proj/srv-docker.env"
EMPREINTE=$(printf '%s' 'cle-de-l-epreuve' | sha256sum | awk '{print $1}')

# joue <actives> <revoquees> : reponses du faux MySQL, puis le script.
joue() {
    : > "$T/mysql.reponses"; : > "$T/mysql.journal"
    reponse_mysql "key_hash='${EMPREINTE}' AND revoked_at IS NULL" "$1"
    reponse_mysql "key_hash='${EMPREINTE}' AND revoked_at IS NOT NULL" "$2"
    reponse_mysql 'SELECT COUNT\(\*\) FROM api_keys;' '3'
    ( cd "$T/proj" && FAUX_PS="$PS_RELEVE" bash scripts/bootstrap-legacy-api-key.sh < /dev/null ) > "$T/sortie" 2>&1
}
PS_RELEVE=rootwarden_db

# ── 1. La cle de l'environnement a ete REVOQUEE : refus, rien d'insere ───────
joue 0 1 && rc=0 || rc=$?
verifie "cle revoquee : le script sort en erreur (rc=${rc})" test "$rc" -ne 0
refute "cle revoquee : aucun INSERT envoye" grep -q 'INSERT' "$T/mysql.journal"
verifie "cle revoquee : le refus le dit" contient "$T/sortie" "REVOQUEE"

# ── 2. Lecture de la revocation illisible : refus aussi ──────────────────────
: > "$T/mysql.reponses"; : > "$T/mysql.journal"
reponse_mysql "AND revoked_at IS NULL" '0'
# (aucune reponse pour « IS NOT NULL » : le faux mysql rend une sortie vide)
( cd "$T/proj" && FAUX_PS=rootwarden_db bash scripts/bootstrap-legacy-api-key.sh < /dev/null ) > "$T/sortie" 2>&1 && rc=0 || rc=$?
verifie "revocation illisible : erreur (rc=${rc})" test "$rc" -ne 0
refute "revocation illisible : aucun INSERT" grep -q 'INSERT' "$T/mysql.journal"

# ── 3. Temoin : jamais vue, ni active ni revoquee -> inseree ─────────────────
joue 0 0 && rc=0 || rc=$?
verifie "temoin cle inconnue : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "temoin cle inconnue : INSERT de l'empreinte" grep -q "INSERT IGNORE INTO api_keys.*${EMPREINTE}" "$T/mysql.journal"

# ── 3 bis. Le nom porte le hache (audit n°3) : `name` est UNIQUE, deux API_KEY le
# meme jour ne doivent pas se disputer le meme. maj.sh (5c) et le backend posent le meme.
NOM="proxy-internal-legacy-bootstrap-$(date -u +%Y%m%d)-${EMPREINTE:0:8}"
verifie "script : nom date et suffixe (${NOM})" contient "$T/mysql.journal" "VALUES ('${NOM}'"
prepare_depot_maj
sed -i 's/^API_KEY=.*/API_KEY=cle-de-l-epreuve/' "$T/install/srv-docker.env"
: > "$T/mysql.journal"; base_en_service 9.7.4
FAUX_PS=rootwarden_db joue_maj && rc=0 || rc=$?
verifie "maj.sh 5c : meme nom (rc=${rc})" contient "$T/mysql.journal" "VALUES ('${NOM}'"
verifie "backend : meme forme de nom" grep -qF \
    'f"proxy-internal-legacy-bootstrap-{bootstrap_date}-{key_hash[:8]}"' "$RACINE/backend/bootstrap_api_key.py"

# ── 4. Temoin : deja active -> rien a faire ──────────────────────────────────
joue 1 0 && rc=0 || rc=$?
verifie "temoin cle active : rc=0 (vu ${rc})" test "$rc" -eq 0
refute "temoin cle active : aucun INSERT" grep -q 'INSERT' "$T/mysql.journal"

# ── 5. L7-22 : un long releve de docker ps, rootwarden_db en premier ─────────
# `docker ps | grep -q` sous pipefail : grep sort a la premiere ligne, docker
# ecrit encore -> SIGPIPE -> le tube echoue et le conteneur est dit absent.
PS_RELEVE="rootwarden_db $(seq -f 'autre_%g' 1 9000 | tr '\n' ' ')"
joue 1 0 && rc=0 || rc=$?
verifie "long releve docker ps : rootwarden_db reconnu (rc=${rc})" test "$rc" -eq 0
refute "long releve docker ps : pas de « non demarre »" contient "$T/sortie" "non demarre"

bilan
