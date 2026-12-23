#!/usr/bin/env bash
# Audit n°2, L3-02 / L5-03, et audit n°3 : maj.sh s'arrete AVANT toute avance du
# depot quand SECRET_KEY empecherait le backend de demarrer (vide, exemple, trop
# courte), ou de chiffrer (pas 64 caracteres hexadecimaux). Seul le second cas
# peut etre assume par MAJ_SECRET_KEY_NON_CONFORME=1.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

ENVF="$T/install/srv-docker.env"
pose_cle() { sed -i -E "s/^SECRET_KEY=.*/SECRET_KEY=$1/" "$ENVF"; }
tete() { git -C "$T/install" rev-parse HEAD; }
DEPART=$(tete)

# ── 1. Cle de 32 caracteres hexadecimaux (ancienne forme) : arret ────────────
commit_amont "nouvelle version" v9.0.2
pose_cle "0123456789abcdef0123456789abcdef"
: > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "cle de 32 hex : maj.sh s'arrete en erreur (rc=${rc})" test "$rc" -eq 3
verifie "cle de 32 hex : la cause est nommee" contient "$T/maj.sortie" "SECRET_KEY n'est pas une chaine de 64 caracteres hexadecimaux"
refute "cle de 32 hex : rien n'est construit" grep -qE '^compose .*build' "$T/docker.argv"
refute "cle de 32 hex : rien n'est redemarre" grep -qE '^compose .*(up|restart)' "$T/docker.argv"
verifie "cle de 32 hex : le code servi n'a pas change" test "$(tete)" = "$DEPART"
refute "cle de 32 hex : a aucun moment le nouveau code n'a ete en place" grep -qv "^$DEPART " "$T/docker.head"

# ── 2. Cles que le backend REFUSE : rien ne les fait passer ──────────────────
for cle in "" CHANGEZ_MOI_openssl_rand_hex_32 courte; do
    for assume in 0 1; do
        pose_cle "$cle"; : > "$T/docker.argv"
        MAJ_SECRET_KEY_NON_CONFORME=$assume joue_maj && rc=0 || rc=$?
        verifie "cle « ${cle} », MAJ_SECRET_KEY_NON_CONFORME=${assume} : refus (rc=${rc})" test "$rc" -eq 3
        verifie "cle « ${cle} », ${assume} : le code servi n'a pas change" test "$(tete)" = "$DEPART"
        refute "cle « ${cle} », ${assume} : ni construction ni demarrage" grep -qE '^compose .*\b(build|up|restart)\b' "$T/docker.argv"
        verifie "cle « ${cle} », ${assume} : le message dit quoi faire" contient "$T/maj.sortie" "OLD_SECRET_KEY"
        refute "cle « ${cle} », ${assume} : pas de « [maj] OK »" contient "$T/maj.sortie" "[maj] OK"
    done
done
pose_cle CHANGEZ_MOI_openssl_rand_hex_32
joue_maj || true
verifie "valeur d'exemple : toujours signalee DANGER" contient "$T/maj.sortie" "secrets encore a leur valeur d'exemple"

# ── 3. La meme regle couvre API_KEY ; --check l'annonce sans rien faire ──────
pose_cle "$(printf 'ab%.0s' {1..32})"
sed -i 's/^API_KEY=.*/API_KEY=CHANGEZ_MOI_openssl_rand_hex_32/' "$ENVF"
joue_maj && rc=0 || rc=$?
verifie "API_KEY d'exemple : refus (rc=${rc})" test "$rc" -eq 3
verifie "API_KEY d'exemple : nommee" contient "$T/maj.sortie" "- API_KEY : "
joue_maj --check && rc=0 || rc=$?
verifie "API_KEY d'exemple, --check : la simulation annonce le refus (rc=${rc})" test "$rc" -eq 3
verifie "API_KEY d'exemple, --check : dit en clair" contient "$T/maj.sortie" "serait REFUSEE"
secrets_valides

# ── 4. Cle non conforme mais acceptee par le backend, ecart assume : passe ───
pose_cle "0123456789abcdef0123456789abcdef"
MAJ_SECRET_KEY_NON_CONFORME=1 joue_maj && rc=0 || rc=$?
verifie "ecart assume : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "ecart assume : l'ecart reste annonce" contient "$T/maj.sortie" "ecart assume"
refute "ecart assume : le code a avance" test "$(tete)" = "$DEPART"

# ── 5. Temoin : une cle de 64 caracteres hexadecimaux passe sans mot ─────────
commit_amont "encore une version" v9.0.3
pose_cle "$(printf 'ab%.0s' {1..32})"
joue_maj && rc=0 || rc=$?
verifie "temoin 64 hex : rc=0 (vu ${rc})" test "$rc" -eq 0
refute "temoin 64 hex : aucune alerte de format" contient "$T/maj.sortie" "64 caracteres hexadecimaux"

# ── 6. La rotation documentee : nouvelle cle + OLD_SECRET_KEY, puis maj.sh ───
commit_amont "quatrieme version" v9.0.4
sed -i 's/^OLD_SECRET_KEY=.*/OLD_SECRET_KEY=courte/' "$ENVF"
joue_maj && rc=0 || rc=$?
verifie "rotation : ancienne cle courte dans OLD_SECRET_KEY acceptee (rc=${rc})" test "$rc" -eq 0

bilan
