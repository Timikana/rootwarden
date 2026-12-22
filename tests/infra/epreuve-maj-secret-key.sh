#!/usr/bin/env bash
# Audit n°2, L3-02 / L5-03 : le backend et le portail refusent desormais de
# CHIFFRER sous une SECRET_KEY qui n'est pas 64 caracteres hexadecimaux. maj.sh
# doit l'annoncer et s'arreter AVANT toute construction, au lieu de deployer
# une installation qui ne pourra plus enregistrer aucun secret.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

mkdir -p "$T/bin2"
cat > "$T/bin2/docker" <<FAUX
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$T/docker.argv"
exec "$T/bin/docker" "\$@"
FAUX
chmod +x "$T/bin2/docker"
PATH="$T/bin2:$PATH"; export PATH
ENVF="$T/install/srv-docker.env"
pose_cle() { sed -i -E "s/^SECRET_KEY=.*/SECRET_KEY=$1/" "$ENVF"; }

# ── 1. Cle de 32 caracteres hexadecimaux (ancienne forme) : arret ────────────
commit_amont "nouvelle version" v9.0.2
pose_cle "0123456789abcdef0123456789abcdef"
: > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "cle de 32 hex : maj.sh s'arrete en erreur (rc=${rc})" test "$rc" -eq 3
verifie "cle de 32 hex : la cause est nommee" contient "$T/maj.sortie" "SECRET_KEY n'est pas une chaine de 64 caracteres hexadecimaux"
refute "cle de 32 hex : rien n'est construit" grep -qE '^compose .*build' "$T/docker.argv"
refute "cle de 32 hex : rien n'est redemarre" grep -qE '^compose .*(up|restart)' "$T/docker.argv"

# ── 2. Meme cle, ecart assume : la mise a jour continue ──────────────────────
: > "$T/docker.argv"
MAJ_SECRET_KEY_NON_CONFORME=1 joue_maj && rc=0 || rc=$?
verifie "ecart assume : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "ecart assume : l'ecart reste annonce" contient "$T/maj.sortie" "ecart assume"

# ── 3. Temoin : une cle de 64 caracteres hexadecimaux passe sans mot ─────────
commit_amont "encore une version" v9.0.3
pose_cle "$(printf 'ab%.0s' {1..32})"
: > "$T/docker.argv"
joue_maj && rc=0 || rc=$?
verifie "temoin 64 hex : rc=0 (vu ${rc})" test "$rc" -eq 0
refute "temoin 64 hex : aucune alerte de format" contient "$T/maj.sortie" "64 caracteres hexadecimaux"

# ── 4. La valeur d'exemple n'est pas bloquee ici (deja signalee DANGER) ──────
commit_amont "troisieme version" v9.0.4
pose_cle "CHANGEZ_MOI_openssl_rand_hex_32"
joue_maj && rc=0 || rc=$?
verifie "valeur d'exemple : la mise a jour n'est pas arretee par ce controle (vu ${rc})" test "$rc" -ne 3
verifie "valeur d'exemple : toujours signalee DANGER" contient "$T/maj.sortie" "secrets encore a leur valeur d'exemple"

bilan
