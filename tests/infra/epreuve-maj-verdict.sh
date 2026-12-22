#!/usr/bin/env bash
# Audit n°2 :
#   L7-01 — une option inconnue arrete maj.sh (et les autres scripts a options)
#           AVANT tout geste : `--chek` deployait pour de vrai ;
#   L7-02 — une migration ou un redemarrage du backend en echec font sortir
#           maj.sh en ERREUR, au lieu de conclure « [maj] OK ».
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

# Un docker qui sait faire echouer, a la demande, la migration en direct et le
# redemarrage du backend. Tout le reste passe au faux de commun.sh.
mkdir -p "$T/bin2"
cat > "$T/bin2/docker" <<FAUX
#!/usr/bin/env bash
case "\$*" in
    "exec rootwarden_python sh -c "*)
        printf '%s\n' "\$*" >> "$T/docker.argv"
        [ "\${FAUX_MIGRATION:-ok}" = ok ]; exit \$? ;;
    compose*" restart python")
        printf '%s\n' "\$*" >> "$T/docker.argv"
        [ "\${FAUX_RESTART:-ok}" = ok ]; exit \$? ;;
esac
exec "$T/bin/docker" "\$@"
FAUX
chmod +x "$T/bin2/docker"
PATH="$T/bin2:$PATH"; export PATH
HEAD_AVANT=$(git -C "$T/install" rev-parse HEAD)

# ── 1. L7-01 : `--chek` ne fait RIEN, et le dit ──────────────────────────────
commit_amont "nouvelle version" v9.0.2
: > "$T/docker.argv"
joue_maj --chek && rc=0 || rc=$?
verifie "maj.sh --chek : sortie en erreur (rc=${rc})" test "$rc" -ne 0
verifie "maj.sh --chek : l'option fautive est nommee" contient "$T/maj.sortie" "Option inconnue : --chek"
verifie "maj.sh --chek : rien n'a ete construit ni demarre (docker jamais appele)" test ! -s "$T/docker.argv"
verifie "maj.sh --chek : HEAD n'a pas bouge" test "$(git -C "$T/install" rev-parse HEAD)" = "$HEAD_AVANT"
verifie "maj.sh --chek : le canal n'a pas ete memorise" test ! -e "$T/install/.update_channel"
# Temoin : la vraie option de simulation passe, et ne construit rien.
: > "$T/docker.argv"
joue_maj --check && rc=0 || rc=$?
verifie "temoin maj.sh --check : rc=0 (vu ${rc})" test "$rc" -eq 0
refute "temoin maj.sh --check : aucune construction" grep -qE '^compose .*build' "$T/docker.argv"

# ── 2. L7-02 : verdict final de maj.sh ───────────────────────────────────────
# Temoin d'abord : tout reussit, migration comprise -> OK et rc=0.
: > "$T/docker.argv"
FAUX_PS=$'rootwarden_python' joue_maj && rc=0 || rc=$?
verifie "temoin : migration et redemarrage reussis -> rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "temoin : la migration a bien ete lancee" grep -q '^exec rootwarden_python sh -c' "$T/docker.argv"
verifie "temoin : resume « [maj] OK »" contient "$T/maj.sortie" "[maj] OK"

FAUX_MIGRATION=ko FAUX_PS=$'rootwarden_python' joue_maj && rc=0 || rc=$?
verifie "migration en echec : maj.sh sort en erreur (rc=${rc})" test "$rc" -ne 0
refute "migration en echec : pas de « [maj] OK »" contient "$T/maj.sortie" "[maj] OK"
verifie "migration en echec : le resume nomme la migration" grep -q 'migration de la base echouee en direct' "$T/maj.sortie"
verifie "migration en echec : le redemarrage a quand meme eu lieu (retente au demarrage)" \
    grep -qE '^compose .* up -d' "$T/docker.argv"

FAUX_RESTART=ko joue_maj && rc=0 || rc=$?
verifie "redemarrage python en echec : maj.sh sort en erreur (rc=${rc})" test "$rc" -ne 0
refute "redemarrage python en echec : pas de « [maj] OK »" contient "$T/maj.sortie" "[maj] OK"
verifie "redemarrage python en echec : le resume le nomme" grep -q "redemarrage du backend python echoue" "$T/maj.sortie"

# ── 3. L7-01 : les autres scripts a options ──────────────────────────────────
# env-merge.sh : `--dry-rn` n'ecrit rien.
: > "$T/install/srv-docker.env"
( cd "$T/install" && bash scripts/env-merge.sh --dry-rn ) > "$T/merge.sortie" 2>&1 && rc=0 || rc=$?
verifie "env-merge --dry-rn : erreur (rc=${rc})" test "$rc" -ne 0
verifie "env-merge --dry-rn : srv-docker.env reste vide" test ! -s "$T/install/srv-docker.env"
: > "$T/install/srv-docker.env"
( cd "$T/install" && bash scripts/env-merge.sh --dry-run ) > "$T/merge.sortie" 2>&1 && rc=0 || rc=$?
verifie "temoin env-merge --dry-run : rc=0, rien d'ecrit" test "$rc" -eq 0 -a ! -s "$T/install/srv-docker.env"

# bootstrap-legacy-api-key.sh : `--dry-rn` n'insere rien.
mkdir -p "$T/proj/scripts"
cp "$RACINE/scripts/bootstrap-legacy-api-key.sh" "$T/proj/scripts/"
printf 'API_KEY=cle-de-l-epreuve\n' > "$T/proj/srv-docker.env"
reponse_mysql 'revoked_at IS NULL' '0'
reponse_mysql 'revoked_at IS NOT NULL' '0'
: > "$T/mysql.journal"
( cd "$T/proj" && FAUX_PS=rootwarden_db bash scripts/bootstrap-legacy-api-key.sh --dry-rn ) > "$T/boot.sortie" 2>&1 && rc=0 || rc=$?
verifie "bootstrap --dry-rn : erreur (rc=${rc})" test "$rc" -ne 0
refute "bootstrap --dry-rn : aucune requete envoyee" test -s "$T/mysql.journal"

# migrer-vers-vm.sh : `--dry-rn` ne joint pas la VM. Joue depuis une copie qui
# porte un srv-docker.env (le script le cherche a la racine de SON depot).
mkdir -p "$T/vmdepot/scripts"
cp "$RACINE/scripts/migrer-vers-vm.sh" "$T/vmdepot/scripts/"
printf 'SECRET_KEY=x\n' > "$T/vmdepot/srv-docker.env"
cat > "$T/bin2/ssh" <<FAUX
#!/usr/bin/env bash
echo "ssh \$*" >> "$T/ssh.journal"
exit 0
FAUX
chmod +x "$T/bin2/ssh"
: > "$T/cle"; : > "$T/ssh.journal"
vm() { ( cd "$T/vmdepot" && env VM_HOTE=192.0.2.10 VM_CLE="$T/cle" "$@" ) > "$T/vm.sortie" 2>&1; }
vm bash scripts/migrer-vers-vm.sh --dry-rn && rc=0 || rc=$?
verifie "migrer-vers-vm --dry-rn : erreur (rc=${rc})" test "$rc" -ne 0
verifie "migrer-vers-vm --dry-rn : la VM n'a pas ete jointe" test ! -s "$T/ssh.journal"
# L7-24 : une apostrophe dans une valeur passee a eval est refusee avant tout geste.
vm env VM_CIBLE="/srv/a'b" bash scripts/migrer-vers-vm.sh --dry-run && rc=0 || rc=$?
verifie "migrer-vers-vm : VM_CIBLE avec apostrophe refusee (rc=${rc})" test "$rc" -ne 0
verifie "migrer-vers-vm : apostrophe refusee AVANT de joindre la VM" test ! -s "$T/ssh.journal"
vm bash scripts/migrer-vers-vm.sh --dry-run || true
verifie "temoin migrer-vers-vm --dry-run : le faux ssh est bien celui qu'il appelle" test -s "$T/ssh.journal"

# pin-docker-digests.sh : `--aply` ne tire aucune image. Joue dans une COPIE :
# sans le correctif, il ecrirait .docker-digests a la racine de son depot.
mkdir -p "$T/pin/scripts"
cp "$RACINE/scripts/pin-docker-digests.sh" "$T/pin/scripts/"
printf 'FROM alpine:3\n' > "$T/pin/Dockerfile"; printf 'services: {}\n' > "$T/pin/docker-compose.yml"
git -C "$T/pin" init -q && git -C "$T/pin" add -A
: > "$T/docker.argv"
bash "$T/pin/scripts/pin-docker-digests.sh" --aply > "$T/pin.sortie" 2>&1 && rc=0 || rc=$?
verifie "pin-docker-digests --aply : erreur (rc=${rc})" test "$rc" -ne 0
refute "pin-docker-digests --aply : aucun docker pull" grep -q '^pull ' "$T/docker.argv"

# migrate-db-rename.sh ne prend aucune option.
( cd "$T/proj" && FAUX_PS=rootwarden_db MYSQL_ROOT_PASSWORD=x bash "$RACINE/scripts/migrate-db-rename.sh" --dry-run < /dev/null ) \
    > "$T/rename.sortie" 2>&1 && rc=0 || rc=$?
verifie "migrate-db-rename --dry-run (option inexistante) : erreur (rc=${rc})" test "$rc" -ne 0
verifie "migrate-db-rename : le refus est enonce" contient "$T/rename.sortie" "ne prend aucune option"

bilan
