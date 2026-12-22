#!/usr/bin/env bash
# Audit 2026-11-24, INF-17 : maj.sh, start.sh, stop.sh et env-merge.sh en
# `set -euo pipefail` SANS casser leurs cas limites ; maj.sh remet
# srv-docker.env en 600 et signale les secrets par defaut, comme start.sh.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker

# ── 1. Le mode strict est declare ; les fichiers SOURCES n'en posent aucun ───
for s in maj.sh start.sh stop.sh scripts/env-merge.sh; do
    verifie "${s} : set -euo pipefail" grep -qx 'set -euo pipefail' "$RACINE/$s"
    # Audit n°2, mutant M19 : un `set +eu` juste apres restait vert. Aucune
    # option n'est relachee ensuite, nulle part dans le script.
    refute "${s} : aucune option du mode strict relachee (set +e, +u, +o pipefail)" \
        grep -nE '^[^#]*\bset +(\+[a-z]*[eu]|\+o +pipefail)' "$RACINE/$s"
done
for s in compose-durci.sh sauvegarde-avant-changement-db.sh compte-operations-composer.sh secrets-par-defaut.sh; do
    refute "scripts/${s} (source) ne pose aucune option du shell appelant" \
        grep -qE '^[[:space:]]*set -' "$RACINE/scripts/$s"
done

# ── 2. maj.sh : 600, alerte des secrets, et bout de chaine atteint ───────────
prepare_depot_maj
joue_maj && rc=0 || rc=$?
verifie "maj.sh va au bout (rc=${rc})" test "$rc" -eq 0
verifie "maj.sh atteint le resume final" contient "$T/maj.sortie" "[maj] OK"
verifie "maj.sh remet srv-docker.env en 600 (vu $(stat -c %a "$T/install/srv-docker.env"))" \
    test "$(stat -c %a "$T/install/srv-docker.env")" = "600"
for cle in SECRET_KEY API_KEY DB_PASSWORD MYSQL_ROOT_PASSWORD; do
    verifie "maj.sh signale ${cle} a sa valeur d'exemple" grep -qE "valeur d'exemple :.*\b${cle}\b" "$T/maj.sortie"
done
# Temoin : des secrets changes ne declenchent PAS l'alerte. SECRET_KEY prend la
# forme qu'exige le chiffrement (64 hex, cf. epreuve-maj-secret-key.sh).
sed -i -E 's/^(SECRET_KEY|API_KEY|DB_PASSWORD|MYSQL_ROOT_PASSWORD)=.*/\1=valeur-propre-a-l-installation/' \
    "$T/install/srv-docker.env"
sed -i -E "s/^SECRET_KEY=.*/SECRET_KEY=$(printf 'c0%.0s' {1..32})/" "$T/install/srv-docker.env"
joue_maj && rc=0 || rc=$?
verifie "secrets changes : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "secrets changes : aucune alerte" absent "$T/maj.sortie" "valeur d'exemple"
# Le conteneur python « en marche » : le releve de docker ps est bien lu.
FAUX_PS=$'autre\nrootwarden_python' joue_maj && rc=0 || rc=$?
verifie "maj.sh voit rootwarden_python dans docker ps (migrations lancees)" \
    grep -q 'exec rootwarden_python sh -c cd /app && python db_migrate.py' "$T/docker.argv"

# ── 3. env-merge.sh sous pipefail : fichier sans cle, et pas de doublon ──────
: > "$T/install/srv-docker.env"
( cd "$T/install" && bash scripts/env-merge.sh ) > "$T/merge.sortie" 2>&1 && rc=0 || rc=$?
verifie "env-merge : un srv-docker.env sans aucune cle ne le fait pas mourir (rc=${rc})" test "$rc" -eq 0
n_ex=$(grep -cE '^[A-Za-z_][A-Za-z0-9_]*=' "$T/install/srv-docker.env.example")
n_env=$(grep -cE '^[A-Za-z_][A-Za-z0-9_]*=' "$T/install/srv-docker.env")
verifie "env-merge : toutes les cles ajoutees (${n_env}/${n_ex})" test "$n_env" -eq "$n_ex"
( cd "$T/install" && bash scripts/env-merge.sh ) > "$T/merge.sortie" 2>&1 && rc=0 || rc=$?
verifie "env-merge rejoue : rien a ajouter (rc=${rc})" contient "$T/merge.sortie" "est a jour"
doublons=$(grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' "$T/install/srv-docker.env" | sort | uniq -d | wc -l)
verifie "env-merge : aucune cle en double (vu ${doublons})" test "$doublons" -eq 0

# ── 4. stop.sh sans argument, start.sh sans terminal ─────────────────────────
( cd "$T/install" && bash ./stop.sh < /dev/null ) > "$T/stop.sortie" 2>&1 && rc=0 || rc=$?
verifie "stop.sh sans argument : rc=0 sous set -u (vu ${rc})" test "$rc" -eq 0
verifie "stop.sh sans argument : down demande" grep -qE '^compose( .*)? down' "$T/docker.argv"
cp "$T/install/srv-docker.env.example" "$T/install/srv-docker.env"
: > "$T/docker.argv"
( cd "$T/install" && bash ./start.sh -d < /dev/null ) > "$T/start.sortie" 2>&1 && rc=0 || rc=$?
verifie "start.sh, secrets par defaut, sans terminal : refuse (rc=${rc})" test "$rc" -ne 0
verifie "start.sh : le refus est enonce" contient "$T/start.sortie" "Demarrage annule"
verifie "start.sh : les 4 secrets sont nommes" test "$(grep -c 'DANGER' "$T/start.sortie")" -eq 4
refute "start.sh : rien n'a ete demarre" grep -qE '^compose .* up' "$T/docker.argv"
sed -i -E 's/^(SECRET_KEY|API_KEY|DB_PASSWORD|MYSQL_ROOT_PASSWORD)=.*/\1=valeur-propre-a-l-installation/' \
    "$T/install/srv-docker.env"
( cd "$T/install" && bash ./start.sh -d < /dev/null ) > "$T/start.sortie" 2>&1 && rc=0 || rc=$?
verifie "start.sh, secrets changes : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "start.sh, secrets changes : up -d demande" grep -qE '^compose .* up -d' "$T/docker.argv"

# ── 5. La sauvegarde avant changement d'image, sous pipefail ─────────────────
# Le faux mysqldump ecrit plus de 64 Kio : `zcat | grep -q` y tuerait zcat.
mkdir -p "$T/bin2"
cat > "$T/bin2/docker" <<FAUX
#!/usr/bin/env bash
case "\$1 \${2:-}" in
    "inspect -f")
        case "\$3" in
            *State.Running*) echo true ;;
            *Config.Image*) echo mysql:9.2.0 ;;
            *) echo sha256:ancienne ;;
        esac; exit 0 ;;
    "inspect "*) exit 0 ;;
    "image inspect") echo sha256:nouvelle; exit 0 ;;
esac
exec "$T/bin/docker" "\$@"
FAUX
chmod +x "$T/bin2/docker"
# Audit n°2, L7-26 / M21 : le dump porte TOUTE la base ; il doit naitre en 600
# (umask 077), pas seulement finir en 600. Ce faux gzip note le mode du fichier
# dans lequel il ECRIT, au moment ou il y ecrit, puis laisse faire le vrai.
GZIP_REEL=$(command -v gzip)
cat > "$T/bin2/gzip" <<FAUX
#!/usr/bin/env bash
if [ \$# -eq 0 ]; then stat -L -c %a /proc/self/fd/1 >> "$T/gzip.modes"; fi
exec "$GZIP_REEL" "\$@"
FAUX
chmod +x "$T/bin2/gzip"
conteneur_env MYSQL_ROOT_PASSWORD=racine-de-l-epreuve
(
    set -euo pipefail   # le regime de maj.sh
    PATH="$T/bin2:$PATH"
    source "$RACINE/scripts/sauvegarde-avant-changement-db.sh"
    sauvegarde_si_image_db_change rootwarden_db mysql:9.7 "$T/sauvegardes" 0
) > "$T/sauve.sortie" 2>&1 && rc=0 || rc=$?
verifie "sauvegarde sous pipefail : un dump VALIDE de plus de 64 Kio est accepte (rc=${rc})" test "$rc" -eq 0
verifie "sauvegarde : le dump verifie est en place" \
    bash -c 'ls "$1"/avant-changement-image-db_*.sql.gz >/dev/null 2>&1' _ "$T/sauvegardes"
verifie "sauvegarde : temoin, le dump depasse bien 64 Kio une fois decompresse" \
    bash -c 'test "$(zcat "$1"/avant-changement-image-db_*.sql.gz | wc -c)" -gt 65536' _ "$T/sauvegardes"
verifie "sauvegarde : le dump final est en 600 (vu $(stat -c %a "$T"/sauvegardes/avant-changement-image-db_*.sql.gz))" \
    test "$(stat -c %a "$T"/sauvegardes/avant-changement-image-db_*.sql.gz)" = 600
verifie "temoin : le faux gzip a vu l'ecriture du dump ($(wc -l < "$T/gzip.modes" 2>/dev/null || echo 0))" test -s "$T/gzip.modes"
verifie "sauvegarde : le dump NAIT en 600, pendant l'ecriture (vu $(tr '\n' ' ' < "$T/gzip.modes" 2>/dev/null))" \
    test "$(sort -u "$T/gzip.modes" 2>/dev/null)" = 600
# Temoin inverse : un dump sans aucune table est toujours refuse.
sed -i 's/^echo "CREATE TABLE.*$/: pas de table/' "$T/conteneur/bin/mysqldump"
(
    set -euo pipefail
    PATH="$T/bin2:$PATH"
    source "$RACINE/scripts/sauvegarde-avant-changement-db.sh"
    sauvegarde_si_image_db_change rootwarden_db mysql:9.7 "$T/sauvegardes2" 0
) > "$T/sauve2.sortie" 2>&1 && rc=0 || rc=$?
verifie "sauvegarde : un dump SANS table reste refuse (rc=${rc})" test "$rc" -ne 0

# ── 6. compte_operations_composer sous pipefail ──────────────────────────────
(
    set -euo pipefail
    source "$RACINE/scripts/compte-operations-composer.sh"
    gros=$(for i in $(seq 1 3000); do echo "  - Installing vendor/paquet$i (v1.0.$i): Extracting archive"; done)
    a=$(compte_operations_composer "Package operations: 2 installs, 3 updates, 1 removal"$'\n'"$gros")
    b=$(compte_operations_composer "Nothing to install, update or remove"$'\n'"$gros")
    c=$(compte_operations_composer "sortie inconnue")
    printf '%s|%s|%s\n' "$a" "$b" "$c"
) > "$T/composer.sortie" 2>&1 && rc=0 || rc=$?
verifie "composer : 6 operations / 0 / vide (vu $(cat "$T/composer.sortie"))" \
    test "$(cat "$T/composer.sortie")" = "6|0|"

bilan
