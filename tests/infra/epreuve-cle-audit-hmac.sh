#!/usr/bin/env bash
# Audit n°2, L7-09 : AUDIT_HMAC_KEY (cle du journal d'audit).
#   - installation NEUVE (volume de la base absent) : generee par env-merge.sh,
#     donc par start.sh et maj.sh qui l'appellent, que la ligne vienne d'etre
#     ajoutee OU qu'elle ait ete copiee vide depuis l'exemple ;
#   - installation EXISTANTE (volume present) : JAMAIS generee — les lignes deja
#     scellees ne se verifieraient plus — mais signalee ;
#   - une cle deja posee n'est jamais changee.
# Tue la mutation M58 du rapport L7 (cle generee vide).
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

# Un docker dont `volume ls` montre (ou non) le volume de la base.
mkdir -p "$T/bin2"
cat > "$T/bin2/docker" <<FAUX
#!/usr/bin/env bash
if [ "\$1" = volume ] && [ "\${2:-}" = ls ]; then
    [ "\${FAUX_VOLUME_ILLISIBLE:-0}" = 1 ] && exit 1
    printf '%s\n' \${FAUX_VOLUMES:-}
    exit 0
fi
exec "$T/bin/docker" "\$@"
FAUX
chmod +x "$T/bin2/docker"
PATH="$T/bin2:$PATH"; export PATH
ENVF="$T/install/srv-docker.env"
cle() { grep -E '^AUDIT_HMAC_KEY=' "$ENVF" | tail -1 | cut -d= -f2-; }
merge() { ( cd "$T/install" && bash scripts/env-merge.sh "$@" ) > "$T/merge.sortie" 2>&1; }

# ── 1. Installation neuve, fichier copie de l'exemple (cle presente, VIDE) ───
cp "$T/install/srv-docker.env.example" "$ENVF"
verifie "temoin : l'exemple porte bien AUDIT_HMAC_KEY vide" test -z "$(cle)"
merge && rc=0 || rc=$?
verifie "neuve, copie de l'exemple : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "neuve, copie de l'exemple : AUDIT_HMAC_KEY generee (64 hex, vu '$(cle)')" \
    bash -c '[[ "$1" =~ ^[0-9a-f]{64}$ ]]' _ "$(cle)"
verifie "neuve : une seule ligne AUDIT_HMAC_KEY" test "$(grep -c '^AUDIT_HMAC_KEY=' "$ENVF")" -eq 1
PREMIERE=$(cle)
merge
verifie "rejoue : la cle posee n'est PAS changee" test "$(cle)" = "$PREMIERE"

# ── 2. Installation neuve, cle absente du fichier : ajoutee puis generee ─────
grep -v '^AUDIT_HMAC_KEY=' "$T/install/srv-docker.env.example" > "$ENVF"
merge
verifie "neuve, cle absente : ajoutee ET generee" bash -c '[[ "$1" =~ ^[0-9a-f]{64}$ ]]' _ "$(cle)"

# ── 3. Par start.sh (le geste d'installation documente) ──────────────────────
cp "$T/install/srv-docker.env.example" "$ENVF"
sed -i -E 's/^(SECRET_KEY|API_KEY|DB_PASSWORD|MYSQL_ROOT_PASSWORD)=.*/\1=valeur-propre-a-l-installation/' "$ENVF"
( cd "$T/install" && bash ./start.sh -d < /dev/null ) > "$T/start.sortie" 2>&1 && rc=0 || rc=$?
verifie "start.sh sur installation neuve : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "start.sh sur installation neuve : AUDIT_HMAC_KEY generee" bash -c '[[ "$1" =~ ^[0-9a-f]{64}$ ]]' _ "$(cle)"

# ── 4. Installation EXISTANTE (volume de la base present) : alerte seulement ─
cp "$T/install/srv-docker.env.example" "$ENVF"
FAUX_VOLUMES="autre_volume rootwarden_db_data" merge && rc=0 || rc=$?
verifie "existante : rc=0, la mise a jour continue (vu ${rc})" test "$rc" -eq 0
verifie "existante : la cle n'est PAS generee (lignes deja scellees)" test -z "$(cle)"
verifie "existante : l'alerte est emise" contient "$T/merge.sortie" "AUDIT_HMAC_KEY est VIDE sur une installation existante"
# ... y compris par maj.sh, dont la sortie la montre.
FAUX_VOLUMES="rootwarden_db_data" joue_maj && rc=0 || rc=$?
verifie "existante, maj.sh : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "existante, maj.sh : l'alerte apparait dans la sortie de maj.sh" contient "$T/maj.sortie" "AUDIT_HMAC_KEY est VIDE"
verifie "existante, maj.sh : la cle n'est toujours PAS generee" test -z "$(cle)"

# ── 5. docker illisible : on ne sait pas, donc on ne genere pas ──────────────
cp "$T/install/srv-docker.env.example" "$ENVF"
FAUX_VOLUME_ILLISIBLE=1 merge && rc=0 || rc=$?
verifie "docker illisible : rc=0 et cle non generee" test "$rc" -eq 0 -a -z "$(cle)"
verifie "docker illisible : alerte emise" contient "$T/merge.sortie" "AUDIT_HMAC_KEY est VIDE"

# ── 6. Une cle deja posee n'est jamais touchee, installation neuve ou non ────
cp "$T/install/srv-docker.env.example" "$ENVF"
sed -i 's/^AUDIT_HMAC_KEY=.*/AUDIT_HMAC_KEY=cle-posee-par-l-exploitant/' "$ENVF"
merge
verifie "cle posee : conservee telle quelle" test "$(cle)" = "cle-posee-par-l-exploitant"
refute "cle posee : aucune alerte" contient "$T/merge.sortie" "AUDIT_HMAC_KEY est VIDE"

# ── 7. --dry-run n'ecrit rien ────────────────────────────────────────────────
cp "$T/install/srv-docker.env.example" "$ENVF"
merge --dry-run
verifie "--dry-run : la cle reste vide" test -z "$(cle)"
verifie "--dry-run : annonce ce qui serait fait" contient "$T/merge.sortie" "serait generee"

bilan
