#!/usr/bin/env bash
# Audit n°2 (dependance du lot C, L1-10) : PLATFORM_KEY_SUR_ROOT.
# La cle plateforme n'est plus posee sur /root des machines par defaut. Une
# installation anterieure ne porte pas la variable : env-merge.sh l'ajoute (0),
# et doit DIRE le changement de comportement — l'exploitant ne doit pas le
# decouvrir sur une machine. Une installation qui porte deja la variable, quelle
# que soit sa valeur, n'est ni avertie ni modifiee.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
installe_faux_docker
prepare_depot_maj

ENVF="$T/install/srv-docker.env"
EXEMPLE="$T/install/srv-docker.env.example"
AVIS="n'est PLUS posee sur /root"
merge() { ( cd "$T/install" && bash scripts/env-merge.sh "$@" ) > "$T/merge.sortie" 2>&1; }
valeur() { grep -E '^PLATFORM_KEY_SUR_ROOT=' "$ENVF" | cut -d= -f2-; }
nombre() { grep -c '^PLATFORM_KEY_SUR_ROOT=' "$ENVF" || true; }

# ── Temoins : l'exemple porte la variable, active, a 0 ───────────────────────
verifie "temoin : l'exemple declare PLATFORM_KEY_SUR_ROOT=0 (ligne active)" \
    test "$(grep -c '^PLATFORM_KEY_SUR_ROOT=0$' "$EXEMPLE")" -eq 1

# ── 1. Installation anterieure (variable absente) ────────────────────────────
grep -v '^PLATFORM_KEY_SUR_ROOT=' "$EXEMPLE" > "$ENVF"
verifie "temoin : le fichier local ne porte pas la variable" test "$(nombre)" -eq 0
merge && rc=0 || rc=$?
verifie "anterieure : rc=0 (vu ${rc})" test "$rc" -eq 0
verifie "anterieure : le changement est annonce" contient "$T/merge.sortie" "$AVIS"
verifie "anterieure : la marche arriere est nommee" contient "$T/merge.sortie" "PLATFORM_KEY_SUR_ROOT=1"
verifie "anterieure : les copies deja posees sont dites conservees" \
    contient "$T/merge.sortie" "deja posees n'en sont pas retirees"
verifie "anterieure : variable ajoutee une fois (vu $(nombre))" test "$(nombre)" -eq 1
verifie "anterieure : valeur ajoutee = 0 (vu '$(valeur)')" test "$(valeur)" = 0

# Rejouer : plus rien a annoncer.
merge
refute "rejoue : plus d'annonce" contient "$T/merge.sortie" "$AVIS"
verifie "rejoue : toujours une seule ligne" test "$(nombre)" -eq 1

# ── 2. --dry-run : annonce, n'ecrit pas ──────────────────────────────────────
grep -v '^PLATFORM_KEY_SUR_ROOT=' "$EXEMPLE" > "$ENVF"
merge --dry-run
verifie "--dry-run : le changement est annonce" contient "$T/merge.sortie" "$AVIS"
verifie "--dry-run : rien n'est ecrit" test "$(nombre)" -eq 0

# ── 3. Installation qui porte deja la variable ───────────────────────────────
cp "$EXEMPLE" "$ENVF"
merge
refute "a jour (0) : aucune annonce" contient "$T/merge.sortie" "$AVIS"
sed -i 's/^PLATFORM_KEY_SUR_ROOT=.*/PLATFORM_KEY_SUR_ROOT=1/' "$ENVF"
merge
refute "choix explicite (1) : aucune annonce" contient "$T/merge.sortie" "$AVIS"
verifie "choix explicite (1) : conserve (vu '$(valeur)')" test "$(valeur)" = 1

# ── 4. Une AUTRE cle manquante n'emet pas cette annonce ──────────────────────
grep -v '^PLATFORM_KEY_ARCHIVE_DAYS=' "$EXEMPLE" > "$ENVF"
merge
verifie "autre cle manquante : ajoutee" contient "$ENVF" "PLATFORM_KEY_ARCHIVE_DAYS=30"
refute "autre cle manquante : pas d'annonce sur /root" contient "$T/merge.sortie" "$AVIS"

# ── 5. Variables de l'audit n°2 absentes de l'exemple jusqu'a l'audit n°3 ────
# Elles CHANGENT le comportement (relais SMTP en clair, registre prive) : une
# installation anterieure doit les recevoir et le lire.
NOUVELLES='MAIL_SMTP_LOGIN_EN_CLAIR|DOCKER_REGISTRY_PRIVATE_HOSTS|MIGRATIONS_STRICT'
avant_audit2() { grep -vE "^(${NOUVELLES})=" "$EXEMPLE" > "$ENVF"; }
avant_audit2; merge
for k in ${NOUVELLES//|/ }; do
    verifie "${k} : ajoutee" test "$(grep -c "^${k}=" "$ENVF" || true)" -eq 1
    verifie "${k} : le changement est annonce" grep -qE "! *.*${k} \(defaut" "$T/merge.sortie"
done
refute "sans identifiants SMTP : l'installation n'est pas dite concernee" contient "$T/merge.sortie" "est concernee"
avant_audit2
sed -i 's/^MAIL_SMTP_USER=.*/MAIL_SMTP_USER=compte/; s/^MAIL_SMTP_TLS=.*/MAIL_SMTP_TLS=false/; s/^MAIL_SMTP_PORT=.*/MAIL_SMTP_PORT=25/' "$ENVF"
cp "$ENVF" "$T/env.clair"; merge
verifie "identifiants SMTP en clair : l'installation est dite concernee" contient "$T/merge.sortie" "est concernee"
sed 's/^MAIL_SMTP_PORT=.*/MAIL_SMTP_PORT=465/' "$T/env.clair" > "$ENVF"; merge
refute "temoin port 465 (chiffre) : pas concernee" contient "$T/merge.sortie" "est concernee"
merge
refute "rejoue : plus aucune annonce" grep -qE "(${NOUVELLES}) \(defaut" "$T/merge.sortie"

bilan
