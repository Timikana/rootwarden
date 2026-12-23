#!/usr/bin/env bash
# Audit 2026-11-24, INF-3 / INF-11 : le mot de passe root MySQL ne passe ni sur
# la ligne de commande de l'hote (visible dans `ps`), ni dans une chaine `sh -c`
# ou une apostrophe casse la citation.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

# ── 1. Garde STATIQUE sur tous les scripts suivis ────────────────────────────
# Les trois formes qui exposaient le secret : `-p"$X"`, `-p'$X'` (argv de
# l'hote) et `MYSQL_PWD='${X}'` dans une chaine expansee par l'hote.
# tests/infra/ est exclu : il CITE ces formes pour les reconnaitre.
if git -C "$RACINE" grep -nE -- "-p\"\\\$|-p'\\\$|MYSQL_PWD='\\\$\\{" -- '*.sh' ':!tests/infra/' > "$T/motifs"; then
    echoue "un script passe encore le mot de passe MySQL par l'hote :"
    sed 's/^/          /' "$T/motifs"
else
    reussit "aucun script ne passe le mot de passe MySQL en argument ni dans un sh -c expanse"
fi
# Temoin : le motif MORD sur la forme fautive (sinon le vert ne prouve rien).
printf '%s\n' "docker exec db mysql -uroot -p\"\$MDP\" -e 'x'" > "$T/temoin.sh"
verifie "temoin : le motif reconnait la forme fautive" \
    grep -qE -- "-p\"\\\$|-p'\\\$|MYSQL_PWD='\\\$\\{" "$T/temoin.sh"

# ── 2. bootstrap-legacy-api-key.sh, joue de bout en bout ─────────────────────
installe_faux_docker
MDP="$(mot_de_passe_piege)"
mkdir -p "$T/projet/scripts"
cp "$RACINE/scripts/bootstrap-legacy-api-key.sh" "$T/projet/scripts/"
{
    echo "MYSQL_DATABASE=rootwarden"
    echo "MYSQL_ROOT_PASSWORD=$MDP"
    echo "API_KEY=cle-de-l-epreuve"
} > "$T/projet/srv-docker.env"
conteneur_env "MYSQL_ROOT_PASSWORD=$MDP"
conteneur_env "MYSQL_DATABASE=rootwarden"
reponse_mysql 'key_hash=' '0'
reponse_mysql 'COUNT\(\*\) FROM api_keys;' '3'
if FAUX_PS=rootwarden_db bash "$T/projet/scripts/bootstrap-legacy-api-key.sh" > "$T/sortie" 2>&1; then
    reussit "bootstrap : le script se termine (rc=0)"
else
    echoue "bootstrap : rc non nul"; sed 's/^/          /' "$T/sortie"
fi
verifie "bootstrap : le mot de passe n'apparait PAS dans argv de docker (ps)" \
    absent "$T/docker.argv" "p'a ss"
refute "bootstrap : aucune injection (le \$(...) du mot de passe n'a pas ete execute)" \
    test -e "$T/INJECTE"
verifie "bootstrap : mysql recoit le mot de passe EXACT par MYSQL_PWD" \
    contient "$T/mysql.journal" "MYSQL_PWD=$MDP"
verifie "bootstrap : la base vient de l'environnement du conteneur" \
    contient "$T/mysql.journal" "ARGV -uroot -B rootwarden"
verifie "bootstrap : l'insertion de la cle a bien ete envoyee" \
    contient "$T/mysql.journal" "INSERT IGNORE INTO api_keys"

# ── 3. migrer-vers-vm.sh --dry-run : rien du secret dans ce qui est affiche ──
mkdir -p "$T/depot/scripts" "$T/home" "$T/tmp"
cp "$RACINE/scripts/migrer-vers-vm.sh" "$RACINE/scripts/installer-sur-vm.sh" "$T/depot/scripts/"
echo "MYSQL_ROOT_PASSWORD=$MDP" > "$T/depot/srv-docker.env"
: > "$T/cle"
printf '#!/usr/bin/env bash\necho 8.0\n' > "$T/bin/ssh"; chmod +x "$T/bin/ssh"
if HOME="$T/home" TMPDIR="$T/tmp" VM_CLE="$T/cle" VM_HOTE=vm.example.invalid \
     bash "$T/depot/scripts/migrer-vers-vm.sh" --dry-run > "$T/migrer" 2>&1; then
    reussit "migrer-vers-vm --dry-run : rc=0"
else
    echoue "migrer-vers-vm --dry-run : rc non nul"; sed 's/^/          /' "$T/migrer"
fi
verifie "migrer-vers-vm : le mot de passe n'est pas dans les commandes affichees" \
    absent "$T/migrer" "p'a ss"
verifie "migrer-vers-vm : le dump lit le mot de passe DANS le conteneur" \
    contient "$T/migrer" 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysqldump'
# Audit n°3, P6-11 : le volume des cles de la plateforme part avec le reste.
verifie "migrer-vers-vm : les cles de la plateforme sont emportees" \
    contient "$T/migrer" "docker cp rootwarden_python:/app/platform_ssh -"
verifie "migrer-vers-vm : dump relisible par une base 9.7 (pas de GTID)" contient "$T/migrer" "--set-gtid-purged=OFF"
atelier=$(sed -n 's/.*Empaquetage dans //p' "$T/migrer" | sed 's/\x1b\[[0-9;]*m//g')
verifie "migrer-vers-vm : l'atelier est un dossier mktemp (nom non fixe)" \
    test -n "$(printf '%s' "$atelier" | grep -E 'rw-migration\.[A-Za-z0-9]{6}$' || true)"
refute "migrer-vers-vm : l'atelier est retire a la sortie" test -e "${atelier:-/nonexistent-rw}"

bilan
