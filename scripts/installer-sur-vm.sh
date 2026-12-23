#!/usr/bin/env bash
#
# installer-sur-vm.sh — la moitie DISTANTE de la migration.
#
# S'execute SUR la VM Debian, alimente par `migrer-vers-vm.sh` :
#
#     ssh ... bash -s < scripts/installer-sur-vm.sh
#
# POURQUOI UN FICHIER A PART. La premiere version embarquait ce bloc dans un
# heredoc, lui-meme dans une chaine passee a `eval`. Trois couches de citation
# superposees : les `$` du bloc distant sont arrives litteralement, et
# `apt-get` a recu la chaine « $besoin » comme nom de paquet. Un fichier
# separe n'a AUCUNE couche d'echappement — c'est du bash ordinaire.
#
set -euo pipefail
# Ce script manipule srv-docker.env et un dump complet de la base : rien de ce
# qu'il cree ne doit etre lisible par un autre compte (audit 2026-11-24, INF-11).
umask 077

CIBLE="${CIBLE:-/root/Gestion_SSH_KEY}"
ATELIER="${ATELIER:-/tmp/rw-migration}"

# Les copies des SECRETS deposees par migrer-vers-vm.sh — srv-docker.env, le
# dump et les cles de la plateforme — sont retirees de l'atelier a la sortie, reussie ou non. Elles
# restaient sinon dans /tmp apres la migration. Le depot pose dans $CIBLE garde
# sa propre copie de srv-docker.env (600).
nettoie_atelier() {
    rm -f -- "$ATELIER/srv-docker.env" "$ATELIER/rootwarden.sql" "$ATELIER/platform_ssh.tar"
}
trap nettoie_atelier EXIT

titre() { printf '\n-- %s\n' "$*"; }

# ── Ce qui manque, s'il manque quelque chose ────────────────────────────────
titre "paquets"
manquants=""
for p in git curl ca-certificates rsync; do
    dpkg -s "$p" >/dev/null 2>&1 || manquants="$manquants $p"
done
if [ -n "$manquants" ]; then
    echo "   installation de :$manquants"
    apt-get update -qq
    # shellcheck disable=SC2086
    apt-get install -y -qq $manquants
else
    echo "   rien a installer"
fi

titre "docker"
docker --version
docker compose version

# ── Le depot, depuis le bundle ──────────────────────────────────────────────
#
# Le bundle porte TOUTES les branches et etiquettes ; il reproduit le depot de
# l'atelier tel quel, commits non pousses compris. La branche extraite est
# `main` : `Migration-Laravel` est fusionnee et n'existe plus (audit n°2,
# L7-29) — l'extraire faisait echouer ce script sous `set -e`.
titre "depot"
if [ -d "$CIBLE/.git" ]; then
    echo "   $CIBLE existe deja — recuperation sans ecraser"
    git -C "$CIBLE" fetch "$ATELIER/rootwarden.bundle" '*:refs/remotes/bundle/*'
else
    git clone "$ATELIER/rootwarden.bundle" "$CIBLE"
    git -C "$CIBLE" remote remove origin 2>/dev/null || true
    git -C "$CIBLE" remote add origin https://github.com/Timikana/rootwarden.git
    git -C "$CIBLE" checkout main
fi
git -C "$CIBLE" log --oneline -3
git -C "$CIBLE" status --short | head -5

# ── Les secrets ─────────────────────────────────────────────────────────────
titre "secrets"
cp "$ATELIER/srv-docker.env" "$CIBLE/srv-docker.env"
chmod 600 "$CIBLE/srv-docker.env"
echo "   srv-docker.env pose en 600"

# Le mot de passe root n'est plus lu ici : chaque requete le prend dans
# l'environnement DU CONTENEUR (`$MYSQL_ROOT_PASSWORD`, entre apostrophes
# simples). Passe en `-p"…"`, il etait visible dans `ps` pendant toute la
# restauration (audit 2026-11-24, INF-3).

# ── Les notes de projet (facultatif) ────────────────────────────────────────
#
# Leur destination est un PARAMETRE (`MEMOIRE_DEST`, transmis par
# migrer-vers-vm.sh) : elle depend de l'outil qui les lit, et rien de propre a
# un poste ou a un outil n'est ecrit dans ce depot public.
titre "notes de projet"
if [ -d "$ATELIER/memory" ] && [ -n "${MEMOIRE_DEST:-}" ]; then
    dest="$MEMOIRE_DEST"
    mkdir -p "$dest"
    cp -r "$ATELIER/memory/." "$dest/"
    echo "   $(ls "$dest" | wc -l) fichiers dans $dest"
else
    echo "   aucune note a poser (rien d'emporte, ou MEMOIRE_DEST vide)"
fi

# ── La pile ─────────────────────────────────────────────────────────────────
#
# Quatre services se CONSTRUISENT (php, laravel, python, mock, test-server) :
# la premiere montee est longue. `db` demarre seul d'abord, pour restaurer la
# base avant que le backend ne s'y connecte.
titre "base de donnees"
cd "$CIBLE"
# Une VM deja servie peut porter une base d'une serie MySQL anterieure : `up` la
# convertirait sans retour possible. Meme garde que start.sh et maj.sh (absente
# d'un depot plus ancien, qui ne demande pas cette conversion).
if [ -f scripts/attendre-sante.sh ]; then
    . scripts/secrets-par-defaut.sh
    . scripts/sauvegarde-avant-changement-db.sh
    image_db=$(image_de_la_base "$CIBLE" docker compose --env-file srv-docker.env)
    sauvegarde_si_image_db_change rootwarden_db "$image_db" "$CIBLE/backups-maj" 0 "$CIBLE/srv-docker.env" \
        || { echo "   la base deja presente sur la VM n'a pas pu etre sauvegardee : arret, rien n'a ete demarre"; exit 1; }
fi
docker compose --env-file srv-docker.env up -d db

# ATTENDRE UNE REQUETE AUTHENTIFIEE, PAS UN PING.
#
# Mesure payee ici meme : `mysqladmin ping` reussit des que le serveur repond,
# y compris pendant la phase d'initialisation ou l'entrypoint fait tourner un
# serveur temporaire — le mot de passe root n'est applique qu'apres. L'attente
# rendait donc « base prete » et la restauration suivante echouait sur
# « Access denied ». Une requete qui S'AUTHENTIFIE mesure ce qu'on attend.
echo "   attente de la base (requete authentifiee)..."
pret=0
for _ in $(seq 1 90); do
    if docker exec rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -N -e "SELECT 1"' >/dev/null 2>&1; then
        pret=1
        break
    fi
    sleep 2
done
[ "$pret" = "1" ] || { echo "   la base n'a pas accepte le mot de passe en 180 s"; exit 1; }
echo "   base prete, identifiants acceptes"

titre "restauration"
docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot' < "$ATELIER/rootwarden.sql"
lignes=$(echo "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='rootwarden';" \
    | docker exec -i rootwarden_db sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -uroot -N' 2>/dev/null)
echo "   $lignes tables restaurees"

# ── Les cles SSH de la plateforme, AVANT le premier demarrage du backend ────
# Il en genere une paire si le volume est vide. Une paire deja presente et
# differente n'est jamais remplacee : elle peut etre deployee sur des machines.
pose_cles_plateforme() {
    local volume image nouvelle presente
    if [ ! -s "$ATELIER/platform_ssh.tar" ]; then
        echo "   ⚠ aucune cle emportee : la VM en genererait une neuve, a deployer sur chaque machine"
        return 0
    fi
    docker compose --env-file srv-docker.env create --build python    # cree le volume sans demarrer
    volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/app/platform_ssh"}}{{.Name}}{{end}}{{end}}' rootwarden_python)
    image=$(docker inspect -f '{{.Config.Image}}' rootwarden_db)
    lit_cle() { docker run --rm --network none -v "${volume}:/platform_ssh:ro" --entrypoint cat "$image" /platform_ssh/rootwarden_ed25519.pub 2>/dev/null || true; }
    nouvelle=$(tar -xOf "$ATELIER/platform_ssh.tar" platform_ssh/rootwarden_ed25519.pub)
    presente=$(lit_cle)
    if [ -n "$presente" ] && [ "$presente" != "$nouvelle" ]; then
        echo "   ⚠ la VM a DEJA une autre cle de plateforme : elle est gardee. La base restauree suppose celle du poste :"
        echo "     redeployer la cle depuis la page « Cle de plateforme », ou remettre celle du poste (OPERATIONS.md, §16)."
        return 0
    fi
    docker run --rm -i --network none -v "${volume}:/platform_ssh" --entrypoint tar "$image" -xpf - -C / < "$ATELIER/platform_ssh.tar"
    if [ "$(lit_cle)" = "$nouvelle" ]; then echo "   cles posees et relues"
    else echo "   les cles de la plateforme n'ont pas pu etre posees" >&2; return 1; fi
}
titre "cles SSH de la plateforme"
pose_cles_plateforme

titre "construction et demarrage du reste (long a la premiere montee)"
docker compose --env-file srv-docker.env up -d --build

echo "   attente des conteneurs..."
sleep 15
docker ps --format '{{.Names}}\t{{.Status}}' | sort

titre "les deux portails repondent-ils ?"
# ⚠ ON N'ECRIT PLUS UN NUMERO DE PORT A COTE D'UN NOM DE PORTAIL.
#    Ces deux lignes disaient « laravel » devant :8444 et « legacy » devant
#    :8443. L'echange des ports du 2026-09-06 les a rendues FAUSSES sans que le
#    fichier bouge : chaque portail y portait le nom de l'autre, dans un rapport
#    qui s'affiche pendant une INSTALLATION — exactement quand on s'y fie.
#
#    On BALAIE les quatre ports et on laisse chacun se NOMMER par son etat :
#    `/up` existe sur le portage (Laravel) et rend 404 sur le legacy. Le balayage
#    vaut avant comme apres n'importe quel echange futur.
# ⚠ `|| true`, PAS `|| echo 000` : sur un port mort `curl` ECRIT DEJA « 000 » sur
#    sa sortie et sort en 7. Le repli s'AJOUTE donc au lieu de remplacer, et la
#    variable vaut « 000000 » — inoffensif dans le `case` ci-dessous, faux le jour
#    ou quelqu'un testera l'egalite a « 000 ». Et l'omettre n'est pas une option :
#    ce script est en `set -euo pipefail`, une affectation dont la substitution
#    echoue AVORTE le script. Mesure : sans repli -> avorte · `|| echo 000` ->
#    « 000000 » · `|| true` -> « 000 ».
_vus=0
for _p in 8080 8443 8444 8446; do
    _up=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://localhost:$_p/up" 2>/dev/null || true)
    case "${_up:-000}" in
        200) _nom='portage' ; _chemin='/connexion' ;;
        404) _nom='legacy ' ; _chemin='/auth/login.php' ;;
        *)   continue ;;
    esac
    _code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://localhost:$_p$_chemin" 2>/dev/null || true)
    printf '   %s  https://localhost:%s%s  http=%s\n' "$_nom" "$_p" "$_chemin" "${_code:-000}"
    _vus=$((_vus + 1))
done
# ⚠ UN BALAYAGE SANS OBJET ET DEUX PORTAILS A TERRE RENDENT LA MEME SORTIE : rien.
#    Cette section s'affiche pendant une INSTALLATION, quand personne n'a d'autre
#    repere. On DIT le zero. (`if` et non `[ ] && echo` : sous `set -e`, un test
#    faux en fin de bloc fait sortir.)
if [ "$_vus" -eq 0 ]; then
    echo "   ⚠ AUCUN portail n'a repondu sur les quatre ports balayes (8080 8443 8444 8446)."
    echo "     Ce n'est PAS « rien a signaler » : c'est une mesure sans resultat."
elif [ "$_vus" -eq 1 ]; then
    echo "   ⚠ UN SEUL portail sur deux a repondu."
fi

titre "termine"
