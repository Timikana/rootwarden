#!/usr/bin/env bash
#
# migrer-vers-vm.sh — bascule l'environnement de developpement RootWarden
#                     depuis le poste Windows vers une VM Debian.
#
# A LANCER DEPUIS GIT BASH, sur le poste Windows, a la racine du depot.
#
#   VM_HOTE=192.0.2.10 VM_CLE=~/.ssh/id_ed25519 ./scripts/migrer-vers-vm.sh --dry-run
#   VM_HOTE=192.0.2.10 VM_CLE=~/.ssh/id_ed25519 ./scripts/migrer-vers-vm.sh
#
# PARAMETRES (environnement). Le depot est public : AUCUNE valeur reelle n'y est
# ecrite, et les parametres sans defaut sont OBLIGATOIRES — le script s'arrete
# en les nommant plutot que de viser une machine par defaut.
#   VM_HOTE          adresse de la VM cible                         obligatoire
#   VM_CLE           cle SSH privee acceptee par la VM              obligatoire
#   VM_USER          compte de connexion                            defaut root
#   VM_CIBLE         repertoire du depot sur la VM      defaut /root/Gestion_SSH_KEY
#   MEMOIRE_LOCALE   dossier de notes de projet a emporter          facultatif
#   MEMOIRE_DEST     ou le poser sur la VM                          facultatif
#
# CE QUI EST MIGRE
#   1. le depot, par `git bundle` — les 32 commits de `Migration-Laravel` ne
#      sont PAS pousses sur origin, un `git clone` depuis GitHub les perdrait ;
#   2. `srv-docker.env` — jamais commite, il porte TOUS les secrets ;
#   3. la base, par `mysqldump` ;
#   4. facultatif, un dossier de notes de projet (`MEMOIRE_LOCALE`) — des
#      fichiers Markdown, sans secret.
#
# CE QUI N'EST PAS MIGRE, DELIBEREMENT
#   - les journaux de session locaux : ils peuvent contenir en clair les mots
#     de passe des comptes de test, leurs secrets TOTP, et ceux du compte
#     superadmin. Les copier les diffuse. Si tu y tiens, fais-le a la main et
#     chiffre le transfert ;
#   - `tests/e2e/screenshots/` et `node_modules/` : regenerables.
#
# APRES LA BASCULE
#   - renouvelle les secrets des comptes de test si ces journaux ont circule ;
#   - la VM a ete mesuree a 3,8 Gio de RAM : c'est SOUS le plancher. Les
#     conteneurs declarent 2,9 Gio de plafonds et une suite E2E coute 525 Mio.
#     Passe la VM a 8 Gio avant de lancer le lot, sinon tu partiras en swap.
#
set -euo pipefail

# ── Reglages ────────────────────────────────────────────────────────────────
VM_HOTE="${VM_HOTE:?VM_HOTE absente : adresse de la VM cible (ex. VM_HOTE=192.0.2.10)}"
VM_USER="${VM_USER:-root}"
VM_CLE="${VM_CLE:?VM_CLE absente : cle SSH privee acceptee par la VM (ex. VM_CLE=~/.ssh/id_ed25519)}"
VM_CIBLE="${VM_CIBLE:-/root/Gestion_SSH_KEY}"

DEPOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ATELIER="${TMPDIR:-/tmp}/rw-migration"
MEMOIRE_LOCALE="${MEMOIRE_LOCALE:-}"
MEMOIRE_DEST="${MEMOIRE_DEST:-}"


SEC=0
[ "${1:-}" = "--dry-run" ] && SEC=1

dit()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
fais() {
    printf '   %s\n' "$*"
    [ "$SEC" = "1" ] && return 0
    eval "$@"
}

# ── 0. Controles prealables ─────────────────────────────────────────────────
dit "Controles prealables"

[ -f "$DEPOT/srv-docker.env" ] || { echo "srv-docker.env introuvable — lance depuis le depot"; exit 1; }
[ -f "$VM_CLE" ] || { echo "cle SSH introuvable : $VM_CLE"; exit 1; }

ssh -i "$VM_CLE" -o BatchMode=yes -o ConnectTimeout=8 "$VM_USER@$VM_HOTE" true \
    || { echo "la VM ne repond pas en SSH"; exit 1; }
echo "   VM joignable, cle acceptee"

RAM=$(ssh -i "$VM_CLE" -o BatchMode=yes "$VM_USER@$VM_HOTE" \
      "awk '/MemTotal/ {printf \"%.1f\", \$2/1048576}' /proc/meminfo")
echo "   RAM de la VM : ${RAM} Gio"
awk -v r="$RAM" 'BEGIN { if (r < 6) print "   ATTENTION : sous 6 Gio, le lot E2E partira en swap." }'

# ── 1. Empaqueter ───────────────────────────────────────────────────────────
dit "Empaquetage dans $ATELIER"

fais "mkdir -p '$ATELIER'"

# Le bundle porte TOUTES les branches et TOUTES les etiquettes : c'est le depot
# entier, historique compris, dans un seul fichier.
fais "cd '$DEPOT' && git bundle create '$ATELIER/rootwarden.bundle' --all"
fais "cd '$DEPOT' && git bundle verify '$ATELIER/rootwarden.bundle'"

fais "cp '$DEPOT/srv-docker.env' '$ATELIER/srv-docker.env'"

# La base : dump coherent, routines et evenements compris.
MDP_ROOT=$(grep -m1 '^MYSQL_ROOT_PASSWORD=' "$DEPOT/srv-docker.env" | cut -d= -f2-)
fais "docker exec rootwarden_db mysqldump -uroot -p'$MDP_ROOT' \
        --single-transaction --routines --events --databases rootwarden \
        > '$ATELIER/rootwarden.sql'"

if [ -n "$MEMOIRE_LOCALE" ] && [ -d "$MEMOIRE_LOCALE" ]; then
    fais "cp -r '$MEMOIRE_LOCALE' '$ATELIER/memory'"
else
    echo "   pas de notes de projet a emporter (MEMOIRE_LOCALE vide ou introuvable) — passe"
fi

[ "$SEC" = "1" ] || { echo; du -sh "$ATELIER"/* 2>/dev/null; }

# ── 2. Transferer ───────────────────────────────────────────────────────────
dit "Transfert vers $VM_USER@$VM_HOTE"

fais "ssh -i '$VM_CLE' '$VM_USER@$VM_HOTE' 'mkdir -p /tmp/rw-migration'"
fais "scp -i '$VM_CLE' -r '$ATELIER'/* '$VM_USER@$VM_HOTE:/tmp/rw-migration/'"

# ── 3. Installer sur la VM ──────────────────────────────────────────────────
#
# La moitie distante vit dans SON PROPRE FICHIER, alimente par l'entree
# standard de ssh. La premiere version l'embarquait dans un heredoc lui-meme
# dans une chaine passee a `eval` : trois couches de citation, et les `$` du
# bloc distant sont arrives litteralement — `apt-get` a recu « $besoin » comme
# nom de paquet. Un fichier separe n'a aucune couche d'echappement.
dit "Installation sur la VM"

fais "ssh -i '$VM_CLE' '$VM_USER@$VM_HOTE'         CIBLE='$VM_CIBLE' ATELIER=/tmp/rw-migration MEMOIRE_DEST='$MEMOIRE_DEST' bash -s         < '$DEPOT/scripts/installer-sur-vm.sh'"

# ── 4. Verifier ─────────────────────────────────────────────────────────────
dit "Verification"

# ⚠ Meme correction qu'a `installer-sur-vm.sh` : ces deux lignes nommaient chaque
#    portail par l'autre depuis l'echange des ports du 2026-09-06. On interroge
#    l'ETAT — `/up` rend 200 sur le portage, 404 sur le legacy — au lieu d'ecrire
#    un numero a cote d'un nom. Une valeur se perime, un etat se mesure.
fais "ssh -i '$VM_CLE' '$VM_USER@$VM_HOTE' \
      'n=0; for p in 8080 8443 8444 8446; do \
         u=\$(curl -sk -o /dev/null -w %{http_code} --max-time 5 https://localhost:\$p/up 2>/dev/null || true); \
         [ \"\$u\" = 200 ] && { echo \"   portage https://localhost:\$p\"; n=\$((n+1)); }; \
         [ \"\$u\" = 404 ] && { echo \"   legacy  https://localhost:\$p\"; n=\$((n+1)); }; \
       done; \
       [ \"\$n\" -eq 0 ] && echo \"   ⚠ AUCUN portail n a repondu sur les quatre ports balayes.\"; \
       true'"

dit "Termine"
cat <<'FIN'
   Il reste a faire, a la main :

   1. LARAVEL_URL dans srv-docker.env pointe sur localhost — a passer sur
      l'adresse de la VM si tu ouvres les portails depuis ton poste.
   2. Les dependances des tests :  cd tests/e2e && npm ci
   3. Le lot, pour verifier la bascule :
        cd tests/e2e && node go-socle-navigation.mjs
   4. Si des notes de projet ont ete emportees : verifie que MEMOIRE_DEST est
      bien le dossier ou l'outil qui les lit les attend, et deplace-les sinon.
   5. Si des journaux de session ont circule : renouvelle les secrets des
      comptes de test et du compte superadmin.
FIN
