#!/usr/bin/env bash
# Audit n°3, P6-11 : la bascule vers une VM emporte les cles SSH de la plateforme.
# Une VM qui en genere d'autres ne joint plus les machines dont le mot de passe a
# ete efface. La fonction d'installer-sur-vm.sh est jouee avec un `docker` dont le
# volume est un dossier : `tar` et `cat` y sont les vrais.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
mkdir -p "$T/bin" "$T/source/platform_ssh/archive" "$T/atelier"
echo "ssh-ed25519 AAAAposte rootwarden-platform" > "$T/source/platform_ssh/rootwarden_ed25519.pub"
echo "cle-privee" > "$T/source/platform_ssh/rootwarden_ed25519"
chmod 600 "$T/source/platform_ssh/rootwarden_ed25519"
cat > "$T/bin/docker" <<FAUX
#!/usr/bin/env bash
echo "\$*" >> "$T/docker.argv"
case "\$1" in
    compose) mkdir -p "$T/volume" ;;
    inspect) case "\$3" in *Mounts*) echo rootwarden_platform_ssh_keys ;; *) echo mysql:9.7 ;; esac ;;
    run)
        case "\$*" in
            *"--entrypoint cat"*) exec cat "$T/volume/rootwarden_ed25519.pub" ;;
            *"--entrypoint tar"*) exec tar -xpf - --strip-components=1 -C "$T/volume" ;;
        esac ;;
esac
FAUX
chmod +x "$T/bin/docker"; PATH="$T/bin:$PATH"
sed -n '/^pose_cles_plateforme() {/,/^}/p' "$RACINE/scripts/installer-sur-vm.sh" > "$T/fonction.sh"
verifie "temoin : la fonction est lue" grep -q 'lit_cle' "$T/fonction.sh"
joue() { ( set -euo pipefail; ATELIER="$T/atelier"; source "$T/fonction.sh"; pose_cles_plateforme ) > "$T/sortie" 2>&1; }
emporte() { tar -cf "$T/atelier/platform_ssh.tar" -C "$T/source" platform_ssh; }

emporte; joue && rc=0 || rc=$?
verifie "VM neuve : cles posees (rc=${rc})" test "$rc" -eq 0 -a "$(cat "$T/volume/rootwarden_ed25519" 2>/dev/null)" = cle-privee
verifie "VM neuve : la cle privee reste en 600" test "$(stat -c %a "$T/volume/rootwarden_ed25519")" = 600
joue && rc=0 || rc=$?
verifie "rejoue, meme cle : rc=0, relue" test "$rc" -eq 0 -a -n "$(grep relues "$T/sortie")"

echo "ssh-ed25519 AAAAvm rootwarden-platform" > "$T/volume/rootwarden_ed25519.pub"; echo cle-de-la-vm > "$T/volume/rootwarden_ed25519"
joue && rc=0 || rc=$?
verifie "autre cle deja sur la VM : elle n'est PAS remplacee" test "$(cat "$T/volume/rootwarden_ed25519")" = cle-de-la-vm
verifie "autre cle deja sur la VM : c'est dit" contient "$T/sortie" "DEJA une autre cle"

rm -f -- "$T/atelier/platform_ssh.tar"
joue && rc=0 || rc=$?
verifie "rien d'emporte : annonce, sans arreter l'installation (rc=${rc})" test "$rc" -eq 0 -a -n "$(grep 'aucune cle emportee' "$T/sortie")"
verifie "les cles de la plateforme sont retirees de l'atelier a la sortie" \
    bash -c 'sed -n "/^nettoie_atelier()/,/^}/p" "$1" | grep -q platform_ssh.tar' _ "$RACINE/scripts/installer-sur-vm.sh"
verifie "elles sont posees AVANT le demarrage du backend" \
    bash -c '[ "$(grep -n "^pose_cles_plateforme$" "$1" | cut -d: -f1)" -lt "$(grep -n "up -d --build" "$1" | cut -d: -f1)" ]' _ "$RACINE/scripts/installer-sur-vm.sh"
bilan
