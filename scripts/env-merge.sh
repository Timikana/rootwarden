#!/bin/bash
# =============================================================================
# scripts/env-merge.sh - Merge des cles manquantes dans srv-docker.env
# =============================================================================
#
# Compare srv-docker.env (config locale avec secrets) avec
# srv-docker.env.example (template versionne). Pour chaque cle presente dans
# l'example mais absente du fichier local, l'AJOUTE a la fin avec sa valeur
# template. NE TOUCHE JAMAIS aux cles existantes.
#
# Usage :
#   ./scripts/env-merge.sh                  # mode normal (modifie srv-docker.env)
#   ./scripts/env-merge.sh --dry-run        # liste les cles manquantes sans ecrire
#
# Sortie :
#   exit 0 si tout est deja a jour (aucune cle manquante)
#   exit 0 si des cles ont ete ajoutees (mode normal)
#   exit 1 si fichiers introuvables ou erreur d'ecriture
#
# Cas d'usage :
#   - Apres `git pull` qui ajoute de nouvelles variables d'env
#   - Avant `./start.sh` pour s'assurer que srv-docker.env est complet
# =============================================================================

# `-u` et `pipefail` : voir start.sh (audit 2026-11-24, INF-17).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE="${SCRIPT_DIR}/srv-docker.env"
ENV_EXAMPLE="${SCRIPT_DIR}/srv-docker.env.example"
DRY_RUN=0

# Une option inconnue arrete le script AVANT toute ecriture (audit n°2, L7-01) :
# `--dry-rn` ecrivait dans srv-docker.env au lieu de simuler.
case "${1:-}" in
    "") ;;
    --dry-run|-n) DRY_RUN=1 ;;
    *)
        echo "[env-merge] option inconnue : '${1}' (seule option : --dry-run). Rien n'a ete ecrit." >&2
        exit 2 ;;
esac
if [ "$#" -gt 1 ]; then
    echo "[env-merge] un seul argument attendu (--dry-run). Rien n'a ete ecrit." >&2
    exit 2
fi

# ── Couleurs ─────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

if [ ! -f "${ENV_FILE}" ]; then
    echo -e "${RED}[env-merge]${NC} ${ENV_FILE} introuvable." >&2
    echo -e "  Initialiser : ${YELLOW}cp srv-docker.env.example srv-docker.env${NC}" >&2
    exit 1
fi
if [ ! -f "${ENV_EXAMPLE}" ]; then
    echo -e "${RED}[env-merge]${NC} ${ENV_EXAMPLE} introuvable." >&2
    exit 1
fi

# ── Extrait toutes les cles existantes du fichier local ──────────────────────
# Pattern : ligne qui commence par UNE cle (lettres/chiffres/underscore) suivi
# de "=" - ignore les commentaires et lignes vides.
# `|| true` : un fichier sans aucune cle n'est pas une erreur (pipefail).
existing_keys=$(grep -E '^[A-Za-z_][A-Za-z0-9_]*=' "${ENV_FILE}" | cut -d'=' -f1 | sort -u || true)

# ── Parcourt l'example et identifie les cles ABSENTES en local ───────────────
missing_keys=()
while IFS= read -r line; do
    # Ne traiter que les lignes KEY=VALUE non commentees
    if [[ "$line" =~ ^([A-Za-z_][A-Za-z0-9_]*)= ]]; then
        key="${BASH_REMATCH[1]}"
        # Si la cle n'est pas deja dans le fichier local, on la marque
        # Chaine en entree (<<<), pas `echo | grep -q` : sous pipefail, `grep -q`
        # qui s'arrete a la premiere correspondance peut tuer `echo` (SIGPIPE),
        # et la cle PRESENTE serait declaree absente, donc ajoutee en double.
        if ! grep -qx -- "${key}" <<< "${existing_keys}"; then
            missing_keys+=("${key}")
        fi
    fi
done < "${ENV_EXAMPLE}"

# ── AUDIT_HMAC_KEY : generee a l'INSTALLATION, signalee ensuite ─────────────
# (audit n°2, L7-09). La cle scelle le journal d'audit (`user_logs`) ; vide, le
# portail et le backend retombent sur SECRET_KEY, puis sur une constante
# PUBLIQUE (`rootwarden-audit-default`). Elle n'etait generee que si env-merge
# venait d'AJOUTER la ligne : une installation faite par `cp` de l'exemple
# gardait `AUDIT_HMAC_KEY=` vide, sans un mot.
#
# ⚠ ON NE LA GENERE QUE SUR UNE INSTALLATION NEUVE. Les lignes deja scellees
# l'ont ete avec la cle de repli : en poser une nouvelle les rendrait toutes
# invérifiables (le journal se declarerait altere). « Neuve » = le volume de la
# base (`rootwarden_db_data`, `name: rootwarden` dans docker-compose.yml)
# n'existe pas encore, donc aucune ligne n'a pu etre scellee. Volume present,
# ou docker illisible : on ALERTE seulement, et la procedure de passage est
# dans OPERATIONS.md (« Clé du journal d'audit » (§7)).
VOLUME_BASE="${RW_VOLUME_BASE:-rootwarden_db_data}"

# base_existante : 0 = volume present, 1 = absent, 2 = on ne sait pas.
base_existante() {
    local vols
    command -v docker >/dev/null 2>&1 || return 2
    vols=$(docker volume ls -q 2>/dev/null) || return 2
    if grep -qx -- "${VOLUME_BASE}" <<< "${vols}"; then return 0; fi
    return 1
}

valeur_de() {
    grep -E "^${1}=" "${ENV_FILE}" | tail -1 | cut -d= -f2- | tr -d '"'"'"'[:space:]' || true
}

verifie_cle_audit() {
    local cle="AUDIT_HMAC_KEY" valeur etat genere
    valeur=$(valeur_de "${cle}")
    [ -z "${valeur}" ] || return 0
    if base_existante; then etat=0; else etat=$?; fi
    if [ "${etat}" -ne 1 ]; then
        if [ "${etat}" -eq 0 ]; then
            echo -e "  ${RED}!${NC} ${cle} est VIDE sur une installation existante : le journal d'audit est scelle"
        else
            echo -e "  ${RED}!${NC} ${cle} est VIDE et l'etat de la base est illisible (docker) : rien n'est genere"
        fi
        echo -e "    avec SECRET_KEY (ou une constante publique si SECRET_KEY est vide aussi)."
        echo -e "    La generer ICI rendrait les lignes deja scellees invérifiables : elle n'est PAS generee."
        echo -e "    Procedure : OPERATIONS.md, « Clé du journal d'audit » (§7)."
        return 0
    fi
    if [ "${DRY_RUN}" -eq 1 ]; then
        echo -e "  ${CYAN}[dry-run]${NC} ${cle} vide sur une installation neuve : serait generee"
        return 0
    fi
    if ! command -v openssl >/dev/null 2>&1; then
        echo -e "  ${YELLOW}!${NC} ${cle} vide et openssl indisponible -> a remplir a la main (openssl rand -hex 32)"
        return 0
    fi
    genere=$(openssl rand -hex 32)
    if grep -qE "^${cle}=" "${ENV_FILE}"; then
        sed -i.tmp "s|^${cle}=.*|${cle}=${genere}|" "${ENV_FILE}" && rm -f "${ENV_FILE}.tmp"
    else
        printf '%s=%s\n' "${cle}" "${genere}" >> "${ENV_FILE}"
    fi
    # VERIFIER apres le geste, pas croire sed.
    if [ "$(valeur_de "${cle}")" = "${genere}" ]; then
        echo -e "  ${GREEN}auto-gen${NC} ${cle} = (hex 64 caracteres, installation neuve)"
    else
        echo -e "  ${RED}!${NC} ${cle} : l'ecriture de la cle generee a echoue" >&2
        return 1
    fi
}

# ── Changements de comportement portes par une cle NOUVELLE ─────────────────
# Une cle absente du fichier local veut dire : installation anterieure a la
# version qui l'introduit. Si son defaut CHANGE ce que faisait le produit,
# l'exploitant doit le lire ici, pas le decouvrir sur une machine.
signale_changements() {
    local k
    for k in "${missing_keys[@]}"; do
        case "${k}" in
            PLATFORM_KEY_SUR_ROOT)
                echo -e "  ${YELLOW}!${NC} PLATFORM_KEY_SUR_ROOT (defaut 0) : la cle plateforme n'est PLUS posee sur /root"
                echo -e "    des machines par /deploy_platform_key. Les copies deja posees n'en sont pas retirees."
                echo -e "    Mettre PLATFORM_KEY_SUR_ROOT=1 pour l'ancien comportement (OPERATIONS.md, §8)."
                ;;
            MAIL_SMTP_LOGIN_EN_CLAIR)
                echo -e "  ${YELLOW}!${NC} MAIL_SMTP_LOGIN_EN_CLAIR (defaut false) : le backend n'envoie PLUS d'identifiants SMTP sans chiffrement."
                if [ -n "$(valeur_de MAIL_SMTP_USER)" ] && [ "$(valeur_de MAIL_SMTP_TLS)" = false ] \
                   && [ "$(valeur_de MAIL_SMTP_PORT)" != 465 ]; then
                    echo -e "    ${RED}Votre configuration est concernee${NC} : ses courriels sont refuses. Mettre MAIL_SMTP_TLS=true, ou le port 465,"
                    echo -e "    ou MAIL_SMTP_LOGIN_EN_CLAIR=true si le relais n'accepte rien d'autre."
                fi
                ;;
            DOCKER_REGISTRY_PRIVATE_HOSTS)
                echo -e "  ${YELLOW}!${NC} DOCKER_REGISTRY_PRIVATE_HOSTS (defaut vide) : un registre d'images a une adresse PRIVEE n'est plus"
                echo -e "    interroge s'il n'est pas nomme ici ou dans DOCKER_REGISTRY_TOKENS. L'y ajouter pour garder sa veille."
                ;;
            MIGRATIONS_STRICT)
                echo -e "  ${YELLOW}!${NC} MIGRATIONS_STRICT (defaut false) : a true, le backend refuse de demarrer si une migration echoue."
                ;;
        esac
    done
}

# ── Resume ───────────────────────────────────────────────────────────────────
if [ ${#missing_keys[@]} -eq 0 ]; then
    echo -e "${GREEN}[env-merge]${NC} ${ENV_FILE} est a jour (aucune cle manquante)."
    verifie_cle_audit
    exit 0
fi

echo -e "${YELLOW}[env-merge]${NC} ${#missing_keys[@]} cle(s) manquante(s) :"
for k in "${missing_keys[@]}"; do
    echo -e "  ${CYAN}+${NC} ${k}"
done
signale_changements

if [ "$DRY_RUN" -eq 1 ]; then
    echo -e "${YELLOW}[env-merge]${NC} Mode --dry-run : aucune ecriture."
    verifie_cle_audit
    exit 0
fi

# ── Append : on extrait de l'example le BLOC de chaque cle manquante avec ───
# son commentaire de preface. Heuristique : on prend le commentaire qui
# precede directement (lignes commencant par #) jusqu'a la cle.
backup="${ENV_FILE}.bak.$(date +%Y%m%d_%H%M%S)"
cp "${ENV_FILE}" "${backup}"
# La copie porte les memes secrets : memes droits que l'original au plus.
chmod 600 "${backup}" 2>/dev/null || true
echo -e "${CYAN}[env-merge]${NC} Backup : ${backup}"

# Append a la fin avec un separateur de section
{
    echo ""
    echo "# ============================================================"
    echo "# Cles ajoutees par env-merge.sh le $(date +'%Y-%m-%d %H:%M:%S')"
    echo "# Source : srv-docker.env.example"
    echo "# Action requise : remplir les valeurs (CHANGEZ_MOI_*) si necessaire."
    echo "# ============================================================"
} >> "${ENV_FILE}"

# Pour chaque cle manquante, on extrait son bloc commentaire + la ligne KEY=
# depuis l'example avec awk : on capture les lignes commentaires + blanches
# precedentes jusqu'a la ligne KEY=.
for key in "${missing_keys[@]}"; do
    # awk : accumule les lignes (commentaires + blanches), reset si on rencontre
    # une autre cle, et imprime quand on trouve KEY=.
    awk -v target="${key}" '
        # Une ligne KEY= remet le buffer a zero (sauf si cest notre target)
        /^[A-Za-z_][A-Za-z0-9_]*=/ {
            current_key = $0
            sub(/=.*/, "", current_key)
            if (current_key == target) {
                # Imprime le buffer + la ligne
                for (i = 1; i <= n; i++) print buf[i]
                print $0
                exit
            }
            # Une autre cle : reset buffer
            n = 0
            next
        }
        # Commentaire ou ligne vide : ajoute au buffer
        /^[[:space:]]*#/ || /^[[:space:]]*$/ {
            buf[++n] = $0
        }
    ' "${ENV_EXAMPLE}" >> "${ENV_FILE}"
done

added=${#missing_keys[@]}
echo -e "${GREEN}[env-merge]${NC} ${added} cle(s) ajoutee(s) a la fin de ${ENV_FILE}."
echo -e "  ${YELLOW}Action :${NC} verifier les valeurs (CHANGEZ_MOI_*, ${YELLOW}*_ENABLED${NC}, etc.) puis relancer."

verifie_cle_audit
