#!/usr/bin/env bash
# secrets-par-defaut.sh - L'etat des secrets de srv-docker.env.
#
# Fichier a SOURCER (`start.sh`, `maj.sh`) : il ne definit que des fonctions, et
# ne pose aucune option du shell appelant.
#
# Une seule liste pour les deux scripts : `start.sh` la verifiait seul, et
# `maj.sh` — le geste de TOUTES les mises a jour — redemarrait les conteneurs
# sans rien dire d'un SECRET_KEY reste a « CHANGEZ_MOI » (audit 2026-11-24,
# INF-17). Les valeurs sont celles de srv-docker.env.example.

# valeur_env <fichier> <cle> : la valeur telle que compose la transmet au
# conteneur — la DERNIERE ligne gagne, guillemets et commentaire de fin retires.
# Une cle absente rend du vide, jamais un echec (y compris sous `pipefail`).
valeur_env() {
    local valeur
    valeur=$(grep -E "^[[:space:]]*(export[[:space:]]+)?${2}[[:space:]]*=" "$1" 2>/dev/null | tail -n 1 || true)
    valeur=${valeur%$'\r'}
    valeur=${valeur#*=}
    case "$valeur" in
        \"*) valeur=${valeur#\"}; valeur=${valeur%%\"*} ;;
        \'*) valeur=${valeur#\'}; valeur=${valeur%%\'*} ;;
        *)   valeur=${valeur%%[[:space:]]#*} ;;
    esac
    valeur=${valeur#"${valeur%%[![:space:]]*}"}
    valeur=${valeur%"${valeur##*[![:space:]]}"}
    printf '%s' "$valeur"
}

# secrets_par_defaut <fichier_env> : imprime, une par ligne, les cles dont la
# valeur est encore celle de l'exemple ; ne rend jamais d'echec (c'est un
# releve). Une cle absente n'est pas signalee ici : env-merge.sh l'ajoute.
secrets_par_defaut() {
    local fichier="$1" cle defaut
    while IFS='|' read -r cle defaut; do
        [ "$(valeur_env "$fichier" "$cle")" = "$defaut" ] && printf '%s\n' "$cle"
    done <<'LISTE'
SECRET_KEY|CHANGEZ_MOI_openssl_rand_hex_32
API_KEY|CHANGEZ_MOI_openssl_rand_hex_32
DB_PASSWORD|CHANGEZ_MOI_mot_de_passe_bdd
MYSQL_ROOT_PASSWORD|CHANGEZ_MOI_mot_de_passe_root_mysql
LISTE
    return 0
}

# secrets_refuses <fichier_env> : imprime « CLE|raison » pour chaque secret avec
# lequel le backend REFUSE de demarrer. Memes regles que backend/config.py
# (`_require_env`, `controle_secret_key`, API_KEY et DB_PASSWORD) ;
# tests/infra/epreuve-secrets-refuses.sh compare les deux sur les memes valeurs.
secrets_refuses() {
    local fichier="$1" debug valeur
    debug=$(valeur_env "$fichier" DEBUG_MODE)
    debug=${debug,,}

    valeur=$(valeur_env "$fichier" SECRET_KEY)
    if [ -z "$valeur" ]; then
        echo "SECRET_KEY|vide ou absente"
    elif [ "$debug" != true ]; then
        case "${valeur^^}" in
            CHANGEZ_MOI*) echo "SECRET_KEY|encore a sa valeur d'exemple" ;;
            *) [ "${#valeur}" -ge 32 ] || echo "SECRET_KEY|trop courte (${#valeur} caracteres, minimum 32)" ;;
        esac
    fi

    valeur=$(valeur_env "$fichier" API_KEY)
    if [ -z "$valeur" ]; then
        echo "API_KEY|vide ou absente"
    elif [ "$debug" != true ] && [[ "${valeur^^}" == CHANGEZ_MOI* ]]; then
        echo "API_KEY|encore a sa valeur d'exemple"
    fi

    if [ "$debug" != true ]; then
        if ! grep -qE '^[[:space:]]*(export[[:space:]]+)?DB_PASSWORD[[:space:]]*=' "$fichier" 2>/dev/null; then
            echo "DB_PASSWORD|absent"
        elif [ "$(valeur_env "$fichier" DB_PASSWORD)" = rootwarden_password ]; then
            echo "DB_PASSWORD|valeur par defaut publique"
        fi
    fi
    return 0
}

# explique_secrets_refuses <liste> : ce que l'exploitant doit faire. La nouvelle
# SECRET_KEY ne se pose JAMAIS seule sur une installation en service : sans
# l'ancienne dans OLD_SECRET_KEY, les secrets deja enregistres sont perdus.
explique_secrets_refuses() {
    local cle raison
    while IFS='|' read -r cle raison; do
        [ -n "$cle" ] || continue
        echo "  - ${cle} : ${raison}"
        case "$cle" in
            SECRET_KEY)
                echo "      Installation neuve : SECRET_KEY=<resultat de : openssl rand -hex 32>"
                echo "      Installation existante : d'abord recopier la valeur actuelle dans OLD_SECRET_KEY,"
                echo "      puis poser la nouvelle dans SECRET_KEY (OPERATIONS.md, §7, « Rotation de SECRET_KEY »)." ;;
            API_KEY)
                echo "      Poser une valeur neuve : openssl rand -hex 32" ;;
            DB_PASSWORD)
                echo "      Poser le mot de passe du compte applicatif de la base. Sur une base existante, changer"
                echo "      aussi celui du compte dans MySQL (ALTER USER), sinon le backend ne se connecte plus." ;;
        esac
    done <<< "$1"
}
