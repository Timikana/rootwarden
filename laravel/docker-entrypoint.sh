#!/bin/sh
# =============================================================================
# Entrypoint du conteneur Laravel (RootWarden v2.0)
# =============================================================================
# Le code est monte en volume depuis l'hote : les droits et les dependances ne
# peuvent donc pas etre figes a la construction de l'image.
#
# Ce script ne touche JAMAIS a la base de donnees : aucune migration, aucun
# seed. Le schema est partage avec le backend Python et gere par
# mysql/migrations/*.sql (voir database/migrations/README.md).
# =============================================================================
set -e

cd /var/www/html

# Dependances : installees si vendor/ est absent (premier demarrage, ou volume
# neuf). On ne met pas a jour automatiquement pour garder composer.lock maitre.
# Options : options-composer.sh, partage avec maj.sh (5a) — `--no-dev` en
# production (audit 2026-11-24, INF-14).
if [ ! -f vendor/autoload.php ]; then
    OPTIONS_COMPOSER=$(sh ./options-composer.sh 2>/dev/null || echo "--no-interaction --prefer-dist --no-progress")
    echo "[laravel] vendor/ absent, installation des dependances (${OPTIONS_COMPOSER})..."
    # shellcheck disable=SC2086 # options separees par des espaces, voulues
    composer install ${OPTIONS_COMPOSER}
fi

# Repertoires inscriptibles par Apache (www-data).
mkdir -p storage/framework/cache/data storage/framework/sessions storage/framework/views storage/logs bootstrap/cache
chown -R www-data:www-data storage bootstrap/cache 2>/dev/null || true

# Cle applicative : necessaire au chiffrement des cookies de session Laravel.
# ATTENTION : elle ne sert QU'A Laravel. Le chiffrement des donnees metier
# (mots de passe machines, secrets TOTP) utilise la SECRET_KEY partagee avec le
# backend Python et n'a rien a voir avec APP_KEY.
# ── `.env` ABSENT : LE CREER, EN MODE PRODUCTION ─────────────────────────────
# Incident du 2026-10-01 (audit M-6) : `laravel/.env` est gitignore et RIEN ne
# le creait. La condition ci-dessous (`[ -f .env ]`) etait fausse, la cle n'etait
# jamais generee, et le portail rendait 500 sur toutes les pages — en silence.
# Copier `.env.example` tel quel n'aurait pas suffi : il porte `APP_ENV=local`
# et `APP_DEBUG=true`, c'est-a-dire des traces completes servies au public.
# On force donc production/false, SAUF si l'exploitant a demande le mode debug
# (`DEBUG_MODE=true`, la variable qui active deja le profil preprod de maj.sh).
if [ ! -f .env ] && [ -f .env.example ]; then
    echo "[laravel] .env absent : creation depuis .env.example"
    cp .env.example .env
    if [ "${DEBUG_MODE:-false}" = "true" ]; then
        echo "[laravel]   DEBUG_MODE=true : APP_ENV/APP_DEBUG laisses a leurs valeurs de dev" >&2
    else
        sed -i 's/^APP_ENV=.*/APP_ENV=production/; s/^APP_DEBUG=.*/APP_DEBUG=false/' .env
        echo "[laravel]   APP_ENV=production, APP_DEBUG=false"
    fi
    # Contient APP_KEY : lisible par Apache (www-data), par personne d'autre.
    chown root:www-data .env 2>/dev/null || true
    chmod 640 .env
fi

# APP_KEY FOURNIE PAR L'ENVIRONNEMENT (Kubernetes : le Secret). Elle prime sur
# le .env, et chaque pod doit avoir LA MEME : en generer une ici en donnerait une
# differente a chaque redemarrage, et deconnecterait tout le monde. Docker
# Compose ne la fournit pas (srv-docker.env n'en porte pas) : rien n'y change.
case "${APP_KEY:-}" in
    base64:*) echo "[laravel] APP_KEY fournie par l'environnement" ;;
    *)
        if [ -f .env ] && ! grep -q '^APP_KEY=base64:' .env; then
            echo "[laravel] generation de APP_KEY..."
            php artisan key:generate --force --no-interaction || true
        fi ;;
esac
# VERIFIER apres le geste, pas croire la commande : sans cle, CHAQUE page rend
# 500. On le dit fort ici plutot que de le laisser decouvrir au navigateur.
if [ -f .env ] && ! grep -q '^APP_KEY=base64:' .env && [ "${APP_KEY#base64:}" = "${APP_KEY:-}" ]; then
    echo "[laravel] ⛔ APP_KEY ABSENTE apres generation : le portail rendra 500 sur toutes les pages" >&2
fi

# ── Compilation des vues ─────────────────────────────────────────────────────
# Sans cache, Laravel recompile chaque gabarit Blade a CHAQUE requete : mesure
# sur ce conteneur, 2 a 4,6 s par requete contre 0,21 s une fois compile. Le
# frontend legacy n'a pas d'etape d'amorcage, la comparaison serait faussee.
#
# On ne met en cache QUE les vues : config:cache et route:cache figeraient des
# valeurs qu'on modifie encore pendant la migration. En production, lancer
# `php artisan optimize` pour les trois.
php artisan view:cache --no-interaction >/dev/null 2>&1 || true

# `view:cache` ci-dessus tourne en ROOT : ce script s'execute avant le passage a
# Apache, alors que le repertoire vise appartient a `www-data` depuis le `chown`
# du debut. Les gabarits compiles naissent donc `root:root` dans un repertoire
# `www-data`, PHP ne peut plus les reecrire, et TOUTE modification d'une vue fait
# echouer `touch()` a la recompilation -> 500 sur toutes les pages, le socle
# etant inclus partout.
#
# Mesure du 2026-09-03 : 111 compiles sur 151 appartenaient a root, et 28 pages
# d'erreur ont ete servies en sept minutes. Detail et parades dans
# `docs/migration/PIEGE-CACHE-BLADE.md`.
#
# Sans cette ligne la cause est RECREEE a chaque demarrage : normaliser a la main
# ne tient pas. Idempotente, et meme motif que le `chown` du debut de ce script.
chown -R www-data:www-data storage/framework/views 2>/dev/null || true


# ── TLS ──────────────────────────────────────────────────────────────────────
# ⚠ LE PORTAGE SERVAIT L'AUTHENTIFICATION EN CLAIR. Mesure du 2026-09-06 :
# le conteneur ne publiait que 8444->80, `https://…:8444` rendait 000, et le
# formulaire de connexion postait sur `http://`. Mot de passe et code TOTP
# transitaient en clair. **Le legacy qu'on remplace, lui, a du TLS : ce n'est pas
# un manque herite, c'est une regression introduite par la migration.**
#
# MEMES VARIABLES QUE LE LEGACY, DELIBEREMENT. `SSL_MODE`, `SSL_CERT_PATH`,
# `SSL_KEY_PATH` et le repertoire `/var/www/certs` sont ceux de `php/entrypoint.sh`
# et le repertoire est le MEME volume : un seul reglage gouverne les deux portails,
# et le certificat genere par l'un est reutilise par l'autre. Deux conventions
# auraient fini par diverger.
SSL_MODE="${SSL_MODE:-auto}"
SERVER_NAME="${SERVER_NAME:-localhost}"
SERVER_ADMIN="${SERVER_ADMIN:-admin@localhost}"
CERT_DIR="/var/www/certs"
# Exportees ICI, pour les DEUX modes TLS : `rootwarden-laravel.conf` (Dockerfile)
# lit `${SERVER_ADMIN}` quel que soit le mode. Exportees seulement dans la
# branche TLS, elles levaient `AH00111` avec SSL_MODE=disabled (mesure du
# 2026-10-13, deja present avant l'audit).
export SERVER_NAME SERVER_ADMIN

# ⚠ CE DEFAUT N'EST PAS UN CONFORT : SANS LUI, APACHE NE DEMARRE PAS.
# Apache leve `AH00111` sur une variable inconnue et s'arrete. Une installation
# dont le `srv-docker.env` n'aurait pas encore recu `LARAVEL_HTTPS_PORT` verrait
# donc le portail entier tomber. Le defaut ici garantit la definition.
# Il doit rester EGAL au defaut du compose (`${LARAVEL_HTTPS_PORT:-8443}`) : ce
# port n'est pas celui qu'Apache ecoute (443), c'est celui que l'HOTE PUBLIE, et
# il ne sert qu'a construire la redirection HTTP -> HTTPS.
LARAVEL_HTTPS_PORT="${LARAVEL_HTTPS_PORT:-8443}"

# HSTS : Apache lit `HSTS_VALEUR` (`zz-rootwarden-securite.conf`). ⚠ SANS
# DEFINITION, APACHE NE DEMARRE PAS (AH00111, cf. ci-dessus) : elle est donc
# posee ICI, pour les deux modes TLS. Une valeur non numerique retombe sur le
# defaut, en le disant, plutot que d'emettre un en-tete invalide.
# Defaut : UN AN (audit n°2, L7-06 ; il etait de 86400, sous ASVS 3.4.1).
# `HSTS_MAX_AGE` reste reglable VERS LE BAS (voir apache-securite.conf).
HSTS_DEFAUT=31536000
HSTS_MAX_AGE="${HSTS_MAX_AGE:-$HSTS_DEFAUT}"
case "$HSTS_MAX_AGE" in
    ''|*[!0-9]*)
        echo "[laravel] ⚠ HSTS_MAX_AGE='${HSTS_MAX_AGE}' n'est pas un nombre - defaut ${HSTS_DEFAUT}" >&2
        HSTS_MAX_AGE=$HSTS_DEFAUT ;;
esac
if [ "$HSTS_MAX_AGE" -lt "$HSTS_DEFAUT" ]; then
    echo "[laravel] ⚠ HSTS_MAX_AGE=${HSTS_MAX_AGE} : sous un an (minimum ASVS 3.4.1), a reserver a une transition" >&2
fi
HSTS_VALEUR="max-age=${HSTS_MAX_AGE}"
# `includeSubDomains` sur DEMANDE seulement (HSTS_SOUS_DOMAINES=true) : il
# engage, pour la meme duree, tout hote dont le nom finit par celui du portail.
case "${HSTS_SOUS_DOMAINES:-false}" in
    true|1|oui|yes) HSTS_VALEUR="${HSTS_VALEUR}; includeSubDomains" ;;
esac
export HSTS_MAX_AGE HSTS_VALEUR

if [ "$SSL_MODE" = "disabled" ]; then
    # Choix EXPLICITE, pour un deploiement derriere un frontal qui termine le TLS.
    # On le journalise fort : c'est exactement l'etat qui vient d'etre corrige, et
    # il ne doit jamais redevenir un defaut silencieux.
    echo "[laravel] ⚠ SSL_MODE=disabled - l'application est servie EN CLAIR." >&2
    echo "[laravel]   Legitime UNIQUEMENT derriere un frontal qui termine le TLS." >&2
else
    mkdir -p "$CERT_DIR"
    if [ "$SSL_MODE" = "custom" ]; then
        SSL_CERT="${SSL_CERT_PATH:-${CERT_DIR}/custom.crt}"
        SSL_KEY="${SSL_KEY_PATH:-${CERT_DIR}/custom.pem}"
        if [ ! -f "$SSL_CERT" ] || [ ! -f "$SSL_KEY" ]; then
            # On ECHOUE plutot que de retomber en clair : un repli silencieux vers
            # HTTP rendrait le defaut invisible au moment ou il compte.
            echo "[laravel] ERREUR SSL_MODE=custom : certificat introuvable" >&2
            echo "[laravel]   cert=${SSL_CERT}  cle=${SSL_KEY}" >&2
            exit 1
        fi
    else
        # auto : meme nommage que le legacy, donc meme fichier reutilise.
        SSL_CERT="${CERT_DIR}/${SERVER_NAME}.crt"
        SSL_KEY="${CERT_DIR}/${SERVER_NAME}.pem"
    fi
    # Genere, renouvele avant l'echeance ou previent, puis reverifie chaque jour :
    # le conteneur peut tourner des mois sans redemarrer.
    verifie_certificat() {
        rc=0
        if [ "$SSL_MODE" = "custom" ]; then rootwarden-certificat-auto fourni "$SSL_CERT" || rc=$?
        else rootwarden-certificat-auto auto "$SSL_CERT" "$SSL_KEY" || rc=$?; fi
        return "$rc"
    }
    rc_certificat=0; verifie_certificat || rc_certificat=$?
    [ "$rc_certificat" -ne 1 ] || exit 1
    (
        while sleep "${CERTIFICAT_INTERVALLE:-86400}"; do
            rc_certificat=0; verifie_certificat || rc_certificat=$?
            [ "$rc_certificat" -ne 10 ] || apache2ctl -k graceful || true
        done
    ) &

    # ⚠ LA LISTE D'envsubst EST EXHAUSTIVE ET C'EST OBLIGATOIRE. Sans liste,
    # envsubst remplacerait AUSSI `${APACHE_LOG_DIR}` et `${APACHE_DOCUMENT_ROOT}`
    # — qu'Apache resout lui-meme — par du VIDE, et le vhost deviendrait invalide.
    export SERVER_NAME SERVER_ADMIN LARAVEL_HTTPS_PORT
    export SSL_CERT_PATH="$SSL_CERT" SSL_KEY_PATH="$SSL_KEY"
    envsubst '${SERVER_NAME} ${SERVER_ADMIN} ${SSL_CERT_PATH} ${SSL_KEY_PATH} ${LARAVEL_HTTPS_PORT}' \
        < /etc/apache2/sites-available/apache-ssl.conf.tmpl \
        > /etc/apache2/sites-available/000-default.conf

    # Le vhost est ecrit : s'il est invalide, on veut le savoir MAINTENANT, avec le
    # message d'Apache, plutot qu'un conteneur qui redemarre en boucle.
    apache2ctl configtest || {
        echo "[laravel] ERREUR : le vhost TLS genere est invalide (voir ci-dessus)" >&2
        exit 1
    }
    echo "[laravel] TLS actif - cert=${SSL_CERT} redirection HTTP -> :${LARAVEL_HTTPS_PORT}"
fi


exec "$@"
