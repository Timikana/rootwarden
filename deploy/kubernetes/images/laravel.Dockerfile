# Image du portail pour Kubernetes : l'image de base (laravel/Dockerfile) PLUS le
# code et ses dependances. Docker Compose, lui, garde l'image de base et monte le
# code depuis le disque : rien ne change de son cote.
#
# Construite par deploy/kubernetes/construire-images.sh, contexte = racine du depot.
#
# ── NON-ROOT (audit n°2, L7-05 / L7-16 / L7-18) ─────────────────────────────
# Le pod tourne en `www-data` (uid 33), sans aucune capacite (profil
# « restricted ») : le chart pose runAsUser 33, fsGroup 33, et le sysctl
# `net.ipv4.ip_unprivileged_port_start=0` qui laisse Apache ecouter 80 et 443.
# Les repertoires d'execution d'Apache sont deja en 1777 dans l'image php:apache.
#
# Le CODE appartient a root et n'est que LISIBLE par www-data : une execution
# de code dans Apache ne peut plus le reecrire (il etait copie --chown=www-data).
# Restent inscriptibles par www-data, et seulement eux :
#   - storage/ et bootstrap/cache/ (sessions, vues compilees, journaux) ;
#   - le vhost que l'entrypoint ecrit au demarrage (envsubst) ;
#   - /var/www/certs, un emptyDir du chart (certificat auto-signe).
ARG IMAGE_BASE=rootwarden-laravel:latest
FROM ${IMAGE_BASE}

COPY laravel/ /var/www/html/

# Dependances de production seulement, autoloader optimise. Le `.env` est pose
# ICI, en production (APP_ENV=production, APP_DEBUG=false), lisible par
# www-data mais pas inscriptible : l'entrypoint ne peut plus le creer dans un
# repertoire qui ne lui appartient pas. La configuration reelle vient des
# variables d'environnement (le Secret), qui priment sur le fichier, et APP_KEY
# en fait partie (preparer.sh la pose toujours).
RUN set -eux; \
    composer install --no-dev --optimize-autoloader --no-interaction --no-progress; \
    sed -e 's/^APP_ENV=.*/APP_ENV=production/' -e 's/^APP_DEBUG=.*/APP_DEBUG=false/' \
        .env.example > .env; \
    mkdir -p storage/framework/cache/data storage/framework/sessions \
             storage/framework/views storage/logs bootstrap/cache; \
    chown -R root:root /var/www/html; \
    chmod -R u=rwX,go=rX /var/www/html; \
    chown root:www-data .env; chmod 0640 .env; \
    chown -R www-data:www-data storage bootstrap/cache; \
    chown www-data:www-data /etc/apache2/sites-available/000-default.conf /var/www/certs

USER 33:33
