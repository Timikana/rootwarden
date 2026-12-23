# =============================================================================
# Dockerfile - Portail Laravel (RootWarden)
# =============================================================================
#
# Image de BASE du portail : Apache + PHP + extensions. Docker Compose monte le
# code depuis le disque (`./laravel:/var/www/html`) ; l'image Kubernetes
# (deploy/kubernetes/images/laravel.Dockerfile) part de celle-ci et y copie le
# code. Le frontend legacy est eteint (tag legacy-final).
#
#   - document root sur public/ (front controller Laravel) et non sur la racine
#   - pas d'open_basedir : Laravel a besoin de vendor/, storage/, bootstrap/
#
# ⚠ Apache demarre en root sous Docker Compose (ports 80/443, chown des
# repertoires montes depuis l'hote) puis sert en www-data. Sous Kubernetes, le
# pod entier tourne en www-data (profil restricted, voir le chart).
# =============================================================================
FROM php:8.5-apache

# Extensions requises par Laravel + acces MySQL (meme base que le legacy).
# OPcache n'est plus dans la liste : il est integre au moteur depuis PHP 8.5, et
# `docker-php-ext-install opcache` y fait echouer la construction.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        libicu-dev libzip-dev zlib1g-dev unzip git curl \
        openssl gettext-base; \
    docker-php-ext-configure intl; \
    docker-php-ext-install -j"$(nproc)" pdo_mysql intl zip; \
    apt-get clean; \
    rm -rf /var/lib/apt/lists/*

# Composer (copie depuis l'image officielle, evite un installeur maison).
COPY --from=composer:2.9 /usr/bin/composer /usr/bin/composer

# PHP de PRODUCTION (audit n°2, L7-17). L'image officielle n'a AUCUN php.ini :
# display_errors=STDOUT et expose_php=On. On part de php.ini-production, puis
# `php-production.ini` fixe ce que la production exige (voir le fichier).
RUN cp "$PHP_INI_DIR/php.ini-production" "$PHP_INI_DIR/php.ini"
COPY laravel/php-production.ini /usr/local/etc/php/conf.d/zz-rootwarden-production.ini

# Front controller Laravel : Apache doit servir public/ et non la racine.
# ⚠ `ServerTokens` ET `ServerSignature` SE CORRIGENT A LEUR SOURCE.
#
# `conf-enabled` charge par ordre ALPHABETIQUE : `rootwarden-laravel.conf`
# precede `security.conf`, qui porte les defauts Debian `ServerTokens OS` et
# `ServerSignature On`. LA DERNIERE DEFINITION GAGNE — donc les poser dans
# notre propre fichier ne servait a RIEN.
#
# Mesure au reseau AVANT correction, sur une requete rejetee par Apache :
#     Server: Apache/2.4.68 (Debian)
#     <address>Apache/2.4.68 (Debian) Server at <adresse IP interne> Port 80</address>
# -> version divulguee ET adresse IP interne. Le legacy, lui, ne rendait que
#    `Server: Apache`.
#
# On ne DOUBLE donc pas la directive en esperant gagner l'ordre : on corrige
# `security.conf`, pour qu'il n'y ait qu'UNE definition.
#
# `ServerAdmin` vient de l'environnement, comme cote legacy. Apache expanse
# `${SERVER_ADMIN}` depuis l'environnement du processus — verifie par
# contre-epreuve : une variable inconnue leve `AH00111`, celle-ci non.
ENV APACHE_DOCUMENT_ROOT=/var/www/html/public
# `status` (mod_status, ExtendedStatus) et `autoindex` sont actifs par defaut
# dans l'image Debian : le premier publie l'etat du serveur (Require local),
# le second listerait un repertoire sans index si `-Indexes` sautait. Le portail
# ne se sert d'aucun des deux (audit n°2, L7-17).
RUN set -eux; \
    a2enmod rewrite headers ssl; \
    a2dismod -f status autoindex; \
    sed -ri 's/^ServerTokens .*/ServerTokens Prod/; s/^ServerSignature .*/ServerSignature Off/' \
        /etc/apache2/conf-available/security.conf; \
    sed -ri 's!/var/www/html!${APACHE_DOCUMENT_ROOT}!g' \
        /etc/apache2/sites-available/000-default.conf; \
    printf '%s\n' \
        '<Directory /var/www/html/public>' \
        '    Options -Indexes +FollowSymLinks' \
        '    AllowOverride All' \
        '    Require all granted' \
        '</Directory>' \
        'ServerAdmin ${SERVER_ADMIN}' \
        > /etc/apache2/conf-available/rootwarden-laravel.conf; \
    a2enconf rootwarden-laravel

# ── TLS ──────────────────────────────────────────────────────────────────────
# Le vhost final est GENERE au demarrage par l'entrypoint (envsubst) : les chemins
# de certificat et le port HTTPS publie ne sont pas connus a la construction.
COPY laravel/apache-ssl.conf.tmpl /etc/apache2/sites-available/apache-ssl.conf.tmpl

# En-tetes de securite HTTP (audit 2026-10-13, H-1). Fichier GLOBAL — valable
# aussi avec SSL_MODE=disabled — et prefixe `zz-` pour etre charge APRES
# `security.conf` : la derniere definition gagne. Voir le fichier.
COPY laravel/apache-securite.conf /etc/apache2/conf-available/zz-rootwarden-securite.conf
RUN a2enconf zz-rootwarden-securite
# Le repertoire existe des la construction ; son CONTENU vient du volume ./certs,
# partage avec le service `php` — un seul certificat pour les deux portails.
RUN mkdir -p /var/www/certs

# 80  : redirige vers HTTPS, ne sert aucun contenu
# 443 : le seul port qui sert l'application
EXPOSE 80 443

WORKDIR /var/www/html

# storage/ et bootstrap/cache doivent etre inscriptibles par Apache.
# Le code est monte en volume : on ajuste les droits au demarrage.
COPY laravel/docker-entrypoint.sh /usr/local/bin/rootwarden-laravel-entrypoint
COPY laravel/certificat-auto.sh /usr/local/bin/rootwarden-certificat-auto
RUN chmod +x /usr/local/bin/rootwarden-laravel-entrypoint /usr/local/bin/rootwarden-certificat-auto

ENTRYPOINT ["rootwarden-laravel-entrypoint"]
CMD ["apache2-foreground"]
