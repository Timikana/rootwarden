#!/bin/sh
# options-composer.sh - Les options de `composer install` pour CE conteneur.
#
# Un seul predicat, lu par les deux endroits qui installent les paquets PHP :
#   - docker-entrypoint.sh (vendor/ absent au demarrage) ;
#   - maj.sh, etape 5a (composer.lock a change), qui l'execute DANS le
#     conteneur : `docker exec -i rootwarden_laravel sh -s < laravel/options-composer.sh`.
# Deux listes d'options feraient voir a maj.sh des « differences » a chaque
# passage (le --dry-run compare a l'installation faite par l'entrypoint).
#
# Audit 2026-11-24, INF-14 : `composer install` tournait SANS --no-dev en
# production, donc PHPUnit, Faker, Mockery... dans le vendor/ servi. L'image
# Kubernetes le faisait deja (deploy/kubernetes/images/laravel.Dockerfile).
#
# Production = APP_ENV de l'environnement, sinon APP_ENV du .env (repertoire
# courant), sinon — .env pas encore cree — DEBUG_MODE different de true (meme
# regle que la creation du .env par l'entrypoint). Seul `local`, `dev`,
# `development` ou `testing` garde les dependances de developpement : une
# valeur inconnue va du cote de la production.
#
# POSIX sh : l'image n'a pas forcement bash. N'echoue jamais.

env_app="${APP_ENV:-}"
if [ -z "$env_app" ] && [ -f .env ]; then
    env_app=$(sed -n 's/^APP_ENV=//p' .env | head -n 1 | tr -d '"'"'"' \r')
fi
if [ -z "$env_app" ]; then
    if [ "${DEBUG_MODE:-false}" = "true" ]; then env_app=local; else env_app=production; fi
fi

options="--no-interaction --prefer-dist --no-progress"
case "$env_app" in
    local|dev|development|testing) ;;
    *) options="$options --no-dev --optimize-autoloader" ;;
esac
echo "$options"
