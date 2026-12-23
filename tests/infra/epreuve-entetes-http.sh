#!/usr/bin/env bash
# Audit n°2 (L7-06, L7-07, L7-10, L7-11, L7-13, L7-17 ; L4-10 ; L5-13 ; L6-16) :
# les en-tetes HTTP et le TLS du portail, MESURES AU RESEAU sur un Apache reel.
#
# Rien n'est recopie : l'image de depart est le `FROM` de laravel/Dockerfile, ses
# instructions RUN/COPY/ENV sont REJOUEES (sauf l'installation de paquets, qui
# demande le reseau), puis le VRAI entrypoint demarre Apache avec la VRAIE
# configuration (apache-securite.conf, apache-ssl.conf.tmpl, .htaccess). Une
# page PHP joue le role de Laravel : elle pose `Cache-Control: no-cache, private`
# comme Symfony, pour verifier qu'il est bien REMPLACE par `no-store`.
#
# Seul substitut : `envsubst` (paquet gettext-base, installe par l'etape
# apt-get) est remplace par un equivalent PHP qui ne remplace QUE les variables
# listees — la propriete sur laquelle l'entrypoint compte.
#
# Le conteneur est jetable (`--rm`, `--network none`) : il ne touche a aucun
# conteneur en service. Prerequis : docker, et l'image du FROM (tiree par la CI).
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
command -v docker >/dev/null || { echoue "docker absent : epreuve impossible"; bilan; }

DF="$RACINE/laravel/Dockerfile"
mkdir -p "$T/sortie" "$T/epreuve" "$T/docroot/public/js" "$T/docroot/vendor"
chmod 777 "$T/sortie"

# ── 1. Les instructions du Dockerfile, en script ─────────────────────────────
python3 - "$DF" > "$T/epreuve/construire.sh" 2> "$T/construire.err" <<'PY'
import re, shlex, sys
lignes, cour = [], ''
for l in open(sys.argv[1]):
    l = l.rstrip('\n')
    if not cour and (not l.strip() or l.lstrip().startswith('#')):
        continue
    if l.rstrip().endswith('\\'):
        cour += l.rstrip()[:-1] + ' '
        continue
    cour += l
    lignes.append(cour.strip()); cour = ''
image, sortie, sautes = None, ['set -eux'], 0
for l in lignes:
    mot, _, reste = l.partition(' ')
    mot = mot.upper()
    if mot == 'FROM':
        image = reste.split()[0]
    elif mot == 'ENV':
        # Rejoue ET conserve pour les processus suivants (l'entrypoint).
        sortie.append('export ' + reste)
        sortie.append(f"echo {shlex.quote('export ' + reste)} >> /tmp/env-image")
    elif mot == 'RUN':
        if 'apt-get' in reste or 'docker-php-ext' in reste:
            sautes += 1; continue
        sortie.append(reste)
    elif mot == 'COPY':
        args = shlex.split(reste)
        if any(a.startswith('--from') for a in args):
            continue
        args = [a for a in args if not a.startswith('--')]
        for src in args[:-1]:
            sortie.append(f'cp -r /depot/{src} {args[-1]}')
print('\n'.join(sortie))
print(f'IMAGE={image} SAUTES={sautes}', file=sys.stderr)
PY
IMAGE=$(sed -n 's/^IMAGE=\([^ ]*\) .*/\1/p' "$T/construire.err")
verifie "Dockerfile lu : image de depart ${IMAGE:-?}" test -n "$IMAGE"
verifie "Dockerfile lu : une seule etape d'installation de paquets sautee ($(cat "$T/construire.err"))" \
    grep -q 'SAUTES=1$' "$T/construire.err"

# ── 2. Ce que le conteneur sert ──────────────────────────────────────────────
cp "$RACINE/laravel/public/.htaccess" "$T/docroot/public/.htaccess"
cat > "$T/docroot/public/index.php" <<'PHP'
<?php
// Comme Symfony : un en-tete de cache « prive » qui AUTORISE le stockage.
header('Cache-Control: no-cache, private');
echo "page dynamique\n";
PHP
echo 'console.log(1);' > "$T/docroot/public/js/a.js"
echo '<?php' > "$T/docroot/vendor/autoload.php"   # l'entrypoint ne lance pas composer
cat > "$T/epreuve/envsubst" <<'PHP'
#!/usr/bin/env php
<?php
// Equivalent d'envsubst LIMITE AUX VARIABLES LISTEES (premier argument).
preg_match_all('/\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?/', $argv[1] ?? '', $m);
$texte = stream_get_contents(STDIN);
foreach ($m[1] as $nom) {
    $v = (string) getenv($nom);
    $texte = str_replace(['${' . $nom . '}'], $v, $texte);
    $texte = preg_replace('/\$' . $nom . '(?![A-Za-z0-9_])/', $v, $texte);
}
echo $texte;
PHP

cat > "$T/epreuve/dedans.sh" <<'SH'
#!/bin/sh
set -eu
install -m 0755 /epreuve/envsubst /usr/local/bin/envsubst
# Le site est COPIE dans le conteneur : l'entrypoint en donne une partie a
# www-data, ce qui rendrait la copie de l'hote impossible a effacer.
cp -r /epreuve-docroot/. /var/www/html/
sh /epreuve/construire.sh > /sortie/construire.log 2>&1 || { echo "CONSTRUCTION ECHOUEE" > /sortie/statut; exit 1; }
# Les ENV du Dockerfile valent pour tout processus de l'image.
. /tmp/env-image
php -r 'echo ini_get("expose_php") ? "On" : "Off", "|", ini_get("display_errors") ? "On" : "Off", "\n";' > /sortie/php-ini
apache2ctl -M 2>/dev/null | sed 's/^ *//; s/ .*//' > /sortie/modules
# scenario <nom> [VAR=valeur...] : demarre l'entrypoint reel, mesure, arrete.
scenario() {
    nom="$1"; shift
    ( env "$@" SERVER_NAME=localhost LARAVEL_HTTPS_PORT=8443 rootwarden-laravel-entrypoint apache2ctl start ) \
        > "/sortie/$nom.demarrage" 2>&1 || { echo "DEMARRAGE ECHOUE" > "/sortie/$nom.statut"; return 0; }
    sleep 1
    curl -sk -D "/sortie/$nom.dyn" -o /dev/null https://localhost/une/page || true
    curl -sk -D "/sortie/$nom.statique" -o /dev/null https://localhost/js/a.js || true
    # Une erreur produite par APACHE lui-meme (fichier .ht* refuse : 403),
    # avant toute phase applicative : la ou les en-tetes « always » comptent.
    curl -sk -D "/sortie/$nom.403" -o /dev/null https://localhost/.htaccess || true
    curl -sk -o "/sortie/$nom.status" https://localhost/server-status || true
    curl -s  -D "/sortie/$nom.http" -o /dev/null http://localhost/connexion || true
    for v in tls1 tls1_1 tls1_2 tls1_3; do
        # SECLEVEL=0 cote CLIENT : sans lui, OpenSSL 3 refuse lui-meme TLS 1.0
        # et 1.1, et la mesure ne dirait rien du SERVEUR.
        if echo | openssl s_client -connect localhost:443 "-$v" -cipher 'DEFAULT:@SECLEVEL=0' > /dev/null 2>&1; then
            echo "$v accepte"; else echo "$v refuse"; fi
    done > "/sortie/$nom.tls"
    for c in AES128-SHA AES256-SHA256 DES-CBC3-SHA ECDHE-RSA-AES128-SHA ECDHE-RSA-AES128-GCM-SHA256; do
        if echo | openssl s_client -connect localhost:443 -tls1_2 -cipher "$c" > /dev/null 2>&1; then
            echo "$c accepte"; else echo "$c refuse"; fi
    done > "/sortie/$nom.suites"
    echo | openssl s_client -connect localhost:443 -tls1_2 -sess_out /tmp/sess > "/sortie/$nom.s_client" 2>&1 || true
    openssl sess_id -in /tmp/sess -text -noout > "/sortie/$nom.ticket" 2>&1 || true
    echo OK > "/sortie/$nom.statut"
    apache2ctl stop > /dev/null 2>&1 || true
    sleep 1
}
scenario defaut
scenario reduit HSTS_MAX_AGE=600 HSTS_SOUS_DOMAINES=true
scenario invalide HSTS_MAX_AGE=abc
# Audit n°3, P6-17 : Apache tourne, le certificat approche de l'echeance. Il est
# remplace et SERVI sans redemarrer le conteneur.
SUJET=/C=FR/ST=IDF/L=Paris/O=RootWarden/OU=IT/CN=localhost
( env SERVER_NAME=localhost LARAVEL_HTTPS_PORT=8443 CERTIFICAT_INTERVALLE=2 rootwarden-laravel-entrypoint apache2ctl start ) \
    > /sortie/renouvellement.demarrage 2>&1 || true
openssl req -x509 -nodes -newkey rsa:2048 -keyout /var/www/certs/localhost.pem -out /var/www/certs/localhost.crt -subj "$SUJET" \
    -not_before "$(date -u -d '-360 days' +%Y%m%d%H%M%SZ)" -not_after "$(date -u -d '+5 days' +%Y%m%d%H%M%SZ)" 2>/dev/null
openssl x509 -in /var/www/certs/localhost.crt -noout -fingerprint > /sortie/renouvellement.ancien
sleep 7
echo | openssl s_client -connect localhost:443 2>/dev/null | openssl x509 -noout -fingerprint > /sortie/renouvellement.servi 2>/dev/null || true
echo | openssl s_client -connect localhost:443 2>/dev/null | openssl x509 -noout -checkend 25920000 > /sortie/renouvellement.duree 2>&1 || true
openssl x509 -in /var/www/certs/localhost.crt -noout -fingerprint > /sortie/renouvellement.disque
apache2ctl stop > /dev/null 2>&1 || true
echo OK > /sortie/statut
chmod -R a+rwX /sortie
SH

docker run --rm --network none \
    -v "$RACINE:/depot:ro" -v "$T/epreuve:/epreuve:ro" -v "$T/sortie:/sortie" \
    -v "$T/docroot:/epreuve-docroot:ro" \
    --entrypoint sh "$IMAGE" /epreuve/dedans.sh > "$T/docker.log" 2>&1 && rc=0 || rc=$?
verifie "le conteneur d'epreuve a tout joue (rc=${rc}, $(tail -c 200 "$T/docker.log" | tr '\n' ' '))" \
    test "$rc" -eq 0 -a "$(cat "$T/sortie/statut" 2>/dev/null)" = OK
for s in defaut reduit invalide; do
    verifie "scenario ${s} : Apache a demarre ($(tail -c 300 "$T/sortie/$s.demarrage" 2>/dev/null | tr '\n' ' '))" \
        test "$(cat "$T/sortie/$s.statut" 2>/dev/null)" = OK
done

# en_tete <fichier> <nom> : valeur(s) de l'en-tete, une par ligne.
en_tete() { tr -d '\r' < "$1" | sed -n "s/^$2: //Ip"; }
D="$T/sortie/defaut"
verifie "temoin : la page dynamique repond 200" grep -q '^HTTP/[0-9.]* 200' "$D.dyn"
verifie "temoin : le fichier statique repond 200" grep -q '^HTTP/[0-9.]* 200' "$D.statique"

# ── HSTS (L7-06) ─────────────────────────────────────────────────────────────
verifie "HSTS par defaut : max-age=31536000 (vu '$(en_tete "$D.dyn" Strict-Transport-Security)')" \
    test "$(en_tete "$D.dyn" Strict-Transport-Security)" = "max-age=31536000"
verifie "temoin : /.htaccess est refuse par Apache (403)" grep -q '^HTTP/[0-9.]* 403' "$D.403"
verifie "HSTS aussi sur une erreur produite par Apache (403 ; vu '$(en_tete "$D.403" Strict-Transport-Security)')" \
    test "$(en_tete "$D.403" Strict-Transport-Security)" = "max-age=31536000"
verifie "HSTS_MAX_AGE=600 + HSTS_SOUS_DOMAINES=true : reduit et etendu (vu '$(en_tete "$T/sortie/reduit.dyn" Strict-Transport-Security)')" \
    test "$(en_tete "$T/sortie/reduit.dyn" Strict-Transport-Security)" = "max-age=600; includeSubDomains"
verifie "HSTS_MAX_AGE=abc : retombe sur un an" \
    test "$(en_tete "$T/sortie/invalide.dyn" Strict-Transport-Security)" = "max-age=31536000"
refute "HSTS absent en HTTP clair" test -n "$(en_tete "$D.http" Strict-Transport-Security)"

# ── Cache-Control (L7-07, L5-13, L4-10) ──────────────────────────────────────
verifie "dynamique : UN SEUL Cache-Control (vu $(en_tete "$D.dyn" Cache-Control | wc -l))" \
    test "$(en_tete "$D.dyn" Cache-Control | wc -l)" -eq 1
verifie "dynamique : Cache-Control no-store (celui de PHP remplace ; vu '$(en_tete "$D.dyn" Cache-Control | tr '\n' '|')')" \
    test "$(en_tete "$D.dyn" Cache-Control)" = "no-store, max-age=0"
verifie "erreur 403 : no-store aussi" test "$(en_tete "$D.403" Cache-Control)" = "no-store, max-age=0"
verifie "erreur 403 : CSP aussi" test -n "$(en_tete "$D.403" Content-Security-Policy)"
refute "statique versionne : PAS de no-store (vu '$(en_tete "$D.statique" Cache-Control)')" \
    grep -qi 'no-store' <(en_tete "$D.statique" Cache-Control)

# ── Isolation d'origine et divers (L7-07, L7-11) ─────────────────────────────
verifie "COOP same-origin" test "$(en_tete "$D.dyn" Cross-Origin-Opener-Policy)" = "same-origin"
verifie "CORP same-origin" test "$(en_tete "$D.dyn" Cross-Origin-Resource-Policy)" = "same-origin"
verifie "X-Permitted-Cross-Domain-Policies none" test "$(en_tete "$D.dyn" X-Permitted-Cross-Domain-Policies)" = "none"
verifie "nosniff" test "$(en_tete "$D.dyn" X-Content-Type-Options)" = "nosniff"
verifie "X-Frame-Options DENY" test "$(en_tete "$D.dyn" X-Frame-Options)" = "DENY"
verifie "Permissions-Policy coupe camera, micro, geolocalisation, paiement, usb" \
    bash -c 'p="$1"; for f in camera microphone geolocation payment usb; do [[ "$p" == *"$f=()"* ]] || exit 1; done' _ "$(en_tete "$D.dyn" Permissions-Policy)"

# ── CSP appliquee (L7-11, L6-16) ─────────────────────────────────────────────
CSP=$(en_tete "$D.dyn" Content-Security-Policy)
verifie "une seule CSP appliquee" test "$(en_tete "$D.dyn" Content-Security-Policy | wc -l)" -eq 1
for d in "default-src 'self'" "script-src 'self'" "object-src 'none'" "base-uri 'none'" "frame-ancestors 'none'" "form-action 'self'"; do
    verifie "CSP appliquee : ${d}" bash -c '[[ ";$1;" =~ [\;\ ]"$2"[\;] ]]' _ "$CSP" "$d"
done
refute "CSP appliquee : aucun 'unsafe-*' dans script-src" bash -c '[[ "$1" =~ script-src[^\;]*unsafe ]]' _ "$CSP"
verifie "CSP Report-Only presente (cible)" test -n "$(en_tete "$D.dyn" Content-Security-Policy-Report-Only)"

# ── Divulgation (L7-17, HDR-R1) ──────────────────────────────────────────────
verifie "Server : « Apache » sans version (vu '$(en_tete "$D.dyn" Server)')" test "$(en_tete "$D.dyn" Server)" = "Apache"
refute "X-Powered-By absent" test -n "$(en_tete "$D.dyn" X-Powered-By)"
verifie "PHP : expose_php et display_errors coupes (vu $(cat "$T/sortie/php-ini" 2>/dev/null))" \
    test "$(cat "$T/sortie/php-ini" 2>/dev/null)" = "Off|Off"
verifie "temoin : la liste des modules Apache a ete lue" grep -qx 'headers_module' "$T/sortie/modules"
refute "mod_status desactive" grep -qx 'status_module' "$T/sortie/modules"
refute "mod_autoindex desactive" grep -qx 'autoindex_module' "$T/sortie/modules"
refute "/server-status ne sert pas l'etat d'Apache" grep -q 'Apache Server Status' "$D.status"

# ── Redirection HTTP -> HTTPS ────────────────────────────────────────────────
verifie "HTTP : 301 vers https://localhost:8443/connexion" \
    test "$(en_tete "$D.http" Location)" = "https://localhost:8443/connexion"

# ── Certificat renouvele en marche (audit n°3, P6-17) ────────────────────────
R="$T/sortie/renouvellement"
verifie "certificat : un certificat est servi" grep -q Fingerprint "$R.servi"
refute "certificat : l'ancien n'est plus sur le disque" cmp -s "$R.ancien" "$R.disque"
verifie "certificat : le nouveau est SERVI sans redemarrage" cmp -s "$R.servi" "$R.disque"
verifie "certificat : il vaut encore 300 jours au moins" grep -q 'will not expire' "$R.duree"

# ── TLS (L7-13 ; mutations M47, M60) ─────────────────────────────────────────
for v in tls1 tls1_1; do refute "TLS : ${v} refuse" grep -qx "$v accepte" "$D.tls"; done
for v in tls1_2 tls1_3; do verifie "TLS : ${v} accepte" grep -qx "$v accepte" "$D.tls"; done
for c in AES128-SHA AES256-SHA256 DES-CBC3-SHA ECDHE-RSA-AES128-SHA; do
    refute "suite faible ${c} refusee" grep -qx "$c accepte" "$D.suites"
done
verifie "temoin : suite forte ECDHE-RSA-AES128-GCM-SHA256 acceptee" grep -qx "ECDHE-RSA-AES128-GCM-SHA256 accepte" "$D.suites"
verifie "temoin : la session TLS 1.2 a ete relue (sess_id)" grep -q 'Protocol *: TLSv1.2' "$D.ticket"
refute "TLS 1.2 : aucun ticket de session emis (constat ; ce banc n en emet pas meme sans SSLSessionTickets off)" grep -q 'TLS session ticket:' "$D.ticket"

# Pour lire les reponses brutes apres coup : GARDER_SORTIE=<dossier neuf>.
[ -z "${GARDER_SORTIE:-}" ] || cp -r "$T/sortie" "$GARDER_SORTIE"
bilan
