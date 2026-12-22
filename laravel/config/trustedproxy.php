<?php

/*
 * ══ LES PROXIES DE CONFIANCE — audit n°2, L4-07 ═════════════════════════════
 *
 * Derriere un Ingress Kubernetes (ou tout relais inverse), TOUTES les requetes
 * arrivent de l'adresse du relais. Sans proxy de confiance :
 *
 *   - les compteurs par adresse (connexion, second facteur, reinitialisation,
 *     webhook ChatOps) deviennent GLOBAUX : un seul attaquant bloque tout le
 *     monde ;
 *   - les journaux et `active_sessions` enregistrent l'adresse du relais ;
 *   - `secure()` est faux derriere une terminaison TLS.
 *
 * `TRUSTED_PROXIES` liste les adresses ou reseaux (CIDR) des relais, separes
 * par des virgules — par exemple le reseau des pods du controleur d'Ingress.
 * VIDE PAR DEFAUT : un portail expose directement ne doit croire AUCUN
 * `X-Forwarded-For`, qu'un client forgerait a volonte. `*` fait confiance a
 * l'appelant immediat, quel qu'il soit : a reserver a un portail joignable
 * UNIQUEMENT par son relais.
 *
 * Les en-tetes crus sont fixes dans `bootstrap/app.php` : adresse, port et
 * schema — jamais `X-Forwarded-Host`, que les liens du portail n'ont pas a
 * suivre (ils sont batis sur `APP_URL`, INJ-1).
 *
 * Lu par `Illuminate\Http\Middleware\TrustProxies`, sous le nom de fichier et
 * de cle que le cadre attend.
 */

$proxies = trim((string) env('TRUSTED_PROXIES', ''));

return [
    'proxies' => $proxies === '' ? null : $proxies,
];
