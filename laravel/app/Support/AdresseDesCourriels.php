<?php

declare(strict_types=1);

namespace App\Support;

/**
 * L'adresse du portail telle qu'elle doit figurer dans un lien QUI QUITTE LA
 * MACHINE (courriel) — audit du 2026-11-24, INJ-1.
 *
 * `route()` en contexte de requete bâtit sur l'en-tete `Host` de la REQUETE.
 * Le lien de reinitialisation partait donc sur un hote que le DEMANDEUR
 * choisit (`Host: attaquant.example`), vers la boite de la VICTIME, jeton
 * compris : un clic suffisait a livrer le jeton. Voir
 * `docs/migration/AUDIT-HOTE-DU-LIEN-DE-REINITIALISATION.md`.
 *
 * Le correctif ne passe PAS par une liste d'hotes de confiance globale (elle
 * changerait le comportement de toutes les pages) : les liens envoyes sont
 * composes sur `config('app.url')` — `APP_URL`, que l'exploitant ecrit — et le
 * seul CHEMIN vient du routeur.
 *
 * ⚠ FAIL-CLOSED : une `APP_URL` vide, mal formee ou visiblement non
 * renseignee (`localhost`, boucle locale, domaines reserves aux exemples) rend
 * `null`, et l'appelant n'envoie RIEN. Un lien vers `localhost` designe la
 * machine du DESTINATAIRE : il ne mene nulle part, et le taire ferait attendre
 * un courriel inutile. La valeur derivee par defaut de `srv-docker.env.example`
 * (`https://${SERVER_NAME}:...` avec `SERVER_NAME=localhost`) tombe dans ce cas
 * a dessein : elle doit etre ecrite a la main avant d'armer le SMTP.
 */
final class AdresseDesCourriels
{
    /**
     * L'origine (`schema://hote[:port]`) a mettre dans un courriel, ou `null`
     * si `APP_URL` n'en fournit pas une utilisable.
     */
    public static function origine(): ?string
    {
        $brute = trim((string) config('app.url', ''));
        if ($brute === '') {
            return null;
        }
        $parties = parse_url($brute);
        if (! is_array($parties)) {
            return null;
        }
        $schema = strtolower((string) ($parties['scheme'] ?? ''));
        $hote = strtolower(trim((string) ($parties['host'] ?? ''), '[]'));
        if (! in_array($schema, ['http', 'https'], true) || $hote === '' || ! self::hoteUtilisable($hote)) {
            return null;
        }
        $port = isset($parties['port']) ? ':' . (int) $parties['port'] : '';
        $hoteAffiche = str_contains($hote, ':') ? '[' . $hote . ']' : $hote;

        return $schema . '://' . $hoteAffiche . $port;
    }

    /** Le lien absolu vers une route nommee, ou `null` (voir `origine()`). */
    public static function lien(string $route, array $parametres = []): ?string
    {
        $origine = self::origine();
        if ($origine === null) {
            return null;
        }

        // `false` : le CHEMIN seul, sans l'hote de la requete.
        return $origine . route($route, $parametres, false);
    }

    private static function hoteUtilisable(string $hote): bool
    {
        if (filter_var($hote, FILTER_VALIDATE_IP) !== false) {
            if ($hote === '0.0.0.0' || $hote === '::' || $hote === '::1' || str_starts_with($hote, '127.')) {
                return false;
            }

            return true;
        }
        // Un nom d'hote, rien d'autre : une valeur non interpolee comme
        // `${SERVER_NAME}` n'en est pas un.
        if (preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/', $hote) !== 1) {
            return false;
        }
        if ($hote === 'localhost' || str_ends_with($hote, '.localhost')) {
            return false;
        }
        // Domaines reserves aux exemples et a l'invalide (RFC 2606 / 6761).
        foreach (['example', 'invalid'] as $tld) {
            if ($hote === $tld || str_ends_with($hote, '.' . $tld)) {
                return false;
            }
        }
        foreach (['example.com', 'example.net', 'example.org'] as $domaine) {
            if ($hote === $domaine || str_ends_with($hote, '.' . $domaine)) {
                return false;
            }
        }

        return true;
    }
}
