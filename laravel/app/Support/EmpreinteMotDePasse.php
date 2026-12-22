<?php

declare(strict_types=1);

namespace App\Support;

/**
 * L'empreinte de l'ETAT du mot de passe d'un compte — audit du 2026-11-24, AUTH-7.
 *
 * Une connexion a moitie faite (`compte_temporaire`, entre le mot de passe et le
 * second facteur) survivait a un changement de mot de passe : celui-ci purge
 * `active_sessions`, ou une demi-connexion n'est pas. Qui avait saisi l'ANCIEN
 * mot de passe pouvait donc finir sa connexion apres le changement.
 *
 * `compte_temporaire` porte desormais cette empreinte, calculee sur le hache
 * stocke au moment ou le premier facteur est franchi, et le second facteur la
 * recompare au hache COURANT : tout changement du mot de passe la rend fausse.
 *
 * HMAC sur la cle de l'application et non le hache lui-meme : la session vit sur
 * disque, et un hache bcrypt n'a rien a y faire, meme indirectement.
 */
final class EmpreinteMotDePasse
{
    public static function de(?string $hache): string
    {
        return hash_hmac('sha256', (string) $hache, (string) config('app.key'));
    }

    /** L'empreinte portee par la demi-connexion correspond-elle au hache courant ? */
    public static function concorde(?string $hacheCourant, mixed $empreinte): bool
    {
        return is_string($empreinte) && $empreinte !== ''
            && hash_equals(self::de($hacheCourant), $empreinte);
    }
}
