<?php

namespace App\Support;

use Illuminate\Support\Facades\Log;

/**
 * La `SECRET_KEY` partagee avec le backend Python, sous la SEULE forme qui
 * chiffre la meme chose des deux cotes : 64 caracteres hexadecimaux (32 octets).
 *
 * ══ AUDIT N°2, L5-03 / L4-02 : UNE CLE FAUSSE CHIFFRAIT AVEC DES ZEROS ══════
 *
 * `SecretExploitation` et `TotpCrypto` decodaient la cle par `@hex2bin` :
 *
 *   - non hexadecimale  -> `false`, remplace par `''`, complete par 32 octets
 *     NULS : le secret root d'un serveur ou le second facteur d'un compte
 *     etait chiffre sous une cle connue de tous, sans le moindre message ;
 *   - hexadecimale COURTE -> completee par des zeros, la ou le backend
 *     (`encryption.py`, `_prepare_key`) derive sur les seuls octets fournis :
 *     un secret ecrit par un cote ne se relisait pas de l'autre.
 *
 * L'ECRITURE refuse desormais toute autre forme, par une exception explicite.
 * La derivation d'une cle valide est INCHANGEE (memes 32 octets, meme HKDF) :
 * rien de ce qui est deja chiffre ne devient illisible.
 *
 * LA LECTURE reste tolerante (`pourLecture`) — decision retrocompatible : une
 * installation qui tourne aujourd'hui avec une cle fausse a ses secrets TOTP
 * chiffres sous la cle nulle ; refuser de les relire couperait tous les
 * comptes au redemarrage. Elle le signale en CRITIQUE a chaque lecture.
 */
final class CleSecrete
{
    public const MOTIF = '/^[0-9a-fA-F]{64}$/';

    public static function estValide(string $cle): bool
    {
        return preg_match(self::MOTIF, $cle) === 1;
    }

    /**
     * Les 32 octets de la cle, pour CHIFFRER.
     *
     * @throws CleSecreteInvalide si la cle est absente ou n'a pas la forme
     *         `[0-9a-f]{64}`
     */
    public static function pourEcriture(string $cle): string
    {
        if (! self::estValide($cle)) {
            throw new CleSecreteInvalide(
                'SECRET_KEY invalide : 64 caracteres hexadecimaux attendus (openssl rand -hex 32). '
                . 'Chiffrement refuse plutot que de chiffrer sous une cle previsible.'
            );
        }

        return (string) hex2bin($cle);
    }

    /**
     * La cle brute de n octets, pour RELIRE un secret deja ecrit — avec
     * l'ancienne derivation, qui est aussi celle d'une cle valide.
     */
    public static function pourLecture(string $cle, int $octets): string
    {
        if (! self::estValide($cle)) {
            Log::critical('SECRET_KEY invalide (64 caracteres hexadecimaux attendus) : '
                . 'relecture d\'un secret avec l\'ancienne derivation, toute nouvelle ecriture est refusee');
        }

        $brut = @hex2bin($cle);
        if ($brut === false) {
            $brut = '';
        }
        $brut = substr($brut, 0, $octets);

        return strlen($brut) < $octets ? str_pad($brut, $octets, "\0") : $brut;
    }
}
