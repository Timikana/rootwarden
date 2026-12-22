<?php

namespace App\Support;

use Illuminate\Support\Facades\Log;

/**
 * Chiffrement et dechiffrement des secrets TOTP stockes en base.
 *
 * Portage FIDELE de legacy/includes/totp_crypto.php : le meme secret doit
 * pouvoir etre lu par les deux frontends pendant toute la migration. Toute
 * divergence ici rend un compte inaccessible sur l'une des deux cibles.
 *
 * Formats reconnus, dans l'ordre :
 *   totp:sodium:base64(nonce + chiffre)   — courant
 *   totp:gcm:base64(iv[12] + tag[16] + chiffre)
 *   totp:aes:base64(iv[16] + chiffre)     — CBC non authentifie, LECTURE SEULE
 *   (sans prefixe)                        — clair, historique
 *
 * La cle vient de SECRET_KEY, partagee avec le backend Python. Apres une
 * rotation, OLD_SECRET_KEY (l'ancienne) sert a la RELECTURE seulement ; on ne
 * chiffre jamais qu'avec SECRET_KEY. Les deux sont lues
 * dans config/rootwarden.php et non par un env() direct : hors de config/,
 * un env() rend null des le premier config:cache.
 */
class TotpCrypto
{
    /** Etiquette HKDF — doit rester identique au legacy, sinon la cle differe. */
    private const HKDF_INFO = 'rootwarden-totp';

    /**
     * Chiffre un secret TOTP pour la base.
     *
     * MIROIR EXACT de `encryptTotpSecret()` (`legacy/includes/totp_crypto.php:18`),
     * y compris l'ordre des moteurs : sodium d'abord, AES-256-GCM en repli. Un
     * blob ecrit ici doit rester lisible par l'ancien portail pendant toute la
     * migration — les deux frontends partagent la base, et un format divergent
     * d'un octet rendrait le compte inaccessible d'un cote **sans le moindre
     * message d'erreur**. C'est ce qui rend l'enrolement le sous-lot le plus
     * risque, et c'est pourquoi l'execution CROISEE est mesuree
     * (`tests/e2e/go-auth-totp-croise.mjs`).
     *
     * FAIL-CLOSED comme le legacy : sans cle, ou si le chiffrement echoue, on
     * leve. Avant son correctif A02-04, le legacy rendait le secret EN CLAIR
     * quand `SECRET_KEY` manquait — un secret 2FA lisible par tout acces en
     * lecture a la base. On ne reintroduit pas ce repli.
     *
     * @throws CleSecreteInvalide  si la cle manque ou n'est pas 64 caracteres hexadecimaux
     * @throws \RuntimeException    si le chiffrement echoue
     */
    public static function chiffre(string $secret): string
    {
        if ($secret === '') {
            return '';
        }

        // Audit n°2, L4-02 : une cle non hexadecimale (ou courte) chiffrait
        // sous une cle NULLE. L'ecriture la refuse ; une cle valide derive
        // exactement comme avant (32 octets, meme HKDF).
        $brut = CleSecrete::pourEcriture((string) config('rootwarden.secret_key', ''));

        if (function_exists('sodium_crypto_secretbox')) {
            $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
            $cle   = hash_hkdf('sha256', $brut, 32, self::HKDF_INFO);

            return 'totp:sodium:' . base64_encode($nonce . sodium_crypto_secretbox($secret, $nonce, $cle));
        }

        $cle     = hash_hkdf('sha256', $brut, 32, self::HKDF_INFO);
        $iv      = random_bytes(12);
        $tag     = '';
        $chiffre = openssl_encrypt($secret, 'AES-256-GCM', $cle, OPENSSL_RAW_DATA, $iv, $tag, '', 16);

        if ($chiffre === false || strlen($tag) !== 16) {
            throw new \RuntimeException('Chiffrement TOTP echoue (AES-256-GCM).');
        }

        return 'totp:gcm:' . base64_encode($iv . $tag . $chiffre);
    }

    /**
     * Rend le secret TOTP en clair (base32), ou une chaine vide si le
     * dechiffrement echoue. Fail-closed : on ne rend jamais un blob chiffre
     * tel quel, ce qui ferait echouer toute verification en silence.
     */
    public static function dechiffre(?string $valeur): string
    {
        if ($valeur === null || $valeur === '') {
            return '';
        }

        // Historique : secret stocke en clair, sans prefixe.
        if (! str_starts_with($valeur, 'totp:')) {
            return $valeur;
        }

        $cle = (string) config('rootwarden.secret_key', '');
        if ($cle !== '') {
            $clair = self::dechiffreAvec($valeur, $cle);
            if ($clair !== '') {
                return $clair;
            }
        }

        /*
         * ROTATION DE SECRET_KEY (audit n°2, constat du lot exploitation).
         * La procedure pose SECRET_KEY = nouvelle et OLD_SECRET_KEY = ancienne ;
         * le backend relit deja sous l'ancienne, le portail ne le faisait pas :
         * tous les secrets TOTP devenaient illisibles, donc tous les comptes a
         * double facteur bloques. L'ancienne cle est interpretee comme la
         * nouvelle (64 hexadecimaux -> 32 octets). Elle ne sert qu'ici, jamais
         * a chiffrer : `chiffre()` ne lit que SECRET_KEY.
         */
        $ancienne = (string) config('rootwarden.old_secret_key', '');
        if ($ancienne !== '' && $ancienne !== $cle) {
            $clair = self::dechiffreAvec($valeur, $ancienne);
            if ($clair !== '') {
                Log::warning('Secret TOTP relu avec OLD_SECRET_KEY : rechiffrer les secrets du portail '
                    . '(php artisan rootwarden:rechiffrer-totp --appliquer) avant de retirer OLD_SECRET_KEY');

                return $clair;
            }
        }

        return '';
    }

    /**
     * Rend la valeur RECHIFFREE sous SECRET_KEY, ou null si elle l'est deja.
     *
     * Ce qui termine une rotation cote portail : sans lui, OLD_SECRET_KEY
     * devait rester configuree pour toujours (`scripts/migrate_crypto.php`,
     * que l'ancien message citait, ne lit pas `users.totp_secret`).
     *
     * A rechiffrer : ce que seule OLD_SECRET_KEY ouvre, le format `totp:aes:`
     * (CBC sans MAC) et le clair historique sans prefixe. Un secret deja en
     * `totp:sodium:` ou `totp:gcm:` sous la cle courante rend null.
     *
     * Le clair doit ressembler a un secret TOTP (base32) : un CBC sans MAC peut
     * « s'ouvrir » sous une mauvaise cle et rendre du bruit, qu'on ne doit pas
     * rechiffrer comme s'il etait le secret. Le nouveau blob est relu avant
     * d'etre rendu.
     *
     * @throws \UnexpectedValueException  si aucune cle n'ouvre la valeur (elle n'est alors PAS touchee)
     * @throws CleSecreteInvalide          si SECRET_KEY ne permet pas d'ecrire
     */
    public static function rechiffre(?string $valeur): ?string
    {
        if ($valeur === null || $valeur === '') {
            return null;
        }

        $cle = (string) config('rootwarden.secret_key', '');
        $ancienne = (string) config('rootwarden.old_secret_key', '');
        $clair = '';

        if (! str_starts_with($valeur, 'totp:')) {
            $clair = $valeur;
        } else {
            $sousCourante = $cle !== '' ? self::dechiffreAvec($valeur, $cle) : '';
            if (self::ressembleAUnSecret($sousCourante)) {
                if (str_starts_with($valeur, 'totp:sodium:') || str_starts_with($valeur, 'totp:gcm:')) {
                    return null;
                }
                $clair = $sousCourante;
            } elseif ($ancienne !== '' && $ancienne !== $cle) {
                $clair = self::dechiffreAvec($valeur, $ancienne);
            }
        }

        if (! self::ressembleAUnSecret($clair)) {
            throw new \UnexpectedValueException('Secret TOTP illisible sous SECRET_KEY comme sous OLD_SECRET_KEY');
        }

        $nouveau = self::chiffre($clair);
        if (self::dechiffreAvec($nouveau, $cle) !== $clair) {
            throw new \UnexpectedValueException('Rechiffrement TOTP non relu a l\'identique');
        }

        return $nouveau;
    }

    /** Un secret TOTP est du base32 (RFC 4648), avec un eventuel bourrage. */
    private static function ressembleAUnSecret(string $clair): bool
    {
        return $clair !== '' && preg_match('/^[A-Z2-7]+=*$/i', $clair) === 1;
    }

    /** Dechiffre un blob prefixe avec UNE cle ; vide si la cle ne l'ouvre pas. */
    private static function dechiffreAvec(string $valeur, string $cle): string
    {
        if (str_starts_with($valeur, 'totp:sodium:')) {
            return self::dechiffreSodium(substr($valeur, strlen('totp:sodium:')), $cle);
        }
        if (str_starts_with($valeur, 'totp:gcm:')) {
            return self::dechiffreGcm(substr($valeur, strlen('totp:gcm:')), $cle);
        }
        if (str_starts_with($valeur, 'totp:aes:')) {
            return self::dechiffreCbc(substr($valeur, strlen('totp:aes:')), $cle);
        }

        // Prefixe inconnu : vide par securite, jamais la valeur brute.
        return '';
    }

    /**
     * Cle brute de n octets, pour la RELECTURE. Tolerante a une cle mal formee
     * (retrocompatibilite, voir `CleSecrete::pourLecture`), qui le signale.
     */
    private static function cleBrute(string $cleHex, int $octets): string
    {
        return CleSecrete::pourLecture($cleHex, $octets);
    }

    private static function dechiffreSodium(string $b64, string $cleHex): string
    {
        $donnees = base64_decode($b64, true);
        if ($donnees === false || strlen($donnees) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            return '';
        }

        $nonce   = substr($donnees, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $chiffre = substr($donnees, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $brute   = self::cleBrute($cleHex, SODIUM_CRYPTO_SECRETBOX_KEYBYTES);

        // Cle derivee HKDF d'abord, puis cle brute : des secrets anterieurs a
        // l'introduction du HKDF existent encore en base.
        foreach ([hash_hkdf('sha256', $brute, 32, self::HKDF_INFO), $brute] as $cle) {
            $clair = @sodium_crypto_secretbox_open($chiffre, $nonce, $cle);
            if ($clair !== false) {
                return $clair;
            }
        }

        return '';
    }

    private static function dechiffreGcm(string $b64, string $cleHex): string
    {
        $donnees = base64_decode($b64, true);
        if ($donnees === false || strlen($donnees) <= 28) {
            return '';
        }

        $iv      = substr($donnees, 0, 12);
        $tag     = substr($donnees, 12, 16);
        $chiffre = substr($donnees, 28);
        $cle     = hash_hkdf('sha256', self::cleBrute($cleHex, 32), 32, self::HKDF_INFO);

        $clair = openssl_decrypt($chiffre, 'AES-256-GCM', $cle, OPENSSL_RAW_DATA, $iv, $tag);

        return $clair === false ? '' : $clair;
    }

    /** CBC non authentifie : historique, lecture seule, jamais en ecriture. */
    private static function dechiffreCbc(string $b64, string $cleHex): string
    {
        $donnees = base64_decode($b64, true);
        if ($donnees === false || strlen($donnees) <= 16) {
            return '';
        }

        $iv      = substr($donnees, 0, 16);
        $chiffre = substr($donnees, 16);
        $brute   = self::cleBrute($cleHex, 32);

        foreach ([hash_hkdf('sha256', $brute, 32, self::HKDF_INFO), $brute] as $cle) {
            $clair = openssl_decrypt($chiffre, 'AES-256-CBC', $cle, OPENSSL_RAW_DATA, $iv);
            if ($clair !== false) {
                return $clair;
            }
        }

        return '';
    }
}
