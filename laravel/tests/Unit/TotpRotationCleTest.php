<?php

namespace Tests\Unit;

use App\Support\TotpCrypto;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * ROTATION DE SECRET_KEY : LE PORTAIL RELIT SOUS OLD_SECRET_KEY.
 *
 * La procedure de rotation pose SECRET_KEY = nouvelle cle et OLD_SECRET_KEY =
 * ancienne. Le portail ne lisait que la premiere : chaque secret TOTP chiffre
 * sous l'ancienne devenait illisible, donc chaque compte a double facteur
 * etait bloque. Mesure dans les deux sens : relecture avec l'ancienne cle
 * configuree, ECHEC sans elle (temoin) ; et l'ecriture n'emploie que la
 * nouvelle.
 */
class TotpRotationCleTest extends TestCase
{
    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    private const SECRET = 'JBSWY3DPEHPK3PXP';

    private function cles(string $nouvelle, string $ancienne = ''): void
    {
        config(['rootwarden.secret_key' => $nouvelle, 'rootwarden.old_secret_key' => $ancienne]);
    }

    private function chiffreSous(string $cle): string
    {
        $this->cles($cle);

        return TotpCrypto::chiffre(self::SECRET);
    }

    /** Un blob `totp:gcm:` sous la cle donnee, au format que le portail relit. */
    private static function gcmSous(string $cleHex): string
    {
        $cle = hash_hkdf('sha256', hex2bin($cleHex), 32, 'rootwarden-totp');
        $iv = str_repeat("\x01", 12);
        $tag = '';
        $chiffre = openssl_encrypt(self::SECRET, 'AES-256-GCM', $cle, OPENSSL_RAW_DATA, $iv, $tag, '', 16);

        return 'totp:gcm:' . base64_encode($iv . $tag . $chiffre);
    }

    #[Test]
    public function apres_rotation_un_secret_chiffre_sous_l_ancienne_cle_se_relit(): void
    {
        $blob = $this->chiffreSous(self::A);

        $this->cles(self::B, self::A);

        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($blob));
    }

    #[Test]
    public function temoin_sans_l_ancienne_cle_il_ne_se_relit_pas(): void
    {
        $blob = $this->chiffreSous(self::A);

        $this->cles(self::B);

        $this->assertSame('', TotpCrypto::dechiffre($blob));
    }

    #[Test]
    public function le_format_gcm_se_relit_aussi_sous_l_ancienne_cle(): void
    {
        $this->cles(self::B, self::A);
        $this->assertSame(self::SECRET, TotpCrypto::dechiffre(self::gcmSous(self::A)));

        $this->cles(self::B);
        $this->assertSame('', TotpCrypto::dechiffre(self::gcmSous(self::A)));
    }

    #[Test]
    public function la_nouvelle_cle_reste_lue_en_premier(): void
    {
        $blob = $this->chiffreSous(self::B);

        $this->cles(self::B, self::A);

        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($blob));
    }

    #[Test]
    public function l_ancienne_cle_vient_de_la_variable_old_secret_key_comme_au_backend(): void
    {
        $avant = $_SERVER['OLD_SECRET_KEY'] ?? null;
        $_SERVER['OLD_SECRET_KEY'] = self::A;
        try {
            $config = require config_path('rootwarden.php');
        } finally {
            if ($avant === null) {
                unset($_SERVER['OLD_SECRET_KEY']);
            } else {
                $_SERVER['OLD_SECRET_KEY'] = $avant;
            }
        }

        $this->assertSame(self::A, $config['old_secret_key']);
    }

    #[Test]
    public function pendant_la_rotation_on_ne_chiffre_que_sous_la_nouvelle_cle(): void
    {
        $this->cles(self::B, self::A);
        $blob = TotpCrypto::chiffre(self::SECRET);

        $this->cles(self::A);
        $this->assertSame('', TotpCrypto::dechiffre($blob), "chiffre sous l'ancienne cle");

        $this->cles(self::B);
        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($blob));
    }
}
