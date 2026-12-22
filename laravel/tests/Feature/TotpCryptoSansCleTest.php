<?php

namespace Tests\Feature;

use App\Support\TotpCrypto;
use Tests\TestCase;

/**
 * Sans `SECRET_KEY`, chiffrer un secret TOTP doit ECHOUER, pas rendre le
 * clair (audit n°2, M63) : un secret stocke en clair ne se verrait nulle part.
 */
class TotpCryptoSansCleTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';

    public function test_TEMOIN_avec_une_cle_le_secret_est_chiffre_et_relu(): void
    {
        config(['rootwarden.secret_key' => str_repeat('ef', 32)]);

        $chiffre = TotpCrypto::chiffre(self::SECRET);

        $this->assertStringNotContainsString(self::SECRET, $chiffre);
        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($chiffre));
    }

    public function test_sans_cle_le_chiffrement_leve_au_lieu_de_rendre_le_clair(): void
    {
        config(['rootwarden.secret_key' => '']);

        try {
            $rendu = TotpCrypto::chiffre(self::SECRET);
        } catch (\RuntimeException) {
            $this->addToAssertionCount(1);

            return;
        }

        $this->fail('chiffre() sans cle a rendu « ' . $rendu . ' » au lieu de lever');
    }
}
