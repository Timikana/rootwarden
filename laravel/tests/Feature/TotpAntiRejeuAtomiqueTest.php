<?php

namespace Tests\Feature;

use App\Services\Totp;
use App\Support\TotpCrypto;
use Illuminate\Support\Facades\Cache;
use OTPHP\TOTP as OtpHp;
use Tests\TestCase;

/**
 * La garde anti-rejeu TOTP resiste a deux requetes PARALLELES — audit du
 * 2026-11-24, AUTH-11 (c).
 *
 * Elle lisait la derniere fenetre consommee puis l'ecrivait : deux requetes
 * portant le meme code lisaient toutes deux l'ancienne valeur avant que l'une
 * n'ecrive, et le code servait deux fois. Le parallelisme se simule ici en
 * effacant la cle LUE entre les deux appels — exactement ce que voit la seconde
 * requete quand elle lit avant l'ecriture de la premiere.
 */
class TotpAntiRejeuAtomiqueTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 77;

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('ab', 32)]);
        Cache::flush();
    }

    private function verifie(string $code): string
    {
        return app(Totp::class)->verifie(self::ID, TotpCrypto::chiffre(self::SECRET), $code);
    }

    public function test_TEMOIN_un_rejeu_sequentiel_est_refuse(): void
    {
        $code = OtpHp::createFromSecret(self::SECRET)->now();
        $this->assertSame('ok', $this->verifie($code));
        $this->assertSame('rejeu', $this->verifie($code));
    }

    public function test_deux_requetes_paralleles_ne_consomment_pas_deux_fois_le_meme_code(): void
    {
        $code = OtpHp::createFromSecret(self::SECRET)->now();
        $this->assertSame('ok', $this->verifie($code));

        // La seconde requete a lu AVANT l'ecriture de la premiere.
        Cache::forget('totp:derniere_fenetre:' . self::ID);

        $this->assertSame('rejeu', $this->verifie($code),
            'le meme code a ouvert deux fois : la garde lit puis ecrit sans verrou');
    }
}
