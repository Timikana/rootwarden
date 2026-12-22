<?php

namespace Tests\Feature;

use App\Services\Totp;
use App\Support\TotpCrypto;
use Illuminate\Support\Facades\Cache;
use OTPHP\TOTP as OtpHp;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * La tolerance TOTP est d'UNE periode de part et d'autre (audit n°2, L4-15).
 * L'elargir a deux (M57) ne faisait rougir aucun test : un code vieux de
 * deux minutes aurait servi.
 */
class TotpToleranceTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 78;

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('cd', 32)]);
        Cache::flush();
    }

    /**
     * Le code d'une fenetre DECALEE de `$periodes`, verifie aussitot. On evite
     * les deux dernieres secondes d'une fenetre : franchir la frontiere entre
     * le calcul et la verification decalerait le code d'une periode.
     */
    private function verifieDecale(int $periodes): string
    {
        if (time() % 30 >= 28) {
            sleep(3);
        }
        $code = OtpHp::createFromSecret(self::SECRET)->at(time() + 30 * $periodes);

        return app(Totp::class)->verifie(self::ID, TotpCrypto::chiffre(self::SECRET), $code);
    }

    /** @return array<string, array{int}> */
    public static function admis(): array
    {
        return ['periode precedente' => [-1], 'periode courante' => [0], 'periode suivante' => [1]];
    }

    #[DataProvider('admis')]
    public function test_TEMOIN_une_periode_d_ecart_est_admise(int $periodes): void
    {
        $this->assertSame('ok', $this->verifieDecale($periodes));
    }

    /** @return array<string, array{int}> */
    public static function refuses(): array
    {
        return ['deux periodes avant' => [-2], 'deux periodes apres' => [2], 'trois periodes avant' => [-3]];
    }

    #[DataProvider('refuses')]
    public function test_deux_periodes_d_ecart_sont_refusees(int $periodes): void
    {
        $this->assertSame('invalide', $this->verifieDecale($periodes), 'M57 : la fenetre TOTP est elargie');
    }
}
