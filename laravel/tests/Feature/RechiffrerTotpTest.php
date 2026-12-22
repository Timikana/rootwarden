<?php

namespace Tests\Feature;

use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * `rootwarden:rechiffrer-totp` — audit n°2, L3-01.
 *
 * La rotation de SECRET_KEY ne pouvait pas se terminer cote portail : les
 * secrets TOTP se relisaient sous OLD_SECRET_KEY, mais rien ne les reecrivait.
 * Mesure de bout en bout : apres --appliquer, OLD_SECRET_KEY retiree, chaque
 * secret se relit encore ; le temoin (sans --appliquer) ne se relit plus.
 */
class RechiffrerTotpTest extends TestCase
{
    private const A = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const B = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
    private const SECRET = 'JBSWY3DPEHPK3PXP';

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('totp_secret', 512)->nullable();
        });
    }

    private function cles(string $nouvelle, string $ancienne = ''): void
    {
        config(['rootwarden.secret_key' => $nouvelle, 'rootwarden.old_secret_key' => $ancienne]);
    }

    /** Pose un compte dont le secret est chiffre sous $cle ; rend son id. */
    private function compteSous(string $cle, string $nom = 'alice'): int
    {
        $this->cles($cle);

        return DB::table('users')->insertGetId(['name' => $nom, 'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);
    }

    private function lance(bool $appliquer): array
    {
        $code = Artisan::call('rootwarden:rechiffrer-totp', $appliquer ? ['--appliquer' => true] : []);

        return [$code, Artisan::output()];
    }

    private function secretDe(int $id): string
    {
        return (string) DB::table('users')->where('id', $id)->value('totp_secret');
    }

    #[Test]
    public function apres_application_l_ancienne_cle_devient_inutile(): void
    {
        $id = $this->compteSous(self::A);
        $this->cles(self::B, self::A);

        [$code, $sortie] = $this->lance(true);

        $this->assertSame(0, $code, $sortie);
        $this->assertStringContainsString('1 a rechiffrer, 1 rechiffree(s)', $sortie);
        $this->cles(self::B);
        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($this->secretDe($id)));
    }

    #[Test]
    public function temoin_la_simulation_n_ecrit_rien(): void
    {
        $id = $this->compteSous(self::A);
        $avant = $this->secretDe($id);
        $this->cles(self::B, self::A);

        [$code, $sortie] = $this->lance(false);

        $this->assertSame(0, $code, $sortie);
        $this->assertStringContainsString('1 a rechiffrer, 0 rechiffree(s) (SIMULATION', $sortie);
        $this->assertSame($avant, $this->secretDe($id));
        $this->cles(self::B);
        $this->assertSame('', TotpCrypto::dechiffre($this->secretDe($id)), 'sans rechiffrement, l\'ancienne cle reste necessaire');
    }

    #[Test]
    public function une_seconde_passe_n_a_plus_rien_a_faire(): void
    {
        $this->compteSous(self::A);
        $this->cles(self::B, self::A);
        $this->lance(true);

        [$code, $sortie] = $this->lance(false);

        $this->assertSame(0, $code, $sortie);
        $this->assertStringContainsString('0 a rechiffrer', $sortie);
    }

    #[Test]
    public function un_secret_deja_sous_la_nouvelle_cle_n_est_pas_reecrit(): void
    {
        $id = $this->compteSous(self::B);
        $avant = $this->secretDe($id);
        $this->cles(self::B, self::A);

        [$code, $sortie] = $this->lance(true);

        $this->assertSame(0, $code, $sortie);
        $this->assertSame($avant, $this->secretDe($id));
    }

    #[Test]
    public function le_clair_historique_est_chiffre(): void
    {
        $this->cles(self::B);
        $id = DB::table('users')->insertGetId(['name' => 'bob', 'totp_secret' => self::SECRET]);

        [$code] = $this->lance(true);

        $this->assertSame(0, $code);
        $this->assertStringStartsWith('totp:', $this->secretDe($id));
        $this->assertSame(self::SECRET, TotpCrypto::dechiffre($this->secretDe($id)));
    }

    #[Test]
    public function une_valeur_illisible_est_nommee_et_jamais_touchee(): void
    {
        $id = $this->compteSous(self::A);
        $avant = $this->secretDe($id);
        $this->cles(self::B);   // l'ancienne cle n'est PAS fournie

        [$code, $sortie] = $this->lance(true);

        $this->assertSame(2, $code, $sortie);
        $this->assertStringContainsString("id={$id} : illisible", $sortie);
        $this->assertSame($avant, $this->secretDe($id));
    }

    #[Test]
    public function une_cle_courante_non_conforme_arrete_tout(): void
    {
        $id = $this->compteSous(self::A);
        $avant = $this->secretDe($id);
        $this->cles('pas-une-cle-hexadecimale', self::A);

        [$code] = $this->lance(true);

        $this->assertSame(3, $code);
        $this->assertSame($avant, $this->secretDe($id));
    }
}
