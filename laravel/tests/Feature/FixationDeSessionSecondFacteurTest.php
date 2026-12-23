<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use App\Support\EmpreinteMotDePasse;
use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use OTPHP\TOTP as OtpHp;
use Tests\TestCase;

/**
 * Fixation de session a l'etape du second facteur (audit n°2, M42).
 *
 * Un identifiant de session connu d'avance (pose par un tiers) ne doit pas
 * devenir, apres le TOTP, celui d'une session authentifiee. Retirer le
 * `regenerate()` de `ouvreLaSession` laissait la suite verte.
 */
class FixationDeSessionSecondFacteurTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 6;

    private string $fixe;

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('ab', 32), 'rootwarden.bcrypt_cost' => 4]);
        Cache::flush();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name')->unique();
            $t->string('password')->default('x');
            $t->integer('role_id')->default(1);
            $t->boolean('active')->default(true);
            $t->text('totp_secret')->nullable();
            $t->boolean('force_password_change')->default(false);
            $t->date('password_expires_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
        });
        Schema::create('login_attempts', function (Blueprint $t) {
            $t->increments('id');
            $t->string('ip_address')->nullable();
            $t->string('username')->nullable();
            $t->boolean('success')->default(false);
            $t->string('step')->nullable();
            $t->dateTime('attempted_at')->nullable();
        });
        DB::table('users')->insert(['id' => self::ID, 'name' => 'cible', 'role_id' => 1,
            'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldIgnoreMissing();
        });

        // La demi-connexion vit sous un identifiant CONNU D'AVANCE.
        $this->fixe = Str::random(40);
        $store = app('session')->driver();
        $store->setId($this->fixe);
        $store->put('compte_temporaire', ['id' => self::ID, 'nom' => 'cible', 'role' => 1,
            'memoriser' => false, 'empreinte' => EmpreinteMotDePasse::de('x')]);
        $store->save();
    }

    protected function tearDown(): void
    {
        foreach (['login_attempts', 'users'] as $t) {
            Schema::dropIfExists($t);
        }
        parent::tearDown();
    }

    public function test_l_identifiant_connu_d_avance_n_ouvre_pas_la_session(): void
    {
        $cookie = (string) config('session.cookie');

        $this->withCookie($cookie, $this->fixe)
            ->post('/second-facteur', ['2fa_code' => OtpHp::createFromSecret(self::SECRET)->now()])
            ->assertRedirect(route('cgu'));

        $this->assertNotSame($this->fixe, app('session')->driver()->getId(),
            'la session authentifiee porte l\'identifiant fixe par un tiers');

        // Le tiers rejoue l'identifiant qu'il avait fixe : rien n'est ouvert.
        $this->flushSession();
        $this->withCookie($cookie, $this->fixe)->get('/accueil')->assertRedirect(route('connexion'));
    }
}
