<?php

namespace Tests\Feature;

use App\Services\JetonMemorisation;
use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use OTPHP\TOTP as OtpHp;
use Tests\TestCase;

/**
 * « Se souvenir de moi » EMET son cookie — audit du 2026-11-24, AUTH-10 /
 * BUG-PHP-1.
 *
 * `SecondFacteurController::ouvreLaSession` lisait `$temporaire['memoriser']`
 * alors que `$temporaire` n'existait pas dans la methode : la case cochee
 * n'emettait jamais rien. Aucun test ne mesurait l'emission.
 *
 * Et ce que sa reparation aurait ouvert, mesure ici aussi : un jeton presente
 * pour un compte SANS second facteur ne mene plus a l'enrolement.
 */
class MemorisationEmiseTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 5;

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
        Schema::create('remember_tokens', function (Blueprint $t) {
            $t->integer('user_id')->primary();
            $t->string('token_hash');
            $t->dateTime('expires_at');
        });
        DB::table('users')->insert(['id' => self::ID, 'name' => 'cible',
            'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);
    }

    protected function tearDown(): void
    {
        foreach (['remember_tokens', 'login_attempts', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function soumet(bool $memoriser)
    {
        return $this->withSession(['compte_temporaire' => [
            'id' => self::ID, 'nom' => 'cible', 'role' => 1, 'memoriser' => $memoriser,
            'empreinte' => \App\Support\EmpreinteMotDePasse::de('x'),
        ]])->post('/second-facteur', ['2fa_code' => OtpHp::createFromSecret(self::SECRET)->now()]);
    }

    public function test_la_case_cochee_EMET_le_cookie_et_le_jeton(): void
    {
        $reponse = $this->soumet(true);

        $reponse->assertRedirect(route('cgu'));
        $reponse->assertCookie(JetonMemorisation::COOKIE);
        $this->assertSame(1, DB::table('remember_tokens')->where('user_id', self::ID)->count(),
            'aucun jeton en base : « se souvenir de moi » n\'emet rien');
    }

    public function test_la_case_decochee_n_emet_RIEN(): void
    {
        // Contre-cas : sans lui, une emission INCONDITIONNELLE passerait le
        // test precedent.
        $reponse = $this->soumet(false);

        $reponse->assertRedirect(route('cgu'));
        $reponse->assertCookieMissing(JetonMemorisation::COOKIE);
        $this->assertSame(0, DB::table('remember_tokens')->count());
    }

    public function test_le_cookie_porte_ses_attributs_de_securite(): void
    {
        $cookie = collect($this->soumet(true)->headers->getCookies())
            ->first(fn ($c) => $c->getName() === JetonMemorisation::COOKIE);

        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isSecure());
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertSame('strict', strtolower((string) $cookie->getSameSite()));
        $this->assertGreaterThan(time() + 29 * 86400, $cookie->getExpiresTime());
    }

    public function test_un_jeton_d_un_compte_SANS_second_facteur_ne_mene_PAS_a_l_enrolement(): void
    {
        DB::table('users')->where('id', self::ID)->update(['totp_secret' => null]);
        $cookie = app(JetonMemorisation::class)->emet(self::ID);

        $reponse = $this->withCookie(JetonMemorisation::COOKIE, $cookie)->get('/accueil');

        $reponse->assertRedirect(route('connexion'));
        $this->assertFalse(session()->has('compte_temporaire'),
            'le cookie a ouvert l\'etape d\'enrolement : un TOTP se poserait sans mot de passe');
        $this->assertSame(0, DB::table('remember_tokens')->count(), 'le jeton refuse doit etre detruit');
    }
}
