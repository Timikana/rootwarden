<?php

namespace Tests\Feature;

use App\Support\EmpreinteMotDePasse;
use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use OTPHP\TOTP as OtpHp;
use Tests\TestCase;

/**
 * Une connexion a moitie faite ne survit pas a un changement de mot de passe —
 * audit du 2026-11-24, AUTH-7.
 *
 * `compte_temporaire` (premier facteur franchi, second en attente) n'est pas
 * dans `active_sessions` : la purge d'un changement de mot de passe ne le
 * touchait pas, et `SecondFacteurController` ne relisait que `active`. Qui avait
 * saisi l'ANCIEN mot de passe finissait sa connexion apres le changement.
 */
class DemiConnexionPerimeeTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 5;

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('ab', 32)]);
        Cache::flush();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name')->unique();
            $t->string('password');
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
        DB::table('users')->insert(['id' => self::ID, 'name' => 'cible', 'password' => '$2y$04$ancien-hache',
            'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('login_attempts');
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    /** La demi-connexion telle que `ConnexionController` la pose, sur l'ANCIEN hache. */
    private function demiConnexion(): static
    {
        return $this->withSession(['compte_temporaire' => [
            'id' => self::ID, 'nom' => 'cible', 'role' => 1,
            'empreinte' => EmpreinteMotDePasse::de('$2y$04$ancien-hache'),
        ]]);
    }

    private function code(): string
    {
        return OtpHp::createFromSecret(self::SECRET)->now();
    }

    public function test_TEMOIN_sans_changement_le_second_facteur_ouvre_la_session(): void
    {
        $this->demiConnexion()->post('/second-facteur', ['2fa_code' => $this->code()])
            ->assertRedirect(route('cgu'));
        $this->assertSame(self::ID, session('utilisateur_id'));
    }

    public function test_apres_un_changement_de_mot_de_passe_la_demi_connexion_meurt(): void
    {
        DB::table('users')->where('id', self::ID)->update(['password' => '$2y$04$nouveau-hache']);

        $this->demiConnexion()->post('/second-facteur', ['2fa_code' => $this->code()])
            ->assertRedirect(route('connexion'));
        $this->assertFalse(session()->has('utilisateur_id'),
            'une demi-connexion ouverte sous l\'ANCIEN mot de passe a abouti');
        $this->assertFalse(session()->has('compte_temporaire'));
    }

    public function test_l_enrolement_n_ecrit_rien_pour_une_demi_connexion_perimee(): void
    {
        DB::table('users')->where('id', self::ID)->update([
            'password' => '$2y$04$nouveau-hache', 'totp_secret' => null,
        ]);

        $this->demiConnexion()
            ->withSession(['enrolement_secret' => self::SECRET, 'enrolement_compte' => self::ID])
            ->post('/second-facteur/enrolement', ['2fa_code' => $this->code()])
            ->assertRedirect(route('connexion'));
        $this->assertNull(DB::table('users')->where('id', self::ID)->value('totp_secret'),
            'un second facteur a ete enrole par une demi-connexion perimee');
    }

    public function test_une_demi_connexion_SANS_empreinte_est_refusee(): void
    {
        // Les sessions ouvertes avant le deploiement n'en portent pas : elles
        // recommencent au premier facteur, rien de plus.
        $this->withSession(['compte_temporaire' => ['id' => self::ID, 'nom' => 'cible', 'role' => 1]])
            ->post('/second-facteur', ['2fa_code' => $this->code()])
            ->assertRedirect(route('connexion'));
    }
}
