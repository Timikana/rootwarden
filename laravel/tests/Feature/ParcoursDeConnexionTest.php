<?php

namespace Tests\Feature;

use App\Services\JetonMemorisation;
use App\Support\DecisionRestauration;
use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use OTPHP\TOTP as OtpHp;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * La connexion DE BOUT EN BOUT (audit n°3, P1-02, P1-06, P1-07, P1-09, P1-10) :
 * chaque piece etait testee seule, pas leur enchainement.
 */
class ParcoursDeConnexionTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const MDP = 'Un-Mot-De-Passe-2026!';
    private const ID = 5;

    /** Ce qu'envoie le `fetch` d'une page du portail qui ne demande rien. */
    private const SCRIPT = ['Accept' => '*/*', 'Sec-Fetch-Dest' => 'empty'];

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('ab', 32), 'rootwarden.mot_de_passe.cout' => 5,
            'rootwarden.bcrypt_cost' => 5, 'rootwarden.mot_de_passe.expiration_jours' => 0]);
        Cache::flush();
        Http::fake(['*' => Http::response(['success' => true])]);
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            foreach (['name', 'email', 'company', 'password', 'totp_secret'] as $c) {
                $t->string($c, 255)->nullable();
            }
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
            $t->integer('failed_attempts')->default(0);
            foreach (['locked_until', 'last_failed_login_at', 'password_updated_at', 'created_at'] as $c) {
                $t->dateTime($c)->nullable();
            }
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
        Schema::create('active_sessions', function (Blueprint $t) {
            $t->string('session_id')->primary();
            $t->integer('user_id');
            $t->string('ip_address')->nullable();
            $t->string('user_agent')->nullable();
            $t->dateTime('last_activity')->nullable();
        });
    }

    protected function compte(array $plus = []): void
    {
        DB::table('users')->insert($plus + ['id' => self::ID, 'name' => 'titulaire',
            'password' => password_hash(self::MDP, PASSWORD_BCRYPT, ['cost' => 5]),
            'password_updated_at' => '2026-01-02 03:04:05',
            'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);
    }

    private function code(): string
    {
        return OtpHp::createFromSecret(self::SECRET)->now();
    }

    /* ── P1-02 : le cout bcrypt change, la connexion passe quand meme ── */

    /** @return iterable<string, array{int}> */
    public static function couts(): iterable
    {
        yield 'temoin : cout courant' => [5];
        yield 'cout ancien' => [4];
    }

    #[DataProvider('couts')]
    public function test_la_connexion_aboutit_du_premier_coup_quel_que_soit_le_cout_du_hache(int $cout): void
    {
        $this->compte(['password' => password_hash(self::MDP, PASSWORD_BCRYPT, ['cost' => $cout])]);

        $this->post('/connexion', ['username' => 'titulaire', 'password' => self::MDP, 'memorisation' => '1'])
            ->assertRedirect(route('second-facteur'));
        $this->post('/second-facteur', ['2fa_code' => $this->code()])
            ->assertRedirect(route('cgu'))->assertCookie(JetonMemorisation::COOKIE);

        $this->assertSame(self::ID, session('utilisateur_id'));
        $ligne = DB::table('users')->where('id', self::ID)->first();
        $this->assertStringStartsWith('$2y$05$', $ligne->password);
        $this->assertSame('2026-01-02 03:04:05', $ligne->password_updated_at, 'le mot de passe n\'a pas change');
    }

    /* ── P1-06 : la page de connexion dit ce qu'on lui confie ── */

    public function test_la_page_de_connexion_rend_ses_trois_messages(): void
    {
        $this->withSession(['succes' => 'CONFIRMATION-REINIT', 'message' => 'CONFIRMATION-EFFACEMENT'])
            ->get('/connexion')->assertSee('CONFIRMATION-REINIT')->assertSee('CONFIRMATION-EFFACEMENT')
            ->assertDontSee(__('auth.session_fermee'));
        $this->get('/connexion?expiree=1')->assertSee(__('auth.session_fermee'));
    }

    /* ── P1-07 : un script recoit un refus lisible, jamais une page ── */

    public function test_un_compte_suspendu_repond_401_au_script_et_redirige_la_navigation(): void
    {
        $this->compte(['active' => 0]);
        $session = ['utilisateur_id' => self::ID, 'role_id' => 1];

        $this->withSession($session)->get('/api/gateway/test', self::SCRIPT)
            ->assertStatus(401)->assertJson(['success' => false, 'session_expiree' => true]);
        $this->withSession($session)->get('/accueil')->assertRedirect(route('connexion', ['expiree' => 1]));
    }

    public function test_une_session_expiree_avec_memorisation_repond_401_au_script_et_restaure_la_navigation(): void
    {
        $this->compte();
        $cookie = app(JetonMemorisation::class)->emet(self::ID);

        $this->withCookie(JetonMemorisation::COOKIE, $cookie)->get('/api/gateway/test', self::SCRIPT)
            ->assertStatus(401)->assertJson(['session_expiree' => true]);
        $this->withCookie(JetonMemorisation::COOKIE, $cookie)->get('/accueil')
            ->assertRedirect(route('second-facteur'));
    }

    /* ── P1-09 : l'appareil evince ne casse pas celui qui l'a remplace ── */

    public function test_le_retour_d_un_appareil_evince_laisse_le_jeton_du_nouveau(): void
    {
        $this->compte();
        $jetons = app(JetonMemorisation::class);
        $ancien = $jetons->emet(self::ID);
        $nouveau = $jetons->emet(self::ID);

        $this->withCookie(JetonMemorisation::COOKIE, $ancien)->get('/accueil')
            ->assertRedirect()->assertCookieExpired(JetonMemorisation::COOKIE);

        $this->assertSame(DecisionRestauration::Defi, $jetons->decide($nouveau));
    }

    public function test_un_jeton_mort_est_toujours_retire(): void
    {
        $this->compte();
        $cookie = app(JetonMemorisation::class)->emet(self::ID);
        DB::table('remember_tokens')->update(['expires_at' => '2020-01-01 00:00:00']);

        $this->withCookie(JetonMemorisation::COOKIE, $cookie)->get('/accueil');

        $this->assertSame(0, DB::table('remember_tokens')->count());
    }

    /* ── P1-10 : sans cle conforme, l'enrolement dit pourquoi ── */

    public function test_une_cle_secrete_non_conforme_s_explique_a_l_enrolement(): void
    {
        $this->compte(['totp_secret' => null]);
        config(['rootwarden.secret_key' => 'pas-une-cle-hexadecimale']);
        Log::spy();
        $temporaire = ['id' => self::ID, 'nom' => 'titulaire', 'role' => 1,
            'empreinte' => \App\Support\EmpreinteMotDePasse::de(DB::table('users')->value('password'))];

        $this->withSession(['compte_temporaire' => $temporaire, 'enrolement_secret' => self::SECRET,
            'enrolement_compte' => self::ID])->from('/second-facteur/enrolement')
            ->post('/second-facteur/enrolement', ['2fa_code' => $this->code()])
            ->assertRedirect('/second-facteur/enrolement')
            ->assertSessionHasErrors(['2fa_code' => __('auth.erreur_cle_secrete')]);

        $this->assertNull(DB::table('users')->value('totp_secret'));
        Log::shouldHaveReceived('critical')->once();
    }
}
