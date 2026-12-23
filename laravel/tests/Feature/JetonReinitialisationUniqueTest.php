<?php

namespace Tests\Feature;

use App\Services\ReinitialisationMotDePasse;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Le jeton de reinitialisation : a usage UNIQUE, EXPIRANT, et consomme
 * atomiquement.
 *
 *   M104  filtre `used_at IS NULL` retire de `valide()`  -> un jeton deja servi resservait ;
 *   M105  filtre d'expiration retire                     -> un jeton perime servait ;
 *   M106  `consomme()` retire apres le succes            -> le meme lien resservait ;
 *   M107  quota de demandes neutralise.
 * Aucune de ces quatre mutations ne faisait rougir la suite.
 *
 * Audit n°2, L4-12 : `valide()` puis `reinitialise()` puis `consomme()` laissait
 * deux soumissions simultanees reussir toutes les deux ; et aucun quota ne
 * bornait les liens envoyes a UN compte depuis plusieurs adresses.
 */
class JetonReinitialisationUniqueTest extends TestCase
{
    private const UID = 31;
    private const NOUVEAU = 'Un-Tout-Nouveau-Secret-2027#';

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        Schema::create('password_reset_tokens', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('token_hash', 255);
            $t->dateTime('expires_at');
            $t->dateTime('used_at')->nullable();
            $t->string('ip_address', 45)->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
            $t->dateTime('password_updated_at')->nullable();
            $t->date('password_expires_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
        });
        Schema::create('password_history', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('password_hash', 255);
            $t->dateTime('changed_at')->useCurrent();
        });
        foreach (['active_sessions', 'remember_tokens'] as $table) {
            Schema::create($table, function (Blueprint $t) {
                $t->increments('id');
                $t->integer('user_id');
                $t->string('session_id', 128)->nullable();
            });
        }
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        DB::table('users')->insert(['id' => self::UID, 'name' => 'titulaire', 'email' => 'titulaire@societe.test',
            'password' => password_hash('Ancien-Mot-De-Passe-2026!', PASSWORD_BCRYPT, ['cost' => 4])]);
        config(['rootwarden.bcrypt_cost' => 4, 'rootwarden.mot_de_passe.cout' => 4,
            'rootwarden.mot_de_passe.hibp' => false, 'mail.default' => 'array', 'app.url' => 'https://portail.exemple.test']);
    }

    protected function tearDown(): void
    {
        foreach (['user_logs', 'remember_tokens', 'active_sessions', 'password_history', 'users', 'password_reset_tokens'] as $t) {
            Schema::dropIfExists($t);
        }
        parent::tearDown();
    }

    private function service(): ReinitialisationMotDePasse
    {
        return app(ReinitialisationMotDePasse::class);
    }

    private function hache(): string
    {
        return (string) DB::table('users')->where('id', self::UID)->value('password');
    }

    private function applique(string $jeton, string $mdp = self::NOUVEAU)
    {
        return $this->post('/reinitialiser', ['uid' => self::UID, 'jeton' => $jeton,
            'mot_de_passe' => $mdp, 'confirmation' => $mdp]);
    }

    public function test_TEMOIN_un_jeton_frais_reinitialise(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');

        $this->applique($jeton)->assertRedirect(route('connexion'));

        $this->assertTrue(password_verify(self::NOUVEAU, $this->hache()));
    }

    public function test_le_meme_lien_ne_sert_pas_deux_fois(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        $this->applique($jeton)->assertRedirect(route('connexion'));
        $apresPremier = $this->hache();

        $this->applique($jeton, 'Encore-Un-Autre-Secret-2028$')
            ->assertRedirect(route('reinit.demander'))->assertSessionHas('erreur', __('reinit.jeton_invalide'));

        $this->assertSame($apresPremier, $this->hache(), 'le lien a servi une seconde fois (M106)');
    }

    public function test_un_succes_invalide_aussi_les_AUTRES_liens_du_compte(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        // `emet()` eteint les liens precedents : un second lien VIVANT ne nait
        // que d'une course entre deux emissions, ou d'une ligne d'avant la
        // regle. Il est pose ici directement.
        $autre = bin2hex(random_bytes(32));
        DB::table('password_reset_tokens')->insert(['user_id' => self::UID,
            'token_hash' => password_hash($autre, PASSWORD_BCRYPT, ['cost' => 4]),
            'expires_at' => now()->addHour(), 'created_at' => now()->subMinute()]);

        $this->applique($jeton)->assertRedirect(route('connexion'));
        $apres = $this->hache();

        $this->applique($autre, 'Encore-Un-Autre-Secret-2028$')
            ->assertSessionHas('erreur', __('reinit.jeton_invalide'));
        $this->assertSame($apres, $this->hache(), 'un autre lien vivant du meme compte sert encore (M106)');
    }

    public function test_un_jeton_deja_marque_utilise_est_refuse(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        DB::table('password_reset_tokens')->update(['used_at' => now()]);
        $avant = $this->hache();

        $this->assertNull($this->service()->valide(self::UID, $jeton), 'valide() accepte un jeton deja servi (M104)');
        $this->applique($jeton)->assertSessionHas('erreur', __('reinit.jeton_invalide'));

        $this->assertSame($avant, $this->hache(), 'un jeton deja utilise a resservi (M104)');
    }

    public function test_un_jeton_expire_est_refuse(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        DB::table('password_reset_tokens')->update(['expires_at' => now()->subMinute()]);
        $avant = $this->hache();

        $this->assertNull($this->service()->valide(self::UID, $jeton), 'valide() accepte un jeton perime (M105)');
        $this->applique($jeton)->assertSessionHas('erreur', __('reinit.jeton_invalide'));

        $this->assertSame($avant, $this->hache(), 'un jeton perime a servi (M105)');
    }

    public function test_une_soumission_concurrente_perd_la_course(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        $avant = $this->hache();

        // La course, rendue deterministe : l'autre soumission consomme le jeton
        // juste APRES que celle-ci l'a lu comme valide, et AVANT qu'elle reserve.
        $fait = false;
        DB::listen(function ($q) use (&$fait) {
            if (! $fait && str_starts_with(strtolower($q->sql), 'select')
                && str_contains($q->sql, 'password_reset_tokens') && str_contains($q->sql, 'token_hash')) {
                $fait = true;
                DB::table('password_reset_tokens')->update(['used_at' => now()]);
            }
        });

        $this->applique($jeton)
            ->assertRedirect(route('reinit.demander'))->assertSessionHas('erreur', __('reinit.jeton_invalide'));

        $this->assertTrue($fait, 'temoin : la lecture du jeton a bien eu lieu');
        $this->assertSame($avant, $this->hache(), 'deux soumissions simultanees ont reussi toutes les deux');
    }

    public function test_la_reservation_ne_reussit_qu_UNE_fois(): void
    {
        $this->service()->emet(self::UID, '127.0.0.1');
        $id = (int) DB::table('password_reset_tokens')->value('id');

        // Les deux requetes simultanees ont passe `valide()` : seule la premiere
        // reservation l'emporte, la seconde trouve zero ligne.
        $this->assertTrue($this->service()->reserve(self::UID, $id));
        $this->assertFalse($this->service()->reserve(self::UID, $id));
    }

    public function test_un_refus_de_la_politique_laisse_le_jeton_utilisable(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');

        $this->applique($jeton, 'court')->assertRedirect();
        $this->assertNull(DB::table('password_reset_tokens')->value('used_at'),
            'la reservation n\'a pas ete annulee par le refus de la politique');

        $this->applique($jeton)->assertRedirect(route('connexion'));
        $this->assertTrue(password_verify(self::NOUVEAU, $this->hache()));
    }

    public function test_le_quota_de_demandes_par_adresse_est_applique(): void
    {
        for ($i = 0; $i < ReinitialisationMotDePasse::DEMANDES_MAX; $i++) {
            $this->assertTrue($this->service()->autorise('198.51.100.9'));
        }

        $this->assertFalse($this->service()->autorise('198.51.100.9'), 'le quota par adresse ne borne rien (M107)');
        $this->assertTrue($this->service()->autorise('198.51.100.10'), 'temoin : une autre adresse passe');
    }

    public function test_un_meme_compte_ne_recoit_pas_plus_de_liens_que_son_quota(): void
    {
        for ($i = 0; $i < 6; $i++) {
            $this->post('/mot-de-passe-oublie', ['email' => 'titulaire@societe.test'], ['REMOTE_ADDR' => '198.51.100.' . (20 + $i)]);
        }

        $this->assertSame(3, DB::table('password_reset_tokens')->where('user_id', self::UID)->count(),
            'des liens en serie vers un meme compte, depuis plusieurs adresses');
    }

    /**
     * Audit n°3 : dans la transaction de la reinitialisation, une trace impossible
     * etait avalee. Si l'erreur avait deja tout annule en base (interblocage), la
     * page annoncait « mot de passe pose » pour un mot de passe inchange.
     */
    public function test_sans_trace_ni_mot_de_passe_ni_jeton_ne_changent(): void
    {
        $jeton = $this->service()->emet(self::UID, '127.0.0.1');
        $avant = $this->hache();
        Schema::rename('user_logs', 'user_logs_absente');

        $this->applique($jeton)->assertStatus(500);

        $this->assertSame($avant, $this->hache());
        Schema::rename('user_logs_absente', 'user_logs');
        $this->applique($jeton)->assertRedirect(route('connexion'));
        $this->assertTrue(password_verify(self::NOUVEAU, $this->hache()), 'le jeton sert encore');
    }
}
