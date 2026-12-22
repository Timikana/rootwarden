<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use App\Services\StepUp;
use Tests\Doubles\StepUpFictif;
use App\Support\AdresseDesCourriels;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Les liens envoyes par courriel sont batis sur `APP_URL`, jamais sur l'hote
 * de la requete — audit du 2026-11-24, INJ-1.
 *
 * `route()` en contexte de requete prend l'en-tete `Host` : un demandeur qui
 * posait `Host: attaquant.example` sur « mot de passe oublie » faisait partir,
 * vers la boite de la victime, un lien de reinitialisation pointant chez lui —
 * jeton compris.
 */
class LienSurAdresseDuPortailTest extends TestCase
{
    private const PORTAIL = 'https://portail.societe.test:8443';
    private const CIBLE = 41;

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
        });
        Schema::create('password_reset_tokens', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('token_hash', 255);
            $t->dateTime('expires_at');
            $t->dateTime('used_at')->nullable();
            $t->string('ip_address', 45)->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        DB::table('users')->insert([
            ['id' => self::COMPTE, 'name' => 'admin', 'email' => null, 'role_id' => 3, 'active' => 1],
            ['id' => self::CIBLE, 'name' => 'victime', 'email' => 'victime@societe.test', 'role_id' => 1, 'active' => 1],
        ]);
        config(['mail.default' => 'array', 'rootwarden.bcrypt_cost' => 4, 'app.url' => self::PORTAIL]);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldReceive('touche');
        });
    }

    protected function tearDown(): void
    {
        foreach (['user_logs', 'password_reset_tokens', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    /** @return list<string> les corps des courriels envoyes */
    private function corps(): array
    {
        return array_map(
            fn ($m) => (string) $m->getOriginalMessage()->getTextBody(),
            app('mail.manager')->mailer('array')->getSymfonyTransport()->messages()->all(),
        );
    }

    private function jetons(): int
    {
        return DB::table('password_reset_tokens')->count();
    }

    public static function adresses(): array
    {
        return [
            'portail renseigne'        => [self::PORTAIL, self::PORTAIL],
            'barre finale'             => [self::PORTAIL . '/', self::PORTAIL],
            'adresse IP privee'        => ['https://10.1.2.3:8443', 'https://10.1.2.3:8443'],
            'vide'                     => ['', null],
            'localhost'                => ['https://localhost:8443', null],
            'sous-domaine localhost'   => ['https://portail.localhost', null],
            'boucle locale'            => ['http://127.0.0.1:8080', null],
            'IPv6 locale'              => ['https://[::1]:8443', null],
            'toutes interfaces'        => ['https://0.0.0.0', null],
            'domaine d exemple'        => ['https://www.example.com', null],
            'TLD d exemple'            => ['https://portail.example', null],
            'TLD invalide'             => ['https://EPREUVE.invalid:9999', null],
            'non interpolee'           => ['https://${SERVER_NAME}:8443', null],
            'schema non web'           => ['ftp://portail.societe.test', null],
            'sans schema'              => ['portail.societe.test', null],
        ];
    }

    #[DataProvider('adresses')]
    public function test_origine_retenue(string $appUrl, ?string $attendue): void
    {
        config(['app.url' => $appUrl]);
        $this->assertSame($attendue, AdresseDesCourriels::origine());
    }

    public function test_mot_de_passe_oublie_le_lien_ignore_l_hote_de_la_requete(): void
    {
        $this->post('https://attaquant.example/mot-de-passe-oublie', ['email' => 'victime@societe.test'])
            ->assertSessionHas('succes');

        $corps = $this->corps();
        $this->assertCount(1, $corps, 'aucun courriel : la mesure n\'a pas lieu');
        $this->assertStringContainsString(self::PORTAIL . '/reinitialiser?uid=' . self::CIBLE, $corps[0]);
        $this->assertStringNotContainsString('attaquant', $corps[0],
            'le lien de reinitialisation part sur l\'hote choisi par le demandeur');
    }

    public function test_mot_de_passe_oublie_sans_APP_URL_rien_n_est_emis_ni_envoye(): void
    {
        config(['app.url' => 'https://localhost:8443']);

        $this->post('https://attaquant.example/mot-de-passe-oublie', ['email' => 'victime@societe.test'])
            ->assertSessionHas('succes', __('reinit.demande_recue'));   // meme reponse

        $this->assertSame([], $this->corps());
        $this->assertSame(0, $this->jetons(), 'un jeton a ete emis pour un lien qui ne part pas');
    }

    public function test_lien_d_acces_le_lien_ignore_l_hote_de_la_requete(): void
    {
        // Audit n°2, L4-04 : le geste exige sa marque de re-authentification.
        $this->instance(StepUp::class, new StepUpFictif(['compte_lien_acces']));
        $this->connecte(3, ['can_admin_portal'])
            ->post('https://attaquant.example/comptes/' . self::CIBLE . '/lien-acces')
            ->assertOk();

        $corps = $this->corps();
        $this->assertCount(1, $corps);
        $this->assertStringContainsString(self::PORTAIL . '/reinitialiser?uid=' . self::CIBLE, $corps[0]);
        $this->assertStringNotContainsString('attaquant', $corps[0]);
    }

    public function test_lien_d_acces_sans_APP_URL_est_refuse_sans_jeton(): void
    {
        config(['app.url' => '']);

        $this->connecte(3, ['can_admin_portal'])
            ->post('/comptes/' . self::CIBLE . '/lien-acces')
            ->assertStatus(503)
            ->assertJson(['success' => false, 'message' => __('comptes.lien_sans_url')]);

        $this->assertSame([], $this->corps());
        $this->assertSame(0, $this->jetons());
    }
}
