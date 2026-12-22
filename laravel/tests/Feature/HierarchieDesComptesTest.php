<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use App\Services\StepUp;
use Tests\Doubles\StepUpFictif;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Un administrateur n'agit que sur un rang STRICTEMENT inferieur au sien —
 * audit du 2026-11-24, AUTH-2.
 *
 * La garde portee du legacy (`manage_roles.php:80`) ne protegeait que la cible
 * de role 3 : un role 2 fixait le mot de passe d'un AUTRE role 2, donc prenait
 * son compte. Mesure par HTTP sur la vraie route, auteur de role 2 porteur de
 * `can_admin_portal`.
 */
class HierarchieDesComptesTest extends TestCase
{
    private const PAIR = 9002;
    private const SUBORDONNE = 9001;

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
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

        $ancien = password_hash('Ancien-Mot-De-Passe-2026!', PASSWORD_BCRYPT, ['cost' => 4]);
        foreach ([[self::COMPTE, 'auteur', 2], [self::PAIR, 'pair', 2], [self::SUBORDONNE, 'lecteur', 1]] as [$id, $nom, $role]) {
            DB::table('users')->insert(['id' => $id, 'name' => $nom, 'role_id' => $role, 'password' => $ancien]);
        }
        config(['rootwarden.bcrypt_cost' => 4]);

        /*
         * La session du banc est tenue pour VIVANTE : son identifiant n'est
         * connu qu'a la requete, et la purge du geste exige que
         * `active_sessions` existe. Ce fichier mesure la garde de RANG, pas la
         * revocation — mesuree par `CompteEnVigueurTest` et `PurgeDesAccesTest`.
         */
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldReceive('touche');
        });
    }

    protected function tearDown(): void
    {
        foreach (['user_logs', 'remember_tokens', 'active_sessions', 'password_history', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function hache(int $id): string
    {
        return (string) DB::table('users')->where('id', $id)->value('password');
    }

    public function test_un_role_2_ne_fixe_pas_le_mot_de_passe_d_un_AUTRE_role_2(): void
    {
        $avant = $this->hache(self::PAIR);

        $this->connecte(2, ['can_admin_portal'])
            ->postJson('/comptes/' . self::PAIR . '/mot-de-passe', ['generer' => 1])
            ->assertStatus(403);

        $this->assertSame($avant, $this->hache(self::PAIR),
            'un administrateur a redefini le mot de passe d\'un PAIR : prise de compte');
    }

    public function test_TEMOIN_un_role_2_fixe_celui_d_un_role_1(): void
    {
        // Sans ce temoin, une garde qui refuserait TOUT passerait le cas ci-dessus.
        $avant = $this->hache(self::SUBORDONNE);
        // Audit n°2, L4-04 : le geste exige sa marque de re-authentification.
        $this->instance(StepUp::class, new StepUpFictif(['compte_mot_de_passe']));

        $this->connecte(2, ['can_admin_portal'])
            ->postJson('/comptes/' . self::SUBORDONNE . '/mot-de-passe', ['generer' => 1])
            ->assertOk();

        $this->assertNotSame($avant, $this->hache(self::SUBORDONNE));
    }
}
