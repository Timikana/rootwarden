<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * `POST /comptes/{id}/expiration` — audit du 2026-11-24, AUTH-11 (b).
 *
 *   - `override=abc` devenait `(int) 'abc'` = 0, c'est-a-dire EXEMPTE : une
 *     valeur mal formee posait l'exemption la plus large ;
 *   - la route n'avait pas de `whereNumber('id')` : `/comptes/abc/expiration`
 *     atteignait un `int $id` et rendait 500.
 */
class ExpirationValeurStricteTest extends TestCase
{
    private const CIBLE = 52;

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->integer('password_expiry_override')->nullable();
            $t->date('password_expires_at')->nullable();
            $t->dateTime('password_updated_at')->nullable();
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
            ['id' => self::COMPTE, 'name' => 'super', 'role_id' => 3],
            ['id' => self::CIBLE, 'name' => 'cible', 'role_id' => 1],
        ]);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldReceive('touche');
        });
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('user_logs');
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    private function pose(mixed $valeur, string|int $id = self::CIBLE)
    {
        return $this->connecte(3, ['can_admin_portal'])
            ->postJson('/comptes/' . $id . '/expiration', ['override' => $valeur]);
    }

    private function override(): mixed
    {
        return DB::table('users')->where('id', self::CIBLE)->value('password_expiry_override');
    }

    public function test_TEMOIN_un_nombre_de_jours_est_pose(): void
    {
        $this->pose('90')->assertOk();
        $this->assertSame(90, (int) $this->override());

        $this->pose(0)->assertOk();
        $this->assertSame(0, (int) $this->override());
    }

    public function test_une_valeur_mal_formee_est_refusee_et_n_exempte_pas(): void
    {
        foreach (['abc', '12abc', '-3', '1.5', '0x10'] as $valeur) {
            $this->pose($valeur)->assertStatus(422);
            $this->assertNull($this->override(),
                "« $valeur » a pose une exemption au lieu d'etre refusee");
        }
    }

    public function test_un_identifiant_non_numerique_rend_404_et_non_500(): void
    {
        $this->pose('30', 'abc')->assertNotFound();
    }
}
