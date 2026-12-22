<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Les gardes de session, mesurees par REQUETE sur de vraies routes (audit n°2,
 * M135, M136, M16).
 *
 * Les tests existants appelaient les middlewares directement : retirer
 * `session.revoquee` ou `mot.de.passe.a.changer` du groupe de routes (M135,
 * M136), ou elargir les exemptions du second a `accueil` et a la passerelle
 * (M16), laissait la suite verte.
 */
class GardesDeSessionParComportementTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::dropIfExists('users');
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255)->default('');
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
        });
        Http::fake(['*' => Http::response(['success' => true, 'machines' => []])]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    private function compte(int $drapeau = 0): void
    {
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'porteur', 'role_id' => 3,
            'force_password_change' => $drapeau]);
    }

    private function sessionVivante(bool $vivante): void
    {
        $this->mock(SessionsActives::class, function ($m) use ($vivante): void {
            $m->shouldReceive('estVivante')->andReturn($vivante);
            $m->shouldIgnoreMissing();
        });
    }

    public function test_TEMOIN_une_session_vivante_sans_drapeau_atteint_la_passerelle(): void
    {
        $this->compte();
        $this->sessionVivante(true);

        $this->connecte(3)->getJson('/api/gateway/list_machines')->assertOk();
        Http::assertSentCount(1);
    }

    public function test_une_session_revoquee_est_renvoyee_a_la_connexion(): void
    {
        $this->compte();
        $this->sessionVivante(false);

        $this->connecte(3)->get('/accueil')->assertRedirect(route('connexion', ['expiree' => 1]));
        $this->connecte(3)->getJson('/api/gateway/list_machines')->assertStatus(401);
        Http::assertNothingSent();
    }

    public function test_un_compte_marque_est_renvoye_au_profil_depuis_l_accueil(): void
    {
        $this->compte(1);
        $this->sessionVivante(true);

        $this->connecte(3)->get('/accueil')->assertRedirect(route('profil', ['force_change' => 1]));
    }

    public function test_un_compte_marque_n_atteint_pas_la_passerelle(): void
    {
        $this->compte(1);
        $this->sessionVivante(true);

        $this->connecte(3)->getJson('/api/gateway/list_machines')
            ->assertStatus(409)->assertJsonPath('mot_de_passe_a_changer', true);
        Http::assertNothingSent();
    }
}
