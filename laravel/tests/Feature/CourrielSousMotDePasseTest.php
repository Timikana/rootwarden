<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Changer SON adresse de courriel exige le mot de passe actuel — audit du
 * 2026-11-24, AUTH-4.
 *
 * L'adresse recoit le lien de reinitialisation : la changer sans
 * re-authentification, c'etait offrir a qui tient une session ouverte de
 * detourner le canal de recuperation, puis de prendre le compte durablement.
 */
class CourrielSousMotDePasseTest extends TestCase
{
    private const MOT_DE_PASSE = 'Mot-De-Passe-Actuel-2026!';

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
            'id' => self::COMPTE, 'name' => 'sujet', 'email' => 'avant@exemple.test', 'role_id' => 1,
            'password' => password_hash(self::MOT_DE_PASSE, PASSWORD_BCRYPT, ['cost' => 4]),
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

    private function adresse(): ?string
    {
        return DB::table('users')->where('id', self::COMPTE)->value('email');
    }

    public function test_TEMOIN_avec_le_bon_mot_de_passe_l_adresse_change(): void
    {
        $this->connecte(1)->post('/profil/courriel', [
            'courriel' => 'apres@exemple.test', 'courriel_mot_de_passe' => self::MOT_DE_PASSE,
        ])->assertRedirect(route('profil'))->assertSessionHas('courriel_message');

        $this->assertSame('apres@exemple.test', $this->adresse());
    }

    public function test_sans_mot_de_passe_l_adresse_ne_change_pas(): void
    {
        $this->connecte(1)->post('/profil/courriel', ['courriel' => 'attaquant@exemple.test'])
            ->assertRedirect(route('profil'))
            ->assertSessionHas('courriel_erreur', __('profil.mdp_erreur_actuel'));

        $this->assertSame('avant@exemple.test', $this->adresse(),
            'une session seule suffit a detourner le canal de reinitialisation');
    }

    public function test_avec_un_mauvais_mot_de_passe_l_adresse_ne_change_pas(): void
    {
        $this->connecte(1)->post('/profil/courriel', [
            'courriel' => 'attaquant@exemple.test', 'courriel_mot_de_passe' => 'devine',
        ])->assertSessionHas('courriel_erreur', __('profil.mdp_erreur_actuel'));

        $this->assertSame('avant@exemple.test', $this->adresse());
    }

    public function test_la_vue_porte_le_champ_que_le_controleur_lit(): void
    {
        // Couplage vue/controleur : un nom de champ different refuserait tout
        // le monde, et les tests ci-dessus resteraient verts.
        $vue = file_get_contents(resource_path('views/profil.blade.php'));
        $this->assertSame(1, preg_match('#data-rw="profil-courriel-form"(.*?)</form>#s', $vue, $m),
            'formulaire du courriel introuvable');
        $this->assertStringContainsString('name="courriel_mot_de_passe"', $m[1],
            'le formulaire du courriel ne porte pas le champ que le controleur lit');
    }
}
