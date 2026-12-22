<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Audit n°2, L4-06 : depuis une session ouverte, le mot de passe ACTUEL se
 * devinait sans limite (changement de mot de passe, changement d'adresse) — sans
 * compteur, sans verrou, sans trace.
 *
 * Et M98 : la verification du mot de passe actuel dans `MotDePasse::change`
 * n'etait mesuree par aucun test de `POST /profil/mot-de-passe`.
 */
class MotDePasseActuelBorneTest extends TestCase
{
    private const ACTUEL = 'Ancien-Mot-De-Passe-2026!';
    // `MotDePasse::ESSAIS_ACTUEL`, recopie : la preuve rouge doit pouvoir tourner sans la constante.
    private const ESSAIS = 5;
    private const NOUVEAU = 'Un-Tout-Nouveau-Secret-2027#';

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->integer('role_id')->default(1);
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

        DB::table('users')->insert([
            'id' => self::COMPTE, 'name' => 'titulaire', 'email' => 'avant@societe.test',
            'password' => password_hash(self::ACTUEL, PASSWORD_BCRYPT, ['cost' => 4]),
        ]);
        config(['rootwarden.mot_de_passe.cout' => 4, 'rootwarden.bcrypt_cost' => 4, 'rootwarden.mot_de_passe.hibp' => false]);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldIgnoreMissing();
        });
    }

    protected function tearDown(): void
    {
        foreach (['user_logs', 'remember_tokens', 'active_sessions', 'password_history', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function hache(): string
    {
        return (string) DB::table('users')->where('id', self::COMPTE)->value('password');
    }

    private function changeMotDePasse(string $actuel)
    {
        return $this->connecte(1)->post('/profil/mot-de-passe', [
            'current_password' => $actuel, 'new_password' => self::NOUVEAU, 'confirm_password' => self::NOUVEAU,
        ]);
    }

    private function changeCourriel(string $actuel, string $courriel = 'apres@societe.test')
    {
        return $this->connecte(1)->post('/profil/courriel', ['courriel' => $courriel, 'courriel_mot_de_passe' => $actuel]);
    }

    public function test_un_mot_de_passe_actuel_faux_ne_change_rien(): void
    {
        $avant = $this->hache();

        $this->changeMotDePasse('pas-le-bon')
            ->assertRedirect('/profil')->assertSessionHas('mdp_erreur', __('profil.mdp_erreur_actuel'));

        $this->assertSame($avant, $this->hache(), 'le mot de passe a change sans le mot de passe actuel (M98)');
    }

    public function test_TEMOIN_le_bon_mot_de_passe_actuel_change_le_mot_de_passe(): void
    {
        $this->changeMotDePasse(self::ACTUEL)->assertSessionHas('mdp_message');

        $this->assertTrue(password_verify(self::NOUVEAU, $this->hache()));
    }

    public function test_apres_le_quota_meme_le_bon_mot_de_passe_est_refuse(): void
    {
        for ($i = 0; $i < self::ESSAIS; $i++) {
            $this->changeMotDePasse('essai-' . $i)->assertSessionHas('mdp_erreur', __('profil.mdp_erreur_actuel'));
        }
        $avant = $this->hache();

        $this->changeMotDePasse(self::ACTUEL)
            ->assertSessionHas('mdp_erreur', __('profil.mdp_trop_de_tentatives'));

        $this->assertSame($avant, $this->hache(), 'le quota d\'essais ne borne pas la recherche du mot de passe');
    }

    public function test_le_compteur_est_partage_par_les_deux_formulaires(): void
    {
        for ($i = 0; $i < self::ESSAIS; $i++) {
            $this->changeCourriel('essai-' . $i)->assertSessionHas('courriel_erreur');
        }

        $this->changeMotDePasse(self::ACTUEL)
            ->assertSessionHas('mdp_erreur', __('profil.mdp_trop_de_tentatives'));
        $this->changeCourriel(self::ACTUEL)
            ->assertSessionHas('courriel_erreur', __('profil.mdp_trop_de_tentatives'));

        $this->assertSame('avant@societe.test', DB::table('users')->where('id', self::COMPTE)->value('email'));
    }

    public function test_chaque_echec_laisse_une_trace(): void
    {
        $this->changeCourriel('essai');
        $this->changeMotDePasse('essai');

        $this->assertSame(2, DB::table('user_logs')->where('user_id', self::COMPTE)
            ->where('action', 'like', '%mot de passe actuel%')->count());
    }

    public function test_TEMOIN_un_succes_remet_le_compteur_a_zero(): void
    {
        for ($i = 0; $i < self::ESSAIS - 1; $i++) {
            $this->changeCourriel('essai-' . $i);
        }
        $this->changeCourriel(self::ACTUEL)->assertSessionHas('courriel_message');
        for ($i = 0; $i < self::ESSAIS - 1; $i++) {
            $this->changeCourriel('essai-bis-' . $i);
        }

        $this->changeMotDePasse(self::ACTUEL)->assertSessionHas('mdp_message');
    }
}
