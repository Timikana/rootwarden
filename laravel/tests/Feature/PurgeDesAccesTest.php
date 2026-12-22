<?php

namespace Tests\Feature;

use App\Services\Comptes;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Les quatre gestes d'administration qui invalident un acces le FERMENT —
 * audit du 2026-11-24, AUTH-1 (second volet) et AUTH-10.
 *
 * Avant : redefinir le mot de passe d'autrui, changer son role, le suspendre ou
 * reinitialiser son second facteur laissait intactes `active_sessions` (que
 * `session.revoquee` lit a chaque requete) et `remember_tokens`. Le changement
 * de mot de passe en LIBRE-SERVICE purgeait deja les deux
 * (`MotDePasse::applique`) : la porte d'administration ne le faisait pas.
 *
 * Chaque cas pose une session et un jeton pour le compte VISE et pour un
 * TEMOIN : seul le premier doit disparaitre.
 */
class PurgeDesAccesTest extends TestCase
{
    private const CIBLE = 9;
    private const TEMOIN = 8;
    private const AUTEUR = 1;

    private Comptes $comptes;

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('password', 255)->nullable();
            $t->text('totp_secret')->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
        });
        Schema::create('roles', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 50);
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
        foreach ([[1, 'user'], [2, 'admin'], [3, 'superadmin']] as [$id, $nom]) {
            DB::table('roles')->insert(['id' => $id, 'name' => $nom]);
        }
        foreach ([[self::AUTEUR, 'chef', 3], [self::TEMOIN, 'temoin', 1], [self::CIBLE, 'cible', 2]] as [$id, $nom, $role]) {
            DB::table('users')->insert([
                'id' => $id, 'name' => $nom, 'role_id' => $role, 'active' => 1,
                'password' => password_hash('Ancien-Mot-De-Passe-2026!', PASSWORD_BCRYPT, ['cost' => 4]),
                'totp_secret' => 'chiffre',
            ]);
            DB::table('active_sessions')->insert(['user_id' => $id]);
            DB::table('remember_tokens')->insert(['user_id' => $id]);
        }

        config(['rootwarden.bcrypt_cost' => 4]);
        $this->comptes = app(Comptes::class);
    }

    protected function tearDown(): void
    {
        foreach (['remember_tokens', 'active_sessions', 'password_history', 'roles', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function assertAccesFermes(string $geste): void
    {
        foreach (['active_sessions', 'remember_tokens'] as $table) {
            $this->assertSame(0, DB::table($table)->where('user_id', self::CIBLE)->count(),
                "$geste : `$table` du compte vise survit au geste");
            $this->assertSame(1, DB::table($table)->where('user_id', self::TEMOIN)->count(),
                "$geste : `$table` d'un AUTRE compte a ete touchee");
        }
    }

    public function test_un_mot_de_passe_redefini_par_un_administrateur_ferme_les_acces(): void
    {
        $this->assertNull($this->comptes->definitMotDePasse(self::CIBLE, 'Un-Nouveau-Mot-De-Passe-2026!'));
        $this->assertAccesFermes('mot de passe redefini');
    }

    public function test_un_role_change_ferme_les_acces(): void
    {
        $this->assertNull($this->comptes->definitRole(self::CIBLE, 1, self::AUTEUR, 3));
        $this->assertAccesFermes('retrogradation');
    }

    public function test_une_suspension_ferme_les_acces(): void
    {
        $this->assertNull($this->comptes->definitActivite(self::CIBLE, false, self::AUTEUR));
        $this->assertAccesFermes('suspension');
    }

    public function test_une_reactivation_ne_touche_a_rien(): void
    {
        // Contre-cas : reactiver n'invalide rien, il n'y a rien a fermer.
        $this->comptes->definitActivite(self::CIBLE, true, self::AUTEUR);
        $this->assertSame(1, DB::table('active_sessions')->where('user_id', self::CIBLE)->count());
    }

    public function test_un_second_facteur_reinitialise_ferme_les_acces(): void
    {
        $this->comptes->reinitialiseTotp(self::CIBLE);
        $this->assertNull(DB::table('users')->where('id', self::CIBLE)->value('totp_secret'));
        $this->assertAccesFermes('second facteur reinitialise');
    }
}
