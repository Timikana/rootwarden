<?php

namespace Tests\Feature;

use App\Services\Comptes;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Database\Events\TransactionCommitted;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Le controle du DERNIER superadmin et l'ecriture qu'il garde sont dans la MEME
 * transaction, sous verrou.
 *
 * Avant : `resteUnSuperadminActifSans()` lisait, puis l'ecriture partait hors
 * transaction. Deux superadmins qui se retrogradaient (ou se suspendaient, ou
 * s'effacaient) l'un l'autre au meme instant lisaient chacun « il en reste un »,
 * et le parc n'en avait plus aucun.
 *
 * ⚠ CE QUE CE FICHIER MESURE, ET CE QU'IL NE MESURE PAS. Le SQLite du harnais
 * n'a pas de verrou de ligne (`lockForUpdate` y compile en rien) et un seul fil
 * ne peut pas jouer deux requetes concurrentes. Ce qui se mesure ici est la
 * FORME qui rend le verrou MySQL efficace : la lecture des superadmins et
 * l'ecriture se produisent entre le MEME debut et la MEME validation de
 * transaction. Le verrou lui-meme est `FOR UPDATE` sous MySQL.
 */
class DernierSuperadminVerrouTest extends TestCase
{
    private array $trace = [];

    protected function setUp(): void
    {
        parent::setUp();

        $this->tableClesApi();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('company', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->text('ssh_key')->nullable();
            $t->dateTime('ssh_key_updated_at')->nullable();
            $t->string('totp_secret', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
        });
        Schema::create('roles', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 50);
        });
        foreach ([[1, 'user'], [2, 'admin'], [3, 'superadmin']] as [$id, $nom]) {
            DB::table('roles')->insert(['id' => $id, 'name' => $nom]);
        }
        foreach (['user_ssh_keys', 'active_sessions', 'remember_tokens', 'password_history',
                  'notification_preferences', 'permissions', 'user_machine_access'] as $table) {
            Schema::create($table, function (Blueprint $t) {
                $t->integer('user_id');
            });
        }
        DB::table('users')->insert([
            ['id' => 1, 'name' => 'sa-un', 'role_id' => 3, 'active' => 1],
            ['id' => 2, 'name' => 'sa-deux', 'role_id' => 3, 'active' => 1],
            ['id' => 3, 'name' => 'admin', 'role_id' => 2, 'active' => 1],
        ]);
    }

    private function comptes(): Comptes
    {
        return app(Comptes::class);
    }

    /** Enregistre debut, requetes et validation, dans l'ordre. */
    private function trace(callable $geste): array
    {
        $this->trace = [];
        Event::listen(TransactionBeginning::class, fn () => $this->trace[] = 'BEGIN');
        Event::listen(TransactionCommitted::class, fn () => $this->trace[] = 'COMMIT');
        Event::listen(QueryExecuted::class, function (QueryExecuted $q): void {
            $sql = strtolower($q->sql);
            if (str_starts_with($sql, 'update "users"')) {
                $this->trace[] = 'UPDATE';
            } elseif (str_contains($sql, '"role_id" = ?') && str_contains($sql, '"active" = ?')
                && ! str_contains($sql, '"id" = ?')) {
                $this->trace[] = 'CONTROLE';
            }
        });
        $geste();

        return $this->trace;
    }

    public function test_retrograder_controle_et_ecrit_dans_la_meme_transaction(): void
    {
        $trace = $this->trace(fn () => $this->assertNull($this->comptes()->definitRole(2, 2, 1, 3)));

        $this->assertSame(['BEGIN', 'CONTROLE', 'UPDATE', 'COMMIT'], $trace);
    }

    public function test_suspendre_controle_et_ecrit_dans_la_meme_transaction(): void
    {
        $trace = $this->trace(fn () => $this->assertNull($this->comptes()->definitActivite(2, false, 1)));

        $this->assertSame(['BEGIN', 'CONTROLE', 'UPDATE', 'COMMIT'], $trace);
    }

    public function test_l_anonymisation_refuse_le_dernier_superadmin_sous_verrou(): void
    {
        DB::table('users')->where('id', 2)->update(['role_id' => 2]);

        $trace = $this->trace(fn () => $this->assertSame('comptes.err_dernier_sa',
            $this->comptes()->anonymise(1)));

        $this->assertSame(['BEGIN', 'CONTROLE', 'COMMIT'], $trace, 'refus SANS ecriture');
        $this->assertSame('sa-un', DB::table('users')->where('id', 1)->value('name'));
        $this->assertSame(1, (int) DB::table('users')->where('id', 1)->value('active'));
    }

    public function test_l_anonymisation_d_un_superadmin_qui_n_est_pas_le_dernier_aboutit(): void
    {
        $trace = $this->trace(fn () => $this->assertNull($this->comptes()->anonymise(1)));

        $this->assertSame(['BEGIN', 'CONTROLE', 'UPDATE', 'COMMIT'], $trace);
        $this->assertSame('compte-anonymise-1', DB::table('users')->where('id', 1)->value('name'));
    }

    public function test_le_dernier_superadmin_reste_protege(): void
    {
        $this->assertNull($this->comptes()->definitRole(2, 2, 1, 3));
        $this->assertSame('comptes.err_dernier_superadmin', $this->comptes()->definitRole(1, 2, 3, 3));
        $this->assertSame('comptes.err_dernier_superadmin', $this->comptes()->definitActivite(1, false, 3));
    }
}
