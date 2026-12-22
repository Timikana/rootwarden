<?php

namespace Tests\Feature;

use App\Services\Permissions;
use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Audit n°2, L4-11 — et M12 : des refus et des gestes ne laissaient aucune trace.
 *
 *   refus de ROLE            403 sans journal (un refus de PERMISSION en laissait un) ;
 *   refus de PERMISSION      journalise, mais aucun test ne le voyait (M12) ;
 *   verrouillage d'un compte aucun evenement propre ;
 *   revocation temporaire    l'octroi etait journalise, pas la revocation.
 */
class RefusEtVerrouJournalisesTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255)->unique();
            $t->string('password', 512)->nullable();
            $t->integer('role_id')->default(1);
            $t->boolean('active')->default(true);
            $t->text('totp_secret')->nullable();
            $t->integer('failed_attempts')->default(0);
            $t->dateTime('locked_until')->nullable();
            $t->dateTime('last_failed_login_at')->nullable();
            $t->boolean('force_password_change')->default(false);
        });
        Schema::create('login_attempts', function (Blueprint $t) {
            $t->increments('id');
            $t->string('ip_address')->nullable();
            $t->string('username')->nullable();
            $t->boolean('success')->default(false);
            $t->string('step')->nullable();
            $t->dateTime('attempted_at')->nullable();
        });
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldIgnoreMissing();
        });
    }

    protected function tearDown(): void
    {
        foreach (['user_logs', 'login_attempts', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function journal(): array
    {
        return DB::table('user_logs')->orderBy('id')->pluck('action')->all();
    }

    private function compte(int $role): void
    {
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'auteur', 'role_id' => $role]);
    }

    public function test_un_refus_de_role_est_journalise(): void
    {
        $this->compte(1);

        $this->connecte(1)->get('/comptes')->assertForbidden();

        $this->assertCount(1, array_filter($this->journal(), fn ($a) => str_starts_with($a, 'Role refuse : 1 < 2')),
            'un refus de role n\'a laisse aucune trace : ' . json_encode($this->journal()));
    }

    public function test_un_refus_de_permission_est_journalise(): void
    {
        $this->compte(2);

        $this->connecte(2)->get('/comptes')->assertForbidden();

        $this->assertContains('Permission refusee : can_admin_portal', $this->journal());
    }

    public function test_TEMOIN_un_acces_accorde_ne_journalise_aucun_refus(): void
    {
        $this->compte(2);

        // `/cgu` : aucune garde de role ni de permission, rendu sans base.
        $this->connecte(2)->get('/cgu')->assertOk();

        $this->assertSame([], $this->journal());
    }

    public function test_le_verrouillage_d_un_compte_est_journalise(): void
    {
        DB::table('users')->insert(['id' => 42, 'name' => 'victime', 'role_id' => 1,
            'password' => password_hash('Le-Bon-Mot-De-Passe-2026!', PASSWORD_BCRYPT, ['cost' => 4])]);

        for ($i = 0; $i < 5; $i++) {
            $this->post('/connexion', ['username' => 'victime', 'password' => 'faux-' . $i]);
        }

        $this->assertNotNull(DB::table('users')->where('id', 42)->value('locked_until'), 'temoin : le compte doit etre verrouille');
        $this->assertCount(1, array_filter($this->journal(), fn ($a) => str_starts_with($a, 'Compte verrouille')));
    }

    public function test_la_revocation_d_un_acces_temporaire_est_journalisee(): void
    {
        $this->compte(3);
        $permissions = $this->createStub(Permissions::class);
        $permissions->method('libelleTemporaire')->willReturn('can_scan_cve pour bob');
        $permissions->method('revoqueTemporaire')->willReturn(true);
        $this->instance(Permissions::class, $permissions);

        $this->connecte(3, ['can_admin_portal'])->post('/permissions/temporaires/12/revoquer')->assertRedirect();

        $this->assertContains("Revocation de l'acces temporaire #12 (can_scan_cve pour bob)", $this->journal());
    }
}
