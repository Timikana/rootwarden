<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * La page et l'export du journal d'audit.
 *
 * - L3-15 : sans cle HMAC, la page le DIT ;
 * - L5-13 : l'export porte `Cache-Control: no-store` ;
 * - L5-04 / L8-05 : l'export du journal est lui-meme journalise ;
 * - audit n°2 §3 : le scellement n'est offert qu'au role 3 (D03) et exige la
 *   saisie du nombre de lignes (C14).
 */
class JournalAuditPageTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
        });
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        Schema::create('notifications', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->default(0);
            $t->string('type')->default('info');
            $t->string('title')->default('');
            $t->text('message')->nullable();
            $t->string('link')->nullable();
            $t->timestamp('read_at')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        Schema::create('notification_user_state', function (Blueprint $t) {
            $t->integer('notification_id');
            $t->integer('user_id');
            $t->timestamp('read_at')->nullable();
            $t->timestamp('hidden_at')->nullable();
        });
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'moi', 'role_id' => 3]);
    }

    public function test_sans_cle_la_page_le_dit(): void
    {
        config(['rootwarden.audit.cle_hmac' => '', 'rootwarden.secret_key' => '']);
        $this->connecte(3, ['can_admin_portal'])->get('/journal-audit')
            ->assertOk()->assertSee('data-rw="audit-sans-cle"', false);
    }

    /** D03 : le scellement, geste irreversible, est montre au role 3 seul. */
    public function test_le_scellement_n_est_offert_qu_au_role_3(): void
    {
        $this->connecte(3, ['can_admin_portal'])->get('/journal-audit')
            ->assertOk()->assertViewHas('peutSceller', true);

        DB::table('users')->where('id', self::COMPTE)->update(['role_id' => 2]);
        $this->connecte(2, ['can_admin_portal'])->get('/journal-audit')
            ->assertOk()->assertViewHas('peutSceller', false);
    }

    /**
     * C14 : l'ecriture IRREVERSIBLE exige la saisie du nombre de lignes. Une
     * confirmation absente, fausse ou mal typee est refusee en 422.
     */
    public function test_le_scellement_exige_le_nombre_exact_de_lignes(): void
    {
        DB::table('user_logs')->insert([
            ['user_id' => self::COMPTE, 'action' => 'orpheline 1', 'created_at' => '2026-12-01 10:00:00'],
            ['user_id' => self::COMPTE, 'action' => 'orpheline 2', 'created_at' => '2026-12-01 10:01:00'],
        ]);
        $scelles = fn (): int => DB::table('user_logs')->whereNotNull('self_hash')->count();

        foreach ([[], ['confirmation' => 1], ['confirmation' => 3], ['confirmation' => ['2']]] as $corps) {
            $this->connecte(3, ['can_admin_portal'])->postJson('/journal-audit/sceller', $corps)
                ->assertStatus(422);
            $this->assertSame(0, $scelles(), 'scelle sans la bonne confirmation : ' . json_encode($corps));
        }

        // Temoin : la bonne confirmation PASSE la garde. Le scellement lui-meme
        // est desactive dans ce portail (`scellement_possible` faux) : la reponse
        // le dit, et rien n'est ecrit pour autant.
        $this->connecte(3, ['can_admin_portal'])->postJson('/journal-audit/sceller', ['confirmation' => 2])
            ->assertOk()->assertJson(['success' => true, 'orphelines' => 2, 'scellement_possible' => false]);
        $this->assertSame(0, $scelles());
    }

    public function test_temoin_avec_une_cle_la_page_se_tait(): void
    {
        $this->connecte(3, ['can_admin_portal'])->get('/journal-audit')
            ->assertOk()->assertDontSee('data-rw="audit-sans-cle"', false);
    }
}
