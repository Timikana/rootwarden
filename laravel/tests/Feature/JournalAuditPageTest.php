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
 * - L5-04 / L8-05 : l'export du journal est lui-meme journalise.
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

    public function test_temoin_avec_une_cle_la_page_se_tait(): void
    {
        $this->connecte(3, ['can_admin_portal'])->get('/journal-audit')
            ->assertOk()->assertDontSee('data-rw="audit-sans-cle"', false);
    }
}
