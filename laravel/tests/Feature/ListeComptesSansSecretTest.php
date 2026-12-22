<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Audit n°2, L4-17 : la page des comptes chargeait `totp_secret` (chiffre)
 * de chaque compte, alors qu'elle n'affiche que la PRESENCE d'un second
 * facteur. Le secret ne quitte plus la base pour cette page.
 */
class ListeComptesSansSecretTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        foreach (['notification_user_state', 'notifications', 'user_ssh_keys', 'users'] as $t) {
            Schema::dropIfExists($t);
        }
        // Le gabarit compte les notifications non lues.
        Schema::create('notifications', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->nullable();
            $t->dateTime('read_at')->nullable();
        });
        Schema::create('notification_user_state', function (Blueprint $t) {
            $t->integer('notification_id');
            $t->integer('user_id');
            $t->dateTime('read_at')->nullable();
            $t->dateTime('hidden_at')->nullable();
        });
        Schema::create('users', function (Blueprint $t) {
            $t->id();
            $t->string('name');
            $t->string('email')->nullable();
            $t->string('company')->nullable();
            $t->integer('role_id')->default(1);
            $t->boolean('active')->default(true);
            $t->boolean('sudo')->default(false);
            $t->integer('failed_attempts')->default(0);
            $t->dateTime('locked_until')->nullable();
            $t->string('totp_secret')->nullable();
            $t->boolean('force_password_change')->default(false);
            $t->dateTime('password_updated_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
        });
        Schema::create('user_ssh_keys', function (Blueprint $t) {
            $t->id();
            $t->integer('user_id');
        });
        DB::table('users')->insert([
            // L'auteur : un superadmin en vigueur, AVEC second facteur.
            ['id' => self::COMPTE, 'name' => 'auteur', 'role_id' => 3, 'totp_secret' => 'v1:auteur-opaque'],
            ['id' => 11, 'name' => 'avec-facteur', 'role_id' => 1, 'totp_secret' => 'v1:chiffre-opaque'],
            ['id' => 12, 'name' => 'sans-facteur-null', 'role_id' => 1, 'totp_secret' => null],
            ['id' => 13, 'name' => 'sans-facteur-vide', 'role_id' => 1, 'totp_secret' => ''],
        ]);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldIgnoreMissing();
        });
    }

    protected function tearDown(): void
    {
        foreach (['notification_user_state', 'notifications', 'user_ssh_keys', 'users'] as $t) {
            Schema::dropIfExists($t);
        }
        parent::tearDown();
    }

    public function test_la_page_ne_recoit_pas_le_secret_et_signale_les_comptes_sans_facteur(): void
    {
        $r = $this->connecte(3)->get('/comptes')->assertOk();

        $comptes = collect($r->viewData('comptes'))->keyBy('id');
        foreach ($comptes as $c) {
            $this->assertArrayNotHasKey('totp_secret', $c, 'le secret TOTP est charge pour la liste');
        }
        $this->assertNotEmpty($comptes[11]['a_totp']);
        $this->assertEmpty($comptes[12]['a_totp']);
        $this->assertEmpty($comptes[13]['a_totp']);

        $r->assertDontSee('chiffre-opaque');
        $this->assertSame(2, substr_count($r->getContent(), '>' . e(__('comptes.sans_2fa')) . '</span>'),
            'le badge « sans second facteur » ne suit plus la presence du facteur');
    }
}
