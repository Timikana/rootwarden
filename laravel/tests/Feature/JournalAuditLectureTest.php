<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * La LECTURE du journal d'audit : filtres, pagination, parcours.
 *
 * Schema pose ici, en memoire (SQLite) : le journal reel n'est ni lu ni ecrit.
 */
class JournalAuditLectureTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
        });
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->nullable();
            $t->string('action', 255)->nullable();
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 128)->nullable();
            $t->string('self_hash', 128)->nullable();
        });
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('user_logs');
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    private function journal(): JournalAudit
    {
        return app(JournalAudit::class);
    }

    private function filtres(array $brut): array
    {
        return $this->journal()->filtres($brut);
    }

    // ── INJ-4 : les jokers de LIKE sont cherches TELS QUELS ──────────────────

    public function test_un_tiret_bas_saisi_ne_vaut_pas_n_importe_quel_caractere(): void
    {
        DB::table('users')->insert([['id' => 1, 'name' => 'a_b'], ['id' => 2, 'name' => 'axb']]);
        DB::table('user_logs')->insert([
            ['user_id' => 1, 'action' => 'geste', 'created_at' => '2026-01-01 10:00:00'],
            ['user_id' => 2, 'action' => 'geste', 'created_at' => '2026-01-01 10:00:00'],
        ]);

        $this->assertSame(1, $this->journal()->compte($this->filtres(['user' => 'a_b'])));
    }

    public function test_un_pourcent_saisi_ne_trouve_pas_tout(): void
    {
        DB::table('users')->insert([['id' => 1, 'name' => 'alice']]);
        DB::table('user_logs')->insert([
            ['user_id' => 1, 'action' => 'remise a 100% du quota', 'created_at' => '2026-01-01 10:00:00'],
            ['user_id' => 1, 'action' => 'autre geste', 'created_at' => '2026-01-01 10:00:00'],
            ['user_id' => 1, 'action' => 'chemin !x', 'created_at' => '2026-01-01 10:00:00'],
        ]);

        $this->assertSame(1, $this->journal()->compte($this->filtres(['action' => '%'])));
        $this->assertSame(1, $this->journal()->compte($this->filtres(['action' => '!x'])),
            'le caractere d\'echappement lui-meme doit se chercher tel quel');
    }
}
