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
            // Lus par `compte.en.vigueur` (AUTH-1) a chaque requete authentifiee.
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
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

    // ── BUG-PHP-14 : pagination departagee par `id` ──────────────────────────

    public function test_la_pagination_departage_les_lignes_de_la_meme_seconde(): void
    {
        DB::table('users')->insert([['id' => 1, 'name' => 'alice']]);
        foreach (['un', 'deux', 'trois'] as $a) {
            DB::table('user_logs')->insert(['user_id' => 1, 'action' => $a, 'created_at' => '2026-01-01 10:00:00']);
        }

        $vus = [];
        foreach ([1, 2, 3] as $page) {
            foreach ($this->journal()->lignes($this->filtres([]), $page, 1) as $l) {
                $vus[] = (int) $l['id'];
            }
        }

        $this->assertSame([3, 2, 1], $vus, 'la plus recente d\'abord, chaque ligne une fois');
    }

    // ── BUG-PHP-21 : les parcours complets procedent PAR LOTS ────────────────

    /** Pose `$n` lignes d'audit (non scellees) pour le compte 1. */
    private function peuple(int $n): void
    {
        DB::table('users')->insert([['id' => 1, 'name' => 'alice']]);
        $lignes = [];
        for ($i = 1; $i <= $n; $i++) {
            $lignes[] = ['user_id' => 1, 'action' => "geste-$i", 'created_at' => '2026-01-01 10:00:00'];
        }
        foreach (array_chunk($lignes, 500) as $lot) {
            DB::table('user_logs')->insert($lot);
        }
    }

    /** Les requetes SQL portant sur `user_logs` emises par `$geste`. */
    private function requetesDe(callable $geste): array
    {
        $vues = [];
        DB::listen(static function ($q) use (&$vues): void {
            if (str_contains($q->sql, 'user_logs')) {
                $vues[] = strtolower($q->sql);
            }
        });
        $geste();

        return $vues;
    }

    public function test_le_parcours_de_la_chaine_lit_la_table_par_lots_bornes(): void
    {
        $n = 2 * JournalAudit::LOT + 1;
        $this->peuple($n);

        $total = null;
        $requetes = $this->requetesDe(function () use (&$total): void {
            $total = $this->journal()->parcourt()['total'];
        });

        $this->assertSame($n, $total, 'le parcours doit voir toutes les lignes');
        $this->assertGreaterThanOrEqual(3, count($requetes), 'une requete par lot attendue');
        foreach ($requetes as $sql) {
            $this->assertStringContainsString('limit', $sql, "requete non bornee : $sql");
        }
    }

    public function test_l_export_lit_la_table_par_lots_et_rend_tout_la_plus_recente_d_abord(): void
    {
        $n = JournalAudit::LOT + 5;
        $this->peuple($n);

        $ids = [];
        $requetes = $this->requetesDe(function () use (&$ids): void {
            foreach ($this->journal()->toutesPourExport($this->filtres([])) as $l) {
                $ids[] = (int) $l['id'];
            }
        });

        $this->assertSame(range($n, 1), $ids);
        $this->assertGreaterThanOrEqual(2, count($requetes), 'une requete par lot attendue');
        foreach ($requetes as $sql) {
            $this->assertStringContainsString('limit', $sql, "requete non bornee : $sql");
        }
    }

    public function test_le_csv_rend_toutes_les_lignes_filtrees(): void
    {
        $this->peuple(3);
        // L'auteur existe en base : `compte.en.vigueur` (AUTH-1) ferme une
        // session dont le compte est absent.
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'auteur', 'role_id' => 3]);

        $r = $this->connecte(3, ['can_admin_portal'])->get('/journal-audit/export?action=geste-2');

        $r->assertOk();
        $corps = $r->streamedContent();
        $this->assertStringStartsWith("\xEF\xBB\xBF", $corps, 'BOM UTF-8 en tete');
        $this->assertStringContainsString('geste-2', $corps);
        $this->assertStringNotContainsString('geste-3', $corps);
    }
}
