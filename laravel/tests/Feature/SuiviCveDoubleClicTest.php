<?php

namespace Tests\Feature;

use App\Services\SuiviCve;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Deux statuts poses au meme instant sur la meme paire (CVE, machine) ne
 * rendent plus 500.
 *
 * Avant : `exists()` puis `insert()`. Si une seconde requete inserait la paire
 * entre les deux (double clic), la contrainte `uniq_cve_machine` refusait
 * l'insertion. La concurrence est SIMULEE : la ligne est inseree « par un
 * autre » juste apres la premiere lecture de la table.
 */
class SuiviCveDoubleClicTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('cve_remediation', function (Blueprint $t) {
            $t->increments('id');
            $t->string('cve_id', 50);
            $t->integer('machine_id');
            $t->string('status', 20)->default('open');
            $t->text('resolution_note')->nullable();
            $t->timestamp('resolved_at')->nullable();
            $t->unique(['cve_id', 'machine_id'], 'uniq_cve_machine');
        });
    }

    public function test_une_insertion_concurrente_ne_fait_pas_echouer_le_geste(): void
    {
        $deja = false;
        Event::listen(QueryExecuted::class, function (QueryExecuted $q) use (&$deja): void {
            if (! $deja && str_starts_with(strtolower($q->sql), 'select')
                && str_contains($q->sql, 'cve_remediation')) {
                $deja = true;
                DB::table('cve_remediation')->insert([
                    'cve_id' => 'CVE-2026-0001', 'machine_id' => 7, 'status' => 'open',
                    'resolution_note' => 'note de l autre requete',
                ]);
            }
        });

        app(SuiviCve::class)->definirStatut('CVE-2026-0001', 7, 'resolved');
        $deja = true; // la relecture qui suit n'est plus une « autre requete »

        $lignes = DB::table('cve_remediation')->get();
        $this->assertCount(1, $lignes);
        $this->assertSame('resolved', $lignes[0]->status);
        $this->assertNotNull($lignes[0]->resolved_at);
    }

    public function test_seuls_le_statut_et_sa_date_sont_mis_a_jour(): void
    {
        DB::table('cve_remediation')->insert([
            'cve_id' => 'CVE-2026-0002', 'machine_id' => 7, 'status' => 'resolved',
            'resolution_note' => 'garder', 'resolved_at' => '2026-01-01 00:00:00',
        ]);

        app(SuiviCve::class)->definirStatut('CVE-2026-0002', 7, 'in_progress');

        $l = DB::table('cve_remediation')->first();
        $this->assertSame('in_progress', $l->status);
        $this->assertNull($l->resolved_at, 'une CVE rouverte n\'a plus de date de resolution');
        $this->assertSame('garder', $l->resolution_note);
    }
}
