<?php

namespace Tests\Feature;

use App\Services\Bashrc;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * « Dernier deploiement » se calcule PAR MACHINE, sans borne globale.
 *
 * Avant : les 200 lignes `[bashrc] deploy` les plus recentes de TOUT le parc.
 * Une machine dont le dernier deploiement precedait 200 deploiements sur les
 * autres s'affichait « jamais deployee ».
 */
class BashrcDernierDeploiementTest extends TestCase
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
        });
        DB::table('users')->insert(['id' => 1, 'name' => 'alice']);
    }

    private function deploie(int $machine, string $quand, bool $simulation = false): void
    {
        DB::table('user_logs')->insert([
            'user_id' => 1,
            'action' => "[bashrc] deploy - machine_id=$machine mode=merge users=root"
                . ($simulation ? ' dry_run=True' : ''),
            'created_at' => $quand,
        ]);
    }

    public function test_une_machine_deployee_avant_250_autres_deploiements_n_est_pas_jamais_deployee(): void
    {
        $this->deploie(5, '2026-01-01 08:00:00');
        $this->deploie(5, '2026-01-01 09:00:00', true);
        $lot = [];
        for ($i = 0; $i < 250; $i++) {
            $lot[] = ['user_id' => 1, 'action' => '[bashrc] deploy - machine_id=6 mode=merge users=root',
                      'created_at' => '2026-02-01 10:00:00'];
        }
        foreach (array_chunk($lot, 100) as $l) {
            DB::table('user_logs')->insert($l);
        }

        $derniers = app(Bashrc::class)->derniersDeploiements();

        $this->assertSame('2026-01-01 08:00:00', $derniers[5]['deploiement']['date'] ?? null);
        $this->assertSame('2026-01-01 09:00:00', $derniers[5]['simulation']['date'] ?? null);
        $this->assertSame('alice', $derniers[5]['deploiement']['auteur'] ?? null);
        $this->assertSame('2026-02-01 10:00:00', $derniers[6]['deploiement']['date'] ?? null);
    }

    public function test_le_plus_recent_par_machine_est_retenu(): void
    {
        $this->deploie(5, '2026-01-01 08:00:00');
        $this->deploie(5, '2026-01-03 08:00:00');
        $this->deploie(15, '2026-01-04 08:00:00');

        $derniers = app(Bashrc::class)->derniersDeploiements();

        $this->assertSame('2026-01-03 08:00:00', $derniers[5]['deploiement']['date']);
        $this->assertSame('2026-01-04 08:00:00', $derniers[15]['deploiement']['date']);
        $this->assertArrayNotHasKey('simulation', $derniers[5]);
    }
}
