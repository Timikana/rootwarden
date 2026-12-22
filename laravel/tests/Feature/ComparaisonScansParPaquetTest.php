<?php

namespace Tests\Feature;

use App\Services\ScansCve;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * La comparaison de deux scans porte sur le COUPLE (CVE, paquet). Une meme CVE
 * touche souvent plusieurs paquets d'une machine (bibliotheque et outils d'une
 * meme source) : corrigee sur un seul, elle doit apparaitre corrigee pour CE
 * paquet, et rester presente pour les autres.
 */
class ComparaisonScansParPaquetTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // SQLite ne connait pas FIELD(), que le tri des severites emploie (MySQL).
        $pdo = DB::connection()->getPdo();
        $field = static function ($valeur, ...$liste) {
            $i = array_search($valeur, $liste, true);

            return $i === false ? 0 : $i + 1;
        };
        if (method_exists($pdo, 'createFunction')) {
            $pdo->createFunction('FIELD', $field, -1);
        } else {
            $pdo->sqliteCreateFunction('FIELD', $field, -1);
        }
        Schema::create('machines', function (Blueprint $t) {
            $t->id();
            $t->string('name');
        });
        DB::table('machines')->insert(['id' => 7, 'name' => 'demo-7']);
        Schema::create('cve_scans', function (Blueprint $t) {
            $t->id();
            $t->integer('machine_id');
            $t->string('status')->default('completed');
            $t->timestamp('scan_date')->nullable();
        });
        Schema::create('cve_findings', function (Blueprint $t) {
            $t->id();
            $t->integer('scan_id');
            $t->string('cve_id');
            $t->string('package_name')->default('p');
            $t->string('package_version')->default('1');
            $t->decimal('cvss_score', 3, 1)->default(9.8);
            $t->string('severity')->default('CRITICAL');
            $t->string('summary')->default('');
            $t->decimal('epss_score', 6, 5)->nullable();
            $t->boolean('kev')->default(false);
            $t->date('kev_date_added')->nullable();
            $t->decimal('priority_score', 6, 2)->nullable();
            $t->string('priority_label')->nullable();
        });
        DB::table('cve_scans')->insert([
            ['id' => 1, 'machine_id' => 7, 'scan_date' => '2026-11-01 03:00:00'],
            ['id' => 2, 'machine_id' => 7, 'scan_date' => '2026-11-02 03:00:00'],
        ]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('cve_findings');
        Schema::dropIfExists('cve_scans');
        Schema::dropIfExists('machines');
        parent::tearDown();
    }

    /** @param list<array{0:int,1:string,2:string}> $lignes */
    private function poseFindings(array $lignes): void
    {
        DB::table('cve_findings')->insert(array_map(
            static fn ($l) => ['scan_id' => $l[0], 'cve_id' => $l[1], 'package_name' => $l[2]],
            $lignes,
        ));
    }

    #[Test]
    public function une_cve_corrigee_sur_un_seul_de_ses_paquets_apparait_corrigee_pour_ce_paquet(): void
    {
        $this->poseFindings([
            [1, 'CVE-2026-0001', 'libdemo1'],
            [1, 'CVE-2026-0001', 'libdemo-dev'],
            [1, 'CVE-2026-0001', 'demo-outils'],
            // Le scan suivant n'a plus la CVE sur `libdemo1`.
            [2, 'CVE-2026-0001', 'libdemo-dev'],
            [2, 'CVE-2026-0001', 'demo-outils'],
        ]);

        $c = app(ScansCve::class)->comparaison(7);

        $this->assertTrue($c['assez']);
        $this->assertSame(['libdemo1'], array_map(static fn ($f) => $f->package_name, $c['corrigees']));
        $this->assertSame([], $c['ajoutees']);
        $this->assertSame(2, $c['inchangees']);
    }

    #[Test]
    public function une_cve_apparue_sur_un_nouveau_paquet_est_un_ajout_meme_si_elle_existait_ailleurs(): void
    {
        $this->poseFindings([
            [1, 'CVE-2026-0002', 'libdemo1'],
            [2, 'CVE-2026-0002', 'libdemo1'],
            [2, 'CVE-2026-0002', 'libdemo2'],
        ]);

        $c = app(ScansCve::class)->comparaison(7);

        $this->assertSame(['libdemo2'], array_map(static fn ($f) => $f->package_name, $c['ajoutees']));
        $this->assertSame([], $c['corrigees']);
        $this->assertSame(1, $c['inchangees']);
    }
}
