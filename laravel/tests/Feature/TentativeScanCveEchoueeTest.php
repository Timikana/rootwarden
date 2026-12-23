<?php

namespace Tests\Feature;

use App\Services\ScansCve;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit n°3, P4-03 : un scan CVE echoue ou incomplet n'etait lu par aucune page.
 * Une machine dont tous les scans echouent restait « jamais scannee ».
 */
class TentativeScanCveEchoueeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('machines', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name');
            $t->string('ip')->default('192.0.2.1');
            $t->string('environment')->nullable();
            $t->string('criticality')->nullable();
            $t->string('lifecycle_status')->nullable();
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
        });
        Schema::create('machine_tags', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('tag');
        });
        Schema::create('cve_scans', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->dateTime('scan_date')->nullable();
            foreach (['packages_scanned', 'cve_count', 'critical_count', 'high_count', 'medium_count', 'low_count'] as $c) {
                $t->integer($c)->default(0);
            }
            $t->float('min_cvss')->default(7);
            $t->string('status')->default('completed');
        });
        Schema::create('cve_findings', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('scan_id');
            $t->string('cve_id');
            $t->string('severity')->nullable();
            $t->integer('kev')->default(0);
        });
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
        foreach ([1 => 'srv-ok', 2 => 'srv-vieux', 3 => 'srv-jamais'] as $id => $nom) {
            DB::table('machines')->insert(['id' => $id, 'name' => $nom]);
        }
        $scan = static fn (int $m, string $statut, string $date) => DB::table('cve_scans')
            ->insert(['machine_id' => $m, 'status' => $statut, 'scan_date' => $date]);
        $scan(1, 'failed', '2026-12-01 03:00:00');
        $scan(1, 'completed', '2026-12-02 03:00:00');
        $scan(2, 'completed', '2026-11-01 03:00:00');
        $scan(2, 'failed', '2026-12-02 03:00:00');
        $scan(3, 'failed', '2026-12-03 03:00:00');
    }

    #[Test]
    public function la_derniere_tentative_echouee_est_rendue_seulement_si_elle_est_la_plus_recente(): void
    {
        $echecs = app(ScansCve::class)->tentativesEchouees([1, 2, 3]);

        $this->assertSame([2, 3], collect(array_keys($echecs))->sort()->values()->all());
        $this->assertSame('2026-12-02 03:00:00', (string) $echecs[2]->scan_date);
        $this->assertSame([], app(ScansCve::class)->tentativesEchouees([]));
    }

    #[Test]
    public function la_page_dit_la_tentative_echouee_et_pas_celle_d_un_scan_reussi_depuis(): void
    {
        DB::table('user_machine_access')->insert(array_map(
            static fn (int $m): array => ['user_id' => 7, 'machine_id' => $m], [1, 2, 3]));

        $html = $this->connecte(1, ['can_scan_cve'], 7)->get('/scan-cve')->assertOk()->getContent();

        $this->assertStringNotContainsString('data-rw="cve-tentative-1"', $html);
        $this->assertStringContainsString('data-rw="cve-tentative-2"', $html);
        // Stockee en UTC, affichee a l'heure du portail.
        $this->assertStringContainsString('2026-12-03 04:00:00', $html);
        $this->assertStringNotContainsString('2026-12-03 03:00:00', $html);
    }

    /** Les classes et le texte de la tuile qui porte `data-rw="$ancre"`. */
    private function tuile(string $html, string $ancre): array
    {
        $this->assertSame(1, preg_match('#<(\w+)[^>]*data-rw="' . $ancre . '"[^>]*>(.*?)</\1>#s', $html, $m), $ancre);

        return [$m[0], trim(strip_tags($m[2]))];
    }

    #[Test]
    public function un_zero_n_est_vert_que_si_tout_le_parc_a_ete_scanne(): void
    {
        $page = fn (): string => $this->connecte(3, ['can_scan_cve'], 7)->get('/scan-cve')->assertOk()->getContent();

        // srv-jamais n'a qu'un scan echoue : 2 sur 3.
        [$balise, $texte] = $this->tuile($partiel = $page(), 'cve-critiques');
        $this->assertSame('0', $texte);
        $this->assertStringNotContainsString('--ok', $balise);
        $this->assertSame('2 sur 3 serveurs scannés', $this->tuile($partiel, 'cve-couverture')[1]);

        // Temoin : tout le parc scanne.
        DB::table('cve_scans')->insert(['machine_id' => 3, 'status' => 'completed', 'scan_date' => '2026-12-04 03:00:00']);
        [$balise, $texte] = $this->tuile($complet = $page(), 'cve-critiques');
        $this->assertSame('0', $texte);
        $this->assertStringContainsString('rw-tuile__valeur--ok', $balise);
        $this->assertStringNotContainsString('data-rw="cve-couverture"', $complet);

        // Des critiques restent une alerte, meme sur un parc partiel.
        DB::table('cve_scans')->where('machine_id', 3)->update(['critical_count' => 4]);
        $this->assertStringContainsString('rw-tuile__valeur--alerte', $this->tuile($page(), 'cve-critiques')[0]);

        // Rien de scanne : aucun nombre.
        DB::table('cve_scans')->delete();
        [$balise, $texte] = $this->tuile($vide = $page(), 'cve-critiques');
        $this->assertSame('—', $texte);
        $this->assertStringNotContainsString('--ok', $balise);
        $this->assertSame('0 sur 3 serveurs scannés', $this->tuile($vide, 'cve-couverture')[1]);
    }

    #[Test]
    public function l_accueil_suit_la_meme_regle(): void
    {
        Schema::table('machines', function (Blueprint $t) {
            $t->integer('platform_key_deployed')->default(0);
            $t->string('online_status')->nullable();
        });
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('active')->default(1);
            $t->integer('role_id')->default(3);
            $t->dateTime('onboarding_dismissed_at')->nullable();
        });
        DB::table('users')->insert(['id' => 7, 'onboarding_dismissed_at' => '2026-01-01 00:00:00']);
        $page = fn (): string => $this->connecte(3, ['can_scan_cve'], 7)->get('/accueil')->assertOk()->getContent();

        $partiel = $page();
        $this->assertMatchesRegularExpression('#<div class="rw-tuile"\s+data-rw="accueil-cve-critiques"#', $partiel);
        $this->assertStringContainsString('2 sur 3 serveurs scannés', $partiel);

        DB::table('cve_scans')->insert(['machine_id' => 3, 'status' => 'completed', 'scan_date' => '2026-12-04 03:00:00']);
        $complet = $page();
        $this->assertMatchesRegularExpression('#<div class="rw-tuile rw-tuile--ok"\s+data-rw="accueil-cve-critiques"#', $complet);
        $this->assertStringNotContainsString('accueil-cve-couverture', $complet);
    }

    #[Test]
    public function chaque_libelle_que_le_script_lit_est_dans_la_page(): void
    {
        $html = $this->connecte(3, ['can_scan_cve'], 7)->get('/scan-cve')->assertOk()->getContent();
        foreach (['cve-libelles' => 'L', 'suivi-libelles' => 'S'] as $ilot => $nom) {
            $this->assertSame(1, preg_match('#<script id="' . $ilot . '" type="application/json">(.*?)</script>#s', $html, $m));
            $transmis = json_decode($m[1], true, 512, JSON_THROW_ON_ERROR);
            preg_match_all('/\b' . $nom . '\.([a-z_]+)/', (string) file_get_contents(base_path('public/js/scan-cve.js')), $lus);
            $this->assertNotEmpty($lus[1]);
            $this->assertSame([], array_values(array_diff(array_unique($lus[1]), array_keys($transmis))), $ilot);
        }
    }

    #[Test]
    public function un_scan_echoue_ne_valide_pas_l_etape_du_premier_releve(): void
    {
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('role_id')->default(3);
            $t->integer('active')->default(1);
            $t->string('totp_secret')->nullable();
        });
        Schema::create('user_ssh_keys', fn (Blueprint $t) => $t->integer('user_id'));
        Schema::create('ssh_audit_results', fn (Blueprint $t) => $t->increments('id'));
        Schema::create('api_keys', function (Blueprint $t) {
            $t->integer('auto_generated')->nullable();
            $t->dateTime('revoked_at')->nullable();
        });
        Schema::table('machines', function (Blueprint $t) {
            $t->integer('platform_key_deployed')->default(0);
            $t->string('password')->nullable();
            $t->string('root_password')->nullable();
        });

        $this->assertSame(2, app(\App\Services\Onboarding::class)->mesures(1)['releves']);
    }
}
