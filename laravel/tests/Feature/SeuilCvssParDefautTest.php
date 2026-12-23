<?php

namespace Tests\Feature;

use App\Services\PlanificationsCve;
use App\Services\ScansCve;
use App\Services\SuiviCve;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Le seuil CVSS propose par defaut suit `CVE_MIN_CVSS`, comme cote backend, et
 * reste un REEL : 7.5 ne devient pas 7. Avant, la page lisait la variable en
 * ENTIER, puis ne s'en servait pas — les deux listes preselectionnaient 7 en dur.
 */
class SeuilCvssParDefautTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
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

        // Une machine jamais scannee : le panneau de scan est rendu quand meme,
        // et c'est sa liste de seuils que l'on mesure.
        $this->mock(ScansCve::class, function ($m) {
            $m->shouldReceive('machinesVisibles')->andReturn([(object) ['id' => 4, 'name' => 'demo-4', 'ip' => '', 'environment' => 'DEV', 'criticality' => 'BASSE']]);
            $m->shouldReceive('derniersScansParMachine')->andReturn([]);
            $m->shouldReceive('tentativesEchouees')->andReturn([]);
            // Facettes calculees en SQL (#16, page scan CVE) : aucun scan ici.
            $m->shouldReceive('facettesParScan')->andReturn([]);
            $m->shouldReceive('resumeParc')->andReturn(
                ['serveurs_scannes' => 0, 'total' => 0, 'critiques' => 0, 'hautes' => 0, 'moyennes' => 0]);
        });
        $this->mock(PlanificationsCve::class, function ($m) {
            $m->shouldReceive('tagsDisponibles')->andReturn([]);
        });
        $this->mock(SuiviCve::class);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('notification_user_state');
        Schema::dropIfExists('notifications');
        parent::tearDown();
    }

    /** @return list<string> les valeurs preselectionnees de la page, liste par liste */
    private function preselections(string $html): array
    {
        $dom = new \DOMDocument();
        @$dom->loadHTML($html);
        $x = new \DOMXPath($dom);
        $vals = [];
        foreach (['sched-cvss', 'scan-seuil-4'] as $id) {
            $opt = $x->query("//select[@id='$id']/option[@selected]");
            $this->assertSame(1, $opt->length, "une et une seule option preselectionnee dans #$id");
            $vals[] = $opt->item(0)->getAttribute('value');
        }

        return $vals;
    }

    #[Test]
    public function un_seuil_hors_paliers_est_propose_et_preselectionne_sans_arrondi(): void
    {
        config(['rootwarden.cve_min_cvss' => '7.5']);

        $html = $this->connecte(3, ['can_scan_cve'])->get('/scan-cve')->assertOk()->getContent();

        $this->assertSame(['7.5', '7.5'], $this->preselections($html));
    }

    #[Test]
    public function le_seuil_configure_sur_un_palier_est_celui_preselectionne(): void
    {
        config(['rootwarden.cve_min_cvss' => '4.0']);

        $html = $this->connecte(3, ['can_scan_cve'])->get('/scan-cve')->assertOk()->getContent();

        $this->assertSame(['4', '4'], $this->preselections($html));
    }
}
