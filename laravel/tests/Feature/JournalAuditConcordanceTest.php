<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * MEME ENTREE, MEME EMPREINTE, DES DEUX COTES (audit n°2, L8-03).
 *
 * Le backend (`backend/audit_chain.py`) ecrit dans `user_logs` ; le portail
 * verifie. Rien ne gardait la concordance des deux formules : un separateur
 * change d'un seul cote rendait toute la chaine « alteree » sans erreur.
 *
 * Les vecteurs sont dans UN fichier, relu par les deux suites :
 * `backend/tests/fixtures/journal_audit_concordance.json`. Le scenario de purge
 * y est celui que `audit_chain.purge_ancree` PRODUIT (le test Python le
 * regenere et le compare) : le portail doit le declarer integre.
 */
class JournalAuditConcordanceTest extends TestCase
{
    private array $vecteurs;

    protected function setUp(): void
    {
        parent::setUp();
        $this->vecteurs = json_decode(
            (string) file_get_contents(base_path('../backend/tests/fixtures/journal_audit_concordance.json')),
            true, 512, JSON_THROW_ON_ERROR
        );
    }

    private function avecCle(string $cle): JournalAudit
    {
        config(['rootwarden.audit.cle_hmac' => $cle]);

        return new JournalAudit();
    }

    public function test_les_empreintes_concordent_avec_python(): void
    {
        $this->assertNotEmpty($this->vecteurs['empreintes']);
        foreach ($this->vecteurs['empreintes'] as $v) {
            $this->assertSame($v['attendu'],
                $this->avecCle($v['cle'])->empreinte($v['precedent'], $v['utilisateur'], $v['action'], $v['ts']),
                json_encode($v, JSON_UNESCAPED_UNICODE));
        }
    }

    public function test_les_signatures_d_ancre_concordent_avec_python(): void
    {
        foreach ($this->vecteurs['ancres'] as $v) {
            $this->assertSame($v['attendu'], $this->avecCle($v['cle'])->signatureAncre($v['jusqua'], $v['tete']));
        }
    }

    private function poseLeScenario(): array
    {
        $s = $this->vecteurs['scenario_purge'];
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        Schema::create('user_logs_anchors', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('purged_through_id');
            $t->string('head_hash', 64);
            $t->integer('purged_rows')->default(0);
            $t->string('anchor_hash', 64);
        });
        DB::table('user_logs')->insert($s['lignes']);
        DB::table('user_logs_anchors')->insert($s['ancre']);

        return $s;
    }

    public function test_la_chaine_purgee_par_le_backend_est_integre_pour_le_portail(): void
    {
        $s = $this->poseLeScenario();
        $v = $this->avecCle($s['cle'])->verifie();

        $this->assertTrue($v['integre'], json_encode($v['erreur']));
        $this->assertSame(count($s['lignes']), $v['scellees']);
        $this->assertSame($s['ancre']['purged_through_id'], $v['purgees_jusqua']);
    }

    public function test_une_ancre_alteree_est_detectee(): void
    {
        $s = $this->poseLeScenario();
        DB::table('user_logs_anchors')->update(['head_hash' => str_repeat('0', 64)]);

        $v = $this->avecCle($s['cle'])->verifie();
        $this->assertFalse($v['integre']);
        $this->assertSame('ANCRE_ALTEREE', $v['erreur']['type']);
    }

    public function test_une_ancre_supprimee_rompt_le_premier_maillon(): void
    {
        $s = $this->poseLeScenario();
        DB::table('user_logs_anchors')->delete();

        $v = $this->avecCle($s['cle'])->verifie();
        $this->assertFalse($v['integre']);
        $this->assertSame('CHAINON_ROMPU', $v['erreur']['type']);
    }

    public function test_une_ancre_signee_avec_une_autre_cle_est_refusee(): void
    {
        $s = $this->poseLeScenario();
        $this->assertFalse($this->avecCle('pas-la-bonne-cle')->verifie()['integre']);
    }
}
