<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use App\Services\PlanificationsCve;
use App\Support\Horodatage;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Les heures sont STOCKEES en UTC et AFFICHEES dans le fuseau d'affichage
 * (`DISPLAY_TIMEZONE`, defaut Europe/Paris).
 *
 * Avant : l'ecran montrait la valeur stockee telle quelle (UTC, sans le dire),
 * le filtre de dates du journal bornait les jours en UTC, et l'apercu cron
 * annoncait des heures UTC comme si elles etaient locales.
 */
class FuseauAffichageTest extends TestCase
{
    public function test_le_defaut_est_europe_paris_et_le_stockage_reste_utc(): void
    {
        $this->assertSame('Europe/Paris', config('rootwarden.fuseau_affichage'));
        $this->assertSame('UTC', config('app.timezone'));
        // Hiver : UTC+1.
        $this->assertSame('2026-01-15 10:00:00', Horodatage::affiche('2026-01-15 09:00:00'));
        // Ete : UTC+2.
        $this->assertSame('2026-07-15 11:00:00', Horodatage::affiche('2026-07-15 09:00:00'));
        $this->assertSame('', Horodatage::affiche(null));
    }

    public function test_un_fuseau_inconnu_retombe_sur_le_defaut(): void
    {
        config(['rootwarden.fuseau_affichage' => 'Nulle/Part']);
        $this->assertSame('Europe/Paris', Horodatage::nomFuseau());
    }

    public function test_le_filtre_de_jour_du_journal_borne_le_jour_du_fuseau_d_affichage(): void
    {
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
        DB::table('users')->insert(['id' => 1, 'name' => 'alice']);
        // 2 mars 23:30 UTC = 3 mars 00:30 a Paris.
        DB::table('user_logs')->insert(['user_id' => 1, 'action' => 'a', 'created_at' => '2026-03-02 23:30:00']);
        // 3 mars 23:30 UTC = 4 mars 00:30 a Paris.
        DB::table('user_logs')->insert(['user_id' => 1, 'action' => 'b', 'created_at' => '2026-03-03 23:30:00']);

        $j = app(JournalAudit::class);
        $lignes = $j->lignes($j->filtres(['from' => '2026-03-03', 'to' => '2026-03-03']), 1);

        $this->assertSame(['a'], array_column($lignes, 'action'),
            'le 3 mars a Paris contient la ligne a, pas la ligne b');
    }

    public function test_l_apercu_cron_rend_ses_dates_dans_le_fuseau_d_affichage(): void
    {
        // Un fuseau a +14 h toute l'annee : 03:00 UTC = 17:00 sur place.
        config(['rootwarden.fuseau_affichage' => 'Pacific/Kiritimati']);

        $apercu = app(PlanificationsCve::class)->apercu('0 3 * * *');

        $this->assertTrue($apercu['valide']);
        $this->assertCount(5, $apercu['prochaines']);
        foreach ($apercu['prochaines'] as $d) {
            $this->assertStringEndsWith(' 17:00:00', $d);
        }
    }

    public function test_les_echeances_listees_sont_dans_le_meme_fuseau_que_l_apercu(): void
    {
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
        });
        Schema::create('cve_scan_schedules', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
            $t->string('cron_expression', 50);
            $t->decimal('min_cvss', 3, 1)->default(0);
            $t->string('scan_source', 20)->default('hybrid');
            $t->string('target_type', 20)->nullable();
            $t->text('target_value')->nullable();
            $t->tinyInteger('enabled')->default(1);
            $t->dateTime('last_run')->nullable();
            $t->dateTime('next_run')->nullable();
            $t->integer('created_by')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        DB::table('cve_scan_schedules')->insert([
            'name' => 'p', 'cron_expression' => '0 3 * * *', 'target_type' => 'tag',
            'target_value' => 't', 'next_run' => '2026-01-16 03:00:00', 'last_run' => null,
        ]);

        $p = app(PlanificationsCve::class)->liste()[0];

        $this->assertSame('2026-01-16 04:00:00', $p->next_run);
        $this->assertNull($p->last_run);
    }

    public function test_le_libelle_de_l_apercu_nomme_les_deux_fuseaux(): void
    {
        $this->assertSame(
            'Prochaines executions (heure Europe/Paris ; expression evaluee en UTC)',
            __('planif.apercu_titre', ['fuseau' => Horodatage::nomFuseau(),
                'fuseau_planificateur' => Horodatage::fuseauStockage()->getName()], 'fr'));
    }

    public function test_les_pages_transmettent_le_fuseau_aux_scripts(): void
    {
        config(['rootwarden.fuseau_affichage' => 'America/New_York']);

        $this->get('/connexion')->assertOk()
            ->assertSee('<meta name="rw-fuseau" content="America/New_York">', false);
        $this->assertStringContainsString("@include('composants.theme-tete')",
            (string) file_get_contents(resource_path('views/layouts/portail.blade.php')));
    }

    /**
     * Une vue qui ecrit une date de la base telle quelle la montre en UTC, sans le
     * dire. La liste des colonnes vient du schema, pas de ce que les vues lisent.
     */
    public function test_aucune_vue_n_affiche_une_date_de_la_base_sans_la_convertir(): void
    {
        $fautives = [];
        $vues = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(resource_path('views'),
            \FilesystemIterator::SKIP_DOTS));
        $lues = 0;
        foreach ($vues as $vue) {
            $lues++;
            $source = preg_replace('/\{\{--.*?--\}\}/s', '', (string) file_get_contents((string) $vue));
            preg_match_all('/\{\{.*?\}\}/s', $source, $echos);
            foreach ($echos[0] as $echo) {
                if (preg_match("/(->|\\[')(\w+_at|scan_date|last_scan|last_checked|last_run|next_run|releve_le|depuis|vue)\b/", $echo)
                    && ! str_contains($echo, 'Horodatage::')) {
                    $fautives[] = basename((string) $vue) . ' : ' . $echo;
                }
            }
        }

        $this->assertGreaterThan(40, $lues);
        $this->assertSame([], $fautives);
    }
}
