<?php

namespace Tests\Feature;

use App\Services\PlanificationsCve;
use Illuminate\Support\Facades\DB;
use Tests\TestCase;

/**
 * Une valeur plus longue que sa colonne est refusee AVANT l'ecriture.
 *
 * MySQL en mode strict refuse une valeur trop longue (erreur 1406) : la
 * requete rendait 500 au lieu d'un refus explique. Colonnes concernees :
 * `cve_scan_schedules.cron_expression` VARCHAR(50), `cve_remediation.cve_id`
 * VARCHAR(50), `supervision_metadata_profiles.name` VARCHAR(100) et
 * `.description` VARCHAR(255).
 *
 * Aucune table n'est posee : le refus doit tomber AVANT toute requete. Une
 * requete partie quand meme echouerait ici sur une table absente.
 */
class LongueursBorneesTest extends TestCase
{
    public function test_une_expression_cron_de_plus_de_50_caracteres_est_refusee(): void
    {
        // Valide pour la bibliotheque, plus longue que la colonne.
        $expr = '0 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19 * * *';
        $this->assertGreaterThan(50, strlen($expr));

        $refus = app(PlanificationsCve::class)->valide(['cron_expression' => $expr], false);

        $this->assertSame(['cron_expression' => 'cron_trop_long'], $refus);
        $this->assertNotSame('planif.err_cron_trop_long', __('planif.err_cron_trop_long'));
    }

    public function test_un_identifiant_cve_de_plus_de_50_caracteres_est_refuse_en_400(): void
    {
        $this->connecte(3, ['can_scan_cve'])
            ->postJson('/scan-cve/suivi', [
                'cve_id' => 'CVE-' . str_repeat('9', 60),
                'machine_id' => 1,
                'status' => 'in_progress',
            ])
            ->assertStatus(400)
            ->assertJson(['success' => false]);
    }

    public function test_un_nom_de_profil_de_plus_de_100_caracteres_est_refuse(): void
    {
        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils', ['plateforme' => 'zabbix', 'name' => str_repeat('n', 101)])
            ->assertRedirect(route('supervision'))
            ->assertSessionHas('superv_profil_erreur', __('superv.profil_trop_long'));
    }

    public function test_une_description_de_profil_de_plus_de_255_caracteres_est_refusee(): void
    {
        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils', [
                'plateforme' => 'zabbix', 'name' => 'profil', 'description' => str_repeat('d', 256),
            ])
            ->assertSessionHas('superv_profil_erreur', __('superv.profil_trop_long'));
        $this->assertFalse(DB::getSchemaBuilder()->hasTable('supervision_metadata_profiles'));
    }
}
