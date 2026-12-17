<?php

namespace Tests\Feature;

use App\Services\PlanificationsCve;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Un refus dit SA raison, et une valeur envoyee seule est validee quand meme.
 *
 *  - un etat de cycle de vie inconnu ne s'annonce plus « machine introuvable » ;
 *  - un statut de classement inconnu ne s'annonce plus « aucun compte en
 *    attente » ;
 *  - un `target_value` modifie SEUL (sans `target_type`) est valide contre la
 *    cible enregistree : une liste de machines vide passait, et cote scheduler
 *    une cible `machines` illisible retombe sur TOUT le parc.
 */
class RefusNommesTest extends TestCase
{
    public function test_un_etat_de_cycle_inconnu_est_annonce_comme_tel(): void
    {
        $this->connecte(2, ['can_admin_portal'])
            ->from('/serveurs')
            ->post('/serveurs/1/cycle', ['etat' => 'bidon'])
            ->assertSessionHas('erreur', __('serveurs.err_cycle_inconnu'));
    }

    public function test_un_statut_de_classement_inconnu_est_annonce_comme_tel(): void
    {
        $this->connecte(2, ['can_manage_remote_users'])
            ->post('/comptes-distants/1/classer-en-attente', ['statut' => 'bidon'])
            ->assertSessionHas('erreur', __('distants.err_statut'));
    }

    public function test_un_target_value_seul_est_valide_contre_la_cible_enregistree(): void
    {
        $p = app(PlanificationsCve::class);

        $this->assertSame(['target_value' => 'machines_requises'],
            $p->valide(['target_value' => '[]'], false, 'machines'));
        $this->assertSame(['target_value' => 'machines_requises'],
            $p->valide(['target_value' => 'pas du json'], false, 'machines'));
        $this->assertSame(['target_value' => 'tag_requis'],
            $p->valide(['target_value' => '  '], false, 'tag'));
        $this->assertSame([], $p->valide(['target_value' => 'web'], false, 'tag'));
        $this->assertSame([], $p->valide(['name' => 'sans cible'], false, 'machines'),
            'un PUT qui ne touche pas la cible ne la revalide pas');
    }

    public function test_le_put_refuse_une_liste_de_machines_vide_envoyee_seule(): void
    {
        Schema::create('cve_scan_schedules', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
            $t->string('cron_expression', 50);
            $t->string('target_type', 20)->nullable();
            $t->text('target_value')->nullable();
        });
        DB::table('cve_scan_schedules')->insert([
            'id' => 3, 'name' => 'p', 'cron_expression' => '0 3 * * *',
            'target_type' => 'machines', 'target_value' => '[2]',
        ]);

        $this->connecte(2, ['can_scan_cve'])
            ->putJson('/scan-cve/planifications/3', ['target_value' => '[]'])
            ->assertStatus(400);

        $this->assertSame('[2]', DB::table('cve_scan_schedules')->where('id', 3)->value('target_value'));
    }
}
