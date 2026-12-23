<?php

namespace Tests\Feature;

use App\Support\PerimetreMachines;
use Illuminate\Support\Facades\DB;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * UN ROLE 1 NE VOIT QUE SES MACHINES, SUR CHAQUE PAGE QUI LUI EST OUVERTE.
 *
 * Audit n°2, L5-01 et L5-19 : la regle de perimetre etait ecrite six fois, et
 * quatre pages l'avaient perdue — `/services`, `/cle-plateforme`, `/fail2ban`
 * (avec le nom de TOUS les comptes du portail dans le JSON de la page),
 * `/fail2ban/portee`, et les etiquettes de `/mises-a-jour`. Les gardes qui
 * restaient pouvaient etre retirees sans qu'un test rougisse (L5-05 : C01, C03,
 * C04, C07, C08, C31, C32, C34, C35, C36, C37).
 *
 * Chaque page est mesuree dans les deux sens : le role 1 ne voit pas la machine
 * qui ne lui est pas attribuee, ET il voit la sienne (sans quoi une page vide
 * passerait le test) ; un role 2 voit les deux (temoin : la borne ne s'applique
 * pas au-dela du role 1).
 */
class PerimetreRoleUnTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
    }

    /** @return array<string, array{0:string,1:string}> */
    public static function pages(): array
    {
        return [
            'services'       => ['/services', 'can_manage_services'],
            'cle-plateforme' => ['/cle-plateforme', 'can_manage_platform_key'],
            'fail2ban'       => ['/fail2ban', 'can_manage_fail2ban'],
            'mises-a-jour'   => ['/mises-a-jour', 'can_update_linux'],
            'pare-feu'       => ['/pare-feu', 'can_manage_iptables'],
            'cles-ssh'       => ['/cles-ssh', 'can_deploy_keys'],
            'scan-cve'       => ['/scan-cve', 'can_scan_cve'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('pages')]
    public function test_le_role_1_ne_voit_que_ses_machines(string $url, string $permission): void
    {
        $r = $this->connecte(1, [$permission])->get($url);

        $r->assertOk();
        $r->assertSee('srv-a-moi');
        $r->assertDontSee('srv-pas-a-moi');
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('pages')]
    public function test_temoin_le_role_2_voit_le_parc(string $url, string $permission): void
    {
        $r = $this->connecte(2, [$permission])->get($url);

        $r->assertOk();
        $r->assertSee('srv-a-moi');
        $r->assertSee('srv-pas-a-moi');
    }

    public function test_mises_a_jour_les_etiquettes_suivent_le_perimetre(): void
    {
        $r = $this->connecte(1, ['can_update_linux'])->get('/mises-a-jour');
        $r->assertSee('etiquette-visible');
        $r->assertDontSee('etiquette-secrete');

        $this->connecte(2, ['can_update_linux'])->get('/mises-a-jour')->assertSee('etiquette-secrete');
    }

    public function test_fail2ban_ne_livre_pas_le_nom_de_tous_les_comptes(): void
    {
        $r = $this->connecte(1, ['can_manage_fail2ban'])->get('/fail2ban');

        // L'auteur d'une ligne d'historique de MA machine reste resolu…
        $r->assertSee('auteur-sur-ma-machine');
        // … celui d'une machine hors perimetre, non.
        $r->assertDontSee('autre-compte-du-portail');

        $this->connecte(2, ['can_manage_fail2ban'])->get('/fail2ban')->assertSee('autre-compte-du-portail');
    }

    /** Le backend reserve la geolocalisation au role 2 : la page ne l'offre pas au role 1. */
    public function test_fail2ban_la_geolocalisation_suit_le_role(): void
    {
        $this->connecte(1, ['can_manage_fail2ban'])->get('/fail2ban')->assertSee('data-geo="0"', false);
        $this->connecte(2, ['can_manage_fail2ban'])->get('/fail2ban')->assertSee('data-geo="1"', false);
    }

    public function test_fail2ban_la_portee_relue_est_bornee(): void
    {
        $r = $this->connecte(1, ['can_manage_fail2ban'])->getJson('/fail2ban/portee')->assertOk();
        $this->assertSame(['srv-a-moi'], array_column($r->json('portee.installer'), 'nom'));
        $this->assertSame(1, $r->json('portee.parc'));

        $t = $this->connecte(2, ['can_manage_fail2ban'])->getJson('/fail2ban/portee')->assertOk();
        $this->assertSame(['srv-a-moi', 'srv-pas-a-moi'], array_column($t->json('portee.installer'), 'nom'));
        $this->assertSame(2, $t->json('portee.parc'));
    }

    public function test_pare_feu_la_copie_d_une_machine_non_attribuee_est_refusee(): void
    {
        $this->connecte(1, ['can_manage_iptables'])
            ->postJson('/pare-feu/copie', ['machine_id' => self::PAS_A_MOI])->assertStatus(403);
        $this->connecte(1, ['can_manage_iptables'])
            ->postJson('/pare-feu/copie', ['machine_id' => self::A_MOI])
            ->assertOk()->assertJson(['success' => true, 'rules_v4' => '*filter regles-a-moi']);
        // Temoin : le role 2 lit la copie de toute machine.
        $this->connecte(2, ['can_manage_iptables'])
            ->postJson('/pare-feu/copie', ['machine_id' => self::PAS_A_MOI])
            ->assertOk()->assertJson(['rules_v4' => '*filter regles-pas-a-moi']);
    }

    public function test_pare_feu_une_version_d_une_autre_machine_est_introuvable(): void
    {
        // C08 : la version 31 appartient a srv-pas-a-moi ; demandee au nom de
        // srv-a-moi, elle ne doit pas sortir, meme pour un role 2.
        $this->connecte(2, ['can_manage_iptables'])
            ->postJson('/pare-feu/version', ['machine_id' => self::A_MOI, 'version_id' => 31])
            ->assertStatus(404);
        $this->connecte(2, ['can_manage_iptables'])
            ->postJson('/pare-feu/version', ['machine_id' => self::A_MOI, 'version_id' => 30])
            ->assertOk()->assertJson(['version_id' => 30]);
        // Et le role 1 n'atteint pas la version de la machine qu'il n'a pas.
        $this->connecte(1, ['can_manage_iptables'])
            ->postJson('/pare-feu/version', ['machine_id' => self::PAS_A_MOI, 'version_id' => 31])
            ->assertStatus(403);
    }

    public function test_scan_cve_comparaison_bornee(): void
    {
        $this->connecte(1, ['can_scan_cve'])
            ->getJson('/scan-cve/comparaison?machine_id=' . self::PAS_A_MOI)->assertStatus(404);
        $this->connecte(1, ['can_scan_cve'])
            ->getJson('/scan-cve/comparaison?machine_id=' . self::A_MOI)->assertOk();
        $this->connecte(2, ['can_scan_cve'])
            ->getJson('/scan-cve/comparaison?machine_id=' . self::PAS_A_MOI)->assertOk();
    }

    public function test_export_cve_borne_sur_la_machine_du_scan_resolu(): void
    {
        // Le scan 21 appartient a srv-pas-a-moi ; le passer avec la machine du
        // compte ne doit rien changer : la garde porte sur l'objet RESOLU.
        $this->connecte(1, ['can_scan_cve'])
            ->get('/export-cve?machine_id=' . self::A_MOI . '&scan_id=21')->assertStatus(404);
        $this->connecte(1, ['can_scan_cve'])
            ->get('/export-cve?machine_id=' . self::PAS_A_MOI)->assertStatus(404);
        $this->connecte(1, ['can_scan_cve'])
            ->get('/export-cve?scan_id=11')->assertOk()->assertHeader('Content-Type', 'text/csv; charset=utf-8');
        $this->connecte(2, ['can_scan_cve'])->get('/export-cve?scan_id=21')->assertOk();
    }

    public function test_suivi_cve_borne(): void
    {
        $this->connecte(1, ['can_scan_cve'])
            ->getJson('/scan-cve/suivi?machine_id=' . self::PAS_A_MOI)->assertStatus(404);
        $this->connecte(1, ['can_scan_cve'])
            ->postJson('/scan-cve/suivi', ['cve_id' => 'CVE-2026-0002', 'machine_id' => self::PAS_A_MOI, 'status' => 'in_progress'])
            ->assertStatus(404);
        $this->assertSame(0, DB::table('cve_remediation')->count());

        $this->connecte(1, ['can_scan_cve'])
            ->getJson('/scan-cve/suivi?machine_id=' . self::A_MOI)->assertOk();
        $this->connecte(2, ['can_scan_cve'])
            ->getJson('/scan-cve/suivi?machine_id=' . self::PAS_A_MOI)->assertOk();
    }

    public function test_la_source_unique_echoue_fermee(): void
    {
        // Role inconnu ou nul : borne comme un role 1.
        $this->assertFalse(PerimetreMachines::voitToutLeParc(0));
        $this->assertFalse(PerimetreMachines::accede(0, self::COMPTE, self::PAS_A_MOI));
        $this->assertTrue(PerimetreMachines::accede(1, self::COMPTE, self::A_MOI));
        // Compte nul : aucune machine.
        $this->assertSame([], PerimetreMachines::identifiants(1, 0));
        // Role 2 : tout le parc, sans lecture.
        $this->assertNull(PerimetreMachines::identifiants(2, 0));
        $this->assertTrue(PerimetreMachines::accede(2, 0, self::PAS_A_MOI));
    }

    /**
     * Audit n°3, P1-11 : les gestes que le backend refuse sous le role 2 ne sont
     * offerts qu'a partir du role 2 ; ce qui reste permis au role 1 est toujours la.
     */
    public function test_le_role_1_ne_se_voit_offrir_que_ce_qui_lui_est_permis(): void
    {
        $gestes = ['cle-deployer-', 'cle-compte-service-poser-', 'cle-effacer-', 'cle-ressaisir-', 'cle-parc-deployer'];
        // Tous les etats de machine, donc tous les boutons, sont presents.
        DB::table('machines')->update(['platform_key_deployed' => 0]);
        $admin = $this->connecte(2, ['can_manage_platform_key'])->get('/cle-plateforme')->assertOk();
        $admin->assertSee('data-rw="cle-deployer-', false)->assertSee('data-rw="cle-parc-deployer"', false);

        $lecteur = $this->connecte(1, ['can_manage_platform_key'])->get('/cle-plateforme')->assertOk();
        foreach ($gestes as $geste) {
            $lecteur->assertDontSee('data-rw="' . $geste, false);
        }
        $lecteur->assertSee(__('plateforme.parc_reserve'))->assertDontSee(__('plateforme.parc_rien'));
        $lecteur->assertSee('data-rw="cle-tester-', false);

        $this->connecte(2, ['can_update_linux'])->get('/mises-a-jour')->assertSee('id="reboot-btn"', false)
            ->assertSee('<script id="maj-admin" type="application/json">true</script>', false);
        $this->connecte(1, ['can_update_linux'])->get('/mises-a-jour')->assertDontSee('id="reboot-btn"', false)
            ->assertSee('<script id="maj-admin" type="application/json">false</script>', false)
            ->assertSee('id="security-update-btn"', false);
    }
}
