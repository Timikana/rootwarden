<?php

namespace Tests\Feature;

use App\Services\Conformite;
use App\Services\ListeBlancheCve;
use App\Services\PlanificationsCve;
use App\Services\ScansCve;
use App\Services\Serveurs;
use App\Services\Supervision;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°2, lot 5 : les saisies non bornees (L5-06 a L5-11), les exports mis
 * en cache (L5-13), et les validations que la suite ne mesurait pas (§3 :
 * D19, D21, C18, C19, C21, C22, D22, C43, C44).
 *
 * Chaque refus est mesure a la ROUTE et par l'ABSENCE D'ECRITURE ; chaque
 * famille a son temoin accepte, sans quoi un refus universel passerait.
 */
class SaisiesBorneesAudit2Test extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        config(['rootwarden.secret_key' => str_repeat('ab', 32)]);

        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        Schema::create('server_notes', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->string('author', 100);
            $t->text('content');
        });
        Schema::create('cve_whitelist', function (Blueprint $t) {
            $t->increments('id');
            $t->string('cve_id', 50);
            $t->integer('machine_id')->nullable();
            $t->string('reason', 500);
            $t->string('whitelisted_by', 100)->nullable();
            $t->date('expires_at')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        Schema::create('cve_scan_schedules', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
            $t->string('cron_expression', 50);
            $t->decimal('min_cvss', 3, 1)->default(0);
            $t->string('scan_source')->default('hybrid');
            $t->string('target_type')->default('');
            $t->text('target_value')->nullable();
            $t->integer('enabled')->default(1);
            $t->dateTime('last_run')->nullable();
            $t->dateTime('next_run')->nullable();
            $t->integer('created_by')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        Schema::create('supervision_config', function (Blueprint $t) {
            $t->increments('id');
            $t->string('platform');
            foreach (['agent_type', 'agent_version', 'zabbix_server', 'zabbix_server_active', 'hostname_pattern',
                      'tls_connect', 'tls_accept', 'tls_psk_identity', 'host_metadata_template', 'tls_psk_value',
                      'centreon_host'] as $c) {
                $t->string($c)->nullable();
            }
            $t->text('extra_config')->nullable();
            $t->integer('listen_port')->nullable();
            $t->integer('centreon_port')->nullable();
            $t->integer('updated_by')->nullable();
        });
        Schema::create('supervision_overrides', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('param_name');
            $t->text('param_value');
        });
    }

    /* ═══ L5-06 et C43 : les reglages par machine ═══════════════════════════ */

    /** @return array<string, array{array<string, string>}> */
    public static function reglagesRefuses(): array
    {
        return [
            // P10 de l'audit : enregistre tel quel avant le correctif.
            'serveur hors motif et long' => [['override_Server' => 'a b $(id) ;; ' . str_repeat('x', 5000)]],
            'serveur actif hors motif' => [['override_ServerActive' => 'zbx.example.com UserParameter=x']],
            'nom d hote trop long' => [['override_Hostname' => str_repeat('h', 256)]],
            'identite psk trop longue' => [['override_TLSPSKIdentity' => str_repeat('i', 129)]],
            // C43 : un caractere de controle ecrit une directive autonome.
            'caractere de controle' => [['override_Hostname' => "srv\x07UserParameter=x"]],
            // C44 : la plage du port.
            'port zero' => [['override_ListenPort' => '0']],
            'port hors plage' => [['override_ListenPort' => '65536']],
            // L5-06 : un refus PARTIEL n'ecrit rien, pas meme la valeur valide.
            'refus partiel' => [['override_Hostname' => 'srv-valide', 'override_Server' => 'a b']],
        ];
    }

    /** @param  array<string, string>  $champs */
    #[Test]
    #[DataProvider('reglagesRefuses')]
    public function un_reglage_refuse_n_ecrit_rien(array $champs): void
    {
        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/reglages', ['machine_id' => self::A_MOI] + $champs)
            ->assertSessionHas('superv_reglages_erreur');

        $this->assertSame(0, DB::table('supervision_overrides')->count());
    }

    #[Test]
    public function temoin_des_reglages_conformes_sont_ecrits(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/reglages', [
            'machine_id' => self::A_MOI, 'override_Hostname' => str_repeat('h', 255),
            'override_Server' => '192.0.2.10, zbx.example.com', 'override_ListenPort' => '65535',
            'override_TLSPSKIdentity' => str_repeat('i', 128),
        ])->assertSessionHas('superv_reglages_message');

        $this->assertSame(4, DB::table('supervision_overrides')->count());
    }

    /* ═══ L5-11 : les ports de la configuration et des profils ══════════════ */

    /** @return array<string, array{array<string, string>}> */
    public static function configurationsAuPortHorsPlage(): array
    {
        return [
            // P12 de l'audit : 99999 etait enregistre.
            'zabbix 99999' => [['plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'listen_port' => '99999']],
            'zabbix 0' => [['plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'listen_port' => '0']],
            'zabbix non entier' => [['plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'listen_port' => '10050abc']],
            'centreon 70000' => [['plateforme' => 'centreon', 'centreon_host' => '192.0.2.11', 'centreon_port' => '70000']],
        ];
    }

    /** @param  array<string, string>  $champs */
    #[Test]
    #[DataProvider('configurationsAuPortHorsPlage')]
    public function un_port_hors_plage_n_est_pas_enregistre(array $champs): void
    {
        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/configuration', $champs)
            ->assertSessionHas('superv_erreur');

        $this->assertSame(0, DB::table('supervision_config')->count());
    }

    #[Test]
    public function temoin_un_port_dans_la_plage_est_enregistre(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'listen_port' => '10050',
        ])->assertSessionHas('superv_message');

        $this->assertSame(10050, (int) DB::table('supervision_config')->value('listen_port'));
    }

    /* ═══ L5-07 : le libelle du champ refuse, pas sa cle ════════════════════ */

    #[Test]
    public function le_refus_d_un_profil_nomme_le_champ_dans_la_langue_de_l_ecran(): void
    {
        $supervision = $this->createMock(Supervision::class);
        $supervision->expects($this->never())->method('enregistreProfil');
        $this->instance(Supervision::class, $supervision);

        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/profils', [
            'plateforme' => 'zabbix', 'name' => 'p', 'zabbix_server_active' => 'a b !', 'listen_port' => '70000',
        ])->assertSessionHas('superv_profil_erreur');

        $message = (string) session('superv_profil_erreur');
        $this->assertStringNotContainsString('superv.', $message, 'une cle brute affichee a l\'ecran');
        $this->assertStringContainsString(__('superv.champ_profil_serveur_actif'), $message);
        $this->assertStringContainsString(__('superv.champ_profil_port'), $message);
    }

    /* ═══ L5-08 et L5-09 : le suivi de remediation ══════════════════════════ */

    /** @return array<string, array{array<string, mixed>}> */
    public static function suivisRefuses(): array
    {
        return [
            // P8 : accepte avec le statut `accepted` avant le correctif.
            'identifiant qui n est pas une CVE' => [['cve_id' => '<img src=x>', 'machine_id' => 1, 'status' => 'accepted']],
            // `(int) [42]` vaut 1 : la saisie visait la machine 1.
            'machine en tableau' => [['cve_id' => 'CVE-2026-0001', 'machine_id' => [42], 'status' => 'accepted']],
            'machine non entiere' => [['cve_id' => 'CVE-2026-0001', 'machine_id' => '1abc', 'status' => 'accepted']],
            'cve en tableau' => [['cve_id' => ['CVE-2026-0001'], 'machine_id' => 1, 'status' => 'accepted']],
            'statut en tableau' => [['cve_id' => 'CVE-2026-0001', 'machine_id' => 1, 'status' => ['accepted']]],
        ];
    }

    /** @param  array<string, mixed>  $corps */
    #[Test]
    #[DataProvider('suivisRefuses')]
    public function un_suivi_mal_forme_est_refuse_sans_ecrire(array $corps): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/suivi', $corps)->assertStatus(400);

        $this->assertSame(0, DB::table('cve_remediation')->count());
    }

    #[Test]
    public function temoin_un_suivi_conforme_est_ecrit_meme_en_minuscules(): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/suivi', [
            'cve_id' => 'cve-2026-0001', 'machine_id' => '1', 'status' => 'wont_fix',
        ])->assertOk()->assertJson(['status' => 'wont_fix']);

        $this->assertSame('CVE-2026-0001', DB::table('cve_remediation')->value('cve_id'));
    }

    /* ═══ L5-08, D19, C18, C19, D22 : la liste blanche ══════════════════════ */

    /** @return array<string, array{array<string, mixed>, string}> */
    public static function posesRefusees(): array
    {
        $demain = (new \DateTimeImmutable('tomorrow'))->format('Y-m-d');

        return [
            // P7 : un 500 avant le correctif.
            'cve en tableau' => [['cve_id' => ['x'], 'reason' => 'r', 'sans_expiration' => true], 'cve_id'],
            'motif en tableau' => [['cve_id' => 'CVE-2026-0001', 'reason' => ['r'], 'sans_expiration' => true], 'reason'],
            'echeance en tableau' => [['cve_id' => 'CVE-2026-0001', 'reason' => 'r', 'expires_at' => [$demain]], 'expires_at'],
            // C18 : le motif est ANCRE.
            'cve entouree' => [['cve_id' => 'x CVE-2026-0001 x', 'reason' => 'r', 'sans_expiration' => true], 'cve_id'],
            // C19 : une echeance passee ne blanchit rien.
            'echeance passee' => [['cve_id' => 'CVE-2026-0001', 'reason' => 'r', 'expires_at' => '2020-01-01'], 'expires_at'],
            // D22 : une machine qui n'existe pas.
            'machine inconnue' => [['cve_id' => 'CVE-2026-0001', 'reason' => 'r', 'machine_id' => 999, 'sans_expiration' => true], 'machine_id'],
            'motif trop long' => [['cve_id' => 'CVE-2026-0001', 'reason' => str_repeat('m', 501), 'sans_expiration' => true], 'reason'],
            'echeance a decider' => [['cve_id' => 'CVE-2026-0001', 'reason' => 'r'], 'expires_at'],
        ];
    }

    /** @param  array<string, mixed>  $corps */
    #[Test]
    #[DataProvider('posesRefusees')]
    public function une_pose_refusee_rend_400_nomme_le_champ_et_n_ecrit_rien(array $corps, string $champ): void
    {
        $r = $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/liste-blanche', $corps);

        // D19 : le CONTROLEUR applique la validation — sans elle, la pose passe.
        $r->assertStatus(400);
        $this->assertArrayHasKey($champ, (array) $r->json('champs'));
        $this->assertSame(0, DB::table('cve_whitelist')->count());
    }

    #[Test]
    public function temoin_une_pose_conforme_sur_une_machine_existante_est_ecrite(): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/liste-blanche', [
            'cve_id' => 'CVE-2026-0001', 'reason' => 'r', 'machine_id' => self::A_MOI,
            'expires_at' => (new \DateTimeImmutable('tomorrow'))->format('Y-m-d'),
        ])->assertOk();

        $this->assertSame(1, DB::table('cve_whitelist')->count());
    }

    /* ═══ L5-08, L5-10, D21, C21, C22 : les planifications ══════════════════ */

    /** @return array<string, array{array<string, mixed>, string}> */
    public static function creationsRefusees(): array
    {
        $base = ['name' => 'Nuit', 'cron_expression' => '0 3 * * *', 'min_cvss' => 7,
                 'scan_source' => 'hybrid', 'target_type' => 'tag', 'target_value' => 'web'];

        return [
            // D21 : la creation est validee, pas seulement la modification.
            'nom vide' => [['name' => ''] + $base, 'name'],
            'cron invalide' => [['cron_expression' => 'pas un cron'] + $base, 'cron_expression'],
            // C21 : l'intervalle minimal.
            'toutes les cinq minutes' => [['cron_expression' => '*/5 * * * *'] + $base, 'cron_expression'],
            // L5-10 : deux executions a UNE minute d'ecart, quelle que soit
            // l'heure de la saisie (acceptee a 03:00:30 avant le correctif).
            'deux minutes voisines' => [['cron_expression' => '0,1 3 * * *'] + $base, 'cron_expression'],
            // L'ecart qui enjambe minuit : 23:58 puis 00:00.
            'de part et d autre de minuit' => [['cron_expression' => '0,58 0,23 * * *'] + $base, 'cron_expression'],
            'seuil hors bornes' => [['min_cvss' => 11] + $base, 'min_cvss'],
            // C22 : une machine inconnue, ou une liste vide (repli sur tout le parc).
            'machine inconnue' => [['target_type' => 'machines', 'target_value' => '[999]'] + $base, 'target_value'],
            'liste vide' => [['target_type' => 'machines', 'target_value' => '[]'] + $base, 'target_value'],
            // L5-08 : un tableau la ou une chaine est attendue.
            'cible en tableau' => [['target_type' => 'machines', 'target_value' => [1]] + $base, 'target_value'],
            'nom en tableau' => [['name' => ['Nuit']] + $base, 'name'],
        ];
    }

    /** @param  array<string, mixed>  $corps */
    #[Test]
    #[DataProvider('creationsRefusees')]
    public function une_creation_refusee_rend_400_et_n_ecrit_rien(array $corps, string $champ): void
    {
        $r = $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/planifications', $corps);

        $r->assertStatus(400);
        $this->assertArrayHasKey($champ, (array) $r->json('champs'));
        $this->assertSame(0, DB::table('cve_scan_schedules')->count());
    }

    /** @return array<string, array{string}> */
    public static function cronsAcceptes(): array
    {
        return [
            'toutes les dix minutes, la borne' => ['*/10 * * * *'],
            'chaque nuit' => ['0 3 * * *'],
            'deux fois par heure' => ['0,30 * * * *'],
            'hebdomadaire' => ['0 3 * * 1'],
            'veille et lendemain de minuit a 20 minutes' => ['50 23 * * *'],
        ];
    }

    #[Test]
    #[DataProvider('cronsAcceptes')]
    public function temoin_une_creation_conforme_est_ecrite(string $cron): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/planifications', [
            'name' => 'Nuit', 'cron_expression' => $cron, 'min_cvss' => 7,
            'scan_source' => 'hybrid', 'target_type' => 'machines', 'target_value' => '[1]',
        ])->assertOk();

        $this->assertSame(1, DB::table('cve_scan_schedules')->count());
    }

    #[Test]
    public function l_apercu_rend_l_ecart_minimal_et_non_l_ecart_suivant(): void
    {
        $apercu = app(PlanificationsCve::class)->apercu('0,1 3 * * *');

        $this->assertSame(60, $apercu['intervalle']);
        $this->assertSame(86400, app(PlanificationsCve::class)->apercu('0 3 * * *')['intervalle']);
    }

    /* ═══ L5-11 : la note d'un serveur ══════════════════════════════════════ */

    #[Test]
    public function une_note_trop_longue_est_refusee_et_la_borne_acceptee(): void
    {
        $serveurs = app(Serveurs::class);

        $this->assertSame('serveurs.err_note_longue', $serveurs->poseNote(1, str_repeat('n', Serveurs::NOTE_MAX + 1), 'moi'));
        $this->assertSame(0, DB::table('server_notes')->count());
        $this->assertNull($serveurs->poseNote(1, str_repeat('n', Serveurs::NOTE_MAX), 'moi'));
        $this->assertSame(1, DB::table('server_notes')->count());
    }

    /* ═══ L5-13 : les exports ne restent pas en cache ═══════════════════════ */

    #[Test]
    public function l_export_csv_de_conformite_est_no_store(): void
    {
        $this->mock(Conformite::class, function ($m): void {
            $m->shouldReceive('rapport')->andReturn([
                'date' => '24/11/2026 10:00', 'nbServeurs' => 0, 'nbEnLigne' => 0,
                'nbComptesActifs' => 0, 'nbAvec2fa' => 0, 'nbCles90j' => 0,
                'postureMoyenne' => 0, 'noteMoyenne' => 'F', 'posture' => [], 'serveurs' => [],
                'comptes' => [], 'empreinte' => str_repeat('a', 64),
            ]);
        });

        $r = $this->connecte(2, ['can_view_compliance'])->get('/rapport-conformite/csv');
        $r->assertOk();
        $this->assertStringContainsString('no-store', (string) $r->headers->get('Cache-Control'));
    }

    #[Test]
    public function l_export_csv_d_un_scan_cve_est_no_store(): void
    {
        $this->mock(ScansCve::class, function ($m): void {
            $m->shouldReceive('parId')->andReturn((object) [
                'id' => 5, 'machine_id' => 1, 'machine_name' => 'srv-a-moi',
                'scan_date' => '2026-11-24 10:00:00', 'packages_scanned' => 10, 'min_cvss' => 0,
                'cve_count' => 0, 'critical_count' => 0, 'high_count' => 0, 'medium_count' => 0, 'low_count' => 0,
            ]);
            $m->shouldReceive('resultats')->andReturn([]);
        });

        $r = $this->connecte(2, ['can_scan_cve'])->get('/export-cve?scan_id=5');
        $r->assertOk();
        $this->assertStringContainsString('no-store', (string) $r->headers->get('Cache-Control'));
    }

    #[Test]
    public function temoin_la_validation_de_la_liste_blanche_vit_dans_le_service(): void
    {
        // Le meme predicat que la route : les deux mesures ne peuvent pas
        // diverger sans qu'un des deux tests rougisse.
        $this->assertSame([], app(ListeBlancheCve::class)->valide([
            'cve_id' => 'CVE-2026-0001', 'reason' => 'r', 'sans_expiration' => true,
        ]));
    }
}
