<?php

namespace Tests\Feature;

use App\Services\ClesApi;
use App\Services\StepUp;
use App\Services\Supervision;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\Doubles\StepUpFictif;
use Tests\TestCase;

/**
 * Audit n°2, L5-04 / L8-05 : les gestes sensibles laissent une ligne dans
 * `user_logs`, signee par l'ecrivain unique `JournalAudit::ajoute`.
 *
 * Preuves de l'audit (P8, P9) : une acceptation de risque CVE, une
 * modification d'adresse puis une suppression de serveur laissaient ZERO
 * ligne. Chaque test ci-dessous joue le geste par sa ROUTE, avec ses gardes,
 * puis lit la table : la ligne existe, porte l'auteur de la session, et nomme
 * l'objet. Un temoin par famille : un geste REFUSE n'ecrit rien — sinon le
 * journal mentirait dans l'autre sens.
 */
class JournalGestesSensiblesTest extends TestCase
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
        Schema::create('notification_preferences', function (Blueprint $t) {
            $t->integer('user_id');
            $t->string('event_type');
            $t->integer('enabled')->default(1);
            $t->timestamp('updated_at')->nullable();
        });
        Schema::create('supervision_config', function (Blueprint $t) {
            $t->increments('id');
            $t->string('platform');
            foreach (['agent_type', 'agent_version', 'zabbix_server', 'zabbix_server_active', 'hostname_pattern',
                      'tls_connect', 'tls_accept', 'tls_psk_identity', 'host_metadata_template', 'tls_psk_value'] as $c) {
                $t->string($c)->nullable();
            }
            $t->text('extra_config')->nullable();
            $t->integer('listen_port')->nullable();
            $t->integer('updated_by')->nullable();
        });
        Schema::create('supervision_overrides', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->string('param_name');
            $t->text('param_value');
        });
    }

    /** @return list<string> les actions journalisees, dans l'ordre */
    private function actions(): array
    {
        return DB::table('user_logs')->orderBy('id')->pluck('action')->all();
    }

    private function seuleAction(): string
    {
        $lignes = DB::table('user_logs')->get();
        $this->assertCount(1, $lignes, 'une ligne exactement : ' . json_encode($this->actions()));
        $this->assertSame(self::COMPTE, (int) $lignes[0]->user_id, "l'auteur est celui de la session");

        return (string) $lignes[0]->action;
    }

    /** @return array<string, string> */
    private function serveur(array $plus = []): array
    {
        return $plus + [
            'name' => 'srv-pas-a-moi', 'ip' => '203.0.113.9', 'user' => 'admin', 'port' => '2222',
            'environment' => 'PROD', 'criticality' => 'CRITIQUE', 'network_type' => 'EXTERNE',
        ];
    }

    /* ═══ Serveurs (P9) ═════════════════════════════════════════════════════ */

    #[Test]
    public function la_modification_d_adresse_d_un_serveur_est_journalisee_avec_l_ecart(): void
    {
        $this->connecte(2, ['can_admin_portal'])
            ->post('/serveurs/2/modifier', $this->serveur(['password' => 'nouveau-secret']))
            ->assertSessionHas('succes');

        $action = $this->seuleAction();
        $this->assertStringContainsString('#2', $action);
        $this->assertStringContainsString('192.0.2.2 -> 203.0.113.9', $action);
        $this->assertStringContainsString('port 22 -> 2222', $action);
        $this->assertStringContainsString('mot de passe change', $action);
        $this->assertStringNotContainsString('nouveau-secret', $action, 'un secret ne va jamais au journal');
    }

    #[Test]
    public function temoin_une_modification_refusee_n_ecrit_rien(): void
    {
        $this->connecte(2, ['can_admin_portal'])
            ->post('/serveurs/2/modifier', $this->serveur(['port' => '99999']))
            ->assertSessionHas('erreur');

        $this->assertSame([], $this->actions());
    }

    #[Test]
    public function l_ajout_et_la_suppression_d_un_serveur_sont_journalises(): void
    {
        $this->connecte(2, ['can_admin_portal'])
            ->post('/serveurs/ajouter', $this->serveur([
                'name' => 'srv-neuf', 'password' => 'p', 'root_password' => 'r',
            ]))
            ->assertSessionHas('succes');
        $this->connecte(2, ['can_admin_portal'])->post('/serveurs/2/supprimer')->assertSessionHas('succes');

        $actions = $this->actions();
        $this->assertCount(2, $actions);
        $this->assertStringContainsString("Serveur ajoute: 'srv-neuf'", $actions[0]);
        $this->assertStringContainsString("Serveur supprime: 'srv-pas-a-moi' (#2, 192.0.2.2)", $actions[1]);
    }

    #[Test]
    public function etiquettes_notes_et_cycle_de_vie_sont_journalises(): void
    {
        $admin = fn () => $this->connecte(2, ['can_admin_portal']);
        $admin()->post('/serveurs/1/etiquettes', ['etiquette' => 'web'])->assertSessionHas('succes');
        $admin()->post('/serveurs/1/etiquettes/retirer', ['etiquette' => 'web'])->assertSessionHas('succes');
        $admin()->post('/serveurs/1/notes', ['note' => 'redemarrage prevu'])->assertSessionHas('succes');
        $note = (int) DB::table('server_notes')->value('id');
        $admin()->post("/serveurs/1/notes/{$note}/supprimer")->assertSessionHas('succes');
        $admin()->post('/serveurs/1/cycle', ['etat' => 'retiring'])->assertSessionHas('succes');

        $actions = $this->actions();
        $this->assertCount(5, $actions, json_encode($actions));
        $this->assertStringContainsString("etiquette 'web' posee", $actions[0]);
        $this->assertStringContainsString("etiquette 'web' retiree", $actions[1]);
        $this->assertStringContainsString('note ajoutee', $actions[2]);
        $this->assertStringNotContainsString('redemarrage', $actions[2], 'le contenu de la note reste dans server_notes');
        $this->assertStringContainsString("note #{$note} supprimee", $actions[3]);
        $this->assertStringContainsString('cycle de vie -> retiring', $actions[4]);
    }

    #[Test]
    public function temoin_un_cycle_inchange_ou_une_note_d_une_autre_machine_n_ecrivent_rien(): void
    {
        DB::table('server_notes')->insert(['id' => 9, 'machine_id' => 2, 'author' => 'x', 'content' => 'y']);
        $this->connecte(2, ['can_admin_portal'])->post('/serveurs/1/notes/9/supprimer')->assertSessionHas('erreur');
        $this->connecte(2, ['can_admin_portal'])->post('/serveurs/1/cycle', ['etat' => 'active'])->assertSessionHas('succes');

        $this->assertSame([], $this->actions());
        // C29 : viser la note d'une AUTRE machine ne la supprime pas.
        $this->assertTrue(DB::table('server_notes')->where('id', 9)->exists());
    }

    /* ═══ CVE (P8) ══════════════════════════════════════════════════════════ */

    #[Test]
    public function l_acceptation_d_un_risque_cve_est_journalisee(): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/suivi', [
            'cve_id' => 'CVE-2026-0001', 'machine_id' => 1, 'status' => 'accepted',
        ])->assertOk()->assertJson(['success' => true, 'status' => 'accepted']);

        $this->assertSame('CVE CVE-2026-0001 sur machine #1: statut aucun -> accepted', $this->seuleAction());
    }

    #[Test]
    public function la_pose_et_le_retrait_en_liste_blanche_sont_journalises(): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/liste-blanche', [
            'cve_id' => 'CVE-2026-0002', 'reason' => 'non expose', 'sans_expiration' => true,
        ])->assertOk();
        $id = (int) DB::table('cve_whitelist')->value('id');
        $this->connecte(2, ['can_scan_cve'])->deleteJson("/scan-cve/liste-blanche/{$id}")->assertOk();

        $actions = $this->actions();
        $this->assertCount(2, $actions);
        $this->assertStringContainsString('CVE-2026-0002 posee (tout le parc, echeance aucune)', $actions[0]);
        $this->assertStringContainsString("entree #{$id} (CVE-2026-0002) retiree", $actions[1]);
    }

    #[Test]
    public function temoin_une_pose_refusee_en_liste_blanche_n_ecrit_rien(): void
    {
        $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/liste-blanche', [
            'cve_id' => 'pas-une-cve', 'reason' => 'x', 'sans_expiration' => true,
        ])->assertStatus(400);

        $this->assertSame([], $this->actions());
        $this->assertSame(0, DB::table('cve_whitelist')->count());
    }

    #[Test]
    public function les_planifications_de_scan_sont_journalisees(): void
    {
        $r = $this->connecte(2, ['can_scan_cve'])->postJson('/scan-cve/planifications', [
            'name' => 'Nuit', 'cron_expression' => '0 3 * * *', 'min_cvss' => 7,
            'scan_source' => 'hybrid', 'target_type' => 'tag', 'target_value' => 'web',
        ])->assertOk();
        $id = (int) $r->json('id');
        $this->connecte(2, ['can_scan_cve'])->putJson("/scan-cve/planifications/{$id}", ['min_cvss' => 9])->assertOk();
        $this->connecte(2, ['can_scan_cve'])->deleteJson("/scan-cve/planifications/{$id}")->assertOk();

        $actions = $this->actions();
        $this->assertCount(3, $actions);
        $this->assertStringContainsString("#{$id} creee: 'Nuit' (0 3 * * *, cible tag)", $actions[0]);
        $this->assertStringContainsString("#{$id} modifiee (min_cvss)", $actions[1]);
        $this->assertStringContainsString("#{$id} supprimee: 'Nuit'", $actions[2]);
    }

    /* ═══ Pare-feu, notifications, cles d'API, export ═══════════════════════ */

    #[Test]
    public function la_copie_du_pare_feu_est_journalisee(): void
    {
        $this->connecte(2, ['can_manage_iptables'])->postJson('/pare-feu/copie/enregistrer', [
            'machine_id' => 1, 'rules_v4' => "*filter\nCOMMIT\n", 'rules_v6' => '',
        ])->assertOk();

        $this->assertStringContainsString("copie des regles enregistree pour 'srv-a-moi' (#1", $this->seuleAction());
    }

    #[Test]
    public function couper_l_alerte_d_un_autre_compte_est_journalise(): void
    {
        $this->connecte(3, ['can_admin_portal'])->postJson('/notifications/preferences', [
            'user_id' => self::AUTRE_COMPTE, 'event_type' => 'security_alert', 'value' => false,
        ])->assertOk();

        $this->assertSame('Notifications: security_alert desactivee pour le compte #' . self::AUTRE_COMPTE, $this->seuleAction());
    }

    #[Test]
    public function la_creation_et_la_revocation_d_une_cle_d_api_sont_journalisees_sans_la_valeur(): void
    {
        $cles = $this->createStub(ClesApi::class);
        $cles->method('cree')->willReturn(['cle' => 'rw_valeur_secrete_unique']);
        $cles->method('nom')->willReturn('cle-ci');
        $cles->method('revoque')->willReturn(true);
        $cles->method('liste')->willReturn([]);
        $this->instance(ClesApi::class, $cles);
        $this->instance(StepUp::class, new StepUpFictif(['cle_api_creer']));

        $creation = $this->connecte(3, ['can_manage_api_keys'])
            ->post('/cles-api', ['nom' => 'cle-ci', 'modules' => ['cve']]);
        $creation->assertOk()->assertSee('rw_valeur_secrete_unique');
        // L5-21 : la valeur en clair ne reste dans aucun cache.
        $this->assertStringContainsString('no-store', (string) $creation->headers->get('Cache-Control'));

        $this->connecte(3, ['can_manage_api_keys'])->post('/cles-api/4/revoquer')->assertRedirect();

        $actions = $this->actions();
        $this->assertCount(2, $actions);
        $this->assertSame("Cle d'API creee: 'cle-ci' (modules: cve)", $actions[0]);
        $this->assertSame("Cle d'API revoquee: 'cle-ci' (#4)", $actions[1]);
        $this->assertStringNotContainsString('rw_valeur', implode(' ', $actions));
    }

    #[Test]
    public function l_export_du_journal_est_journalise_et_n_est_pas_mis_en_cache(): void
    {
        $r = $this->connecte(2, ['can_admin_portal'])->get('/journal-audit/export');
        $r->assertOk();
        $r->streamedContent();

        $this->assertStringContainsString('no-store', (string) $r->headers->get('Cache-Control'));
        $this->assertSame("Journal d'audit exporte (CSV)", $this->seuleAction());
    }

    /* ═══ Supervision ═══════════════════════════════════════════════════════ */

    #[Test]
    public function la_configuration_de_supervision_est_journalisee_sans_le_psk(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'tls_psk_value' => 'abcdef0123456789abcdef',
        ])->assertSessionHas('superv_message');

        $action = $this->seuleAction();
        $this->assertStringContainsString('configuration zabbix enregistree', $action);
        $this->assertStringContainsString('PSK remplace', $action);
        $this->assertStringNotContainsString('abcdef0123456789', $action);
    }

    #[Test]
    public function les_profils_de_supervision_sont_journalises(): void
    {
        $supervision = $this->createStub(Supervision::class);
        $supervision->method('enregistreProfil')->willReturn('ok');
        $supervision->method('profil')->willReturn((object) ['name' => 'Profil1']);
        $supervision->method('machinesAssignees')->willReturn(3);
        $supervision->method('supprimeProfil')->willReturn(1);
        $this->instance(Supervision::class, $supervision);

        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils', ['plateforme' => 'zabbix', 'name' => 'Profil1'])
            ->assertSessionHas('superv_profil_message');
        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils/supprimer', ['plateforme' => 'zabbix', 'id' => 5])
            ->assertSessionHas('superv_profil_message');

        $actions = $this->actions();
        $this->assertCount(2, $actions);
        $this->assertSame("Supervision: profil zabbix 'Profil1' cree", $actions[0]);
        $this->assertSame("Supervision: profil zabbix 'Profil1' #5 supprime (3 machine(s) assignee(s))", $actions[1]);
    }

    #[Test]
    public function les_reglages_d_une_machine_sont_journalises(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/reglages', [
            'machine_id' => 1, 'override_Server' => '192.0.2.10, zbx.example.com', 'override_ListenPort' => '10050',
        ])->assertSessionHas('superv_reglages_message');

        $this->assertSame("Supervision: reglages de 'srv-a-moi' (#1) enregistres (Server, ListenPort)", $this->seuleAction());
    }
}
