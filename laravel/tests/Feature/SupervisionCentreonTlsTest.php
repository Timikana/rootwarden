<?php

namespace Tests\Feature;

use App\Services\Supervision;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * LA VERIFICATION DU CERTIFICAT CENTREON SE CHOISIT A L'ECRAN (audit n°2, L2-22).
 *
 * La migration 073 ajoute `supervision_config.centreon_tls_insecure` : 1 pour
 * les lignes existantes (rien ne change a leur deploiement), 0 par defaut pour
 * les nouvelles (certificat verifie). Le portail ecrit cette table DIRECTEMENT :
 * sans lui, le reglage ne se changerait qu'en SQL.
 *
 * Deux regimes, mesures tous deux : la colonne existe (le choix s'affiche,
 * s'ecrit, et seule une valeur 0/1 passe) ; la colonne n'existe pas encore
 * (portail deploye AVANT la migration : la page et l'enregistrement marchent,
 * rien n'est lu ni ecrit dans une colonne absente).
 */
class SupervisionCentreonTlsTest extends TestCase
{
    // Pour le gabarit de la page (cloche des notifications) et le compte connecte.
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
    }

    private function poseLaTable(bool $avecColonne): void
    {
        Schema::create('supervision_config', function (Blueprint $t) use ($avecColonne) {
            $t->increments('id');
            $t->string('platform');
            foreach (['agent_type', 'agent_version', 'zabbix_server', 'zabbix_server_active', 'hostname_pattern',
                      'tls_connect', 'tls_accept', 'tls_psk_identity', 'host_metadata_template', 'tls_psk_value',
                      'centreon_host', 'telegraf_output_token'] as $c) {
                $t->string($c)->nullable();
            }
            $t->text('extra_config')->nullable();
            $t->integer('listen_port')->nullable();
            $t->integer('centreon_port')->nullable();
            if ($avecColonne) {
                $t->integer('centreon_tls_insecure')->default(0);
            }
            $t->integer('updated_by')->nullable();
            $t->timestamp('updated_at')->nullable();
        });
    }

    private function enregistreCentreon(array $champs)
    {
        return $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'centreon', 'centreon_host' => '192.0.2.11', 'centreon_port' => '4317',
        ] + $champs);
    }

    /* ═══ La colonne existe ═════════════════════════════════════════════════ */

    #[Test]
    public function le_choix_non_verifie_est_ecrit(): void
    {
        $this->poseLaTable(true);

        $this->enregistreCentreon(['centreon_tls_insecure' => '1'])->assertSessionHas('superv_message');

        $this->assertSame(1, (int) DB::table('supervision_config')->value('centreon_tls_insecure'));
    }

    #[Test]
    public function le_choix_verifie_remplace_une_ligne_non_verifiee(): void
    {
        $this->poseLaTable(true);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_tls_insecure' => 1]);

        $this->enregistreCentreon(['centreon_tls_insecure' => '0'])->assertSessionHas('superv_message');

        $this->assertSame(0, (int) DB::table('supervision_config')->value('centreon_tls_insecure'));
    }

    #[Test]
    public function une_valeur_hors_de_0_et_1_est_refusee_sans_ecriture(): void
    {
        $this->poseLaTable(true);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_tls_insecure' => 0]);

        foreach (['oui', '2', ''] as $valeur) {
            $this->enregistreCentreon(['centreon_tls_insecure' => $valeur])
                ->assertRedirect('/supervision')
                ->assertSessionHas('superv_erreur', fn ($m) => str_contains($m, __('superv.champ_centreon_tls')));
        }
        $this->enregistreCentreon(['centreon_tls_insecure' => ['1']])->assertSessionHas('superv_erreur');

        $this->assertSame(0, (int) DB::table('supervision_config')->value('centreon_tls_insecure'));
        $this->assertNull(DB::table('supervision_config')->value('centreon_host'));
    }

    #[Test]
    public function un_choix_absent_de_la_requete_laisse_la_valeur_en_place(): void
    {
        $this->poseLaTable(true);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_tls_insecure' => 1]);

        $this->enregistreCentreon([])->assertSessionHas('superv_message');

        $this->assertSame(1, (int) DB::table('supervision_config')->value('centreon_tls_insecure'));
    }

    #[Test]
    public function temoin_une_autre_plateforme_n_ecrit_pas_le_choix_centreon(): void
    {
        $this->poseLaTable(true);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_tls_insecure' => 1]);

        // '1' et non '0' : le defaut de la colonne est 0, une ecriture de '0'
        // serait indiscernable de l'absence d'ecriture.
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'centreon_tls_insecure' => '1',
        ])->assertSessionHas('superv_message');

        $this->assertSame(1, (int) DB::table('supervision_config')->where('platform', 'centreon')->value('centreon_tls_insecure'));
        $this->assertSame(0, (int) DB::table('supervision_config')->where('platform', 'zabbix')->value('centreon_tls_insecure'));
    }

    #[Test]
    public function la_configuration_lue_porte_le_choix(): void
    {
        $this->poseLaTable(true);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_tls_insecure' => 1]);

        $config = app(Supervision::class)->configurationParPlateforme();

        $this->assertSame(1, (int) $config['centreon']->centreon_tls_insecure);
    }

    /* ═══ La colonne n'existe pas encore (avant la migration 073) ══════════ */

    #[Test]
    public function sans_la_colonne_l_enregistrement_reussit_et_n_ecrit_pas_le_choix(): void
    {
        $this->poseLaTable(false);

        $this->enregistreCentreon(['centreon_tls_insecure' => '1'])->assertSessionHas('superv_message');

        $this->assertSame('192.0.2.11', DB::table('supervision_config')->value('centreon_host'));
    }

    #[Test]
    public function sans_la_colonne_la_configuration_se_lit(): void
    {
        $this->poseLaTable(false);
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_host' => '192.0.2.11']);

        $config = app(Supervision::class)->configurationParPlateforme();

        $this->assertSame('192.0.2.11', $config['centreon']->centreon_host);
        // SQLite lit un identifiant inconnu entre guillemets comme une CHAINE :
        // un SELECT de la colonne absente y « reussit », sous la propriete
        // `"centreon_tls_insecure"` (guillemets compris) ; MySQL, lui, echoue.
        // Aucune propriete qui la nomme : c'est ce qui mesure le SELECT conditionnel.
        $this->assertSame([], preg_grep('/centreon_tls_insecure/', array_keys(get_object_vars($config['centreon']))));
        $this->assertFalse(app(Supervision::class)->tlsCentreonConfigurable());
    }

    /* ═══ L'ecran ═══════════════════════════════════════════════════════════ */

    private function pageAvec(bool $configurable, ?int $insecure)
    {
        $supervision = $this->createStub(Supervision::class);
        $supervision->method('plateformes')->willReturn(['zabbix', 'centreon', 'prometheus', 'telegraf']);
        $supervision->method('tlsCentreonConfigurable')->willReturn($configurable);
        $supervision->method('configurationParPlateforme')->willReturn([
            'zabbix' => null, 'prometheus' => null, 'telegraf' => null,
            'centreon' => $insecure === null ? null : (object) ['centreon_tls_insecure' => $insecure],
        ]);
        $this->instance(Supervision::class, $supervision);

        return $this->connecte(2, ['can_manage_supervision'])->get('/supervision');
    }

    #[Test]
    public function l_ecran_propose_le_choix_quand_la_colonne_existe(): void
    {
        $page = $this->pageAvec(true, 1)->assertOk();

        $page->assertSee('data-rw="superv-config-tls-centreon"', false);
        $page->assertSee('<option value="1" selected', false);
        $page->assertSee('data-rw="superv-config-tls-centreon-alerte"', false);
    }

    #[Test]
    public function sans_configuration_l_ecran_montre_le_defaut_de_la_base_verifie(): void
    {
        $page = $this->pageAvec(true, null)->assertOk();

        $page->assertSee('<option value="0" selected', false);
        $page->assertDontSee('data-rw="superv-config-tls-centreon-alerte"', false);
    }

    #[Test]
    public function l_ecran_ne_propose_pas_le_choix_avant_la_migration(): void
    {
        $this->pageAvec(false, null)->assertOk()
            ->assertDontSee('data-rw="superv-config-tls-centreon"', false);
    }
}
