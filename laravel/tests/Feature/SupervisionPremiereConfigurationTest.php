<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\PageLue;
use Tests\Support\ParcDeTest;
use Tests\Support\TablesSupervision;
use Tests\TestCase;

/**
 * La PREMIERE configuration d'une plateforme s'enregistre, meme avec des champs
 * laisses vides (audit n°3, P5-02).
 *
 * Une colonne `NOT NULL` recevait NULL et la base refusait l'ecriture : erreur
 * 500. Les tables portent ici les vraies contraintes des migrations.
 */
class SupervisionPremiereConfigurationTest extends TestCase
{
    use ParcDeTest;
    use TablesSupervision;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        $this->poseLaSupervision();
    }

    /** @return array<string, array{string, array<string, string>, array<string, mixed>}> le strict minimum accepte, et ce qui doit etre ecrit */
    public static function minimums(): array
    {
        $communes = ['hostname_pattern' => '{machine.name}'];

        return [
            'zabbix' => ['zabbix', ['zabbix_server' => '192.0.2.10'],
                $communes + ['listen_port' => 10050, 'agent_type' => 'zabbix-agent2', 'agent_version' => '7.0',
                             'tls_connect' => 'unencrypted', 'tls_accept' => 'unencrypted']],
            'centreon' => ['centreon', ['centreon_host' => '192.0.2.11'], $communes + ['centreon_port' => 4317]],
            'prometheus' => ['prometheus', [], $communes + ['prometheus_listen' => ':9100']],
            'telegraf' => ['telegraf', [], $communes],
        ];
    }

    #[Test]
    #[DataProvider('minimums')]
    public function le_strict_minimum_s_enregistre_tous_les_autres_champs_vides(string $plateforme, array $saisis, array $ecrits): void
    {
        $page = new PageLue($this->connecte(2, ['can_manage_supervision'])->get('/supervision')->assertOk());
        $formulaire = $page->tous('superv-config-form-' . $plateforme)[0];
        $vides = array_map(static fn () => '', $page->champs($formulaire));

        $this->post('/supervision/configuration', $saisis + ['plateforme' => $plateforme]
                + ($plateforme === 'centreon' ? ['centreon_tls_insecure' => '0'] : []) + $vides)
            ->assertRedirect('/supervision')->assertSessionHas('superv_message');

        $ligne = (array) DB::table('supervision_config')->where('platform', $plateforme)->first();
        foreach ($ecrits as $colonne => $valeur) {
            $this->assertEquals($valeur, $ligne[$colonne], $colonne);
        }
    }

    #[Test]
    #[DataProvider('minimums')]
    public function le_formulaire_tel_qu_affiche_s_enregistre(string $plateforme, array $saisis, array $ecrits): void
    {
        $page = new PageLue($this->connecte(2, ['can_manage_supervision'])->get('/supervision')->assertOk());
        $champs = $page->champs($page->tous('superv-config-form-' . $plateforme)[0]);
        $this->assertSame('{machine.name}', $champs['hostname_pattern'], 'le defaut est affiche');

        $this->post('/supervision/configuration', $saisis + $champs)->assertSessionHas('superv_message');

        $ligne = (array) DB::table('supervision_config')->where('platform', $plateforme)->first();
        foreach ($ecrits as $colonne => $valeur) {
            $this->assertEquals($valeur, $ligne[$colonne], $colonne);
        }
    }

    #[Test]
    public function vider_un_champ_deja_enregistre_remet_son_defaut(): void
    {
        DB::table('supervision_config')->insert(['platform' => 'zabbix', 'zabbix_server' => '192.0.2.10',
            'listen_port' => 20050, 'hostname_pattern' => 'x-{machine.name}', 'zabbix_server_active' => '192.0.2.10']);

        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'listen_port' => '',
            'hostname_pattern' => '', 'zabbix_server_active' => '',
        ])->assertSessionHas('superv_message');

        $ligne = DB::table('supervision_config')->first();
        $this->assertSame([10050, '{machine.name}', null],
            [(int) $ligne->listen_port, $ligne->hostname_pattern, $ligne->zabbix_server_active]);
    }

    #[Test]
    public function temoin_les_valeurs_saisies_sont_celles_ecrites(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration', [
            'plateforme' => 'prometheus', 'prometheus_listen' => '127.0.0.1:9200', 'hostname_pattern' => 'p-{machine.name}',
        ])->assertSessionHas('superv_message');

        $ligne = DB::table('supervision_config')->first();
        $this->assertSame(['127.0.0.1:9200', 'p-{machine.name}'], [$ligne->prometheus_listen, $ligne->hostname_pattern]);
    }

    #[Test]
    public function une_valeur_plus_longue_que_sa_colonne_est_refusee_sans_ecriture(): void
    {
        foreach ([['prometheus', 'prometheus_listen', 50], ['telegraf', 'telegraf_output_org', 100],
                  ['telegraf', 'telegraf_output_bucket', 100]] as [$plateforme, $colonne, $max]) {
            $this->connecte(2, ['can_manage_supervision'])->post('/supervision/configuration',
                ['plateforme' => $plateforme, $colonne => str_repeat('a', $max + 1)])
                ->assertSessionHas('superv_erreur');
            $this->assertSame(0, DB::table('supervision_config')->count(), $colonne);
        }
    }
}
