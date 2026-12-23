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
 * Apres un geste, la page montre l'onglet ET la plateforme ou il a eu lieu
 * (audit n°3, P5-10) : un message ou un formulaire demande ne se trouve jamais
 * dans un panneau cache. Chaque cas suit le vrai enchainement : envoi, puis
 * lecture de la page ou il renvoie.
 */
class SupervisionOngletAfficheTest extends TestCase
{
    use ParcDeTest;
    use TablesSupervision;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        $this->poseLaSupervision();
        DB::table('supervision_metadata_profiles')->insert(['id' => 7, 'platform' => 'zabbix', 'name' => 'web']);
    }

    private function lit(string $adresse): PageLue
    {
        return new PageLue($this->connecte(2, ['can_manage_supervision'])->get($adresse)->assertOk());
    }

    private function envoieEtSuit(string $adresse, array $corps): PageLue
    {
        $reponse = $this->connecte(2, ['can_manage_supervision'])->post($adresse, $corps)->assertRedirect();

        return $this->lit($reponse->headers->get('Location'));
    }

    private function montre(PageLue $page, string $onglet, string $plateforme): void
    {
        foreach (['config', 'profiles', 'deploy', 'editor'] as $o) {
            $this->assertSame($o === $onglet, $page->estVisible($page->parId('panneau-' . $o)), 'panneau ' . $o);
            $this->assertSame($o === $onglet ? 'true' : 'false', $page->tous('onglet-' . $o)[0]->getAttribute('aria-selected'));
        }
        $this->assertSame($plateforme, $this->plateformeChoisie($page));
    }

    private function plateformeChoisie(PageLue $page): string
    {
        foreach ($page->tous('superv-plateforme')[0]->getElementsByTagName('option') as $option) {
            if ($option->hasAttribute('selected')) {
                return $option->getAttribute('value');
            }
        }

        return '(aucune)';
    }

    /** @return array<string, array{string, array<string, string>, string, string, string}> */
    public static function gestes(): array
    {
        return [
            'configuration enregistree' => ['/supervision/configuration',
                ['plateforme' => 'centreon', 'centreon_host' => '192.0.2.11'], 'config', 'centreon', 'superv-config-succes'],
            'configuration refusee' => ['/supervision/configuration',
                ['plateforme' => 'centreon', 'centreon_host' => ''], 'config', 'centreon', 'superv-config-erreur'],
            'profil cree' => ['/supervision/profils',
                ['plateforme' => 'telegraf', 'name' => 'neuf'], 'profiles', 'telegraf', 'superv-profil-succes'],
            'profil refuse' => ['/supervision/profils',
                ['plateforme' => 'zabbix', 'name' => 'web'], 'profiles', 'zabbix', 'superv-profil-erreur'],
            'profil supprime' => ['/supervision/profils/supprimer',
                ['plateforme' => 'zabbix', 'id' => '7'], 'profiles', 'zabbix', 'superv-profil-succes'],
            'reglages enregistres' => ['/supervision/reglages',
                ['machine_id' => '1', 'plateforme' => 'prometheus', 'override_Hostname' => 'x'], 'deploy', 'prometheus', 'superv-reglages-succes'],
            'reglages refuses' => ['/supervision/reglages',
                ['machine_id' => '1', 'plateforme' => 'zabbix', 'override_ListenPort' => '0'], 'deploy', 'zabbix', 'superv-reglages-erreur'],
        ];
    }

    #[Test]
    #[DataProvider('gestes')]
    public function le_resultat_du_geste_est_visible(string $adresse, array $corps, string $onglet, string $plateforme, string $message): void
    {
        $page = $this->envoieEtSuit($adresse, $corps);

        $this->assertCount(1, $page->visibles($message));
        $this->montre($page, $onglet, $plateforme);
    }

    #[Test]
    public function l_adresse_des_reglages_ouvre_leur_formulaire_visible(): void
    {
        $page = $this->lit('/supervision?reglages=1&plateforme=centreon');

        $this->assertCount(1, $page->visibles('superv-reglages-form'));
        $this->montre($page, 'deploy', 'centreon');
        $this->assertSame('centreon', $page->champs($page->visibles('superv-reglages-form')[0])['plateforme']);
    }

    #[Test]
    public function temoin_sans_rien_demander_la_page_montre_la_configuration_zabbix(): void
    {
        $this->montre($this->lit('/supervision'), 'config', 'zabbix');
    }

    #[Test]
    public function l_absence_de_configuration_se_dit_pour_la_plateforme_affichee(): void
    {
        DB::table('supervision_config')->insert(['platform' => 'centreon', 'centreon_host' => '192.0.2.11']);

        $this->assertCount(0, $this->lit('/supervision?onglet=deploy&plateforme=centreon')->visibles('superv-reconf-indisponible'));
        $this->assertCount(1, $this->lit('/supervision?onglet=deploy&plateforme=zabbix')->visibles('superv-reconf-indisponible'));
    }
}
