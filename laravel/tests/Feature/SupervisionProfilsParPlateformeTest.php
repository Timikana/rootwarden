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
 * Le formulaire de profil ecrit pour la plateforme AFFICHEE, et « Modifier »
 * ouvre le bon profil, rempli et visible (audit n°3, P5-01).
 *
 * Le formulaire vivait apres la boucle des plateformes et gardait sa derniere
 * valeur : modifier un profil Zabbix ouvrait un formulaire vide et creait un
 * second profil, cote Telegraf. On soumet ici CE QUE LA PAGE PORTE.
 */
class SupervisionProfilsParPlateformeTest extends TestCase
{
    use ParcDeTest;
    use TablesSupervision;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        $this->poseLaSupervision();
        DB::table('supervision_metadata_profiles')->insert([
            ['id' => 7, 'platform' => 'zabbix', 'name' => 'LinuxInterne', 'host_metadata' => 'LinuxInterne',
             'zabbix_server' => '192.0.2.10', 'listen_port' => 10050, 'notes' => 'a relire'],
            ['id' => 8, 'platform' => 'centreon', 'name' => 'LinuxInterne', 'host_metadata' => null,
             'zabbix_server' => null, 'listen_port' => null, 'notes' => null],
        ]);
    }

    private function page(string $requete = ''): PageLue
    {
        return new PageLue($this->connecte(2, ['can_manage_supervision'])->get('/supervision' . $requete)->assertOk());
    }

    #[Test]
    #[DataProvider('profilsExistants')]
    public function modifier_ouvre_le_profil_demande_rempli_et_visible(int $id, string $plateforme): void
    {
        $page = $this->page('?profil=' . $id);

        $visibles = $page->visibles('superv-profil-form');
        $this->assertCount(1, $visibles, 'un formulaire de profil visible, et un seul');
        $champs = $page->champs($visibles[0]);
        $this->assertSame([$plateforme, (string) $id, 'LinuxInterne'],
            [$champs['plateforme'], $champs['id'], $champs['name']]);
        $this->assertStringContainsString('LinuxInterne', $visibles[0]->getElementsByTagName('h4')->item(0)->textContent);
    }

    /** @return array<string, array{int, string}> */
    public static function profilsExistants(): array
    {
        return ['zabbix' => [7, 'zabbix'], 'centreon' => [8, 'centreon']];
    }

    #[Test]
    public function le_formulaire_ouvert_par_modifier_change_ce_profil_et_n_en_cree_aucun(): void
    {
        $page = $this->page('?profil=7');
        $champs = $page->champs($page->visibles('superv-profil-form')[0]);
        $this->assertSame('a relire', $champs['notes']);

        $this->post('/supervision/profils', ['host_metadata' => 'LinuxAutre'] + $champs)
            ->assertSessionHas('superv_profil_message');

        $this->assertSame(2, DB::table('supervision_metadata_profiles')->count());
        $this->assertSame('LinuxAutre', DB::table('supervision_metadata_profiles')->where('id', 7)->value('host_metadata'));
        $this->assertSame('192.0.2.10', DB::table('supervision_metadata_profiles')->where('id', 7)->value('zabbix_server'));
    }

    #[Test]
    #[DataProvider('plateformes')]
    public function le_formulaire_de_chaque_plateforme_cree_pour_elle(string $plateforme): void
    {
        $page = $this->page('?onglet=profiles&plateforme=' . $plateforme);
        $visibles = $page->visibles('superv-profil-form');
        $this->assertCount(1, $visibles);
        $champs = $page->champs($visibles[0]);
        $this->assertSame('', $champs['id']);
        $this->assertSame('', $champs['name'], 'un nouveau profil part vide');

        $this->post('/supervision/profils', ['name' => 'Nouveau'] + $champs)->assertSessionHas('superv_profil_message');

        $this->assertSame($plateforme,
            DB::table('supervision_metadata_profiles')->where('name', 'Nouveau')->value('platform'));
    }

    /** @return array<string, array{string}> */
    public static function plateformes(): array
    {
        return ['zabbix' => ['zabbix'], 'centreon' => ['centreon'], 'prometheus' => ['prometheus'], 'telegraf' => ['telegraf']];
    }

    #[Test]
    public function une_modification_refusee_revient_sur_le_meme_profil(): void
    {
        $this->connecte(2, ['can_manage_supervision'])->post('/supervision/profils', [
            'plateforme' => 'zabbix', 'id' => '7', 'name' => 'LinuxInterne', 'zabbix_server' => 'a b $(id)',
        ])->assertRedirect(route('supervision', ['profil' => 7]))->assertSessionHas('superv_profil_erreur');

        $page = $this->page('?profil=7');
        $this->assertCount(1, $page->visibles('superv-profil-erreur'));
        $this->assertSame('7', $page->champs($page->visibles('superv-profil-form')[0])['id']);
    }

    #[Test]
    public function l_ecran_dit_ou_les_profils_n_ont_aucun_effet(): void
    {
        $this->assertCount(0, $this->page('?onglet=profiles&plateforme=zabbix')->visibles('superv-profils-sans-effet'));
        foreach (['centreon', 'prometheus', 'telegraf'] as $plateforme) {
            $avis = $this->page('?onglet=profiles&plateforme=' . $plateforme)->visibles('superv-profils-sans-effet');
            $this->assertCount(1, $avis, $plateforme);
            $this->assertStringContainsString(ucfirst($plateforme), $avis[0]->textContent);
        }
    }

    #[Test]
    public function une_adresse_forgee_ouvre_un_formulaire_vide_sans_erreur(): void
    {
        foreach (['?profil=999', '?profil[]=7', '?profil=abc', '?plateforme=autre&onglet=autre', '?plateforme[]=x&onglet[]=y'] as $adresse) {
            $page = $this->page($adresse);
            $this->assertTrue($page->estVisible($page->parId('panneau-config')), $adresse);
            foreach ($page->tous('superv-profil-form') as $formulaire) {
                $this->assertSame('', $page->champs($formulaire)['id'], $adresse);
            }
        }
    }
}
