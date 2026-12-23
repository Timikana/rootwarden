<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\Test;
use Tests\Support\PageLue;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Ce que le clavier atteint et ce qu'un lecteur d'ecran annonce (audit n°3,
 * P5-22), sur les pages rendues.
 */
class MenuEtOngletsAccessiblesTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
    }

    private function page(string $adresse): PageLue
    {
        return new PageLue($this->connecte(3, ['can_admin_portal'])->get($adresse)->assertOk());
    }

    #[Test]
    public function le_menu_du_petit_ecran_s_ouvre_par_un_bouton(): void
    {
        $page = $this->page('/approbations');

        $ouvrir = $page->visibles('menu-ouvrir');
        $this->assertCount(1, $ouvrir);
        $this->assertSame('button', $ouvrir[0]->nodeName, 'un `<label>` ne recoit jamais le focus');
        $this->assertNotSame('', $ouvrir[0]->getAttribute('aria-label'));

        $menu = $page->parId($ouvrir[0]->getAttribute('popovertarget'));
        $this->assertNotNull($menu, 'le bouton designe un menu present');
        $this->assertTrue($menu->hasAttribute('popover'));
        $this->assertGreaterThan(3, $menu->getElementsByTagName('a')->length);
        $fermer = $menu->getElementsByTagName('button')->item(0);
        $this->assertSame($menu->getAttribute('id'), $fermer->getAttribute('popovertarget'));
        $this->assertNotSame('', $fermer->getAttribute('aria-label'));
    }

    #[Test]
    public function les_onglets_des_approbations_disent_lequel_est_choisi(): void
    {
        $page = $this->page('/approbations');

        foreach (['pending' => 'true', 'approved' => 'false', 'rejected' => 'false', 'all' => 'false'] as $onglet => $choisi) {
            $bouton = $page->tous('onglet-' . $onglet)[0];
            $this->assertSame($choisi, $bouton->getAttribute('aria-selected'), $onglet);
            $this->assertNotNull($page->parId($bouton->getAttribute('aria-controls')));
        }
        $this->assertSame('status', $page->tous('appr-annonce')[0]->getAttribute('role'));
    }

    #[Test]
    public function l_heure_des_taches_n_est_pas_une_zone_annoncee(): void
    {
        $page = $this->page('/taches');

        $this->assertFalse($page->tous('annonce')[0]->hasAttribute('aria-live'));
        $this->assertFalse($page->tous('annonce')[0]->hasAttribute('role'));
        $this->assertSame('polite', $page->tous('taches-etat')[0]->getAttribute('aria-live'));
    }
}
