<?php

namespace Tests\Feature;

use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Chaque libelle que les scripts du pare-feu lisent VOYAGE avec la page.
 *
 * Une cle presente au catalogue mais absente de la liste du controleur
 * s'affiche nue a l'ecran (« conf_retour_doute »), sans que rien ne casse.
 */
class PareFeuLibellesTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
    }

    public function test_les_libelles_lus_par_les_scripts_sont_transmis(): void
    {
        $page = $this->connecte(2, ['can_manage_iptables'])->get('/pare-feu')->assertOk()->getContent();
        $this->assertSame(1, preg_match('#<script id="ipt-textes" type="application/json">(.*?)</script>#s', $page, $m));
        $transmis = json_decode($m[1], true);

        $js = (string) file_get_contents(public_path('js/pare-feu.js'));
        preg_match_all("/\\bt\\('([a-z0-9_]+)'/", $js, $t);
        $lues = $t[1];
        $retour = (string) file_get_contents(public_path('js/pare-feu-retour-visible.js'));
        preg_match_all("/'(ipt_[a-z0-9_]+)'/", $retour, $t);
        $lues = array_unique(array_merge($lues, $t[1]));

        $this->assertGreaterThan(50, count($lues), 'la sonde ne lit plus les scripts');
        foreach ($lues as $cle) {
            $this->assertArrayHasKey($cle, $transmis, "« $cle » n'est pas transmise au script");
            $this->assertNotSame('pare-feu.' . $cle, $transmis[$cle], "« $cle » manque au catalogue");
        }
    }

    public function test_les_deux_catalogues_portent_les_memes_cles_et_parametres(): void
    {
        $fr = require base_path('lang/fr/pare-feu.php');
        $en = require base_path('lang/en/pare-feu.php');
        $this->assertSame([], array_diff_key($fr, $en) + array_diff_key($en, $fr));
        foreach ($fr as $cle => $texte) {
            preg_match_all('/:[a-z]+/', $texte, $a);
            preg_match_all('/:[a-z]+/', $en[$cle], $b);
            sort($a[0]);
            sort($b[0]);
            $this->assertSame($a[0], $b[0], "parametres de « $cle »");
        }
    }
}
