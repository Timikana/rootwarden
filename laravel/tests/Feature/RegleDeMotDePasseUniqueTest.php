<?php

namespace Tests\Feature;

use App\Services\Comptes;
use App\Services\MotDePasse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Audit n°2, L4-08 : la regle de composition etait ecrite DEUX fois
 * (`Comptes::verifieComplexite` pour l'administrateur, `MotDePasse` pour le
 * profil et la reinitialisation), la premiere sur une constante, la seconde
 * sur la configuration. Abaisser la longueur a 14 (M102) ne faisait rougir
 * aucun test.
 */
class RegleDeMotDePasseUniqueTest extends TestCase
{
    /** 15 caracteres, les quatre classes. */
    private const QUINZE = 'Abcdefghijk12#x';

    private function lesDeuxPortes(string $mdp): array
    {
        return [
            'administrateur' => app(Comptes::class)->verifieComplexite($mdp),
            'profil' => app(MotDePasse::class)->verifieComplexite($mdp),
        ];
    }

    public function test_TEMOIN_quinze_caracteres_passent_les_deux_portes(): void
    {
        $this->assertSame(['administrateur' => null, 'profil' => null], $this->lesDeuxPortes(self::QUINZE));
    }

    public function test_quatorze_caracteres_sont_refuses_aux_deux_portes(): void
    {
        $r = $this->lesDeuxPortes(substr(self::QUINZE, 0, 14));

        $this->assertNotNull($r['administrateur'], 'M102 : 14 caracteres passent chez l\'administrateur');
        $this->assertNotNull($r['profil'], 'M102 : 14 caracteres passent au profil');
    }

    /** @return array<string, array{string}> */
    public static function classesManquantes(): array
    {
        return [
            'sans minuscule' => ['ABCDEFGHIJK12#X'],
            'sans majuscule' => ['abcdefghijk12#x'],
            'sans chiffre' => ['Abcdefghijkab#x'],
            'sans symbole' => ['Abcdefghijk12ax'],
        ];
    }

    #[DataProvider('classesManquantes')]
    public function test_une_classe_manquante_est_refusee_aux_deux_portes(string $mdp): void
    {
        $r = $this->lesDeuxPortes($mdp);

        $this->assertNotNull($r['administrateur']);
        $this->assertNotNull($r['profil']);
    }

    public function test_une_longueur_relevee_par_la_configuration_vaut_aux_deux_portes(): void
    {
        config(['rootwarden.mot_de_passe.longueur_minimale' => 20]);
        $dixNeuf = self::QUINZE . 'Abcd';

        $r = $this->lesDeuxPortes($dixNeuf);

        $this->assertNotNull($r['administrateur'], 'la porte administrateur ignore la configuration');
        $this->assertNotNull($r['profil'], 'la porte profil ignore la configuration');
        $genere = app(Comptes::class)->genereMotDePasse(16);
        $this->assertGreaterThanOrEqual(20, mb_strlen($genere), 'le generateur produit plus court que la politique');
        $this->assertNull(app(Comptes::class)->verifieComplexite($genere), 'le generateur produit ce que la politique refuse');
    }

    public function test_la_configuration_ne_descend_pas_sous_le_plancher(): void
    {
        config(['rootwarden.mot_de_passe.longueur_minimale' => 8]);

        $r = $this->lesDeuxPortes(substr(self::QUINZE, 0, 14));

        $this->assertNotNull($r['administrateur']);
        $this->assertNotNull($r['profil']);
    }
}
