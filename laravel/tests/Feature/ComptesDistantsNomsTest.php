<?php

namespace Tests\Feature;

use App\Services\AccesSftp;
use App\Services\ComptesDistants;
use App\Services\Politiques;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Audit n°2, L1-02 — le portail applique la regle de nom du backend.
 *
 * Un compte distant nomme `ALL` faisait rendre `ALL ALL=(root) NOPASSWD:ALL`.
 * Le backend le refuse desormais ; le portail ne propose plus de lui DEPLOYER
 * une politique sudo ou SFTP. Il reste liste pour lui en RETIRER une (audit
 * n°3, P2-03) : le masquer laissait ses droits en place.
 *
 * Les cas sont ceux de `backend/tests/donnees/noms_de_compte.json`, rejoues
 * aussi par `backend/tests/test_audit2_noms_partages.py` : une seule liste,
 * deux implementations.
 */
class ComptesDistantsNomsTest extends TestCase
{
    /** @return array<string, array{0: string, 1: ?string, 2: bool}> */
    public static function cas(): array
    {
        $fichier = dirname(__DIR__, 3) . '/backend/tests/donnees/noms_de_compte.json';
        $donnees = json_decode((string) file_get_contents($fichier), true, 512, JSON_THROW_ON_ERROR);
        $sortie = [];
        foreach ($donnees['cas'] as $i => [$nom, $motif, $sudoers]) {
            $sortie["#$i " . json_encode($nom)] = [$nom, $motif, $sudoers];
        }

        return $sortie;
    }

    #[DataProvider('cas')]
    public function test_meme_regle_que_le_backend(string $nom, ?string $motif, bool $sudoers): void
    {
        $this->assertSame($motif, ComptesDistants::motifNomInvalide($nom));
        $this->assertSame($sudoers, ComptesDistants::nomPourSudoers($nom));
        // Retirer n'exige que la forme sure (audit n°3, P2-03).
        $this->assertSame(in_array($motif, [null, 'nom_reserve'], true), ComptesDistants::nomSurPourRetrait($nom));
    }

    public function test_une_valeur_non_textuelle_est_vide(): void
    {
        $this->assertSame(ComptesDistants::MOTIF_NOM_VIDE, ComptesDistants::motifNomInvalide(null));
        $this->assertSame(ComptesDistants::MOTIF_NOM_VIDE, ComptesDistants::motifNomInvalide(12));
        $this->assertFalse(ComptesDistants::nomPourSudoers(null));
    }

    private function inventaire(): void
    {
        Schema::create('server_user_inventory', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->string('username', 64);
            $t->string('status', 32);
        });
        foreach (['ALL', 'alice', 'ADMIN', 'john.doe', '-D', 'bob'] as $nom) {
            DB::table('server_user_inventory')->insert(
                ['machine_id' => 7, 'username' => $nom, 'status' => 'managed']);
        }
        // temoin : un compte valide mais exclu reste hors liste (filtre existant)
        DB::table('server_user_inventory')->insert(
            ['machine_id' => 7, 'username' => 'carol', 'status' => 'excluded']);
    }

    /** @return array<string, array{0: class-string}> */
    public static function ecrans(): array
    {
        return ['politiques' => [Politiques::class], 'acces sftp' => [AccesSftp::class]];
    }

    /** `-D` (dangereux) absent ; les noms sans pose possible en dernier, et marques. */
    #[DataProvider('ecrans')]
    public function test_un_nom_sans_pose_possible_reste_liste_pour_le_retrait(string $service): void
    {
        $this->inventaire();
        $vus = array_map(static fn ($c) => [$c->username, $c->pose_possible], (new $service)->comptes(7));
        $this->assertSame([['alice', true], ['bob', true]], array_slice($vus, 0, 2));
        $reste = array_slice($vus, 2);
        sort($reste);
        $this->assertSame([['ADMIN', false], ['ALL', false], ['john.doe', false]], $reste);
    }
}
