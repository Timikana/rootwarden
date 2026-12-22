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
 * Le backend le refuse desormais ; le portail ne le PROPOSE plus pour une
 * politique sudo ou SFTP.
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

    public function test_politiques_ne_propose_que_des_noms_utilisables(): void
    {
        $this->inventaire();
        $noms = array_map(static fn ($c) => $c->username, (new Politiques)->comptes(7));
        $this->assertSame(['alice', 'bob'], $noms);
    }

    public function test_acces_sftp_ne_propose_que_des_noms_utilisables(): void
    {
        $this->inventaire();
        $noms = array_map(static fn ($c) => $c->username, (new AccesSftp)->comptes(7));
        $this->assertSame(['alice', 'bob'], $noms);
    }
}
