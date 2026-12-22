<?php

namespace Tests\Feature;

use App\Services\Comptes;
use App\Services\ReinitialisationMotDePasse;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Une adresse de courriel ne sert qu'UN compte, a la creation et a l'import
 * comme au profil — et une adresse saisie mal formee est REFUSEE, pas effacee.
 *
 * L'unicite n'est pas une contrainte du schema (des doublons anterieurs peuvent
 * exister en production) : c'est le portail qui la tient, et la reinitialisation
 * choisit de facon deterministe quand elle tombe sur un doublon ancien.
 */
class CourrielUniqueTest extends TestCase
{
    private array $fichiers = [];

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('company', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('sudo')->default(0);
            $t->tinyInteger('force_password_change')->default(0);
            $t->dateTime('created_at')->nullable();
            $t->dateTime('password_updated_at')->nullable();
        });
        DB::table('users')->insert(['id' => 1, 'name' => 'alice', 'email' => 'alice@exemple.test']);
        // L'auteur des gestes existe en base : `compte.en.vigueur` (AUTH-1) ferme
        // une session dont le compte est absent.
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'auteur', 'role_id' => 3]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('users');
        foreach ($this->fichiers as $f) {
            @unlink($f);
        }
        parent::tearDown();
    }

    private function cree(string $nom, string $courriel)
    {
        return $this->connecte(3, ['can_admin_portal'])
            ->post('/comptes', ['name' => $nom, 'email' => $courriel, 'role_id' => '1']);
    }

    // ── Creation ─────────────────────────────────────────────────────────────

    public function test_une_adresse_mal_formee_refuse_la_creation_au_lieu_de_l_effacer(): void
    {
        $this->cree('bob', 'bob-sans-arobase')
            ->assertSessionHas('erreur', __('comptes.err_courriel_forme'));

        $this->assertSame(0, DB::table('users')->where('name', 'bob')->count(),
            'le compte ne doit pas etre cree sans son adresse');
    }

    public function test_une_adresse_deja_prise_refuse_la_creation(): void
    {
        $this->cree('bob', 'alice@exemple.test')
            ->assertSessionHas('erreur', __('comptes.err_courriel_pris'));

        $this->assertSame(0, DB::table('users')->where('name', 'bob')->count());
    }

    // ── Import ───────────────────────────────────────────────────────────────

    private function importe(string $contenu): array
    {
        $chemin = tempnam(sys_get_temp_dir(), 'rw-courriel-') . '.csv';
        file_put_contents($chemin, $contenu);
        $this->fichiers[] = $chemin;

        return app(Comptes::class)->importeCsv($chemin, 3)['bilan'];
    }

    public function test_l_import_refuse_une_adresse_deja_prise_en_base_ou_dans_le_fichier(): void
    {
        $bilan = $this->importe("name,email,role\n"
            . "bob,alice@exemple.test,user\n"
            . "carol,carol@exemple.test,user\n"
            . "dave,carol@exemple.test,user\n");

        $this->assertSame(1, $bilan['crees']);
        $this->assertSame(['bob', 'dave'], array_column($bilan['erreurs'], 'nom'));
        $this->assertSame([__('comptes.imp_courriel_pris'), __('comptes.imp_courriel_pris')],
            array_column($bilan['erreurs'], 'texte'));
        $this->assertSame(1, DB::table('users')->where('email', 'carol@exemple.test')->count());
    }

    // ── Reinitialisation : doublon ANTERIEUR ─────────────────────────────────

    public function test_la_reinitialisation_retient_le_plus_ancien_compte_d_une_adresse_en_double(): void
    {
        // Doublons poses DANS LE DESORDRE physique : le plus ancien id insere en dernier.
        DB::table('users')->insert(['id' => 9, 'name' => 'z-recent', 'email' => 'double@exemple.test']);
        DB::table('users')->insert(['id' => 5, 'name' => 'a-ancien', 'email' => 'double@exemple.test']);

        Log::spy();
        $compte = app(ReinitialisationMotDePasse::class)->compteParCourriel('double@exemple.test');

        $this->assertSame(5, (int) $compte->id);
        // SQLite rend deja ses lignes dans l'ordre de l'id : le choix seul ne
        // distinguerait pas « trie » de « par chance ». Le SIGNAL le fait.
        Log::shouldHaveReceived('warning')->once();
    }

    public function test_une_adresse_unique_ne_signale_rien(): void
    {
        Log::spy();
        $compte = app(ReinitialisationMotDePasse::class)->compteParCourriel('alice@exemple.test');

        $this->assertSame(1, (int) $compte->id);
        Log::shouldNotHaveReceived('warning');
    }
}
