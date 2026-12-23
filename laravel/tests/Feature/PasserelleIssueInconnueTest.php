<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Audit n°3, P2-04 et P5-15 : passe le delai, le backend travaille encore.
 *
 * La passerelle repondait 502 « injoignable, reessayez » : un exploitant relancait
 * une pose de cle ou une restauration de la base en cours. Mesure sur de VRAIES
 * connexions (aucune doublure du client HTTP) : ce sont ses exceptions a lui qui
 * disent si la requete est partie.
 */
class PasserelleIssueInconnueTest extends TestCase
{
    /** @var resource|null */
    private $serveur = null;

    /** @var array<int, resource> */
    private array $tubes = [];

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.backend.delai' => 1, 'rootwarden.backend.delai_flux' => 1,
            'rootwarden.backend.cle_api' => 'x']);
    }

    protected function tearDown(): void
    {
        if (is_resource($this->serveur)) {
            proc_terminate($this->serveur);
            proc_close($this->serveur);
        }
        parent::tearDown();
    }

    private function backend(string $mode): void
    {
        $this->serveur = proc_open([PHP_BINARY, base_path('tests/Outils/serveur-sans-reponse.php'), $mode],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $this->tubes);
        $ligne = trim((string) fgets($this->tubes[1]));
        $this->assertMatchesRegularExpression('/^pret \d+$/', $ligne, 'le serveur de test ne demarre pas');
        config(['rootwarden.backend.url' => 'http://127.0.0.1:' . substr($ligne, 5)]);
    }

    private function appelle(string $methode, string $chemin)
    {
        return $this->connecte(3)->json($methode, '/api/gateway' . $chemin, ['machine_id' => 1]);
    }

    /** @return iterable<string, array{string, string}> mode du serveur, chemin (ordinaire ou en flux) */
    public static function coupures(): iterable
    {
        yield 'delai depasse' => ['muet', '/deploy_platform_key'];
        yield 'connexion coupee apres l\'envoi' => ['coupe', '/deploy_platform_key'];
        yield 'delai depasse, route en flux' => ['muet', '/update'];
    }

    #[DataProvider('coupures')]
    public function test_une_requete_partie_sans_reponse_est_une_issue_inconnue(string $mode, string $chemin): void
    {
        $this->backend($mode);

        $r = $this->appelle('POST', $chemin);

        $this->assertSame('recu ' . $chemin, trim((string) fgets($this->tubes[1])), 'temoin : la requete est partie');
        $r->assertStatus(504)->assertExactJson([
            'success' => false, 'incertain' => true, 'message' => __('passerelle.issue_inconnue')]);
    }

    public function test_une_lecture_trop_longue_ne_parle_pas_d_action(): void
    {
        $this->backend('muet');
        $this->appelle('GET', '/list_machines')->assertStatus(504)
            ->assertJson(['incertain' => true, 'message' => __('passerelle.lecture_trop_longue')]);
    }

    /** @return iterable<string, array{string}> */
    public static function chemins(): iterable
    {
        yield 'ordinaire' => ['/deploy_platform_key'];
        yield 'en flux' => ['/update'];
    }

    #[DataProvider('chemins')]
    public function test_connexion_refusee_rien_n_est_parti(string $chemin): void
    {
        // Un port qu'on vient de liberer : personne n'y ecoute.
        $s = stream_socket_server('tcp://127.0.0.1:0');
        $port = substr(strrchr(stream_socket_get_name($s, false), ':'), 1);
        fclose($s);
        config(['rootwarden.backend.url' => "http://127.0.0.1:{$port}"]);

        $this->appelle('POST', $chemin)->assertStatus(502)->assertExactJson([
            'success' => false, 'message' => __('passerelle.backend_injoignable')]);
    }

    public function test_un_deploiement_de_cles_sans_reponse_ne_dit_pas_rien_n_a_ete_deploye(): void
    {
        $this->backend('muet');
        // `PreflightConcluant` vit dans le meme fichier : la classe d'abord.
        $deploiement = app(\App\Services\DeploiementCles::class);
        $resultat = $deploiement->deploie(new \App\Services\PreflightConcluant([1]), 1, 3, []);

        $this->assertSame(['success' => false, 'message' => null, 'incertain' => true], $resultat);
    }
}
