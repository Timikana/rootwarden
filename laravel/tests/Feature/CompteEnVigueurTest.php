<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route as Routeur;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\TestCase;

/**
 * Le role et l'activite sont RELUS EN BASE a chaque requete — audit du
 * 2026-11-24, AUTH-1 et BUG-PHP-19.
 *
 * Avant : `role_id` etait pose en session au second facteur et jamais relu. Un
 * superadmin suspendu ou retrograde gardait ses droits jusqu'a l'expiration de
 * sa session. Les cas mesurent une session ouverte AVANT le geste, puis la
 * requete SUIVANTE.
 *
 * Les refus se mesurent sur une VRAIE route `role:3` (`/permissions`) : ils
 * s'arretent avant le controleur. Le chemin qui PASSE se mesure sur une route
 * temporaire portant les memes intergiciels, comme `CombinaisonsDeGardesTest`.
 */
class CompteEnVigueurTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
        });
        // `active_sessions` est ABSENTE a dessein : `session.revoquee` ne decide
        // pas sans elle (fail-open), donc toute sortie mesuree ici vient du
        // garde de l'etat du compte, pas de celui de la revocation.

        Routeur::middleware(['web', 'session.authentifiee', 'compte.en.vigueur', 'role:3'])
            ->get('/_epreuve/compte-en-vigueur', fn () => 'GARDES-FRANCHIES');
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    private function pose(int $role, int $actif): void
    {
        DB::table('users')->insert([
            'id' => self::COMPTE, 'name' => 'chef', 'role_id' => $role, 'active' => $actif,
        ]);
    }

    #[Test]
    public function TEMOIN_un_superadmin_actif_franchit_la_garde(): void
    {
        // Sans ce temoin, un garde qui mettrait TOUT LE MONDE dehors passerait
        // les deux cas suivants.
        $this->pose(3, 1);

        $reponse = $this->connecte(3, ['can_admin_portal'])->get('/_epreuve/compte-en-vigueur');

        $reponse->assertOk();
        $this->assertSame('GARDES-FRANCHIES', $reponse->getContent());
    }

    #[Test]
    public function un_superadmin_SUSPENDU_est_renvoye_a_la_connexion_a_la_requete_suivante(): void
    {
        // La session a ete ouverte en role 3 ; le compte a ete suspendu depuis.
        $this->pose(3, 0);

        $reponse = $this->connecte(3, ['can_admin_portal'])->get('/permissions');

        $reponse->assertRedirect(route('connexion', ['expiree' => 1]));
        $this->assertFalse(session()->has('utilisateur_id'),
            'la session d\'un compte suspendu reste authentifiee');
    }

    #[Test]
    public function un_compte_SUPPRIME_est_renvoye_a_la_connexion(): void
    {
        // Aucune ligne : le compte n'existe plus.
        $reponse = $this->connecte(3, ['can_admin_portal'])->get('/permissions');

        $reponse->assertRedirect(route('connexion', ['expiree' => 1]));
    }

    #[Test]
    public function un_superadmin_RETROGRADE_perd_les_routes_role_3(): void
    {
        $this->pose(1, 1);

        $reponse = $this->connecte(3, ['can_admin_portal'])->get('/permissions');

        $reponse->assertStatus(403);
        $this->assertInstanceOf(HttpException::class, $reponse->exception);
        $this->assertSame(__('acces.role_insuffisant'), $reponse->exception->getMessage(),
            'le refus doit venir du garde de ROLE, qui lit desormais le role de la base');
        $this->assertSame(1, session('role_id'), 'la session garde le role d\'avant');
    }

    #[Test]
    public function chaque_route_authentifiee_porte_le_garde_JUSTE_APRES_session_authentifiee(): void
    {
        $fautives = [];
        foreach (Routeur::getRoutes() as $route) {
            $gardes = $route->gatherMiddleware();
            $position = array_search('session.authentifiee', $gardes, true);
            if ($position === false || str_starts_with($route->uri(), '_epreuve')) {
                continue;
            }
            if (($gardes[$position + 1] ?? null) !== 'compte.en.vigueur') {
                $fautives[] = implode('|', $route->methods()) . ' ' . $route->uri();
            }
        }

        $this->assertSame([], $fautives,
            'des routes authentifiees ne relisent pas l\'etat du compte avant leurs gardes de role');
    }
}
