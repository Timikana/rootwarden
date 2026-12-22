<?php

namespace Tests\Feature;

use App\Services\StepUp;
use App\Support\RoutesBackend;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Doubles\StepUpFictif;
use Tests\TestCase;

/**
 * Audit n°2, L4-01 et L5-15 : la re-authentification et la reserve
 * d'administration se contournaient par un segment `/./`.
 *
 * `/policy/./sudo/deploy` echappait au motif ancre du step-up, passait la liste
 * blanche (comparaison par prefixe), et le client HTTP retirait le segment avant
 * l'envoi : le backend recevait `/policy/sudo/deploy`, geste root, sans code.
 *
 * Chaque refus est mesure au RESEAU (`Http::assertNothingSent`) : un statut de
 * refus ne prouve pas que rien n'est parti.
 */
class PasserelleCheminCanoniqueTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config([
            'rootwarden.backend.url'     => 'https://backend-factice.invalide',
            'rootwarden.backend.cle_api' => 'CLE-DE-TEST',
        ]);
        Http::preventStrayRequests();
        Http::fake(['*' => Http::response(['success' => true], 200)]);
    }

    private function appelle(int $role, string $chemin)
    {
        return $this->connecte($role)->call('POST', '/api/gateway' . $chemin);
    }

    public static function deguisementsDuStepUp(): iterable
    {
        yield 'point avant sudo'     => ['/policy/./sudo/deploy'];
        yield 'point avant deploy'   => ['/policy/sudo/./deploy'];
        yield 'point avant remove'   => ['/policy/sftp/./remove'];
        yield 'point avant rollback' => ['/policy/./rollback'];
        yield 'point en tete'        => ['/./policy/sudo/deploy'];
        yield 'point final'          => ['/policy/sudo/deploy/.'];
    }

    #[Test]
    #[DataProvider('deguisementsDuStepUp')]
    public function un_role_3_sans_marque_ne_fait_partir_aucun_geste_root_deguise(string $chemin): void
    {
        // Le VRAI service de step-up : aucune marque posee dans cette session.
        $reponse = $this->appelle(3, $chemin);

        $this->assertContains($reponse->status(), [400, 403], "$chemin -> " . $reponse->status());
        Http::assertNothingSent();
    }

    #[Test]
    public function un_role_1_n_atteint_pas_une_route_reservee_par_un_segment_point(): void
    {
        $this->appelle(1, '/ssh-audit/./scan-all')->assertStatus(400);
        $this->appelle(1, '/maintenance/./windows')->assertStatus(400);

        Http::assertNothingSent();
    }

    #[Test]
    public function TEMOIN_le_chemin_canonique_avec_sa_marque_est_relaye(): void
    {
        // Sans ce temoin, une passerelle qui refuserait TOUT passerait les cas
        // ci-dessus : le refus doit tenir au segment, pas a la route.
        $this->instance(StepUp::class, new StepUpFictif(['policy_sudo_deploy']));

        $this->appelle(3, '/policy/sudo/deploy')->assertOk();
        Http::assertSent(fn ($r) => str_ends_with($r->url(), '/policy/sudo/deploy'));
    }

    #[Test]
    public function TEMOIN_le_chemin_canonique_sans_marque_exige_le_step_up(): void
    {
        $this->appelle(3, '/policy/sudo/deploy')
            ->assertStatus(403)
            ->assertJsonPath('step_up_required', true)
            ->assertJsonPath('action', 'policy_sudo_deploy');
        Http::assertNothingSent();
    }

    /**
     * La marque d'UNE route ne doit pas ouvrir sa forme deguisee sur une autre :
     * meme avec toutes les marques, un chemin non canonique n'est pas relaye.
     */
    #[Test]
    public function meme_avec_la_marque_un_chemin_non_canonique_n_est_pas_relaye(): void
    {
        $this->instance(StepUp::class, new StepUpFictif(['policy_sudo_deploy']));

        $this->appelle(3, '/policy/./sudo/deploy')->assertStatus(400);
        Http::assertNothingSent();
    }

    /**
     * Les decisions elles-memes, hors du controleur : elles portent sur le chemin
     * que le client HTTP emettrait, et la liste blanche refuse ce qui n'est pas
     * canonique — barre finale comprise (L5-15).
     */
    #[Test]
    public function les_decisions_portent_sur_le_chemin_emis(): void
    {
        $this->assertSame('policy_sudo_deploy', RoutesBackend::actionStepUp('/policy/./sudo/deploy'));
        $this->assertSame('policy_sudo_deploy', RoutesBackend::actionStepUp('/policy/sudo/deploy/'));
        $this->assertSame('policy_rollback', RoutesBackend::actionStepUp('/policy/x/../rollback'));
        $this->assertTrue(RoutesBackend::reserveeAdmin('/ssh-audit/./scan-all'));

        $this->assertFalse(RoutesBackend::autorisee('/policy/sudo/deploy/'));
        $this->assertFalse(RoutesBackend::autorisee('/policy/./sudo/deploy'));
        $this->assertFalse(RoutesBackend::autorisee('/policy//sudo/deploy'));
        // Temoin : la forme canonique reste autorisee.
        $this->assertTrue(RoutesBackend::autorisee('/policy/sudo/deploy'));
        $this->assertTrue(RoutesBackend::estCanonique('/list_machines'));
        $this->assertFalse(RoutesBackend::estCanonique('/list_machines/'));
    }
}
