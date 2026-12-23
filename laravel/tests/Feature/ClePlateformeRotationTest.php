<?php

namespace Tests\Feature;

use App\Services\ClePlateforme;
use Tests\TestCase;

/**
 * Audit n°3, P2-06 : l'ecran nomme les machines que « Deployer » ne sauvera pas.
 *
 * Apres une rotation, une machine sans cle ni mot de passe ne montrait qu'un
 * bouton « Deployer », qui echoue toujours : il se connecte par mot de passe.
 */
class ClePlateformeRotationTest extends TestCase
{
    private function machine(string $nom, array $etat = []): object
    {
        return (object) ($etat + [
            'name' => $nom, 'user' => 'admin', 'lifecycle_status' => 'active',
            'platform_key_deployed' => 0, 'service_account_deployed' => 0,
            'a_mot_de_passe' => 0, 'a_mot_de_passe_root' => 0,
        ]);
    }

    public function test_les_machines_a_reprendre_a_la_main(): void
    {
        $n = app(ClePlateforme::class)->compteurs([
            $this->machine('rien'),
            $this->machine('ssh-seul', ['a_mot_de_passe' => 1]),
            // Celles que « Deployer » sait traiter, ou qui n'ont rien a recevoir.
            $this->machine('les-deux', ['a_mot_de_passe' => 1, 'a_mot_de_passe_root' => 1]),
            $this->machine('root', ['user' => 'root', 'a_mot_de_passe' => 1]),
            $this->machine('cle', ['platform_key_deployed' => 1]),
            $this->machine('archivee', ['lifecycle_status' => 'archived']),
        ]);

        $this->assertSame(['rien', 'ssh-seul'], $n['noms_a_traiter']);
    }

    public function test_le_compte_de_service_est_un_acces_par_cle(): void
    {
        $m = $this->machine('srv', ['service_account_deployed' => 1]);
        $service = app(ClePlateforme::class);

        $this->assertSame('cle_seule', $service->etatAuth($m));
        $this->assertSame(['srv'], $service->compteurs([$m])['noms_sans_retour']);
    }
}
