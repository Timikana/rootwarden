<?php

namespace Tests\Feature;

use App\Services\DeploiementCles;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Le laissez-passer du deploiement exige un resultat CONCLUANT pour CHAQUE
 * machine demandee. Le backend lit les machines par `WHERE id IN (...)`
 * (`backend/routes/ssh.py`, `preflight_check`) : un identifiant inconnu ou
 * retire disparait de `results` sans erreur. Zero resultat ne vaut pas zero
 * echec.
 */
class PreflightMachineSansResultatTest extends TestCase
{
    /** Forme d'un resultat de machine recopiee du backend. */
    private function machine(int $id, string $nom): array
    {
        return ['machine_id' => $id, 'name' => $nom, 'ip' => '192.0.2.3', 'ssh_ok' => true,
                'os_version' => null, 'disk_free' => null, 'audit_inventaire' => true, 'errors' => []];
    }

    private function backendRend(array $resultats): void
    {
        config(['rootwarden.backend.url' => 'https://python:5000']);
        Http::fake(['*' => Http::response(['success' => true, 'users_with_keys' => 3, 'results' => $resultats])]);
    }

    #[Test]
    public function une_machine_demandee_sans_resultat_bloque_le_lot_et_est_nommee(): void
    {
        $this->backendRend([$this->machine(3, 'srv-a')]);

        $v = app(DeploiementCles::class)->preflight([3, 4], 1, 3, []);

        $this->assertNull($v['concluant'], 'une machine jamais verifiee ne doit pas entrer dans le laissez-passer');
        $this->assertSame(['#4'], $v['echecs']);
        $this->assertSame([__('ssh.preflight_machine_sans_resultat')], $v['raisons']['#4']);
    }

    #[Test]
    public function le_deploiement_ne_part_pas_et_l_ecran_nomme_la_machine(): void
    {
        $this->backendRend([$this->machine(3, 'srv-a')]);

        $r = $this->connecte(3)->postJson('/cles-ssh/deployer', ['machines' => [3, 4]]);

        $r->assertStatus(409);
        $this->assertStringContainsString('#4 (' . __('ssh.preflight_machine_sans_resultat') . ')',
            (string) $r->json('message'));
        // Une seule requete : le preflight. `/deploy` n'est jamais parti.
        Http::assertSentCount(1);
    }

    #[Test]
    public function toutes_les_machines_couvertes_et_saines_passent(): void
    {
        $this->backendRend([$this->machine(4, 'srv-b'), $this->machine(3, 'srv-a')]);

        $v = app(DeploiementCles::class)->preflight([3, 4], 1, 3, []);

        $this->assertSame([], $v['echecs']);
        $this->assertNotNull($v['concluant']);
    }
}
