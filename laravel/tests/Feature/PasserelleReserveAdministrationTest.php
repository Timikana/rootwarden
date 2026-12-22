<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit n°2, rapport du lot 5, §3 (P11, P15, P16, P18) : retirer `/wazuh/`,
 * `/cve_scan_all`, `/groups` ou `/server_users_inventory` de
 * `RoutesBackend::ADMIN_SEULEMENT` laissait toute la suite verte.
 *
 * Mesure COTE PORTAIL, par la passerelle : un role 1 est arrete avant tout
 * envoi ; un role 2 passe (temoin). La paire est necessaire — sans le temoin,
 * un refus venu de la liste blanche ferait passer le test pour une raison qui
 * n'est pas la reserve d'administration.
 */
class PasserelleReserveAdministrationTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        config([
            'rootwarden.backend.url' => 'https://backend-factice.invalide',
            'rootwarden.backend.cle_api' => 'cle-api-du-banc',
        ]);
        Http::preventStrayRequests();
        Http::fake(['*' => Http::response(['success' => true], 200)]);
    }

    /** @return array<string, array{string, string}> */
    public static function routesReservees(): array
    {
        return [
            'P11 wazuh' => ['GET', '/wazuh/agents'],
            'P15 scan CVE du parc' => ['POST', '/cve_scan_all'],
            'P16 groupes' => ['GET', '/groups'],
            'P18 inventaire des comptes distants' => ['GET', '/server_users_inventory'],
        ];
    }

    #[Test]
    #[DataProvider('routesReservees')]
    public function un_role_1_est_arrete_avant_tout_envoi(string $methode, string $chemin): void
    {
        $this->connecte(1)->call($methode, '/api/gateway' . $chemin)->assertStatus(403);

        Http::assertNothingSent();
    }

    #[Test]
    #[DataProvider('routesReservees')]
    public function temoin_un_role_2_est_relaye(string $methode, string $chemin): void
    {
        $this->connecte(2)->call($methode, '/api/gateway' . $chemin)->assertOk();

        Http::assertSentCount(1);
    }
}
