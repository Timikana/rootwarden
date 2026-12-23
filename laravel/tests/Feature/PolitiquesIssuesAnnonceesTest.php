<?php

namespace Tests\Feature;

use App\Services\AccesSftp;
use App\Services\Politiques;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\PageLue;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Les ecrans sudo et SFTP transmettent une phrase par issue (audit n°3, P5-08).
 *
 * Le script COMPOSE la cle (`'issue_' + geste + '_ok'`) : une recherche des cles
 * lues ne la voit pas, et une cle non transmise rendrait une annonce vide sur un
 * geste qui donne ou retire un acces.
 */
class PolitiquesIssuesAnnonceesTest extends TestCase
{
    use ParcDeTest;

    /** @return array<string, array{string, class-string, string, string}> */
    public static function ecrans(): array
    {
        return [
            'sudo' => ['politiques', Politiques::class, 'politiques-libelles', 'politique-annonce'],
            'sftp' => ['acces-sftp', AccesSftp::class, 'sftp-libelles', 'sftp-annonce'],
        ];
    }

    #[Test]
    #[DataProvider('ecrans')]
    public function chaque_issue_a_sa_phrase_et_une_zone_annoncee(string $route, string $service, string $ilot, string $zone): void
    {
        $this->poseLeParc(self::COMPTE);
        $double = $this->createStub($service);
        $double->method('machines')->willReturn([(object) ['id' => 1, 'name' => 'srv-prod', 'ip' => '192.0.2.1']]);
        $double->method('comptes')->willReturn([(object) ['id' => 9, 'username' => 'alice']]);
        $double->method('politique')->willReturn(null);
        $double->method('historique')->willReturn([]);
        if ($service === AccesSftp::class) {
            $double->method('etat')->willReturn(array_fill_keys(array_keys(AccesSftp::REGLAGES), false));
        }
        $this->instance($service, $double);

        $reponse = $this->connecte(3)->get(route($route))->assertOk();

        $page = new PageLue($reponse);
        $libelles = json_decode($page->parId($ilot)->textContent, true);
        foreach (['deploy_ok', 'deploy_echec', 'remove_ok', 'remove_echec', 'rollback_ok', 'rollback_echec', 'audit_ok',
                  'audit_absent', 'audit_vide', 'audit_echec', 'audit_inconnue', 'inconnue'] as $issue) {
            $phrase = $libelles['issue_' . $issue] ?? '';
            $this->assertStringContainsString(':machine', $phrase, $issue);
            $this->assertStringNotContainsString('issue_', $phrase, 'une cle brute');
        }
        $annonce = $page->visibles($zone);
        $this->assertCount(1, $annonce);
        $this->assertSame('status', $annonce[0]->getAttribute('role'));
    }
}
