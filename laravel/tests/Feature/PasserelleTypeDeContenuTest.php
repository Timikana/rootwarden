<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit n°2, L5-14 : la passerelle recopiait le `Content-Type` du backend sans
 * condition. Un `text/html` emis par le backend aurait ete servi sous l'origine
 * du portail. Seuls les types de la liste fermee passent ; les autres sont
 * rendus en texte brut.
 */
class PasserelleTypeDeContenuTest extends TestCase
{
    private string $typeBackend = 'application/json';

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'rootwarden.backend.url'     => 'https://backend-factice.invalide',
            'rootwarden.backend.cle_api' => 'CLE-DE-TEST',
        ]);
        Http::preventStrayRequests();
        Http::fake(['*' => fn () => Http::response('<script>alert(1)</script>', 200, ['Content-Type' => $this->typeBackend])]);
    }

    public static function typesInterpretables(): iterable
    {
        yield 'html'     => ['text/html; charset=utf-8'];
        yield 'svg'      => ['image/svg+xml'];
        yield 'xhtml'    => ['application/xhtml+xml'];
        yield 'xml'      => ['text/xml'];
        yield 'js'       => ['application/javascript'];
    }

    #[Test]
    #[DataProvider('typesInterpretables')]
    public function un_type_interpretable_par_le_navigateur_est_rendu_en_texte_brut(string $type): void
    {
        $this->typeBackend = $type;

        $reponse = $this->connecte(2)->get('/api/gateway/list_machines');

        $reponse->assertOk();
        $this->assertStringStartsWith('text/plain', (string) $reponse->headers->get('Content-Type'));
    }

    #[Test]
    public function TEMOIN_le_json_du_backend_reste_du_json(): void
    {
        $this->typeBackend = 'application/json';

        $reponse = $this->connecte(2)->get('/api/gateway/list_machines');

        $this->assertStringStartsWith('application/json', (string) $reponse->headers->get('Content-Type'));
    }
}
