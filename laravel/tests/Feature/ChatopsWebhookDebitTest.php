<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * Audit n°2, L5-12 : le webhook ChatOps est public et chaque appel occupe un
 * worker jusqu'a 120 s. Sans limite de debit, une rafale epuisait le portail.
 * Mesure au RESEAU : au-dela du plafond, la requete n'atteint plus le backend.
 */
class ChatopsWebhookDebitTest extends TestCase
{
    private const PLAFOND = 60;

    public function test_au_dela_du_plafond_le_webhook_refuse_sans_relayer(): void
    {
        Cache::flush();
        config(['rootwarden.backend.url' => 'https://backend-factice.invalide', 'rootwarden.backend.cle_api' => 'X']);
        Http::preventStrayRequests();
        Http::fake(['*' => Http::response(['text' => 'ok'], 200)]);

        for ($i = 0; $i < self::PLAFOND; $i++) {
            $this->post('/chatops/webhook', ['text' => 'status'])->assertOk();
        }

        $this->post('/chatops/webhook', ['text' => 'status'])->assertStatus(429);
        Http::assertSentCount(self::PLAFOND);
    }
}
