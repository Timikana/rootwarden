<?php

namespace Tests\Feature;

use App\Services\JetonMemorisation;
use App\Support\DecisionRestauration;
use Tests\TestCase;

/**
 * Le cookie « se souvenir de moi » rend le droit de PRESENTER le second
 * facteur, jamais une session ouverte (audit n°2, M18).
 *
 * Le seul test de cablage lisait le source comme du texte : poser
 * `utilisateur_id` et `role_id` au lieu de `compte_temporaire` dans
 * `RestaureMemorisation::versLeFacteur` laissait la suite verte, et le cookie
 * seul ouvrait une session complete, sans TOTP.
 */
class RestaurationMeneAuSecondFacteurTest extends TestCase
{
    private const ID = 90201;

    protected function setUp(): void
    {
        parent::setUp();
        $this->mock(JetonMemorisation::class, function ($m): void {
            $m->shouldReceive('decide')->andReturn(DecisionRestauration::Defi);
            $m->shouldReceive('idDuCookie')->andReturn(self::ID);
            $m->shouldReceive('identite')->with(self::ID)
                ->andReturn(['id' => self::ID, 'nom' => 'porteur-du-cookie', 'role' => 3]);
            $m->shouldIgnoreMissing();
        });
    }

    public function test_le_cookie_seul_mene_au_second_facteur_sans_ouvrir_de_session(): void
    {
        $r = $this->withCookie(JetonMemorisation::COOKIE, self::ID . ':' . str_repeat('ab', 32))
            ->get('/accueil');

        $r->assertRedirect(route('second-facteur'));
        $r->assertSessionHas('compte_temporaire.id', self::ID);
        $r->assertSessionMissing('utilisateur_id');
        $r->assertSessionMissing('role_id');
    }

    public function test_TEMOIN_sans_cookie_la_page_renvoie_a_la_connexion(): void
    {
        $this->get('/accueil')->assertRedirect(route('connexion'));
    }
}
