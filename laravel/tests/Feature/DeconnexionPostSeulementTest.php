<?php

namespace Tests\Feature;

use Tests\TestCase;

/**
 * La deconnexion n'accepte que POST — audit du 2026-11-24, AUTH-11.
 *
 * Un `GET /deconnexion`, sans jeton, laissait n'importe quelle page tierce
 * fermer la session de son lecteur (`<img src=".../deconnexion">`).
 */
class DeconnexionPostSeulementTest extends TestCase
{
    public function test_un_GET_ne_ferme_pas_la_session(): void
    {
        $this->connecte(1)->get('/deconnexion')->assertStatus(405);

        $this->assertSame(self::COMPTE, session('utilisateur_id'),
            'une requete GET sans jeton a ferme la session');
    }

    public function test_TEMOIN_le_POST_ferme_la_session(): void
    {
        // La fermeture en base n'est pas ce qu'on mesure ici.
        $this->mock(\App\Services\SessionsActives::class, fn ($m) => $m->shouldReceive('ferme'));
        $this->mock(\App\Services\JetonMemorisation::class, fn ($m) => $m->shouldReceive('revoque'));

        $this->connecte(1)->post('/deconnexion')->assertRedirect(route('connexion'));

        $this->assertNull(session('utilisateur_id'));
    }
}
