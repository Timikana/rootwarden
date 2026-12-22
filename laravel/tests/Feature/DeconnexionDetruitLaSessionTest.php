<?php

namespace Tests\Feature;

use App\Services\JetonMemorisation;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Tests\TestCase;

/**
 * Audit n°2, L4-03 : la deconnexion doit DETRUIRE l'ancienne session, pas
 * seulement en changer l'identifiant.
 *
 * `flush()` puis `regenerate()` laissait l'ancien enregistrement en place, avec
 * sa derniere charge (`utilisateur_id` compris) : rejouer l'ancien cookie ne
 * tombait que sur la ligne `active_sessions`, garde qui ouvre quand la base ne
 * repond pas. Ce fichier mesure aussi les deux effets de bord de la sortie que la
 * suite ne voyait pas (M37 : la ligne `active_sessions` ; M36 : le jeton de
 * memorisation).
 */
class DeconnexionDetruitLaSessionTest extends TestCase
{
    private string $ancienId;

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('active_sessions', function (Blueprint $t) {
            $t->increments('id');
            $t->string('session_id', 128);
            $t->integer('user_id');
        });

        // Une session REELLEMENT enregistree sous un identifiant connu : c'est
        // elle que l'ancien cookie designerait au rejeu.
        $this->ancienId = Str::random(40);
        $store = app('session')->driver();
        $store->setId($this->ancienId);
        $store->put('utilisateur_id', self::COMPTE);
        $store->put('role_id', 2);
        $store->save();

        DB::table('active_sessions')->insert([
            ['session_id' => $this->ancienId, 'user_id' => self::COMPTE],
            ['session_id' => 'autre-session-du-meme-compte', 'user_id' => self::COMPTE],
        ]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('active_sessions');
        parent::tearDown();
    }

    private function gestionnaire(): \SessionHandlerInterface
    {
        return app('session')->driver()->getHandler();
    }

    private function sortir(): \Illuminate\Testing\TestResponse
    {
        return $this->withCookie((string) config('session.cookie'), $this->ancienId)->post('/deconnexion');
    }

    public function test_l_ancien_enregistrement_de_session_est_detruit(): void
    {
        $this->mock(JetonMemorisation::class, fn ($m) => $m->shouldReceive('revoque'));
        // Temoin de la mise en place : l'enregistrement existe AVANT la sortie.
        $this->assertNotSame('', (string) $this->gestionnaire()->read($this->ancienId));

        $this->sortir()->assertRedirect(route('connexion'));

        $this->assertSame('', (string) $this->gestionnaire()->read($this->ancienId),
            "l'ancien identifiant designe encore une session apres la deconnexion");
    }

    public function test_la_ligne_active_sessions_de_CETTE_session_est_retiree_et_seulement_elle(): void
    {
        $this->mock(JetonMemorisation::class, fn ($m) => $m->shouldReceive('revoque'));

        $this->sortir();

        $this->assertSame(['autre-session-du-meme-compte'],
            DB::table('active_sessions')->pluck('session_id')->all());
    }

    public function test_le_jeton_de_memorisation_du_compte_est_revoque(): void
    {
        $this->mock(JetonMemorisation::class, fn ($m) => $m->shouldReceive('revoque')->once()->with(self::COMPTE));

        $this->sortir();
    }

    public function test_la_reponse_vide_le_cache_du_navigateur(): void
    {
        $this->mock(JetonMemorisation::class, fn ($m) => $m->shouldReceive('revoque'));

        $this->assertSame('"cache"', $this->sortir()->headers->get('Clear-Site-Data'));
    }
}
