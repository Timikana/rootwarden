<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * « Vos sessions ouvertes » ne liste que des sessions VIVANTES. Une ligne de
 * `active_sessions` survit sept jours a sa session (purge du planificateur) ;
 * au-dela de `session.lifetime` minutes sans activite, la session a expire et
 * la ligne n'est plus qu'un vestige.
 */
class SessionsExpireesTest extends TestCase
{
    private const TITULAIRE = 5;

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('active_sessions', function (Blueprint $t) {
            $t->string('session_id')->primary();
            $t->integer('user_id');
            $t->string('ip_address')->default('');
            $t->string('user_agent', 500)->default('');
            $t->dateTime('last_activity')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        config(['session.lifetime' => 120]);
        $this->travelTo('2026-11-20 12:00:00');
        DB::table('active_sessions')->insert([
            ['session_id' => 'vivante', 'user_id' => self::TITULAIRE, 'last_activity' => '2026-11-20 11:55:00'],
            ['session_id' => 'limite', 'user_id' => self::TITULAIRE, 'last_activity' => '2026-11-20 10:01:00'],
            ['session_id' => 'expiree', 'user_id' => self::TITULAIRE, 'last_activity' => '2026-11-20 09:59:00'],
            ['session_id' => 'vestige', 'user_id' => self::TITULAIRE, 'last_activity' => '2026-11-15 08:00:00'],
            ['session_id' => 'autrui', 'user_id' => 6, 'last_activity' => '2026-11-20 11:59:00'],
        ]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('active_sessions');
        parent::tearDown();
    }

    #[Test]
    public function seules_les_sessions_actives_dans_la_duree_de_vie_sont_listees_et_comptees(): void
    {
        $etat = app(SessionsActives::class)->pour(self::TITULAIRE);

        $this->assertTrue($etat['lisible']);
        $this->assertSame(['vivante', 'limite'],
            array_map(static fn ($l) => $l->session_id, $etat['sessions']));
        $this->assertSame(2, $etat['total']);
    }

    #[Test]
    public function la_duree_de_vie_suit_la_configuration_des_sessions(): void
    {
        config(['session.lifetime' => 10]);

        $etat = app(SessionsActives::class)->pour(self::TITULAIRE);

        $this->assertSame(['vivante'], array_map(static fn ($l) => $l->session_id, $etat['sessions']));
        $this->assertSame(1, $etat['total']);
    }
}
