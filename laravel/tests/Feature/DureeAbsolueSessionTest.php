<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

/**
 * Audit n°2, L4-09 et L4-10 (partie portail).
 *
 * - Une session n'avait pas de duree ABSOLUE : seule l'inactivite comptait, et
 *   une session utilisee sans pause vivait sans fin.
 * - Les pages authentifiees partaient en `no-cache, private` : relisibles depuis
 *   le cache du navigateur apres la deconnexion.
 * - Le cookie de session n'avait pas le prefixe `__Host-`.
 */
class DureeAbsolueSessionTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Route::middleware(['web', 'session.authentifiee'])->get('/_sonde/authentifiee', fn () => 'contenu');
        config(['session.duree_absolue' => 720]);
    }

    private function sonde(?int $ouverteIlYA)
    {
        $session = ['utilisateur_id' => self::COMPTE, 'role_id' => 1];
        if ($ouverteIlYA !== null) {
            $session['session_ouverte_a'] = time() - $ouverteIlYA;
        }

        return $this->withSession($session)->get('/_sonde/authentifiee');
    }

    public function test_une_session_plus_vieille_que_la_duree_absolue_est_fermee(): void
    {
        $this->mock(SessionsActives::class, fn ($m) => $m->shouldReceive('ferme')->once());

        $this->sonde(13 * 3600)->assertRedirect(route('connexion', ['expiree' => 1]));

        $this->assertNull(session('utilisateur_id'), 'la session a survecu a sa duree absolue');
    }

    public function test_TEMOIN_une_session_recente_passe(): void
    {
        $this->sonde(60)->assertOk()->assertSee('contenu');
    }

    public function test_une_session_ouverte_avant_la_regle_demarre_son_horloge_sans_etre_fermee(): void
    {
        $this->sonde(null)->assertOk();

        $this->assertIsInt(session('session_ouverte_a'));
    }

    public function test_zero_desactive_la_duree_absolue(): void
    {
        config(['session.duree_absolue' => 0]);

        $this->sonde(30 * 24 * 3600)->assertOk();
    }

    public function test_une_page_authentifiee_n_est_pas_gardee_en_cache(): void
    {
        $this->assertStringContainsString('no-store', (string) $this->sonde(60)->headers->get('Cache-Control'));
    }

    public function test_le_cookie_de_session_porte_le_prefixe_Host_quand_il_est_Secure(): void
    {
        $config = static function (array $env): string {
            $avant = [];
            foreach ($env as $k => $v) {
                $avant[$k] = getenv($k);
                $v === null ? putenv($k) : putenv("$k=$v");
                $_ENV[$k] = $_SERVER[$k] = $v;
                if ($v === null) {
                    unset($_ENV[$k], $_SERVER[$k]);
                }
            }
            try {
                return (string) (require base_path('config/session.php'))['cookie'];
            } finally {
                foreach ($avant as $k => $v) {
                    $v === false ? putenv($k) : putenv("$k=$v");
                    unset($_ENV[$k], $_SERVER[$k]);
                }
            }
        };

        $this->assertStringStartsWith('__Host-',
            $config(['SESSION_COOKIE' => null, 'SESSION_SECURE_COOKIE' => 'true', 'SESSION_DOMAIN' => null]));
        // Temoin : un portail servi en clair garde un nom sans prefixe.
        $this->assertStringStartsNotWith('__Host-',
            $config(['SESSION_COOKIE' => null, 'SESSION_SECURE_COOKIE' => 'false', 'SESSION_DOMAIN' => null]));
    }
}
