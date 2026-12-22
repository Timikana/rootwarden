<?php

namespace Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

/**
 * Audit n°2, L4-07 : derriere un Ingress, toutes les requetes portaient
 * l'adresse du relais — compteurs par adresse devenus globaux, journaux faux,
 * cookie `langue` sans `Secure` derriere une terminaison TLS.
 */
class ProxiesDeConfianceTest extends TestCase
{
    private const RELAIS = '203.0.113.10';
    private const CLIENT = '198.51.100.7';

    protected function setUp(): void
    {
        parent::setUp();
        Route::middleware('web')->get('/_sonde/requete', fn (Request $r) => implode('|', [
            $r->ip(), $r->secure() ? 'https' : 'http', $r->getHost(),
        ]));
    }

    private function sonde(): string
    {
        return (string) $this->call('GET', 'http://portail.exemple.test/_sonde/requete', [], [], [], [
            'REMOTE_ADDR' => self::RELAIS,
            'HTTP_X_FORWARDED_FOR' => self::CLIENT,
            'HTTP_X_FORWARDED_PROTO' => 'https',
            'HTTP_X_FORWARDED_HOST' => 'attaquant.exemple',
        ])->getContent();
    }

    public function test_un_relais_declare_transmet_l_adresse_et_le_schema_du_client(): void
    {
        config(['trustedproxy.proxies' => self::RELAIS]);

        [$ip, $schema, $hote] = explode('|', $this->sonde());

        $this->assertSame(self::CLIENT, $ip, "l'adresse du client n'est pas celle que le relais transmet");
        $this->assertSame('https', $schema);
        // L'hote dicte par l'amont n'est PAS cru.
        $this->assertSame('portail.exemple.test', $hote);
    }

    public function test_TEMOIN_par_defaut_aucun_en_tete_transmis_n_est_cru(): void
    {
        config(['trustedproxy.proxies' => null]);

        $this->assertSame(self::RELAIS . '|http|portail.exemple.test', $this->sonde());
    }

    public function test_la_variable_d_environnement_est_vide_par_defaut(): void
    {
        // Lu depuis le fichier de configuration lui-meme : la valeur livree.
        $this->assertNull((require base_path('config/trustedproxy.php'))['proxies'] ?? null);
    }

    public function test_le_cookie_de_langue_suit_la_politique_Secure_de_la_session(): void
    {
        config(['session.secure' => true]);

        $cookie = collect($this->get('http://portail.exemple.test/connexion?lang=en')->headers->getCookies())
            ->first(fn ($c) => $c->getName() === 'langue');

        $this->assertNotNull($cookie);
        $this->assertTrue($cookie->isSecure(), 'le cookie de langue part sans Secure alors que la session l\'exige');
    }
}
