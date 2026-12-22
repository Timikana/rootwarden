<?php

namespace Tests\Feature;

use Illuminate\Session\EncryptedStore;
use Illuminate\Session\SessionManager;
use Tests\TestCase;

/**
 * Les sessions du portail sont chiffrees par defaut — audit du 2026-11-24,
 * INJ-7. Elles vivent en fichiers et portent l'identite, le role, la
 * demi-connexion et le porteur des marques de re-authentification.
 *
 * Les valeurs par defaut se lisent DANS LES FICHIERS : l'environnement du banc
 * qui execute ce test ne dit rien de ce qu'une installation recoit.
 */
class SessionsChiffreesTest extends TestCase
{
    public function test_le_defaut_de_la_configuration_est_chiffre(): void
    {
        $this->assertStringContainsString("env('SESSION_ENCRYPT', true)",
            (string) file_get_contents(config_path('session.php')));
    }

    public function test_l_exemple_d_environnement_du_portail_chiffre(): void
    {
        $this->assertMatchesRegularExpression('/^SESSION_ENCRYPT=true$/m',
            (string) file_get_contents(base_path('.env.example')));
    }

    public function test_l_exemple_d_environnement_des_conteneurs_chiffre(): void
    {
        // `srv-docker.env` l'emporte sur `laravel/.env` dans le conteneur : c'est
        // lui qui porte la valeur effective d'une installation.
        $chemin = base_path('../srv-docker.env.example');
        if (! is_file($chemin)) {
            $this->markTestSkipped('srv-docker.env.example absent de cette copie : NON MESURE ici');
        }
        $this->assertMatchesRegularExpression('/^SESSION_ENCRYPT=true$/m', (string) file_get_contents($chemin));
    }

    public function test_TEMOIN_le_reglage_produit_bien_un_magasin_chiffre(): void
    {
        config(['session.encrypt' => true, 'session.driver' => 'array']);
        $this->assertInstanceOf(EncryptedStore::class, (new SessionManager($this->app))->driver());
    }
}
