<?php

namespace Tests\Feature;

use App\Http\Controllers\Auth\ConnexionController;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Http\Middleware\PreventRequestForgery;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * IDENTIFIANTS PUBLIÉS — audit du 2026-10-13, C-1.
 *
 * Le dépôt est PUBLIC et publie le mot de passe ET les secrets TOTP des comptes
 * `rw-test-*` (dont un rôle 3), ainsi que plusieurs mots de passe par défaut.
 * Les retirer de l'arbre ne les retire pas de l'historique git : la protection
 * doit tenir MÊME SI ces comptes existent en production.
 *
 * Depuis l'audit du 2026-11-24 (INF-1), les suites E2E ne portent PLUS ces
 * valeurs : elles les lisent dans l'environnement (`tests/e2e/lib-identifiants.mjs`).
 * Le test ne peut donc plus lire « la valeur publiée dans le dépôt » — elle n'est
 * plus dans l'arbre, seulement dans l'historique. Il mesure deux choses :
 *   1. le mécanisme, sur la seule valeur publiée qui reste légitimement lisible :
 *      le mot de passe par défaut historique de l'installation, identique au nom
 *      du compte et documenté comme tel (docs/SECURITY_AUDIT.md) ;
 *   2. qu'AUCUNE valeur publiée ne revient dans les suites E2E — mots de passe
 *      reconnus à leur empreinte, graines TOTP à la leur.
 */
class IdentifiantsPubliesTest extends TestCase
{
    /**
     * Empreintes SHA-256 des trois graines TOTP de banc publiées avant l'audit
     * du 2026-11-24. Jamais le clair : il n'existe plus que dans l'historique.
     */
    private const GRAINES_PUBLIEES = [
        'b79dc99fc701437cdc3b1c6586050909ce861d1dc9ca1569852a6b0b0b29d0c8',
        '52cfe8d50b9318576cded2491019c87acae6e8068178348ac9c7521c13bc23aa',
        '442568d2091855f6ebe36e1e230667083cd625eb391dee34bb0772e31ca3dc92',
    ];

    /**
     * Le nom du compte d'administration initial. C'est AUSSI son ancien mot de
     * passe par défaut : la chaîne reste dans les suites comme identifiant de
     * compte, et ne peut donc pas servir de témoin de « valeur revenue ».
     */
    private const NOM_DU_COMPTE_INITIAL = 'superadmin';

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255)->unique();
            $t->string('password', 512);
            $t->integer('role_id')->default(1);
            $t->boolean('active')->default(true);
            $t->text('totp_secret')->nullable();
            $t->integer('failed_attempts')->default(0);
            $t->dateTime('locked_until')->nullable();
            $t->dateTime('last_failed_login_at')->nullable();
            $t->boolean('force_password_change')->default(false);
        });
        Schema::create('login_attempts', function (Blueprint $t) {
            $t->increments('id');
            $t->string('ip_address')->nullable();
            $t->string('username')->nullable();
            $t->boolean('success')->default(false);
            $t->string('step')->nullable();
            $t->dateTime('attempted_at')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('login_history', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('status')->nullable();
            $t->string('ip_address')->nullable();
            $t->text('user_agent')->nullable();
            $t->dateTime('created_at')->nullable();
        });
    }

    /**
     * Un mot de passe PUBLIÉ dont le clair reste lisible : l'ancien défaut de
     * l'installation. Les deux autres ne sont plus dans l'arbre ; leur présence
     * dans la liste est tenue par le décompte de `la_liste_porte_...`.
     */
    private function motDePassePublie(): string
    {
        return self::NOM_DU_COMPTE_INITIAL;
    }

    /** Les suites E2E du dépôt : leur chemin relatif, et leur source. */
    private function suitesE2e(): array
    {
        $dossier = base_path('../tests/e2e');
        $this->assertDirectoryExists($dossier, 'tests/e2e introuvable : la mesure n a pas lieu');
        $suites = [];
        foreach (glob($dossier.'/*.mjs') as $chemin) {
            $suites[basename($chemin)] = (string) file_get_contents($chemin);
        }
        // Témoin : un relevé vide passerait toutes les assertions pour rien.
        $this->assertGreaterThan(50, count($suites), 'trop peu de suites lues : le relevé a échoué');

        return $suites;
    }

    private function poseCompte(string $nom, string $mdp, int $role = 3): void
    {
        DB::table('users')->insert([
            'name' => $nom, 'password' => password_hash($mdp, PASSWORD_BCRYPT, ['cost' => 4]),
            'role_id' => $role, 'active' => 1, 'totp_secret' => 'chiffre',
        ]);
    }

    private function connexion(string $nom, string $mdp)
    {
        // Ces tests changent `app.env` ; or l'exemption CSRF du harnais repose sur
        // l'environnement `testing` (`runningUnitTests()`). Sans cette ligne, CHAQUE
        // connexion rendait 419 avant d'atteindre le controleur — mesure du
        // 2026-10-13 : le test « production refuse » passait alors POUR RIEN.
        // Le CSRF n'est pas ce qu'on mesure ici ; il l'est dans les suites E2E.
        $this->withoutMiddleware(PreventRequestForgery::class);

        return $this->post('/connexion', ['username' => $nom, 'password' => $mdp]);
    }

    #[Test]
    public function en_production_un_compte_de_test_ne_peut_pas_se_connecter(): void
    {
        $this->app['env'] = 'production';
        $this->poseCompte('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $r = $this->connexion('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $r->assertStatus(302);
        $r->assertSessionHasErrors('username');
        $this->assertNotSame(route('second-facteur'), $r->headers->get('Location'),
            'un compte de test a franchi le premier facteur en production');
    }

    #[Test]
    public function sur_un_banc_DECLARE_les_comptes_de_test_restent_utilisables(): void
    {
        // Témoin : les suites E2E du banc de dev s'authentifient avec ces comptes,
        // et le banc le déclare (`RW_COMPTES_DE_BANC=1`) depuis l'audit INF-1.
        $this->app['env'] = 'local';
        config(['rootwarden.comptes_de_banc' => true]);
        $this->poseCompte('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $r = $this->connexion('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $r->assertSessionHasNoErrors();
        $r->assertRedirect(route('second-facteur'));
    }

    #[Test]
    public function hors_production_SANS_declaration_un_compte_de_test_est_refuse(): void
    {
        // Audit du 2026-11-24, INF-1 : une installation restée en `APP_ENV=local`
        // ouvrait ces comptes. Le refus ne dépend plus de l'environnement.
        $this->app['env'] = 'local';
        config(['rootwarden.comptes_de_banc' => false]);
        $this->poseCompte('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $this->connexion('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!')
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
        $this->assertFalse(session()->has('compte_temporaire'));
    }

    #[Test]
    public function en_production_le_drapeau_de_banc_n_ouvre_rien(): void
    {
        $this->app['env'] = 'production';
        config(['rootwarden.comptes_de_banc' => true]);
        $this->poseCompte('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        $this->connexion('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!')
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
    }

    #[Test]
    public function le_drapeau_est_FERME_par_defaut(): void
    {
        // Lu dans le fichier de configuration lui-même : la valeur par défaut,
        // pas celle de l'environnement du banc qui exécute ce test.
        $source = (string) file_get_contents(config_path('rootwarden.php'));
        $this->assertStringContainsString("env('RW_COMPTES_DE_BANC', false)", $source);
    }

    #[Test]
    public function le_refus_ne_revele_pas_que_le_compte_existe(): void
    {
        $this->app['env'] = 'production';
        $this->poseCompte('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!');

        // Le MEME message, mot pour mot, pour un compte de banc refuse et pour un
        // identifiant inconnu : sinon le refus revelerait que le compte existe.
        $this->connexion('rw-test-super', 'Un-Mot-De-Passe-Valide-2026!')
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
        $this->connexion('compte-inexistant', 'Un-Mot-De-Passe-Valide-2026!')
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
    }

    #[Test]
    public function un_mot_de_passe_publie_force_son_changement(): void
    {
        $this->app['env'] = 'production';
        $publie = $this->motDePassePublie();
        $this->poseCompte('admin-reel', $publie);

        $r = $this->connexion('admin-reel', $publie);

        $r->assertSessionHasNoErrors();
        $this->assertSame(1, (int) DB::table('users')->where('name', 'admin-reel')->value('force_password_change'),
            'un compte de production au mot de passe PUBLIE garde ce mot de passe');
    }

    #[Test]
    public function un_mot_de_passe_ordinaire_ne_force_rien(): void
    {
        $this->app['env'] = 'production';
        $this->poseCompte('admin-reel', 'Un-Mot-De-Passe-Valide-2026!');

        $this->connexion('admin-reel', 'Un-Mot-De-Passe-Valide-2026!');

        $this->assertSame(0, (int) DB::table('users')->where('name', 'admin-reel')->value('force_password_change'));
    }

    #[Test]
    public function la_liste_porte_des_empreintes_jamais_un_clair(): void
    {
        $this->assertNotEmpty(ConnexionController::EMPREINTES_PUBLIEES);
        foreach (ConnexionController::EMPREINTES_PUBLIEES as $e) {
            $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $e);
        }
        $this->assertContains(hash('sha256', $this->motDePassePublie()), ConnexionController::EMPREINTES_PUBLIEES,
            'le mot de passe par defaut publie n est pas dans la liste');
        // Les trois valeurs publiées avant l'audit du 2026-11-24 restent dans
        // l'historique public : aucune ne doit sortir de la liste.
        $this->assertGreaterThanOrEqual(3, count(ConnexionController::EMPREINTES_PUBLIEES));
    }

    #[Test]
    public function aucune_suite_e2e_ne_porte_un_mot_de_passe_publie(): void
    {
        $fautifs = [];
        foreach ($this->suitesE2e() as $nom => $source) {
            preg_match_all("/'([^'\\n]{6,})'|\"([^\"\\n]{6,})\"|`([^`\\n$]{6,})`/", $source, $m);
            foreach (array_filter(array_merge($m[1], $m[2], $m[3])) as $litteral) {
                if ($litteral !== self::NOM_DU_COMPTE_INITIAL
                    && in_array(hash('sha256', $litteral), ConnexionController::EMPREINTES_PUBLIEES, true)) {
                    $fautifs[] = $nom;
                }
            }
            // Le motif du défaut retiré : un repli écrit en dur derrière la variable.
            if (preg_match('/E2E_(TEST_)?PASS\s*(\|\||\?\?)\s*[\'"`]/', $source)) {
                $fautifs[] = $nom.' (repli en dur)';
            }
        }

        $this->assertSame([], array_values(array_unique($fautifs)),
            'un mot de passe publie est revenu dans une suite : le lire par tests/e2e/lib-identifiants.mjs');
    }

    #[Test]
    public function aucune_suite_e2e_ne_porte_une_graine_totp_publiee(): void
    {
        $fautifs = [];
        foreach ($this->suitesE2e() as $nom => $source) {
            preg_match_all('/[A-Z2-7]{16,}/', $source, $m);
            foreach ($m[0] as $jeton) {
                if (in_array(hash('sha256', $jeton), self::GRAINES_PUBLIEES, true)) {
                    $fautifs[] = $nom;
                }
            }
        }

        $this->assertSame([], array_values(array_unique($fautifs)),
            'une graine TOTP publiee est revenue dans une suite : la lire par tests/e2e/lib-identifiants.mjs');
    }
}
