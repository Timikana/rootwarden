<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * L'etape mot de passe — audit du 2026-11-24, AUTH-5 (et BUG-PHP-13a).
 *
 *   1. un compte verrouille avait son PROPRE message : cinq essais sur un
 *      identifiant suffisaient a savoir s'il existe ;
 *   2. un compte inconnu ou verrouille repondait sans calcul bcrypt : la DUREE
 *      de la reponse le disait aussi ;
 *   3. le compteur par IP (`login_attempts`, step `password`) etait ecrit et
 *      lu par personne ;
 *   4. `failed_attempts` etait incremente a partir de la valeur LUE : une
 *      rafale parallele ne verrouillait jamais.
 */
class ConnexionSansEnumerationTest extends TestCase
{
    private const MDP = 'Un-Mot-De-Passe-Valide-2026!';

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

    protected function tearDown(): void
    {
        foreach (['login_history', 'login_attempts', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function poseCompte(string $nom, int $cout = 4, array $en_plus = []): void
    {
        DB::table('users')->insert([
            'name' => $nom, 'password' => password_hash(self::MDP, PASSWORD_BCRYPT, ['cost' => $cout]),
            'totp_secret' => 'chiffre',
        ] + $en_plus);
    }

    private function connexion(string $nom, string $mdp)
    {
        return $this->post('/connexion', ['username' => $nom, 'password' => $mdp]);
    }

    private function echecsIp(int $n, string $step = 'password', int $ilYaMinutes = 1): void
    {
        for ($i = 0; $i < $n; $i++) {
            DB::table('login_attempts')->insert([
                'ip_address' => '127.0.0.1', 'username' => 'x' . $i, 'success' => 0,
                'step' => $step, 'attempted_at' => now()->subMinutes($ilYaMinutes),
            ]);
        }
    }

    public function test_un_compte_verrouille_repond_comme_un_compte_inconnu(): void
    {
        $this->poseCompte('verrouille', 4, ['locked_until' => now()->addMinutes(10)]);

        $this->connexion('verrouille', self::MDP)
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
        $this->connexion('inconnu', self::MDP)
            ->assertSessionHasErrors(['username' => __('auth.erreur_identifiants')]);
        $this->assertFalse(session()->has('compte_temporaire'), 'le verrou a ete franchi');
    }

    public function test_un_compte_inconnu_coute_un_calcul_bcrypt(): void
    {
        // Le leurre est au cout courant : sans lui, l'inconnu repond ~50 fois
        // plus vite qu'un mauvais mot de passe sur un compte reel.
        $this->assertSame(12, password_get_info($this->hacheLeurre())['options']['cost'] ?? null);
        $this->assertSame(12, (int) config('rootwarden.bcrypt_cost', 12),
            'le cout bcrypt courant a change : regenerer le hache leurre a ce cout');

        $this->poseCompte('reel', 12);
        $this->connexion('reel', 'mauvais');  // chauffe

        // Le MINIMUM de trois mesures de chaque cote : une seule mesure rougissait
        // sur une machine chargee (278 ms contre 647 ms, mesure du 2026-12-22),
        // sans rien dire du leurre. Le minimum ecarte le bruit et garde l'ecart
        // d'un facteur ~50 que le leurre absent produirait.
        $connu = $inconnu = INF;
        for ($i = 0; $i < 3; $i++) {
            $t = microtime(true);
            $this->connexion('reel', 'mauvais');
            $connu = min($connu, microtime(true) - $t);

            $t = microtime(true);
            $this->connexion('inconnu', 'mauvais');
            $inconnu = min($inconnu, microtime(true) - $t);
        }

        $this->assertGreaterThan($connu * 0.5, $inconnu,
            sprintf('compte inconnu %.0f ms, compte connu %.0f ms : la duree revele l\'existence', $inconnu * 1000, $connu * 1000));
    }

    private function hacheLeurre(): string
    {
        $r = new \ReflectionClassConstant(\App\Http\Controllers\Auth\ConnexionController::class, 'HACHE_LEURRE');

        return (string) $r->getValue();
    }

    public function test_TEMOIN_sous_le_seuil_par_ip_le_bon_mot_de_passe_passe(): void
    {
        $this->poseCompte('titulaire');
        $this->echecsIp(19);
        $this->echecsIp(5, 'password', 11);   // hors fenetre
        $this->echecsIp(5, '2fa');            // autre etape

        $this->connexion('titulaire', self::MDP)->assertRedirect(route('second-facteur'));
    }

    public function test_vingt_echecs_depuis_une_adresse_ferment_l_etape(): void
    {
        $this->poseCompte('titulaire');
        $this->echecsIp(20);

        $this->connexion('titulaire', self::MDP)
            ->assertSessionHasErrors(['username' => __('auth.erreur_trop_d_echecs')]);
        $this->assertFalse(session()->has('compte_temporaire'),
            'le compteur par IP est ecrit et lu par personne');
    }

    public function test_un_echec_concurrent_n_est_pas_perdu(): void
    {
        $this->poseCompte('cible', 4, ['failed_attempts' => 0]);

        // Une requete PARALLELE inscrit quatre echecs entre la lecture du compte
        // et l'ecriture de celle-ci.
        $fait = false;
        DB::listen(function ($q) use (&$fait): void {
            if (! $fait && str_contains($q->sql, 'from "users"') && str_contains($q->sql, 'select')) {
                $fait = true;
                DB::table('users')->where('name', 'cible')->update(['failed_attempts' => 4]);
            }
        });

        $this->connexion('cible', 'mauvais');

        $ligne = DB::table('users')->where('name', 'cible')->first();
        $this->assertSame(5, (int) $ligne->failed_attempts,
            'l\'increment est calcule sur la valeur lue : un echec concurrent est perdu');
        $this->assertNotNull($ligne->locked_until, 'cinq echecs et pas de verrou');
    }
}
