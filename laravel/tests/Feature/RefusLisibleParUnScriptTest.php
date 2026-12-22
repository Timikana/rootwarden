<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route as Routeur;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * UN SCRIPT QUI PERD SA SESSION DOIT L'APPRENDRE — audit 2026-11-24, JS-6.
 *
 * Les trois gardes de session REDIRIGEAIENT toute requete. `fetch` suit une
 * redirection sans le dire : un geste lance depuis une page restee ouverte
 * recevait 200 et la page de connexion en HTML, et l'appelant qui ne lisait que
 * `r.ok` annoncait une reussite pour un geste jamais arrive a son controleur.
 *
 * Chaque garde est mesure DANS LES DEUX SENS, sur une route temporaire portant
 * la MEME pile que le groupe authentifie de `routes/web.php` :
 *
 *   appel de script (`Accept: application/json`, ou `Sec-Fetch-Dest: empty`)
 *       -> 401 / 409 JSON, `success: false`
 *   navigation (`Sec-Fetch-Dest: document`, aucun Accept JSON)
 *       -> la redirection d'avant, INCHANGEE
 *
 * Le second sens n'est pas une politesse : c'est lui qui garantit qu'une
 * personne dont la session expire voit toujours l'ecran de connexion, et que
 * `GardesDeRoutesTest` mesure encore ce qu'il croit mesurer.
 */
class RefusLisibleParUnScriptTest extends TestCase
{
    private const PILE = ['web', 'session.authentifiee', 'session.revoquee', 'mot.de.passe.a.changer'];

    private const SCRIPT = ['Accept' => 'application/json'];

    private const FETCH_NU = ['Sec-Fetch-Dest' => 'empty', 'Sec-Fetch-Mode' => 'cors'];

    private const NAVIGATION = ['Sec-Fetch-Dest' => 'document', 'Accept' => 'text/html'];

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
        });
        Schema::create('active_sessions', function (Blueprint $t) {
            $t->string('session_id');
            $t->unsignedInteger('user_id');
            $t->dateTime('last_activity')->nullable();
        });

        Routeur::middleware(self::PILE)->post('/_epreuve/geste', fn () => response()->json(['success' => true]));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionAuthentifiee : pas de session du tout
    // ─────────────────────────────────────────────────────────────────────────

    #[Test]
    public function sans_session_un_script_recoit_un_401_lisible(): void
    {
        foreach (['Accept JSON' => self::SCRIPT, 'fetch sans Accept' => self::FETCH_NU] as $cas => $entetes) {
            $reponse = $this->visiteur()->withHeaders($entetes)->post('/_epreuve/geste');

            $reponse->assertStatus(401);
            $reponse->assertJson(['success' => false, 'session_expiree' => true], strict: false);
            $this->assertSame(__('auth.script_session_absente'), $reponse->json('message'), $cas);
        }
    }

    #[Test]
    public function sans_session_une_navigation_est_toujours_redirigee(): void
    {
        $reponse = $this->visiteur()->withHeaders(self::NAVIGATION)->post('/_epreuve/geste');

        $reponse->assertRedirect(route('connexion', absolute: false));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // SessionRevoquee : la session existe, sa ligne a disparu
    // ─────────────────────────────────────────────────────────────────────────

    #[Test]
    public function une_session_revoquee_rend_un_401_lisible_a_un_script(): void
    {
        DB::table('users')->insert(['id' => self::COMPTE]);
        // `active_sessions` est VIDE : la ligne de cette session a ete retiree.

        foreach (['Accept JSON' => self::SCRIPT, 'fetch sans Accept' => self::FETCH_NU] as $cas => $entetes) {
            $reponse = $this->connecte(1)->withHeaders($entetes)->post('/_epreuve/geste');

            $reponse->assertStatus(401);
            $reponse->assertJson(['success' => false, 'session_expiree' => true], strict: false);
            $this->assertSame(__('auth.script_session_absente'), $reponse->json('message'), $cas);
        }
    }

    #[Test]
    public function une_session_revoquee_redirige_toujours_une_navigation(): void
    {
        DB::table('users')->insert(['id' => self::COMPTE]);

        $reponse = $this->connecte(1)->withHeaders(self::NAVIGATION)->post('/_epreuve/geste');

        $reponse->assertRedirect(route('connexion', ['expiree' => 1], absolute: false));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // ChangementMotDePasseExige : le compte doit changer son mot de passe
    // ─────────────────────────────────────────────────────────────────────────

    #[Test]
    public function un_mot_de_passe_a_changer_rend_un_409_lisible_a_un_script(): void
    {
        $this->sessionVivanteAvecDrapeau();

        foreach (['Accept JSON' => self::SCRIPT, 'fetch sans Accept' => self::FETCH_NU] as $cas => $entetes) {
            $reponse = $this->connecte(3)->withHeaders($entetes)->post('/_epreuve/geste');

            $reponse->assertStatus(409);
            $reponse->assertJson(['success' => false, 'mot_de_passe_a_changer' => true], strict: false);
            $this->assertSame(__('auth.script_mot_de_passe_a_changer'), $reponse->json('message'), $cas);
        }
    }

    #[Test]
    public function un_mot_de_passe_a_changer_redirige_toujours_une_navigation(): void
    {
        $this->sessionVivanteAvecDrapeau();

        $reponse = $this->connecte(3)->withHeaders(self::NAVIGATION)->post('/_epreuve/geste');

        $reponse->assertRedirect(route('profil', ['force_change' => 1], absolute: false));
    }

    #[Test]
    public function temoin_une_session_vivante_sans_drapeau_atteint_le_geste(): void
    {
        // Sans ce temoin, les refus ci-dessus pourraient venir d'une pile qui
        // refuse TOUT : il faut qu'une session saine traverse la meme pile.
        DB::table('users')->insert(['id' => self::COMPTE, 'force_password_change' => 0]);
        $this->sessionVivante();

        $reponse = $this->connecte(1)->withHeaders(self::SCRIPT)->post('/_epreuve/geste');

        $reponse->assertOk();
        $reponse->assertExactJson(['success' => true]);
    }

    /**
     * La session doit etre VIVANTE, sinon c'est `SessionRevoquee` qui
     * repondrait et le 409 ne serait jamais mesure.
     */
    private function sessionVivanteAvecDrapeau(): void
    {
        DB::table('users')->insert(['id' => self::COMPTE, 'force_password_change' => 1]);
        $this->sessionVivante();
    }

    /**
     * L'identifiant de session d'un test n'est pas stable d'une requete a
     * l'autre : on remplace donc la LECTURE de la liste, pas la liste. Ce qui
     * est mesure reste la decision du garde, sur la reponse qu'il recoit.
     */
    private function sessionVivante(): void
    {
        $this->instance(SessionsActives::class, new class extends SessionsActives {
            public function estVivante(string $identifiant, int $idCompte): ?bool
            {
                return true;
            }

            public function touche(string $identifiant, int $idCompte): void
            {
            }
        });
    }
}
