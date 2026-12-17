<?php

namespace Tests\Feature;

use App\Http\Controllers\Auth\ReinitialisationController;
use App\Services\ReinitialisationMotDePasse;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * `/reinitialiser` (GET et POST) — les essais de jeton sont bornes, audit du
 * 2026-11-24, AUTH-6.
 *
 * Chaque essai d'un jeton bien forme coute jusqu'a cinq `password_verify`, sur
 * une route publique : rien ne bornait ni la recherche d'un jeton ni la charge
 * de bcrypt imposee au serveur.
 */
class ReinitialisationEssaisBornesTest extends TestCase
{
    private const UID = 31;

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        Schema::create('password_reset_tokens', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('token_hash', 255);
            $t->dateTime('expires_at');
            $t->dateTime('used_at')->nullable();
            $t->string('ip_address', 45)->nullable();
            $t->dateTime('created_at')->nullable();
        });
        config(['rootwarden.bcrypt_cost' => 4]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('password_reset_tokens');
        parent::tearDown();
    }

    private function jetonValide(int $uid = self::UID): string
    {
        return app(ReinitialisationMotDePasse::class)->emet($uid, '127.0.0.1');
    }

    private function faux(): string
    {
        return str_repeat('ab', 32);
    }

    private function ouvre(int $uid, string $jeton)
    {
        return $this->get('/reinitialiser?uid=' . $uid . '&jeton=' . $jeton);
    }

    public function test_TEMOIN_sous_le_seuil_un_jeton_valide_ouvre_le_formulaire(): void
    {
        $bon = $this->jetonValide();
        for ($i = 0; $i < ReinitialisationController::ESSAIS_PAR_COMPTE - 1; $i++) {
            $this->ouvre(self::UID, $this->faux())->assertSee(__('reinit.jeton_invalide'));
        }
        $this->ouvre(self::UID, $bon)->assertSee('data-rw="reinit-valider"', false);
    }

    public function test_au_dela_du_seuil_par_compte_meme_le_bon_jeton_n_est_pas_eprouve(): void
    {
        $bon = $this->jetonValide();
        for ($i = 0; $i < ReinitialisationController::ESSAIS_PAR_COMPTE; $i++) {
            $this->ouvre(self::UID, $this->faux());
        }

        $this->ouvre(self::UID, $bon)
            ->assertDontSee('data-rw="reinit-valider"', false)
            ->assertSee(e(__('reinit.trop_d_essais')), false);

        $this->post('/reinitialiser', ['uid' => self::UID, 'jeton' => $bon,
            'mot_de_passe' => 'Un-Nouveau-Mot-De-Passe-2026!', 'confirmation' => 'Un-Nouveau-Mot-De-Passe-2026!'])
            ->assertRedirect(route('reinit.demander'))
            ->assertSessionHas('erreur', __('reinit.trop_d_essais'));
    }

    public function test_le_seuil_par_IP_tient_sur_des_comptes_differents(): void
    {
        for ($i = 0; $i < ReinitialisationController::ESSAIS_PAR_IP; $i++) {
            $this->ouvre(1000 + $i, $this->faux());   // un essai par compte : sous leur seuil
        }
        $bon = $this->jetonValide(self::UID);

        $this->ouvre(self::UID, $bon)->assertDontSee('data-rw="reinit-valider"', false);
    }

    public function test_un_jeton_MAL_FORME_ne_consomme_rien(): void
    {
        // Il ne coute aucun bcrypt : `valide()` le refuse sur sa forme.
        for ($i = 0; $i < 3 * ReinitialisationController::ESSAIS_PAR_COMPTE; $i++) {
            $this->ouvre(self::UID, 'pas-un-jeton');
        }
        $this->ouvre(self::UID, $this->jetonValide())->assertSee('data-rw="reinit-valider"', false);
    }
}
