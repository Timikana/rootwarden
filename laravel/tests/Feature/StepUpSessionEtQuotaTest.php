<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use App\Services\StepUp;
use App\Support\TotpCrypto;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Facades\Schema;
use Mockery;
use OTPHP\TOTP as OtpHp;
use Tests\TestCase;

/**
 * `StepUp::verifie()` — ce que l'audit du 2026-11-24 (AUTH-3) lui reprochait.
 *
 *   1. une marque valait pour TOUTES les sessions du compte ;
 *   2. le quota (cinq par minute) se renouvelait indefiniment ;
 *   3. aucun echec ne laissait de trace ;
 *   4. `revoque()` dependait d'un index relu puis reecrit.
 *
 * `StepUpPorteeDesMarquesTest` mesure ce qu'une marque DEJA POSEE ouvre ; ce
 * fichier passe par la vraie verification d'un code.
 */
class StepUpSessionEtQuotaTest extends TestCase
{
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const ID = 7;
    private const ACTION = 'compte_supprimer';

    private $journal;

    protected function setUp(): void
    {
        parent::setUp();
        config(['rootwarden.secret_key' => str_repeat('ab', 32)]);
        Cache::flush();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->text('totp_secret')->nullable();
        });
        DB::table('users')->insert(['id' => self::ID, 'totp_secret' => TotpCrypto::chiffre(self::SECRET)]);

        $this->journal = Mockery::spy(JournalAudit::class);
        $this->instance(JournalAudit::class, $this->journal);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('users');
        parent::tearDown();
    }

    private function stepUp(): StepUp
    {
        return app(StepUp::class);
    }

    private function bonCode(): string
    {
        return OtpHp::createFromSecret(self::SECRET)->now();
    }

    /** Un code a six chiffres qu'aucune fenetre voisine n'accepte. */
    private function mauvaisCode(): string
    {
        $totp = OtpHp::createFromSecret(self::SECRET);
        $valides = [];
        foreach ([-60, -30, 0, 30, 60] as $d) {
            $valides[] = $totp->at(time() + $d);
        }
        for ($i = 0; ; $i++) {
            $code = str_pad((string) $i, 6, '0', STR_PAD_LEFT);
            if (! in_array($code, $valides, true)) {
                return $code;
            }
        }
    }

    public function test_TEMOIN_un_bon_code_ouvre_l_action_dans_SA_session(): void
    {
        $this->assertSame(StepUp::OK, $this->stepUp()->verifie(self::ID, self::ACTION, $this->bonCode()));
        $this->assertTrue($this->stepUp()->valide(self::ID, self::ACTION));
    }

    /** Audit n°2, M71 : multiplier la duree de la marque laissait la suite verte. */
    public function test_la_marque_expire_apres_sa_duree(): void
    {
        $this->assertSame(StepUp::OK, $this->stepUp()->verifie(self::ID, self::ACTION, $this->bonCode()));

        $this->travel(890)->seconds();
        $this->assertTrue($this->stepUp()->valide(self::ID, self::ACTION), 'temoin : la marque vit encore');

        $this->travel(20)->seconds();
        $this->assertFalse($this->stepUp()->valide(self::ID, self::ACTION),
            'la marque survit a ses quinze minutes');
    }

    public function test_la_marque_n_ouvre_rien_dans_une_AUTRE_session_du_compte(): void
    {
        $this->assertSame(StepUp::OK, $this->stepUp()->verifie(self::ID, self::ACTION, $this->bonCode()));

        // Une autre session du MEME compte : meme utilisateur, porteur different.
        $porteur = session()->get('step_up_porteur');
        session()->put('step_up_porteur', 'une-autre-session');
        $this->assertFalse($this->stepUp()->valide(self::ID, self::ACTION),
            'une re-authentification consentie dans une session ouvre le geste dans une autre');

        // Et une session qui n'a jamais rien valide n'en voit pas davantage.
        session()->forget('step_up_porteur');
        $this->assertFalse($this->stepUp()->valide(self::ID, self::ACTION));

        session()->put('step_up_porteur', $porteur);
        $this->assertTrue($this->stepUp()->valide(self::ID, self::ACTION), 'temoin : la session d\'origine la voit');
    }

    public function test_dix_echecs_ferment_le_step_up_pour_DIX_minutes(): void
    {
        $s = $this->stepUp();
        for ($i = 1; $i <= 10; $i++) {
            $this->assertSame('step_up.code_invalide', $s->verifie(self::ID, self::ACTION, $this->mauvaisCode()), "tentative $i");
        }
        $this->assertSame('step_up.trop_de_tentatives', $s->verifie(self::ID, self::ACTION, $this->bonCode()),
            'onze tentatives en dix minutes passent');

        // L'ancienne fenetre etait d'une minute : elle serait rouverte ici.
        $this->travel(61)->seconds();
        $this->assertSame('step_up.trop_de_tentatives', $s->verifie(self::ID, self::ACTION, $this->bonCode()),
            'le quota se rouvre apres une minute : 7 200 essais par jour');
        $this->assertGreaterThan(480, RateLimiter::availableIn('step_up:quota:' . self::ID));
    }

    public function test_un_succes_remet_le_quota_a_zero(): void
    {
        $s = $this->stepUp();
        for ($i = 1; $i <= 9; $i++) {
            $s->verifie(self::ID, self::ACTION, $this->mauvaisCode());
        }
        $this->assertSame(StepUp::OK, $s->verifie(self::ID, self::ACTION, $this->bonCode()));
        $this->assertSame(0, RateLimiter::attempts('step_up:quota:' . self::ID));
    }

    public function test_chaque_echec_est_journalise(): void
    {
        $this->stepUp()->verifie(self::ID, self::ACTION, $this->mauvaisCode());

        $this->journal->shouldHaveReceived('ajoute')
            ->with(self::ID, Mockery::on(fn ($a) => str_contains($a, 'step-up: echec') && str_contains($a, self::ACTION)))
            ->once();
    }

    public function test_TEMOIN_un_succes_n_est_pas_journalise_comme_un_echec(): void
    {
        $this->stepUp()->verifie(self::ID, self::ACTION, $this->bonCode());

        $this->journal->shouldNotHaveReceived('ajoute');
    }

    public function test_revoque_ferme_meme_une_marque_absente_de_la_liste(): void
    {
        $s = $this->stepUp();
        $this->assertSame(StepUp::OK, $s->verifie(self::ID, self::ACTION, $this->bonCode()));

        // La liste des actions marquees a perdu son entree (deux succes
        // concurrents, l'un ecrasant l'autre) : la marque doit tomber quand meme.
        session()->forget('step_up_actions');
        $s->revoque(self::ID);

        $this->assertFalse($s->valide(self::ID, self::ACTION),
            'une marque absente de l\'index survit a la revocation');
    }

    public function test_revoque_compte_ce_qu_il_efface(): void
    {
        $s = $this->stepUp();
        $this->assertSame(StepUp::OK, $s->verifie(self::ID, self::ACTION, $this->bonCode()));

        $this->assertSame(1, $s->revoque(self::ID));
        $this->assertFalse($s->valide(self::ID, self::ACTION));
    }
}
