<?php

namespace Tests\Feature;

use App\Services\SessionsActives;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Audit n°3, P1-05 : l'expiration reglee a l'ecran et annoncee par courriel
 * n'etait appliquee nulle part.
 *
 * Mesure par requete sur de vraies routes : une echeance depassee arrete la
 * navigation et les scripts, laisse ouvert l'ecran qui en libere, et ne touche
 * personne d'autre.
 */
class ExpirationMotDePasseAppliqueeTest extends TestCase
{
    private const MDP = 'Un-Mot-De-Passe-2026!';

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();
        config(['rootwarden.mot_de_passe.expiration_jours' => 0, 'rootwarden.mot_de_passe.cout' => 4,
            'rootwarden.mot_de_passe.hibp' => false]);
        Http::fake(['*' => Http::response(['success' => true, 'machines' => []])]);
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255)->default('');
            $t->string('password', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('force_password_change')->default(0);
            $t->dateTime('password_updated_at')->nullable();
            $t->date('password_expires_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
        });
        foreach (['password_history', 'remember_tokens', 'active_sessions'] as $table) {
            Schema::create($table, function (Blueprint $t) {
                $t->increments('id');
                $t->integer('user_id');
                $t->string('session_id')->nullable();
                $t->string('password_hash')->nullable();
                $t->dateTime('changed_at')->nullable();
            });
        }
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldIgnoreMissing();
        });
    }

    private function compte(array $plus): void
    {
        DB::table('users')->insert($plus + ['id' => self::COMPTE, 'name' => 'porteur', 'role_id' => 3,
            'password' => password_hash(self::MDP, PASSWORD_BCRYPT, ['cost' => 4]),
            'password_updated_at' => now()->subDays(100)]);
    }

    /** @return iterable<string, array{int, ?int, \Closure, bool}> global, propre au compte, echeance, arrete ? */
    public static function echeances(): iterable
    {
        $hier = static fn () => now()->subDay()->toDateString();
        yield 'duree propre, echeance passee' => [0, 30, $hier, true];
        yield 'duree globale, echeance passee' => [90, null, $hier, true];
        yield 'le dernier jour compte encore' => [0, 30, static fn () => now()->toDateString(), false];
        yield 'echeance a venir' => [0, 30, static fn () => now()->addDay()->toDateString(), false];
        yield 'compte exempte' => [90, 0, $hier, false];
        yield 'expiration globale desactivee depuis' => [0, null, $hier, false];
        yield 'aucune echeance calculee' => [90, null, static fn () => null, false];
    }

    #[DataProvider('echeances')]
    public function test_une_echeance_passee_arrete_le_compte_et_elle_seule(int $global, ?int $propre, \Closure $echeance, bool $arrete): void
    {
        config(['rootwarden.mot_de_passe.expiration_jours' => $global]);
        $this->compte(['password_expiry_override' => $propre, 'password_expires_at' => $echeance()]);

        $script = $this->connecte(3)->getJson('/api/gateway/list_machines');

        if ($arrete) {
            $script->assertStatus(409)->assertJson(['mot_de_passe_a_changer' => true]);
            Http::assertNothingSent();
            $this->connecte(3)->get('/cgu')->assertRedirect(route('profil', ['force_change' => 1]));
        } else {
            $script->assertOk();
        }
    }

    /** Le cas du jour de la mise a jour : deja expire, et il s'en sort seul. */
    public function test_un_compte_deja_expire_change_son_mot_de_passe_et_repart(): void
    {
        $this->compte(['password_expiry_override' => 30, 'password_expires_at' => now()->subDays(70)->toDateString()]);

        $this->connecte(3)->post('/profil/mot-de-passe', ['current_password' => self::MDP,
            'new_password' => 'Un-Tout-Nouveau-Secret-2027#', 'confirm_password' => 'Un-Tout-Nouveau-Secret-2027#'])
            ->assertRedirect(route('profil'))->assertSessionHas('mdp_message');

        $this->connecte(3)->getJson('/api/gateway/list_machines')->assertOk();
        $this->assertSame(now()->addDays(30)->toDateString(),
            substr((string) DB::table('users')->value('password_expires_at'), 0, 10));
    }

    /** Regler une duree deja ecoulee arrete le compte : l'ecran le dit. */
    public function test_l_ecran_dit_que_l_echeance_est_deja_passee(): void
    {
        $this->compte([]);
        DB::table('users')->insert(['id' => 7, 'name' => 'cible', 'password_updated_at' => now()->subDays(100)]);

        $this->connecte(3, ['can_admin_portal'])->postJson('/comptes/7/expiration', ['override' => 30])
            ->assertOk()->assertJson(['message' => __('comptes.exp_pose_echue')]);
        $this->connecte(3, ['can_admin_portal'])->postJson('/comptes/7/expiration', ['override' => 365])
            ->assertOk()->assertJson(['message' => __('comptes.exp_pose_echeance',
                ['date' => now()->addDays(265)->format('d/m/Y')])]);
        $this->connecte(3, ['can_admin_portal'])->postJson('/comptes/7/expiration', ['override' => 0])
            ->assertOk()->assertJson(['message' => __('comptes.exp_pose')]);
    }
}
