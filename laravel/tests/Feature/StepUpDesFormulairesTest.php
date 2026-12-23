<?php

namespace Tests\Feature;

use App\Services\Comptes;
use App\Services\StepUp;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Doubles\StepUpFictif;
use Tests\TestCase;

/**
 * Audit n°3, P1-03 : creer un administrateur, en importer, creer une cle d'API.
 *
 * Changer un role exigeait un code ; creer directement un superadmin, non — et
 * son mot de passe s'affichait. Chaque geste est mesure par son EFFET en base :
 * sans code rien n'est ecrit, avec le code le geste a lieu, et un compte
 * ordinaire se cree toujours sans code.
 */
class StepUpDesFormulairesTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            foreach (['name', 'email', 'company', 'password', 'totp_secret'] as $c) {
                $t->string($c, 255)->nullable();
            }
            $t->text('ssh_key')->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('sudo')->default(0);
            $t->tinyInteger('force_password_change')->default(0);
            $t->integer('failed_attempts')->default(0);
            $t->dateTime('locked_until')->nullable();
            $t->dateTime('password_updated_at')->nullable();
            $t->date('password_expires_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('user_ssh_keys', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
        });
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        Schema::create('api_keys', function (Blueprint $t) {
            $t->increments('id');
            foreach (['name', 'key_prefix', 'key_hash', 'scope_json', 'consumer_hint', 'last_used_ip'] as $c) {
                $t->string($c, 255)->nullable();
            }
            $t->integer('created_by')->nullable();
            $t->tinyInteger('auto_generated')->default(0);
            foreach (['created_at', 'revoked_at', 'last_used_at'] as $c) {
                $t->dateTime($c)->nullable();
            }
        });
        Schema::create('notifications', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->default(0);
            $t->string('type')->default('info');
            $t->timestamp('read_at')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        Schema::create('notification_user_state', function (Blueprint $t) {
            $t->integer('notification_id');
            $t->integer('user_id');
            $t->timestamp('read_at')->nullable();
            $t->timestamp('hidden_at')->nullable();
        });
        DB::table('users')->insert(['id' => self::COMPTE, 'name' => 'auteur', 'role_id' => 3]);
        config(['rootwarden.bcrypt_cost' => 4, 'rootwarden.mot_de_passe.cout' => 4]);
    }

    private function auteur(array $marques = []): static
    {
        $this->instance(StepUp::class, new StepUpFictif($marques));

        return $this->connecte(3, ['can_admin_portal', 'can_manage_api_keys']);
    }

    /** @return iterable<string, array{string, string, \Closure, string}> route, action, corps, table */
    public static function gestes(): iterable
    {
        foreach ([2, 3] as $role) {
            yield "creer un role {$role}" => ['/comptes', 'compte_creer',
                static fn () => ['name' => 'nouveau', 'role_id' => $role], 'users'];
        }
        foreach (['role=superadmin' => "name,email,role\nn,n@exemple.test,superadmin\n",
            'role=admin, en majuscules' => "Name,Email,Role\nn,n@exemple.test,ADMIN\n",
            'sudo=1' => "name,email,sudo\nn,n@exemple.test,1\n",
            'le dernier de la liste' => "name,email,role\na,a@exemple.test,user\n\nn,n@exemple.test,admin\n"] as $cas => $csv) {
            yield "importer un fichier : {$cas}" => ['/comptes/importer', 'compte_importer',
                static fn () => ['fichier' => UploadedFile::fake()->createWithContent('c.csv', $csv)], 'users'];
        }
        yield "creer une cle d'API" => ['/cles-api', 'cle_api_creer',
            static fn () => ['nom' => 'supervision', 'modules' => ['monitoring']], 'api_keys'];
    }

    #[DataProvider('gestes')]
    public function test_sans_code_rien_n_est_ecrit(string $route, string $action, \Closure $corps, string $table): void
    {
        $avant = DB::table($table)->count();

        // Le premier envoi du script : il demande seulement si un code manque.
        $this->auteur()->post($route, $corps() + ['verifier_code' => '1'])
            ->assertStatus(403)->assertJson(['step_up_required' => true, 'action' => $action]);
        // L'envoi ordinaire, script absent ou contourne.
        $this->auteur()->from('/comptes')->post($route, $corps())
            ->assertRedirect('/comptes')->assertSessionHas('erreur', __('step_up.requis_formulaire'));

        $this->assertSame($avant, DB::table($table)->count());
        $this->assertContains($action, StepUp::ACTIONS_PORTAGE, 'le portail doit accepter un code pour cette action');
    }

    #[DataProvider('gestes')]
    public function test_avec_le_code_la_verification_n_ecrit_rien(string $route, string $action, \Closure $corps, string $table): void
    {
        $avant = DB::table($table)->count();
        $this->auteur([$action])->post($route, $corps() + ['verifier_code' => '1'])
            ->assertOk()->assertExactJson(['success' => true]);
        $this->assertSame($avant, DB::table($table)->count());
    }

    #[DataProvider('gestes')]
    public function test_avec_le_code_le_geste_a_lieu_et_la_page_se_rend(string $route, string $action, \Closure $corps, string $table): void
    {
        $avant = DB::table($table)->count();
        $this->auteur([$action])->post($route, $corps())->assertOk()
            ->assertSee('stepup-code', false);
        $this->assertGreaterThan($avant, DB::table($table)->count());
    }

    public function test_un_compte_ordinaire_se_cree_et_s_importe_sans_code(): void
    {
        $this->auteur()->post('/comptes', ['name' => 'simple', 'role_id' => 1])->assertOk();
        $csv = UploadedFile::fake()->createWithContent('c.csv', "name,email,role,sudo\nn,n@exemple.test,user,0\n");
        $this->auteur()->post('/comptes/importer', ['fichier' => $csv])->assertOk();

        $this->assertSame(2, DB::table('users')->where('role_id', 1)->count());
    }

    /** Un role 2 ne cree que des roles 1 : son fichier est ramene, aucun code n'est du. */
    public function test_ce_que_l_anti_escalade_ramene_ne_demande_pas_de_code(): void
    {
        $chemin = tempnam(sys_get_temp_dir(), 'csv');
        file_put_contents($chemin, "name,email,role,sudo\nn,n@exemple.test,superadmin,1\n");
        try {
            $this->assertFalse(app(Comptes::class)->csvPrivilegie($chemin, 2));
            $this->assertTrue(app(Comptes::class)->csvPrivilegie($chemin, 3));
        } finally {
            unlink($chemin);
        }
    }
}
