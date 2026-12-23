<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°3, P2-10 : Politiques et Permissions decrivent le MEME fichier sudoers.
 * L'ecran dit lequel des deux s'applique, et ce que fera le prochain deploiement.
 */
class PolitiquePartageeTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        Schema::create('server_user_inventory', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->string('username', 64);
            $t->string('status', 32);
        });
        Schema::create('server_user_sudo_policies', function (Blueprint $t) {
            $t->integer('machine_id');
            $t->integer('server_user_id');
            $t->string('preset');
            $t->boolean('enabled');
            $t->string('origine');
            $t->text('custom_rules')->nullable();
            $t->boolean('nopasswd')->default(0);
            $t->string('runas')->default('root');
            $t->dateTime('last_deployed_at')->nullable();
        });
        Schema::create('policy_deployments', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->integer('server_user_id');
            $t->string('policy_type');
            $t->string('status');
            $t->string('target_path')->nullable();
            $t->text('new_file_content')->nullable();
            $t->integer('deployed_by')->nullable();
            $t->dateTime('deployed_at')->nullable();
            $t->dateTime('rolled_back_at')->nullable();
        });
        Schema::table('user_machine_access', fn (Blueprint $t) => $t->string('sudo_preset')->default('none'));
        DB::table('users')->insert(['id' => 60, 'name' => 'alice', 'role_id' => 1, 'active' => 1]);
        DB::table('server_user_inventory')->insert(
            ['id' => 2, 'machine_id' => self::A_MOI, 'username' => 'alice', 'status' => 'managed']);
    }

    /** @return array<string, array{0: string, 1: ?array<string, mixed>, 2: ?string}> */
    public static function cas(): array
    {
        $politique = fn (string $origine, int $active) => ['preset' => 'custom', 'enabled' => $active, 'origine' => $origine];

        return [
            'rien nulle part'                        => ['none', null, null],
            'politique seule'                        => ['none', $politique('politiques', 1), null],
            'politique et prereglage'                => ['read_logs', $politique('politiques', 1), 'partage_politique'],
            'politique retiree, prereglage en attente' => ['read_logs', $politique('politiques', 0), 'partage_a_venir'],
            'prereglage jamais deploye'              => ['read_logs', null, 'partage_a_venir'],
            'prereglage deploye'                     => ['read_logs', $politique('deploiement', 1), 'partage_deploiement'],
        ];
    }

    #[DataProvider('cas')]
    public function test_l_ecran_dit_qui_decide(string $permissions, ?array $politique, ?string $attendu): void
    {
        DB::table('user_machine_access')->insert(
            ['user_id' => 60, 'machine_id' => self::A_MOI, 'sudo_preset' => $permissions]);
        if ($politique !== null) {
            DB::table('server_user_sudo_policies')->insert($politique + ['machine_id' => self::A_MOI, 'server_user_id' => 2]);
        }

        $page = $this->connecte(3)->get('/politiques?machine=' . self::A_MOI . '&compte=2')->assertOk();

        if ($attendu === null) {
            $page->assertDontSee('politique-partage', false);
        } else {
            $page->assertSee(e(__('politiques.' . $attendu, ['preset' => __('politiques.preset_read_logs')])), false);
        }
    }

    public function test_un_compte_desactive_n_attend_rien(): void
    {
        DB::table('user_machine_access')->insert(
            ['user_id' => 60, 'machine_id' => self::A_MOI, 'sudo_preset' => 'read_logs']);
        DB::table('users')->where('id', 60)->update(['active' => 0]);

        $this->connecte(3)->get('/politiques?machine=' . self::A_MOI . '&compte=2')
            ->assertOk()->assertDontSee('politique-partage', false);
    }
}
