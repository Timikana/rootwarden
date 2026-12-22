<?php

namespace Tests\Feature;

use App\Services\Comptes;
use App\Services\JournalAudit;
use App\Services\StepUp;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit n°2, L4-05 : un compte ajoutait ou elargissait SA cle SSH sans step-up.
 * Une session derobee devenait un acces SSH durable a toutes ses machines.
 *
 * Et M125 : le refus des sauts de ligne dans une cle publique est la seule garde
 * contre l'injection d'une seconde ligne `authorized_keys` portant des options
 * (`command=`, `from=`). Il n'etait mesure par aucun test.
 */
class ProfilCleSshStepUpTest extends TestCase
{
    private const CLE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDF3OcRPzDUQ29GJoN0OUlbkiu5jhEWwwQiqZwklL46Y test-a';

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('machines', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name');
            $t->string('lifecycle_status')->nullable();
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
        });
        Schema::create('user_ssh_keys', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('libelle', 100);
            $t->text('cle');
            $t->tinyInteger('toutes_machines')->default(1);
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('user_ssh_key_machines', function (Blueprint $t) {
            $t->integer('key_id');
            $t->integer('machine_id');
        });
        DB::table('machines')->insert([['id' => 1, 'name' => 'srv-web01'], ['id' => 2, 'name' => 'srv-db01']]);
        DB::table('user_machine_access')->insert([['user_id' => self::COMPTE, 'machine_id' => 1],
                                                  ['user_id' => self::COMPTE, 'machine_id' => 2]]);

        $comptes = $this->createStub(Comptes::class);
        $comptes->method('trouve')->willReturn(['id' => self::COMPTE, 'name' => 'compte', 'role_id' => 1, 'active' => 1]);
        $this->instance(Comptes::class, $comptes);
        $this->instance(JournalAudit::class, $this->createStub(JournalAudit::class));
    }

    protected function tearDown(): void
    {
        foreach (['user_ssh_key_machines', 'user_ssh_keys', 'user_machine_access', 'machines'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    /**
     * Le service de step-up : sans marque, et un code juge selon `$verdict`.
     * Un double du SERVICE plutot qu'un secret TOTP invente : c'est ce que le
     * controleur fait du verdict qu'on mesure ici.
     */
    private function stepUp(bool $marque, string $verdict = 'step_up.code_invalide', ?string $codeAttendu = null): void
    {
        $this->mock(StepUp::class, function ($m) use ($marque, $verdict, $codeAttendu): void {
            $m->shouldReceive('valide')->with(self::COMPTE, 'profil_cle_ssh')->andReturn($marque);
            $attente = $m->shouldReceive('verifie');
            if ($codeAttendu !== null) {
                $attente->with(self::COMPTE, 'profil_cle_ssh', $codeAttendu);
            }
            $attente->andReturn($verdict);
        });
    }

    private function nombreDeCles(): int
    {
        return DB::table('user_ssh_keys')->where('user_id', self::COMPTE)->count();
    }

    private function cleRestreinteA(array $machines): int
    {
        $id = (int) DB::table('user_ssh_keys')->insertGetId([
            'user_id' => self::COMPTE, 'libelle' => 'k', 'cle' => self::CLE, 'toutes_machines' => 0,
        ]);
        foreach ($machines as $m) {
            DB::table('user_ssh_key_machines')->insert(['key_id' => $id, 'machine_id' => $m]);
        }

        return $id;
    }

    private function machinesDe(int $cle): array
    {
        return DB::table('user_ssh_key_machines')->where('key_id', $cle)->orderBy('machine_id')
            ->pluck('machine_id')->map('intval')->all();
    }

    #[Test]
    public function ajouter_une_cle_sans_marque_ni_code_valide_ne_pose_rien(): void
    {
        $this->stepUp(false);

        $this->connecte(1)->post('/profil/cles-ssh', ['libelle' => 'portable', 'cle_ssh' => self::CLE, 'code_2fa' => '000000'])
            ->assertRedirect('/profil')->assertSessionHas('cle_erreur', __('step_up.code_invalide'));

        $this->assertSame(0, $this->nombreDeCles(), 'une cle a ete posee sans second facteur');
    }

    #[Test]
    public function TEMOIN_ajouter_une_cle_avec_un_code_accepte(): void
    {
        $this->stepUp(false, StepUp::OK, '123456');

        $this->connecte(1)->post('/profil/cles-ssh', ['libelle' => 'portable', 'cle_ssh' => self::CLE, 'code_2fa' => '123456'])
            ->assertRedirect('/profil')->assertSessionHas('cle_message');

        $this->assertSame(1, $this->nombreDeCles());
    }

    #[Test]
    public function TEMOIN_une_marque_fraiche_dispense_du_code(): void
    {
        $this->stepUp(true);

        $this->connecte(1)->post('/profil/cles-ssh', ['libelle' => 'portable', 'cle_ssh' => self::CLE])
            ->assertRedirect('/profil')->assertSessionHas('cle_message');

        $this->assertSame(1, $this->nombreDeCles());
    }

    public static function elargissements(): iterable
    {
        yield 'vers toutes ses machines' => [['portee' => 'toutes']];
        yield 'une machine de plus'      => [['portee' => 'machines', 'machines' => ['1', '2']]];
        yield 'une machine differente'   => [['portee' => 'machines', 'machines' => ['2']]];
    }

    #[Test]
    #[DataProvider('elargissements')]
    public function elargir_la_portee_sans_second_facteur_ne_change_rien(array $corps): void
    {
        $id = $this->cleRestreinteA([1]);
        $this->stepUp(false);

        $this->connecte(1)->post("/profil/cles-ssh/{$id}/portee", $corps)
            ->assertRedirect('/profil')->assertSessionHas('cle_erreur');

        $this->assertSame([1], $this->machinesDe($id));
        $this->assertFalse((bool) DB::table('user_ssh_keys')->where('id', $id)->value('toutes_machines'));
    }

    #[Test]
    public function restreindre_la_portee_ferme_et_ne_demande_pas_de_code(): void
    {
        $id = $this->cleRestreinteA([1, 2]);
        $this->stepUp(false);

        $this->connecte(1)->post("/profil/cles-ssh/{$id}/portee", ['portee' => 'machines', 'machines' => ['2']])
            ->assertRedirect('/profil')->assertSessionHas('cle_message');

        $this->assertSame([2], $this->machinesDe($id));
    }

    /**
     * M125. Une cle bien formee suivie d'une SECONDE ligne d'`authorized_keys`
     * qui porte des options : sans le refus des sauts de ligne, chaque morceau
     * passe la verification de forme.
     */
    public static function clesMultilignes(): iterable
    {
        yield 'LF'   => [self::CLE . "\ncommand=\"/bin/sh\" " . self::CLE];
        yield 'CR'   => [self::CLE . "\rfrom=\"*\" " . self::CLE];
        yield 'CRLF' => [self::CLE . "\r\nno-pty " . self::CLE];
    }

    #[Test]
    #[DataProvider('clesMultilignes')]
    public function une_cle_sur_plusieurs_lignes_est_refusee(string $cle): void
    {
        $this->stepUp(true);

        $this->connecte(1)->post('/profil/cles-ssh', ['libelle' => 'piege', 'cle_ssh' => $cle])
            ->assertRedirect('/profil')->assertSessionHas('cle_erreur', __('comptes.err_cle_lignes'));

        $this->assertSame(0, $this->nombreDeCles());
    }
}
