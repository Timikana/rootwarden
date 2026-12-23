<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°3, P2-03 — un compte au nom reserve (`DEV`) garde un ecran ou lui
 * RETIRER sa politique ; seul « Deployer » y est eteint, et la raison est dite.
 */
class PolitiqueNomReserveTest extends TestCase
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
        foreach (['server_user_sudo_policies', 'server_user_sftp_policies'] as $table) {
            Schema::create($table, function (Blueprint $t) {
                $t->integer('machine_id');
                $t->integer('server_user_id');
            });
        }
        Schema::table('user_machine_access', fn (Blueprint $t) => $t->string('sudo_preset')->default('none'));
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
        foreach ([1 => 'DEV', 2 => 'alice'] as $id => $nom) {
            DB::table('server_user_inventory')->insert(
                ['id' => $id, 'machine_id' => self::A_MOI, 'username' => $nom, 'status' => 'managed']);
        }
    }

    /** @return array<string, array{0: string, 1: string, 2: string}> */
    public static function ecrans(): array
    {
        return ['sudo' => ['/politiques', 'politique', 'politiques'], 'sftp' => ['/acces-sftp', 'sftp', 'sftp']];
    }

    private function bouton(string $html, string $repere): string
    {
        $this->assertSame(1, preg_match('#<button[^>]*data-rw="' . $repere . '"[^>]*>#s', $html, $m), $repere);

        return $m[0];
    }

    #[Test]
    #[DataProvider('ecrans')]
    public function un_nom_reserve_se_retire_et_ne_se_deploie_pas(string $url, string $rw, string $catalogue): void
    {
        $html = $this->connecte(3)->get("$url?machine=" . self::A_MOI . '&compte=1')->assertOk()->getContent();

        $this->assertStringContainsString('data-nom-compte="DEV"', $html);
        $this->assertStringContainsString(' disabled', $this->bouton($html, "$rw-deployer"));
        $this->assertStringNotContainsString(' disabled', $this->bouton($html, "$rw-retirer"));
        $this->assertStringContainsString(e(__("$catalogue.retrait_seul")), $html);
    }

    #[Test]
    #[DataProvider('ecrans')]
    public function temoin_un_compte_ordinaire_se_deploie_et_reste_le_choix_par_defaut(string $url, string $rw, string $catalogue): void
    {
        $html = $this->connecte(3)->get("$url?machine=" . self::A_MOI)->assertOk()->getContent();

        $this->assertStringContainsString('data-nom-compte="alice"', $html);
        $this->assertStringNotContainsString(' disabled', $this->bouton($html, "$rw-deployer"));
        $this->assertStringNotContainsString("data-rw=\"$rw-retrait-seul\"", $html);
    }
}
