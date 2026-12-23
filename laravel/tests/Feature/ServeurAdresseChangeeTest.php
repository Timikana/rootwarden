<?php

namespace Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°3 : un serveur qui change d'adresse gardait « cle deployee » et
 * « compte de service deploye », deux faits constates sur l'ANCIENNE machine.
 */
class ServeurAdresseChangeeTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        config(['rootwarden.secret_key' => str_repeat('ab', 32)]);
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
    }

    /** @param array<string, mixed> $etat @param array<string, mixed> $champs */
    private function modifie(array $etat, array $champs): array
    {
        DB::table('machines')->where('id', self::A_MOI)->update($etat + [
            'name' => 'srv-prod', 'ip' => '192.0.2.10', 'port' => 22, 'user' => 'admin',
            'password' => 'c', 'root_password' => 'c',
            'platform_key_deployed' => 1, 'platform_key_deployed_at' => '2026-01-01 00:00:00',
            'service_account_deployed' => 1, 'service_account_deployed_at' => '2026-01-01 00:00:00',
        ]);
        $reponse = $this->connecte(2, ['can_admin_portal'])->post('/serveurs/' . self::A_MOI . '/modifier', $champs + [
            'name' => 'srv-prod', 'ip' => '192.0.2.10', 'port' => 22, 'user' => 'admin', 'password' => '',
            'root_password' => '', 'environment' => 'PROD', 'criticality' => 'CRITIQUE', 'network_type' => 'INTERNE',
        ]);
        $reponse->assertSessionMissing('erreur')->assertSessionHas('succes');
        $m = DB::table('machines')->where('id', self::A_MOI)->first();

        return [(int) $m->platform_key_deployed, (int) $m->service_account_deployed, (string) session('succes')];
    }

    /** @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2: array{0: int, 1: int}, 3: ?string}> */
    public static function cas(): array
    {
        return [
            'rien ne bouge'                  => [[], ['environment' => 'TEST'], [1, 1], null],
            'nouvelle adresse'               => [[], ['ip' => '192.0.2.99'], [0, 0], 'cle_a_redeployer'],
            'nouveau port'                   => [[], ['port' => 2222], [0, 0], 'cle_a_redeployer'],
            'nouveau compte SSH'             => [[], ['user' => 'ops'], [0, 1], 'cle_a_redeployer'],
            // Sans mot de passe, la cle est le seul acces : la perdre couperait la machine.
            'adresse, sans mot de passe'     => [['password' => '', 'root_password' => ''], ['ip' => '192.0.2.99'], [1, 1], 'cle_a_tester'],
            'adresse, sans mot de passe root' => [['root_password' => ''], ['ip' => '192.0.2.99'], [1, 1], 'cle_a_tester'],
            'adresse, compte root'           => [['user' => 'root', 'root_password' => ''], ['ip' => '192.0.2.99', 'user' => 'root'], [0, 0], 'cle_a_redeployer'],
            'adresse et mots de passe saisis' => [['password' => '', 'root_password' => ''],
                ['ip' => '192.0.2.99', 'password' => 'Motdepasse-1', 'root_password' => 'Motdepasse-2'], [0, 0], 'cle_a_redeployer'],
            'jamais deployee'                => [['platform_key_deployed' => 0, 'service_account_deployed' => 0], ['ip' => '192.0.2.99'], [0, 0], null],
        ];
    }

    #[DataProvider('cas')]
    public function test_les_drapeaux_suivent_l_adresse(array $etat, array $champs, array $drapeaux, ?string $suite): void
    {
        [$cle, $service, $message] = $this->modifie($etat, $champs);

        $this->assertSame($drapeaux, [$cle, $service]);
        $attendu = __('serveurs.modifiee', ['nom' => 'srv-prod']) . ($suite ? ' ' . __('serveurs.' . $suite) : '');
        $this->assertSame($attendu, $message);
    }
}
