<?php

namespace Tests\Feature;

use App\Http\Controllers\NotificationsController;
use App\Http\Controllers\PermissionsController;
use App\Services\Machines;
use App\Services\Permissions;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * La page des permissions et celle des reglages de notification lisent TOUS
 * les comptes d'un coup. Avant, chaque ligne affichee coutait ses propres
 * requetes (cinq par compte pour les permissions, une pour les reglages) :
 * le nombre de requetes grandissait avec le nombre de comptes.
 *
 * La propriete mesuree est l'INDEPENDANCE du nombre de requetes vis-a-vis du
 * nombre de comptes, et le contenu rendu, compte par compte, est verifie a
 * cote : grouper ne doit rien melanger.
 */
class PagesSansRequeteParCompteTest extends TestCase
{
    private const TABLES = ['user_ssh_key_machines', 'user_ssh_keys', 'user_machine_access', 'permissions',
        'notification_preferences', 'machines', 'users'];

    protected function setUp(): void
    {
        parent::setUp();
        foreach (self::TABLES as $t) {
            Schema::dropIfExists($t);
        }
        Schema::create('users', function (Blueprint $t) {
            $t->id();
            $t->string('name');
            $t->string('email')->nullable();
            $t->string('company')->nullable();
            $t->integer('role_id')->default(1);
            $t->boolean('active')->default(true);
            $t->boolean('sudo')->default(false);
            $t->integer('failed_attempts')->default(0);
            $t->dateTime('locked_until')->nullable();
            $t->string('totp_secret')->nullable();
            $t->boolean('force_password_change')->default(false);
            $t->dateTime('password_updated_at')->nullable();
            $t->integer('password_expiry_override')->nullable();
        });
        Schema::create('machines', function (Blueprint $t) {
            $t->id();
            $t->string('name');
        });
        Schema::create('permissions', function (Blueprint $t) {
            $t->integer('user_id');
            $t->boolean('can_a')->default(false);
            $t->boolean('can_b')->default(false);
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
            $t->string('sudo_preset')->default('none');
        });
        Schema::create('user_ssh_keys', function (Blueprint $t) {
            $t->id();
            $t->integer('user_id');
            $t->string('libelle')->default('');
            $t->text('cle');
            $t->boolean('toutes_machines')->default(true);
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('user_ssh_key_machines', function (Blueprint $t) {
            $t->integer('key_id');
            $t->integer('machine_id');
        });
        Schema::create('notification_preferences', function (Blueprint $t) {
            $t->integer('user_id');
            $t->string('event_type');
            $t->string('channel')->default('email');
            $t->boolean('enabled')->default(true);
        });
        DB::table('machines')->insert([['id' => 1, 'name' => 'demo-1'], ['id' => 2, 'name' => 'demo-2']]);

        // `toutes()` lit information_schema (MySQL) : la liste des colonnes est
        // fixee ici, le reste du service est le vrai.
        $this->partialMock(Permissions::class, function ($m) {
            $m->shouldReceive('toutes')->andReturn(['can_a', 'can_b']);
            $m->shouldReceive('temporaires')->andReturn([]);
        });
        $this->mock(Machines::class, fn ($m) => $m->shouldReceive('liste')->andReturn([]));
    }

    protected function tearDown(): void
    {
        foreach (self::TABLES as $t) {
            Schema::dropIfExists($t);
        }
        parent::tearDown();
    }

    /** Pose $n comptes ; le compte d'indice impair porte droits, acces, cle et preference. */
    private function poseComptes(int $n): void
    {
        for ($i = 1; $i <= $n; $i++) {
            DB::table('users')->insert(['id' => $i, 'name' => sprintf('compte-%02d', $i)]);
            if ($i % 2 === 1) {
                DB::table('permissions')->insert(['user_id' => $i, 'can_a' => 1]);
                DB::table('user_machine_access')->insert(['user_id' => $i, 'machine_id' => 2, 'sudo_preset' => 'full']);
                $cle = DB::table('user_ssh_keys')->insertGetId(['user_id' => $i, 'libelle' => "cle-$i",
                    'cle' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExemple' . $i, 'toutes_machines' => 0,
                    'created_at' => '2026-11-01 00:00:00']);
                DB::table('user_ssh_key_machines')->insert(['key_id' => $cle, 'machine_id' => 2]);
                DB::table('notification_preferences')->insert(['user_id' => $i, 'event_type' => 'cve_scan', 'enabled' => 1]);
            }
        }
    }

    /** @return array{0:int, 1:array<string,mixed>} requetes jouees et donnees de la vue */
    private function mesure(callable $page): array
    {
        $n = 0;
        Event::listen(QueryExecuted::class, function () use (&$n) {
            $n++;
        });
        $donnees = $page()->getData();
        Event::forget(QueryExecuted::class);

        return [$n, $donnees];
    }

    private function pagePermissions(): array
    {
        $requete = Request::create('/permissions');
        $requete->setLaravelSession($session = app('session')->driver());
        $session->put(['utilisateur_id' => 99, 'role_id' => 3]);

        return $this->mesure(fn () => app(PermissionsController::class)->__invoke($requete, app(Machines::class)));
    }

    #[Test]
    public function la_page_des_permissions_ne_fait_pas_de_requete_par_compte(): void
    {
        $this->poseComptes(2);
        [$avecDeux] = $this->pagePermissions();

        $this->reposeComptes(8);
        [$avecHuit, $d] = $this->pagePermissions();

        $this->assertSame($avecDeux, $avecHuit, "requetes : $avecDeux pour 2 comptes, $avecHuit pour 8");

        // Le contenu, compte par compte : grouper ne melange rien.
        $this->assertSame(['can_a' => true, 'can_b' => false], $d['droits'][3]);
        $this->assertSame(['can_a' => false, 'can_b' => false], $d['droits'][4]);
        $this->assertSame([2], $d['acces'][5]);
        $this->assertSame([], $d['acces'][6]);
        $this->assertSame([2 => 'full'], $d['presets'][7]);
        $this->assertSame([], $d['presets'][8]);
        $this->assertSame(['cle-1'], array_column($d['cles'][1], 'libelle'));
        $this->assertSame([['id' => 2, 'name' => 'demo-2']], $d['cles'][1][0]['machines']);
        $this->assertSame([], $d['cles'][2]);
    }

    #[Test]
    public function la_page_des_reglages_ne_fait_pas_de_requete_par_compte(): void
    {
        $page = fn () => $this->mesure(fn () => app(NotificationsController::class)->reglages());

        $this->poseComptes(2);
        [$avecDeux] = $page();

        $this->reposeComptes(8);
        [$avecHuit, $d] = $page();

        $this->assertSame($avecDeux, $avecHuit, "requetes : $avecDeux pour 2 comptes, $avecHuit pour 8");
        $this->assertTrue($d['prefs'][3]['cve_scan']);
        $this->assertFalse($d['prefs'][4]['cve_scan']);
        $this->assertFalse($d['prefs'][3]['ssh_audit']);
    }

    /** Repart de zero avec $total comptes, pour ne pas doubler ceux deja poses. */
    private function reposeComptes(int $total): void
    {
        foreach (['user_ssh_key_machines', 'user_ssh_keys', 'user_machine_access', 'permissions',
            'notification_preferences', 'users'] as $t) {
            DB::table($t)->delete();
        }
        $this->poseComptes($total);
    }
}
