<?php

namespace Tests\Feature;

use App\Services\Permissions;
use App\Services\SessionsActives;
use App\Services\StepUp;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Doubles\StepUpFictif;
use Tests\TestCase;

/**
 * Audit n°2, L4-04 — et M95 / M117 : la re-authentification des gestes
 * d'administration, mesuree par COMPORTEMENT.
 *
 * Les marques de step-up n'etaient verifiees que par un RECENSEMENT TEXTUEL des
 * sites (`InventaireDesGardesTest`) : une mutation qui garde l'appel mais ignore
 * son resultat passait. Ici chaque geste est mesure trois fois :
 *
 *   sans marque              403 `step_up_required` qui NOMME l'action, et la
 *                            base n'a PAS bouge ;
 *   avec la marque d'UN AUTRE geste   meme refus : une marque n'en ouvre pas une autre ;
 *   avec SA marque           le geste a lieu (temoin : le refus tient a la
 *                            marque, pas a autre chose).
 */
class StepUpGestesAdministrationTest extends TestCase
{
    private const CIBLE = 9101;
    private const MACHINE = 7;

    protected function setUp(): void
    {
        parent::setUp();
        Cache::flush();

        $this->tableClesApi();
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 255);
            $t->string('email', 255)->nullable();
            $t->string('company', 255)->nullable();
            $t->string('password', 255)->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('sudo')->default(0);
            $t->text('totp_secret')->nullable();
            $t->text('ssh_key')->nullable();
            $t->dateTime('ssh_key_updated_at')->nullable();
            $t->tinyInteger('force_password_change')->default(0);
        });
        Schema::create('roles', function (Blueprint $t) {
            $t->increments('id');
        });
        Schema::create('password_history', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('password_hash', 255);
            $t->dateTime('changed_at')->useCurrent();
        });
        foreach (['active_sessions', 'remember_tokens', 'notification_preferences', 'permissions'] as $table) {
            Schema::create($table, function (Blueprint $t) {
                $t->increments('id');
                $t->integer('user_id');
            });
        }
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
        Schema::create('password_reset_tokens', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('token_hash', 255);
            $t->dateTime('expires_at');
            $t->dateTime('used_at')->nullable();
            $t->string('ip_address', 45)->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('machines', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100);
            $t->string('lifecycle_status', 20)->nullable();
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
            $t->string('sudo_preset', 30)->default('none');
            $t->tinyInteger('sudo_nopasswd')->default(0);
            $t->string('sudo_runas', 30)->nullable();
            $t->unique(['user_id', 'machine_id']);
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

        foreach ([1, 2, 3] as $role) {
            DB::table('roles')->insert(['id' => $role]);
        }
        $hache = password_hash('Ancien-Mot-De-Passe-2026!', PASSWORD_BCRYPT, ['cost' => 4]);
        DB::table('users')->insert([
            ['id' => self::COMPTE, 'name' => 'auteur', 'email' => null, 'role_id' => 3, 'password' => $hache, 'totp_secret' => 'v2:x'],
            ['id' => 9102, 'name' => 'second-superadmin', 'email' => null, 'role_id' => 3, 'password' => $hache, 'totp_secret' => 'v2:x'],
            ['id' => self::CIBLE, 'name' => 'cible', 'email' => 'cible@societe.test', 'role_id' => 1, 'password' => $hache, 'totp_secret' => 'v2:secret'],
        ]);
        DB::table('machines')->insert(['id' => self::MACHINE, 'name' => 'srv-test']);
        DB::table('machines')->insert(['id' => self::MACHINE + 1, 'name' => 'srv-test-2']);
        DB::table('user_machine_access')->insert(['user_id' => self::CIBLE, 'machine_id' => self::MACHINE]);
        DB::table('user_machine_access')->insert(['user_id' => self::CIBLE, 'machine_id' => self::MACHINE + 1]);

        config(['mail.default' => 'array', 'rootwarden.bcrypt_cost' => 4, 'app.url' => 'https://portail.exemple.test']);
        $this->mock(SessionsActives::class, function ($m): void {
            $m->shouldReceive('estVivante')->andReturn(true);
            $m->shouldReceive('touche');
        });
    }

    protected function tearDown(): void
    {
        foreach (['user_ssh_key_machines', 'user_ssh_keys', 'user_machine_access', 'machines', 'password_reset_tokens',
                  'user_logs', 'permissions', 'notification_preferences', 'remember_tokens', 'active_sessions',
                  'password_history', 'roles', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
        parent::tearDown();
    }

    private function marques(array $actions): void
    {
        $this->instance(StepUp::class, new StepUpFictif($actions));
    }

    /** Un instantane de tout ce qu'un des gestes peut ecrire sur la cible. */
    private function etat(): array
    {
        return [
            'users' => (array) DB::table('users')->where('id', self::CIBLE)->first(),
            'jetons' => DB::table('password_reset_tokens')->count(),
            'acces' => DB::table('user_machine_access')->where('user_id', self::CIBLE)->orderBy('machine_id')->get()->map(fn ($r) => (array) $r)->all(),
            'portee' => DB::table('user_ssh_key_machines')->orderBy('machine_id')->get()->map(fn ($r) => (array) $r)->all(),
        ];
    }

    private function cleRestreinte(): int
    {
        $id = (int) DB::table('user_ssh_keys')->insertGetId([
            'user_id' => self::CIBLE, 'libelle' => 'la sienne', 'toutes_machines' => 0,
            'cle' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test',
        ]);
        DB::table('user_ssh_key_machines')->insert(['key_id' => $id, 'machine_id' => self::MACHINE]);

        return $id;
    }

    /**
     * [action attendue, methode, uri, corps]
     */
    public static function gestes(): iterable
    {
        $c = self::CIBLE;
        yield 'generer un mot de passe' => ['compte_mot_de_passe', 'POST', "/comptes/$c/mot-de-passe", ['generer' => 1]];
        yield 'fixer un mot de passe'   => ['compte_mot_de_passe', 'POST', "/comptes/$c/mot-de-passe", ['mot_de_passe' => 'Un-Nouveau-Mot-De-Passe-9!']];
        yield 'lien d acces'            => ['compte_lien_acces', 'POST', "/comptes/$c/lien-acces", []];
        yield 'changer le role'         => ['compte_role', 'POST', "/comptes/$c/role", ['role' => 2]];
        yield 'accorder le sudo global' => ['compte_sudo_global', 'POST', "/comptes/$c/sudo", ['sudo' => 1]];
        yield 'reinitialiser le TOTP'   => ['compte_second_facteur', 'POST', "/comptes/$c/second-facteur", []];
        yield 'sudo complet'            => ['acces_sudo', 'POST', "/permissions/$c/acces", ['machine_id' => self::MACHINE, 'value' => 1, 'preset' => 'all_nopasswd']];
        yield 'sudo apt'                => ['acces_sudo', 'POST', "/permissions/$c/acces", ['machine_id' => self::MACHINE, 'value' => 1, 'preset' => 'apt_only']];
        yield 'supprimer'               => ['compte_supprimer', 'DELETE', "/comptes/$c", []];
        yield 'anonymiser'              => ['compte_anonymiser', 'POST', "/comptes/$c/anonymiser", []];
    }

    #[Test]
    #[DataProvider('gestes')]
    public function sans_marque_le_geste_est_refuse_et_rien_ne_change(string $action, string $methode, string $uri, array $corps): void
    {
        $this->marques([]);
        $avant = $this->etat();

        $this->connecte(3, ['can_admin_portal'])->json($methode, $uri, $corps)
            ->assertStatus(403)
            ->assertJson(['step_up_required' => true, 'action' => $action]);

        $this->assertSame($avant, $this->etat(), "le geste « $action » a agi sans re-authentification");
    }

    #[Test]
    #[DataProvider('gestes')]
    public function la_marque_d_un_AUTRE_geste_ne_l_ouvre_pas(string $action, string $methode, string $uri, array $corps): void
    {
        // Toutes les marques SAUF la sienne.
        $this->marques(array_values(array_diff(StepUp::ACTIONS_PORTAGE, [$action])));
        $avant = $this->etat();

        $this->connecte(3, ['can_admin_portal'])->json($methode, $uri, $corps)->assertStatus(403);

        $this->assertSame($avant, $this->etat());
    }

    #[Test]
    #[DataProvider('gestes')]
    public function TEMOIN_avec_SA_marque_le_geste_a_lieu(string $action, string $methode, string $uri, array $corps): void
    {
        $this->marques([$action]);
        $avant = $this->etat();

        $this->connecte(3, ['can_admin_portal'])->json($methode, $uri, $corps)->assertOk();

        $this->assertNotSame($avant, $this->etat(), "le geste « $action » n'a rien ecrit malgre sa marque");
    }

    #[Test]
    public function reactiver_un_compte_suspendu_demande_un_code(): void
    {
        DB::table('users')->where('id', self::CIBLE)->update(['active' => 0]);
        $uri = '/comptes/' . self::CIBLE . '/activite';

        // Toutes les marques SAUF la sienne.
        $this->marques(array_values(array_diff(StepUp::ACTIONS_PORTAGE, ['compte_reactiver'])));
        $this->connecte(3, ['can_admin_portal'])->postJson($uri, ['actif' => true])
            ->assertStatus(403)
            ->assertJson(['step_up_required' => true, 'action' => 'compte_reactiver']);
        $this->assertSame(0, (int) DB::table('users')->where('id', self::CIBLE)->value('active'));
    }

    #[Test]
    public function TEMOIN_avec_SA_marque_le_compte_est_reactive(): void
    {
        DB::table('users')->where('id', self::CIBLE)->update(['active' => 0]);
        $this->marques(['compte_reactiver']);
        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/comptes/' . self::CIBLE . '/activite', ['actif' => true])->assertOk();
        $this->assertSame(1, (int) DB::table('users')->where('id', self::CIBLE)->value('active'));
    }

    #[Test]
    public function suspendre_ferme_et_ne_demande_pas_de_code(): void
    {
        $this->marques([]);
        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/comptes/' . self::CIBLE . '/activite', ['actif' => false])->assertOk();
        $this->assertSame(0, (int) DB::table('users')->where('id', self::CIBLE)->value('active'));
    }

    #[Test]
    public function retirer_le_sudo_global_ferme_et_ne_demande_pas_de_code(): void
    {
        DB::table('users')->where('id', self::CIBLE)->update(['sudo' => 1]);
        $this->marques([]);

        $this->connecte(3, ['can_admin_portal'])->postJson('/comptes/' . self::CIBLE . '/sudo', ['sudo' => 0])->assertOk();

        $this->assertSame(0, (int) DB::table('users')->where('id', self::CIBLE)->value('sudo'));
    }

    #[Test]
    public function un_acces_sans_privilege_sudo_ne_demande_pas_de_code(): void
    {
        $this->marques([]);

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE . '/acces', ['machine_id' => self::MACHINE, 'value' => 1, 'preset' => 'none'])
            ->assertOk();
    }

    /*
     * Une seule requete par test pour la cle : le routeur garde l'instance du
     * controleur d'une requete a l'autre, donc le double de `StepUp` injecte a
     * la premiere resterait celui des suivantes.
     */
    #[Test]
    public function poser_une_cle_sur_une_machine_de_plus_avec_la_marque_VOISINE_est_refuse(): void
    {
        $cle = $this->cleRestreinte();
        $this->marques(['cle_ssh_poser']);

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE . "/cles/{$cle}", ['machine_id' => self::MACHINE + 1, 'value' => 1])
            ->assertStatus(403)->assertJson(['action' => 'cle_ssh_basculer']);

        $this->assertSame([self::MACHINE], DB::table('user_ssh_key_machines')->pluck('machine_id')->map(fn ($v) => (int) $v)->all());
    }

    #[Test]
    public function TEMOIN_poser_une_cle_avec_sa_marque(): void
    {
        $cle = $this->cleRestreinte();
        $this->marques(['cle_ssh_basculer']);

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE . "/cles/{$cle}", ['machine_id' => self::MACHINE + 1, 'value' => 1])
            ->assertOk();

        $this->assertSame([self::MACHINE, self::MACHINE + 1], DB::table('user_ssh_key_machines')->orderBy('machine_id')->pluck('machine_id')->map(fn ($v) => (int) $v)->all());
    }

    #[Test]
    public function retirer_une_cle_d_une_machine_ferme_et_ne_demande_pas_de_code(): void
    {
        $cle = $this->cleRestreinte();
        DB::table('user_ssh_key_machines')->insert(['key_id' => $cle, 'machine_id' => self::MACHINE + 1]);
        $this->marques([]);

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE . "/cles/{$cle}", ['machine_id' => self::MACHINE + 1, 'value' => 0])
            ->assertOk();

        $this->assertSame([self::MACHINE], DB::table('user_ssh_key_machines')->pluck('machine_id')->map(fn ($v) => (int) $v)->all());
    }

    /**
     * M117 : `permission_definir`. Le service ecrit en SQL propre a MySQL ; on
     * mesure donc qu'il n'est PAS appele sans marque, et qu'il l'est avec.
     */
    #[Test]
    public function definir_une_permission_sans_marque_n_appelle_pas_le_service(): void
    {
        $permissions = $this->createMock(Permissions::class);
        $permissions->method('connue')->willReturn(true);
        $permissions->expects($this->never())->method('definit');
        $this->instance(Permissions::class, $permissions);
        $this->marques(array_values(array_diff(StepUp::ACTIONS_PORTAGE, ['permission_definir'])));

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE, ['permission' => 'can_scan_cve', 'value' => 1])
            ->assertStatus(403)->assertJson(['step_up_required' => true, 'action' => 'permission_definir']);
    }

    #[Test]
    public function TEMOIN_definir_une_permission_avec_sa_marque_appelle_le_service(): void
    {
        $permissions = $this->createMock(Permissions::class);
        $permissions->method('connue')->willReturn(true);
        $permissions->expects($this->once())->method('definit')->with(self::CIBLE, 'can_scan_cve', true)->willReturn(true);
        $this->instance(Permissions::class, $permissions);
        $this->marques(['permission_definir']);

        $this->connecte(3, ['can_admin_portal'])
            ->postJson('/permissions/' . self::CIBLE, ['permission' => 'can_scan_cve', 'value' => 1])
            ->assertOk();
    }

    /* ═══ Audit n°3, P1-04 : les cles d'API partent avec leur createur ═══ */

    /** @return iterable<string, array{string, string, string}> */
    public static function departs(): iterable
    {
        yield 'suppression' => ['compte_supprimer', 'DELETE', ''];
        yield 'anonymisation' => ['compte_anonymiser', 'POST', '/anonymiser'];
    }

    /**
     * Supprimer le createur met `created_by` a NULL : la cle lui survivait. Mais
     * celle du portail peut porter ce compte comme createur, et ne doit pas mourir.
     */
    #[Test]
    #[DataProvider('departs')]
    public function un_compte_qui_part_emporte_ses_cles_d_api(string $action, string $methode, string $suite): void
    {
        config(['rootwarden.backend.cle_api' => 'cle-du-portail']);
        $cle = static fn (string $nom, int $auteur, string $valeur, int $auto = 0): bool => DB::table('api_keys')->insert([
            'name' => $nom, 'created_by' => $auteur, 'key_hash' => hash('sha256', $valeur), 'auto_generated' => $auto]);
        $cle('la-sienne', self::CIBLE, 'a');
        $cle('celle-d-un-autre', 9102, 'b');
        $cle('portail', self::CIBLE, 'cle-du-portail', 1);
        $cle('portail-ancienne-forme', self::CIBLE, 'cle-du-portail');
        $this->instance(StepUp::class, new StepUpFictif([$action]));

        $etat = $this->connecte(3, ['can_admin_portal'])->getJson('/comptes/' . self::CIBLE . '/etat-suppression');
        $this->assertSame(1, $etat->json('cles_api'), 'l\'ecran annonce ce qui sera revoque');
        $this->connecte(3, ['can_admin_portal'])->json($methode, '/comptes/' . self::CIBLE . $suite)->assertOk();

        $this->assertSame(['la-sienne'], DB::table('api_keys')->whereNotNull('revoked_at')->pluck('name')->all());
        $this->assertStringContainsString('1 cle(s) d\'API revoquee(s)',
            (string) DB::table('user_logs')->orderByDesc('id')->value('action'));
    }
}
