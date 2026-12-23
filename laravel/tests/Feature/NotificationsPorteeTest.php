<?php

namespace Tests\Feature;

use App\Services\Notifications;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Notifications in-app : pagination et etat par compte.
 *
 * Schema pose ici, en memoire (SQLite), a la forme de
 * `mysql/migrations/015_notifications.sql` et `069_notification_user_state.sql`.
 */
class NotificationsPorteeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('notifications', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->default(0);
            $t->string('type', 50);
            $t->string('title', 255);
            $t->text('message');
            $t->string('link', 255)->nullable();
            $t->timestamp('read_at')->nullable();
            $t->timestamp('created_at')->nullable();
        });
        // Migration 068.
        Schema::create('notification_user_state', function (Blueprint $t) {
            $t->integer('notification_id');
            $t->integer('user_id');
            $t->timestamp('read_at')->nullable();
            $t->timestamp('hidden_at')->nullable();
            $t->primary(['notification_id', 'user_id']);
        });
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('notification_user_state');
        Schema::dropIfExists('notifications');
        parent::tearDown();
    }

    private function service(): Notifications
    {
        return app(Notifications::class);
    }

    private function pose(int $userId, string $titre, string $quand = '2026-01-01 10:00:00'): int
    {
        return (int) DB::table('notifications')->insertGetId([
            'user_id' => $userId, 'type' => 'info', 'title' => $titre,
            'message' => 'm', 'created_at' => $quand,
        ]);
    }

    // ── BUG-PHP-14 : pagination departagee par `id` ──────────────────────────

    public function test_la_pagination_departage_les_notifications_de_la_meme_seconde(): void
    {
        $ids = [];
        for ($i = 0; $i < Notifications::PAR_PAGE + 1; $i++) {
            $ids[] = $this->pose(90001, "n$i");
        }

        $page1 = array_column($this->service()->liste(90001, 1, ['type' => '', 'etat' => ''], 1), 'id');
        $page2 = array_column($this->service()->liste(90001, 1, ['type' => '', 'etat' => ''], 2), 'id');

        rsort($ids);
        $this->assertSame($ids, array_map('intval', array_merge($page1, $page2)),
            'a date egale, la plus recente (id le plus grand) d\'abord, sans doublon ni trou');
    }

    // ── AUTH-8 / BUG-PHP-6 : une diffusion porte un etat PAR COMPTE ──────────

    private const ADMIN_A = 90801;
    private const ADMIN_B = 90802;
    private const SUPER = 90803;

    private function lues(int $userId, int $role): array
    {
        $etat = [];
        foreach ($this->service()->liste($userId, $role, ['type' => '', 'etat' => ''], 1) as $n) {
            $etat[$n['title']] = $n['read_at'] !== null;
        }
        ksort($etat);

        return $etat;
    }

    public function test_marquer_une_diffusion_lue_ne_la_marque_que_pour_soi(): void
    {
        $diff = $this->pose(0, 'diffusion');

        $this->assertSame(1, $this->service()->marqueLue($diff, self::ADMIN_A, 2));

        $this->assertSame(['diffusion' => true], $this->lues(self::ADMIN_A, 2));
        $this->assertSame(['diffusion' => false], $this->lues(self::ADMIN_B, 2));
        $this->assertSame(['diffusion' => false], $this->lues(self::SUPER, 3));
        $this->assertSame(0, $this->service()->nonLues(self::ADMIN_A, 2));
        $this->assertSame(1, $this->service()->nonLues(self::ADMIN_B, 2));
        $this->assertNull(DB::table('notifications')->where('id', $diff)->value('read_at'),
            'la ligne partagee ne doit pas etre ecrite');
        $this->assertSame(0, $this->service()->marqueLue($diff, self::ADMIN_A, 2),
            'deja lue : rien a toucher');
    }

    public function test_tout_lire_ne_marque_les_diffusions_que_pour_soi(): void
    {
        $this->pose(0, 'diffusion');
        $this->pose(self::ADMIN_A, 'perso-a');
        $this->pose(self::ADMIN_B, 'perso-b');

        $this->assertSame(2, $this->service()->marqueToutLu(self::ADMIN_A, 2));

        $this->assertSame(['diffusion' => true, 'perso-a' => true], $this->lues(self::ADMIN_A, 2));
        $this->assertSame(['diffusion' => false, 'perso-b' => false], $this->lues(self::ADMIN_B, 2));
        $this->assertSame(2, $this->service()->nonLues(self::ADMIN_B, 2));
    }

    public function test_supprimer_une_diffusion_ne_la_retire_que_de_sa_liste(): void
    {
        $diff = $this->pose(0, 'diffusion');

        $this->assertSame(1, $this->service()->supprime($diff, self::ADMIN_A, 2));

        $this->assertSame([], $this->lues(self::ADMIN_A, 2));
        $this->assertSame(0, $this->service()->nonLues(self::ADMIN_A, 2));
        $this->assertSame(['diffusion' => false], $this->lues(self::SUPER, 3));
        $this->assertSame(1, $this->service()->nonLues(self::SUPER, 3));
        $this->assertSame(1, DB::table('notifications')->where('id', $diff)->count());
        $this->assertSame(0, $this->service()->supprime($diff, self::ADMIN_A, 2),
            'deja retiree : hors de sa liste');
    }

    public function test_une_notification_individuelle_garde_son_comportement(): void
    {
        $perso = $this->pose(self::ADMIN_A, 'perso');

        $this->assertSame(0, $this->service()->marqueLue($perso, self::ADMIN_B, 2), 'pas la sienne');
        $this->assertSame(1, $this->service()->marqueLue($perso, self::ADMIN_A, 2));
        $this->assertNotNull(DB::table('notifications')->where('id', $perso)->value('read_at'));

        $this->assertSame(0, $this->service()->supprime($perso, self::ADMIN_B, 2), 'pas la sienne');
        $this->assertSame(1, $this->service()->supprime($perso, self::ADMIN_A, 2));
        $this->assertSame(0, DB::table('notifications')->where('id', $perso)->count());
    }

    public function test_un_role_1_ne_voit_ni_ne_touche_une_diffusion(): void
    {
        $diff = $this->pose(0, 'diffusion');

        $this->assertSame([], $this->lues(90804, 1));
        $this->assertSame(0, $this->service()->marqueLue($diff, 90804, 1));
        $this->assertSame(0, $this->service()->supprime($diff, 90804, 1));
        $this->assertSame(0, DB::table('notification_user_state')->count());
    }

    public function test_une_diffusion_lue_avant_la_migration_reste_lue_pour_tous(): void
    {
        $diff = $this->pose(0, 'ancienne');
        DB::table('notifications')->where('id', $diff)->update(['read_at' => '2026-01-02 00:00:00']);

        $this->assertSame(0, $this->service()->nonLues(self::ADMIN_B, 2));
        $this->assertSame(['ancienne' => true], $this->lues(self::ADMIN_B, 2));
    }

    public function test_le_filtre_lu_non_lu_suit_l_etat_du_compte(): void
    {
        $diff = $this->pose(0, 'diffusion');
        $this->service()->marqueLue($diff, self::ADMIN_A, 2);

        $f = static fn (string $etat): array => ['type' => '', 'etat' => $etat];
        $this->assertSame(1, $this->service()->compte(self::ADMIN_A, 2, $f('read')));
        $this->assertSame(0, $this->service()->compte(self::ADMIN_A, 2, $f('unread')));
        $this->assertSame(0, $this->service()->compte(self::ADMIN_B, 2, $f('read')));
        $this->assertSame(1, $this->service()->compte(self::ADMIN_B, 2, $f('unread')));
    }

    /**
     * Audit n°3, P4-19 : trois preferences ne declenchaient rien, et l'ecran ne le
     * disait pas. Chaque type propose doit avoir un emetteur dans le backend.
     */
    public function test_chaque_preference_proposee_est_emise_par_le_backend(): void
    {
        $emis = [];
        foreach (['notify.py', 'scheduler.py', 'approvals.py', 'routes/ssh_audit.py'] as $fichier) {
            preg_match_all("/event_type='([a-z_]+)'/", (string) file_get_contents(base_path('../backend/' . $fichier)), $m);
            $emis = array_merge($emis, $m[1]);
        }
        $this->assertContains('cve_scan', $emis, 'temoin : la lecture du backend');
        $this->assertSame([], array_values(array_diff(\App\Services\Notifications::TYPES_REGLABLES, $emis)));
    }
}
