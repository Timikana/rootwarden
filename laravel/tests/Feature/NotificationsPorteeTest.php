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
 * `mysql/migrations/015_notifications.sql`.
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
    }

    protected function tearDown(): void
    {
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
}
