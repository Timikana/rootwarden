<?php

namespace Tests\Feature;

use App\Services\ExportRgpd;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * La section `notification_preferences` de l'export RGPD lit les colonnes qui
 * EXISTENT (`mysql/migrations/027` : `channel`, `enabled`).
 *
 * Elle demandait `email` et `in_app`, absentes du schema : la section etait en
 * echec a CHAQUE export, rendue vide et inscrite dans `sections_en_echec`.
 * Les autres tables de l'export ne sont pas posees ici : leurs sections
 * echouent, ce qui ne concerne pas la propriete mesuree.
 */
class ExportRgpdPreferencesTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        // La forme de la migration 027.
        Schema::create('notification_preferences', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('event_type', 50);
            $t->string('channel', 10)->default('both');
            $t->boolean('enabled')->default(true);
            $t->timestamp('created_at')->nullable();
            $t->timestamp('updated_at')->nullable();
        });
        DB::table('notification_preferences')->insert([
            ['user_id' => 90701, 'event_type' => 'cve_scan', 'channel' => 'email', 'enabled' => 1],
            ['user_id' => 90701, 'event_type' => 'ssh_audit', 'channel' => 'both', 'enabled' => 0],
            ['user_id' => 90702, 'event_type' => 'cve_scan', 'channel' => 'inapp', 'enabled' => 1],
        ]);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('notification_preferences');
        parent::tearDown();
    }

    public function test_les_preferences_du_compte_sont_exportees(): void
    {
        $export = app(ExportRgpd::class)->pour(90701, 1);

        $this->assertNotContains('notification_preferences', $export['_metadata']['sections_en_echec']);
        $this->assertSame([
            ['event_type' => 'cve_scan', 'channel' => 'email', 'enabled' => 1],
            ['event_type' => 'ssh_audit', 'channel' => 'both', 'enabled' => 0],
        ], array_map(static fn (array $l) => ['event_type' => $l['event_type'],
            'channel' => $l['channel'], 'enabled' => (int) $l['enabled']],
            $export['notification_preferences']));
    }
}
