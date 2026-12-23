<?php

namespace Tests\Feature;

use App\Services\PlanificationsCve;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit n°3, P4-11 : reactiver une planification suspendue la lancait dans la
 * minute. Son echeance datait d'avant la suspension.
 */
class ReactivationPlanificationCveTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('cve_scan_schedules', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name', 100)->default('nuit');
            $t->string('cron_expression', 50)->default('0 3 * * *');
            $t->tinyInteger('enabled')->default(1);
            $t->dateTime('next_run')->nullable();
        });
    }

    private function pose(int $actif, string $echeance): int
    {
        return (int) DB::table('cve_scan_schedules')->insertGetId(['enabled' => $actif, 'next_run' => $echeance]);
    }

    private function echeance(int $id): string
    {
        return (string) DB::table('cve_scan_schedules')->where('id', $id)->value('next_run');
    }

    #[Test]
    public function reactiver_recalcule_l_echeance(): void
    {
        $id = $this->pose(0, '2020-01-01 03:00:00');
        app(PlanificationsCve::class)->modifier($id, ['enabled' => true]);

        $this->assertSame(1, (int) DB::table('cve_scan_schedules')->where('id', $id)->value('enabled'));
        $this->assertTrue(Carbon::parse($this->echeance($id))->isFuture(), $this->echeance($id));
        $this->assertStringContainsString('03:00', $this->echeance($id));
    }

    #[Test]
    public function une_ligne_deja_active_ou_suspendue_garde_son_echeance(): void
    {
        $active = $this->pose(1, '2020-01-01 03:00:00');
        app(PlanificationsCve::class)->modifier($active, ['enabled' => true]);
        $this->assertSame('2020-01-01 03:00:00', $this->echeance($active));

        app(PlanificationsCve::class)->modifier($active, ['enabled' => false]);
        $this->assertSame('2020-01-01 03:00:00', $this->echeance($active));
    }
}
