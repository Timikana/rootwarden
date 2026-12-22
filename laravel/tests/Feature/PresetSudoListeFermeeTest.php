<?php

namespace Tests\Feature;

use App\Services\Permissions;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Le prereglage sudo est pris dans une liste FERMEE (audit n°2, M122) :
 * retirer la liste blanche de `Permissions::definitAcces` laissait la suite
 * verte, et une regle sudoers libre aurait ete ecrite telle quelle.
 */
class PresetSudoListeFermeeTest extends TestCase
{
    private const CIBLE = 41;
    private const MACHINE = 7;

    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('machines', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name')->default('');
        });
        Schema::create('user_machine_access', function (Blueprint $t) {
            $t->integer('user_id');
            $t->integer('machine_id');
            $t->string('sudo_preset')->default('none');
            $t->tinyInteger('sudo_nopasswd')->default(0);
            $t->string('sudo_runas')->default('root');
            $t->unique(['user_id', 'machine_id']);
        });
        DB::table('machines')->insert(['id' => self::MACHINE, 'name' => 'demo']);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('user_machine_access');
        Schema::dropIfExists('machines');
        parent::tearDown();
    }

    private function accorde(string $preset): ?string
    {
        return app(Permissions::class)->definitAcces(self::CIBLE, self::MACHINE, true, 1, 3, $preset);
    }

    public function test_TEMOIN_un_prereglage_de_la_liste_est_ecrit(): void
    {
        $this->assertNull($this->accorde('restart_services'));
        $this->assertSame('restart_services', DB::table('user_machine_access')->value('sudo_preset'));
    }

    /** @return array<string, array{string}> */
    public static function horsListe(): array
    {
        return [
            'regle sudoers libre' => ['ALL=(ALL) NOPASSWD: ALL'],
            'prereglage absent du portage' => ['custom'],
            'casse differente' => ['ALL_NOPASSWD'],
        ];
    }

    #[DataProvider('horsListe')]
    public function test_un_prereglage_hors_liste_est_refuse_et_rien_n_est_ecrit(string $preset): void
    {
        $this->assertSame('perms.err_preset', $this->accorde($preset));
        $this->assertSame(0, DB::table('user_machine_access')->count());
    }
}
