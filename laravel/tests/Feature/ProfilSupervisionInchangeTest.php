<?php

namespace Tests\Feature;

use App\Services\Supervision;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Enregistrer un profil SANS CHANGEMENT n'est pas « profil introuvable ».
 *
 * MySQL (sans `MYSQL_ATTR_FOUND_ROWS`) rend le nombre de lignes MODIFIEES par un
 * `UPDATE` : 0 quand les valeurs sont deja celles-la. Le service en deduisait
 * l'absence du profil. SQLite, lui, compte les lignes VISEES : le defaut y etait
 * invisible. Un declencheur `RAISE(IGNORE)` reproduit ici la semantique MySQL —
 * une ligne inchangee n'est pas comptee.
 */
class ProfilSupervisionInchangeTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('supervision_metadata_profiles', function (Blueprint $t) {
            $t->increments('id');
            $t->string('platform', 32)->default('zabbix');
            $t->string('name', 100);
            $t->string('description', 255)->nullable();
            $t->unique(['platform', 'name'], 'uk_platform_name');
        });
        DB::statement(<<<'SQL'
            CREATE TRIGGER comme_mysql BEFORE UPDATE ON supervision_metadata_profiles
            WHEN NEW.name IS OLD.name AND NEW.description IS OLD.description
                 AND NEW.platform IS OLD.platform
            BEGIN SELECT RAISE(IGNORE); END
            SQL);
        DB::table('supervision_metadata_profiles')->insert(
            ['id' => 4, 'platform' => 'zabbix', 'name' => 'web', 'description' => 'serveurs web']);
    }

    public function test_un_profil_enregistre_sans_changement_est_ok(): void
    {
        $this->assertSame(0, DB::table('supervision_metadata_profiles')->where('id', 4)
            ->update(['name' => 'web', 'description' => 'serveurs web']),
            'temoin : la semantique MySQL est bien reproduite');

        $this->assertSame('ok', app(Supervision::class)->enregistreProfil(
            'zabbix', ['name' => 'web', 'description' => 'serveurs web'], 4));
    }

    public function test_un_profil_absent_ou_d_une_autre_plateforme_reste_introuvable(): void
    {
        $s = app(Supervision::class);
        $this->assertSame('inconnu', $s->enregistreProfil('zabbix', ['name' => 'x'], 99));
        $this->assertSame('inconnu', $s->enregistreProfil('centreon', ['name' => 'x'], 4));
        $this->assertSame('web', DB::table('supervision_metadata_profiles')->where('id', 4)->value('name'));
    }

    public function test_un_profil_modifie_est_ecrit(): void
    {
        $this->assertSame('ok', app(Supervision::class)->enregistreProfil(
            'zabbix', ['name' => 'web', 'description' => 'nouvelle'], 4));
        $this->assertSame('nouvelle', DB::table('supervision_metadata_profiles')->where('id', 4)->value('description'));
    }
}
