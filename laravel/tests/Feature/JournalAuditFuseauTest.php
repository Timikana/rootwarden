<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Le journal d'audit reste verifiable quand le fuseau de PHP differe de celui
 * de la session MySQL.
 *
 * `ajoute()` hache `$ts` ; `parcourt()` relit `UNIX_TIMESTAMP(created_at)`,
 * calcule par la BASE dans le fuseau de sa session. Si `created_at` est ecrit
 * par `date()` (fuseau de PHP), l'aller-retour n'est exact que tant que les deux
 * fuseaux coincident — une coincidence, pas une propriete. Le backend ecrit
 * `FROM_UNIXTIME(ts)` pour cette raison (`backend/audit_chain.py`).
 *
 * Le socle de test declare `FROM_UNIXTIME` et `UNIX_TIMESTAMP` sur une session
 * FIXEE en UTC (`TestCase::fonctionsMySqlSurSqlite`) : changer le fuseau de PHP
 * ici reproduit l'ecart entre les deux horloges.
 */
class JournalAuditFuseauTest extends TestCase
{
    private string $fuseauInitial;

    protected function setUp(): void
    {
        parent::setUp();
        $this->fuseauInitial = date_default_timezone_get();

        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->nullable();
            $t->string('action', 255)->nullable();
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 128)->nullable();
            $t->string('self_hash', 128)->nullable();
        });
    }

    protected function tearDown(): void
    {
        date_default_timezone_set($this->fuseauInitial);
        Schema::dropIfExists('user_logs');
        parent::tearDown();
    }

    public function test_la_chaine_reste_verifiable_quand_php_n_est_pas_dans_le_fuseau_de_la_base(): void
    {
        // Un fuseau loin d'UTC, quel que soit le jour de l'annee.
        date_default_timezone_set('Pacific/Kiritimati');

        $journal = app(JournalAudit::class);
        $journal->ajoute(90501, 'geste-un');
        $journal->ajoute(90502, 'geste-deux');

        $this->assertSame(2, DB::table('user_logs')->whereNotNull('self_hash')->count(),
            'les deux lignes doivent etre ecrites et scellees');

        $verdict = $journal->verifie();
        $this->assertTrue($verdict['integre'],
            'chaine declaree alteree : ' . json_encode($verdict['erreur']));
        $this->assertSame(2, $verdict['scellees']);
    }
}
