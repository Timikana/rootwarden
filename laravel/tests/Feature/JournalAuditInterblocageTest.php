<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * Un interblocage avec le backend ne fait plus perdre la ligne d'audit.
 *
 * `ajoute()` lit la tete `FOR UPDATE` puis insere, dans une transaction ; le
 * backend fait de meme sur la meme table. MySQL resout un interblocage en
 * annulant l'une des deux transactions. Sans nouvelle tentative, le portail
 * avalait l'erreur (journalisation best-effort) : la trace etait perdue.
 *
 * L'interblocage est SIMULE : un declencheur SQLite leve, a la premiere
 * insertion seulement, le message exact de MySQL (« Deadlock found when trying
 * to get lock »), que le cadre reconnait comme une erreur de concurrence. Le
 * compteur vit cote PHP, hors de la transaction annulee.
 */
class JournalAuditInterblocageTest extends TestCase
{
    private int $echecsRestants = 1;

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id')->nullable();
            $t->string('action', 255)->nullable();
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 128)->nullable();
            $t->string('self_hash', 128)->nullable();
        });

        $pdo = DB::connection()->getPdo();
        $echoue = function (): int {
            if ($this->echecsRestants > 0) {
                $this->echecsRestants--;

                return 1;
            }

            return 0;
        };
        method_exists($pdo, 'createFunction')
            ? $pdo->createFunction('ECHEC_SIMULE', $echoue, 0)
            : $pdo->sqliteCreateFunction('ECHEC_SIMULE', $echoue, 0);

        DB::statement(<<<'SQL'
            CREATE TRIGGER interblocage_simule BEFORE INSERT ON user_logs
            WHEN ECHEC_SIMULE() = 1
            BEGIN
                SELECT RAISE(ABORT, 'Deadlock found when trying to get lock; try restarting transaction');
            END
            SQL);
    }

    protected function tearDown(): void
    {
        Schema::dropIfExists('user_logs');
        parent::tearDown();
    }

    public function test_une_ligne_survit_a_un_interblocage(): void
    {
        app(JournalAudit::class)->ajoute(90601, 'geste-apres-interblocage');

        $this->assertSame(0, $this->echecsRestants, 'l\'interblocage simule doit avoir eu lieu');
        $this->assertSame(['geste-apres-interblocage'],
            DB::table('user_logs')->pluck('action')->all(),
            'la ligne d\'audit doit etre ecrite a la tentative suivante');
        $this->assertTrue(app(JournalAudit::class)->verifie()['integre']);
    }
}
