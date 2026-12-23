<?php

namespace Tests;

use App\Services\Droits;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Tests\Doubles\DroitsFictifs;

/**
 * Socle des tests Feature et Unit du portage.
 *
 * ── CE QUE CES TESTS MESURENT, ET CE QU'ILS NE MESURENT PAS ──────────────────
 *
 * Ils sont HERMETIQUES : aucune base MySQL, aucun backend Python, aucun
 * navigateur. `phpunit.xml` pointe `DB_CONNECTION` sur un SQLite en memoire qui
 * ne porte AUCUNE table — le schema appartient au backend Python
 * (`mysql/migrations/*.sql`), il n'existe pas de migration Laravel, et en
 * fabriquer une ici ferait diverger deux descriptions du meme schema.
 *
 * Consequence a dire clairement, plutot que de la laisser deviner :
 *
 *   mesure ici          les REFUS — redirection sans session, 403 de role, 403
 *                       de permission — et la logique pure (RoutesBackend,
 *                       StepUp, Droits sur un schema pose par le test).
 *   NE mesure PAS ici   qu'une page AUTORISEE rende son contenu. Cela demande
 *                       la base du banc et le backend : c'est le domaine des
 *                       suites `tests/e2e/`, au navigateur.
 *   NE mesure PAS ici   le jeton CSRF. Le cadre EXEMPTE les tests
 *                       (`PreventRequestForgery::runningUnitTests`, verifie
 *                       ligne 99 de vendor/.../PreventRequestForgery.php) : une
 *                       assertion CSRF ecrite ici passerait sans rien mesurer.
 *                       C'est `tests/e2e/go-socle-passerelle.mjs` qui la porte.
 *
 * ── LA BASE N'EST PAS TOUCHEE, ET C'EST VOULU ────────────────────────────────
 *
 * `connecte()` installe un DOUBLE de `App\Services\Droits` dans le conteneur.
 * Deux raisons, dans cet ordre :
 *   1. le double ENREGISTRE ses consultations, ce qui permet d'affirmer non
 *      seulement qu'un acces a ete refuse, mais que le garde de permission a
 *      bel et bien ete INTERROGE — un 403 obtenu pour une autre raison ne
 *      prouverait pas que la permission est controlee ;
 *   2. la base du banc est UNIQUE et partagee par sept sessions de travail :
 *      un test qui la lit accuserait la page pour un etat du banc.
 */
abstract class TestCase extends BaseTestCase
{
    /** Identifiant de compte employe par defaut. Aucun compte reel ne le porte. */
    public const COMPTE = 90001;

    /** Le double installe par le dernier appel a `connecte()`. */
    protected ?DroitsFictifs $droits = null;

    /** Cle HMAC du journal d'audit pour le banc : aucune n'est configuree en test. */
    public const CLE_JOURNAL = 'cle-hmac-du-banc-de-test';

    protected function setUp(): void
    {
        parent::setUp();
        $this->fonctionsMySqlSurSqlite();
        // Sans cle, `JournalAudit::ajoute()` ecrit HORS chaine (audit n°2,
        // L3-15) : le banc en pose une, comme toute installation. Un test qui
        // mesure l'absence de cle la retire lui-meme.
        config(['rootwarden.audit.cle_hmac' => self::CLE_JOURNAL]);
    }

    /**
     * Declare au SQLite du harnais les deux fonctions de date MySQL que le
     * journal d'audit emploie : `FROM_UNIXTIME` a l'ecriture, `UNIX_TIMESTAMP`
     * a la verification.
     *
     * Elles simulent une SESSION MySQL en UTC, FIXE, independante du fuseau de
     * PHP : c'est ce qui permet a un test de changer le fuseau de PHP et de
     * mesurer que la chaine reste verifiable. Un test peut les redeclarer
     * (`ScellementDesarmeTest` le fait pour ses propres donnees).
     *
     * Pose ici, au socle, plutot que dans chaque test : tout geste journalise
     * passe par `JournalAudit::ajoute`, et sans elles l'ecriture echouerait en
     * silence (la journalisation est best-effort et avale l'erreur).
     */
    protected function fonctionsMySqlSurSqlite(): void
    {
        $pdo = \Illuminate\Support\Facades\DB::connection()->getPdo();
        if ($pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) !== 'sqlite') {
            return;
        }
        $declare = static function (string $nom, callable $f, int $arite) use ($pdo): void {
            method_exists($pdo, 'createFunction')
                ? $pdo->createFunction($nom, $f, $arite)
                : $pdo->sqliteCreateFunction($nom, $f, $arite);
        };
        $declare('FROM_UNIXTIME', static fn ($ts): ?string => $ts === null ? null : gmdate('Y-m-d H:i:s', (int) $ts), 1);
        $declare('UNIX_TIMESTAMP', static function ($date): int {
            if ($date === null) {
                return 0;
            }
            $d = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', substr((string) $date, 0, 19), new \DateTimeZone('UTC'));

            return $d === false ? 0 : $d->getTimestamp();
        }, 1);
    }

    /** La table `api_keys` (migrations 037 et 040), pour les gestes qui la touchent. */
    protected function tableClesApi(): void
    {
        \Illuminate\Support\Facades\Schema::create('api_keys', function ($t) {
            $t->increments('id');
            $t->string('name', 100)->unique();
            $t->string('key_prefix', 16)->default('');
            $t->string('key_hash', 64)->default('');
            $t->text('scope_json')->nullable();
            $t->string('consumer_hint', 200)->nullable();
            $t->integer('created_by')->nullable();
            $t->dateTime('created_at')->nullable();
            $t->dateTime('revoked_at')->nullable();
            $t->dateTime('last_used_at')->nullable();
            $t->string('last_used_ip', 45)->nullable();
            $t->tinyInteger('auto_generated')->default(0);
        });
    }

    /**
     * Pose une session COMPLETEMENT authentifiee et le jeu de permissions du
     * compte, sans toucher la base.
     *
     * @param  list<string>  $permissions  noms des permissions accordees
     */
    protected function connecte(int $roleId, array $permissions = [], int $idCompte = self::COMPTE): static
    {
        $this->droits = new DroitsFictifs(array_fill_keys($permissions, true));
        $this->instance(Droits::class, $this->droits);

        return $this->withSession([
            'utilisateur_id' => $idCompte,
            'role_id'        => $roleId,
        ]);
    }

    /**
     * Installe le double sans ouvrir de session : l'appelant est un visiteur.
     *
     * Sans cela, un garde qui laisserait passer un visiteur irait interroger la
     * base — et l'echec ressemblerait a un defaut d'infrastructure au lieu d'un
     * defaut de garde.
     */
    protected function visiteur(): static
    {
        $this->droits = new DroitsFictifs([]);
        $this->instance(Droits::class, $this->droits);

        return $this;
    }
}
