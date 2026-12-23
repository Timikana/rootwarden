<?php

namespace Tests\Feature;

use App\Services\JournalAudit;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Tests\TestCase;

/**
 * LE JOURNAL D'AUDIT DETECTE CE QU'IL PRETEND DETECTER.
 *
 * Audit n°2 :
 * - L5-02 / L8-01 (HAUTE) : `verifieEmpreinte` acceptait, pour TOUTE ligne, un
 *   SHA-256 nu calculable sans la cle. Qui ecrit dans `user_logs` reforgeait la
 *   chaine et `verifie()` rendait « integre ». Le repli est borne aux lignes
 *   legacy (`borneSha256`) ;
 * - L3-15 : sans cle, la chaine etait signee par une constante PUBLIQUE ;
 * - L8-04 : une purge rompait la chaine pour toujours ;
 * - C16 : remplacer la comparaison HMAC par `true` laissait la suite verte —
 *   aucun test ne faisait detecter une ligne alteree.
 */
class JournalAuditIntegriteTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Schema::create('user_logs', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->string('action', 255);
            $t->dateTime('created_at')->nullable();
            $t->string('prev_hash', 64)->nullable();
            $t->string('self_hash', 64)->nullable();
        });
    }

    private function journal(): JournalAudit
    {
        // Une instance NEUVE : la cle et la borne sont memorisees par instance.
        return new JournalAudit();
    }

    private function poseBorne(int $id): void
    {
        Schema::create('audit_chain_settings', function (Blueprint $t) {
            $t->string('name')->primary();
            $t->string('value');
        });
        DB::table('audit_chain_settings')->insert(['name' => 'sha256_legacy_max_id', 'value' => (string) $id]);
    }

    /** Insere une ligne scellee en SHA-256 NU — ce que forge qui n'a pas la cle. */
    private function forgeSha256(string $action, int $ts = 1_700_000_000): void
    {
        $tete = DB::table('user_logs')->whereNotNull('self_hash')->orderByDesc('id')->value('self_hash') ?: JournalAudit::GENESE;
        DB::table('user_logs')->insert([
            'user_id' => 1, 'action' => $action,
            'created_at' => gmdate('Y-m-d H:i:s', $ts),
            'prev_hash' => $tete,
            'self_hash' => hash('sha256', implode('|', [$tete, '1', $action, (string) $ts])),
        ]);
    }

    public function test_C16_une_action_alteree_est_detectee(): void
    {
        $j = $this->journal();
        $j->ajoute(1, 'geste un');
        $j->ajoute(1, 'geste deux');
        $this->assertTrue($j->verifie()['integre'], 'temoin : la chaine intacte est integre');

        DB::table('user_logs')->where('id', 1)->update(['action' => 'geste reecrit']);
        $v = $this->journal()->verifie();

        $this->assertFalse($v['integre']);
        $this->assertSame('EMPREINTE_ALTEREE', $v['erreur']['type']);
        $this->assertSame(1, $v['erreur']['id']);
    }

    public function test_un_chainon_supprime_est_detecte(): void
    {
        $j = $this->journal();
        foreach (['a', 'b', 'c'] as $a) {
            $j->ajoute(1, $a);
        }
        DB::table('user_logs')->where('id', 2)->delete();

        $v = $this->journal()->verifie();
        $this->assertFalse($v['integre']);
        $this->assertSame(['id' => 3, 'type' => 'CHAINON_ROMPU'], array_intersect_key($v['erreur'], ['id' => 0, 'type' => 0]));
    }

    public function test_L5_02_une_ligne_forgee_en_sha256_nu_apres_la_borne_est_refusee(): void
    {
        // La preuve P5 de l'audit, telle quelle : une ligne HMAC, puis une ligne
        // forgee en SHA-256 nu. Elle passait pour integre.
        $this->poseBorne(0);
        $this->journal()->ajoute(1, 'ligne legitime');
        $this->forgeSha256('ligne forgee');

        $v = $this->journal()->verifie();
        $this->assertFalse($v['integre'], 'la forge sans cle doit etre vue');
        $this->assertSame('EMPREINTE_ALTEREE', $v['erreur']['type']);
        $this->assertSame(2, $v['erreur']['id']);
    }

    public function test_reforger_toute_la_chaine_en_sha256_ne_passe_plus(): void
    {
        // L8-01 : reecrire une ligne PUIS reforger toute la suite sans la cle.
        $this->poseBorne(0);
        $j = $this->journal();
        foreach (['a', 'b', 'c'] as $a) {
            $j->ajoute(1, $a);
        }
        $lignes = DB::table('user_logs')->orderBy('id')->get();
        $tete = JournalAudit::GENESE;
        foreach ($lignes as $l) {
            $action = $l->id === 2 ? 'b reecrit' : $l->action;
            $ts = \DateTimeImmutable::createFromFormat('!Y-m-d H:i:s', $l->created_at, new \DateTimeZone('UTC'))->getTimestamp();
            $soi = hash('sha256', implode('|', [$tete, (string) $l->user_id, $action, (string) $ts]));
            DB::table('user_logs')->where('id', $l->id)->update(['action' => $action, 'prev_hash' => $tete, 'self_hash' => $soi]);
            $tete = $soi;
        }

        $this->assertFalse($this->journal()->verifie()['integre']);
    }

    public function test_temoin_une_ligne_legacy_en_sha256_sous_la_borne_reste_lisible(): void
    {
        // Retrocompatibilite : les lignes scellees avant le HMAC restent
        // verifiables, et la chaine HMAC qui les suit aussi.
        $this->poseBorne(1);
        $this->forgeSha256('ligne legacy');
        $this->journal()->ajoute(1, 'ligne recente');

        $v = $this->journal()->verifie();
        $this->assertTrue($v['integre'], json_encode($v['erreur']));
        $this->assertSame(2, $v['scellees']);
    }

    public function test_reecrire_les_lignes_legacy_rompt_la_premiere_ligne_hmac(): void
    {
        // Sous la borne le SHA-256 reste accepte ; mais la premiere ligne HMAC
        // qui suit porte la tete d'origine, et se reforger demande la cle.
        $this->poseBorne(1);
        $this->forgeSha256('ligne legacy');
        $this->journal()->ajoute(1, 'ligne recente');

        $ts = 1_700_000_000;
        DB::table('user_logs')->where('id', 1)->update([
            'action' => 'ligne legacy reecrite',
            'self_hash' => hash('sha256', implode('|', [JournalAudit::GENESE, '1', 'ligne legacy reecrite', (string) $ts])),
        ]);

        $v = $this->journal()->verifie();
        $this->assertFalse($v['integre']);
        $this->assertSame(['id' => 2, 'type' => 'CHAINON_ROMPU'], array_intersect_key($v['erreur'], ['id' => 0, 'type' => 0]));
    }

    public function test_la_borne_configuree_l_emporte_sur_la_base(): void
    {
        // Qui n'ecrit QU'EN BASE peut deplacer la borne de la table ; pas celle
        // de la configuration.
        $this->poseBorne(1000);
        config(['rootwarden.audit.sha256_max_id' => '0']);
        $this->journal()->ajoute(1, 'ligne legitime');
        $this->forgeSha256('ligne forgee');

        $this->assertSame(0, $this->journal()->borneSha256());
        $this->assertFalse($this->journal()->verifie()['integre']);
    }

    public function test_sans_table_de_borne_aucun_repli(): void
    {
        $this->assertSame(0, $this->journal()->borneSha256());
    }

    public function test_L3_15_sans_cle_la_ligne_est_tracee_sans_scellement_et_l_absence_crie(): void
    {
        config(['rootwarden.audit.cle_hmac' => '', 'rootwarden.secret_key' => '']);
        Log::spy();

        $this->journal()->ajoute(7, 'geste sans cle');

        $ligne = DB::table('user_logs')->first();
        $this->assertSame('geste sans cle', $ligne->action, 'la trace du geste n est pas perdue');
        $this->assertNull($ligne->self_hash, 'jamais signee par la constante publique');
        $this->assertNull($ligne->prev_hash);
        Log::shouldHaveReceived('critical')->once();
    }

    public function test_sans_cle_les_lignes_deja_signees_par_l_ancienne_constante_restent_lisibles(): void
    {
        // Decision retrocompatible : la verification relit l'existant, mais
        // le verdict DIT qu'il ne prouve rien.
        $ts = 1_700_000_000;
        $soi = hash_hmac('sha256', implode('|', [JournalAudit::GENESE, '1', 'ancienne', (string) $ts]), 'rootwarden-audit-default');
        DB::table('user_logs')->insert(['user_id' => 1, 'action' => 'ancienne',
            'created_at' => gmdate('Y-m-d H:i:s', $ts), 'prev_hash' => JournalAudit::GENESE, 'self_hash' => $soi]);

        config(['rootwarden.audit.cle_hmac' => '', 'rootwarden.secret_key' => '']);
        $v = $this->journal()->verifie();
        $this->assertTrue($v['integre']);
        $this->assertTrue($v['cle_par_defaut']);

        // Temoin : avec une vraie cle, le signal tombe.
        config(['rootwarden.audit.cle_hmac' => 'une-vraie-cle']);
        $this->assertFalse($this->journal()->verifie()['cle_par_defaut']);
    }

    // ── Audit n°3, P6-06 : une purge qui emporte TOUT ─────────────────────

    /** Purge totale, comme `audit_chain.purge_ancree` la laisse en base. */
    private function purgeTout(): void
    {
        Schema::create('user_logs_anchors', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('purged_through_id');
            $t->string('head_hash', 64);
            $t->string('anchor_hash', 64);
        });
        $derniere = DB::table('user_logs')->orderByDesc('id')->first();
        DB::table('user_logs_anchors')->insert([
            'purged_through_id' => $derniere->id, 'head_hash' => $derniere->self_hash,
            'anchor_hash' => $this->journal()->signatureAncre((int) $derniere->id, (string) $derniere->self_hash),
        ]);
        DB::table('user_logs')->delete();
    }

    public function test_apres_une_purge_totale_la_chaine_reprend_a_l_ancre(): void
    {
        $this->journal()->ajoute(1, 'ancien');
        $this->purgeTout();

        $this->journal()->ajoute(1, 'premier geste apres la purge');
        $this->journal()->ajoute(1, 'le suivant');

        $v = $this->journal()->verifie();
        $this->assertTrue($v['integre'], json_encode($v['erreur']));
        $this->assertSame(2, $v['scellees']);
    }

    // ── Audit n°3, P6-05 : l'echec d'ecriture n'est plus muet ─────────────

    public function test_dans_une_transaction_un_echec_de_trace_annule_le_geste(): void
    {
        Schema::create('geste', fn (Blueprint $t) => $t->integer('n'));
        Schema::drop('user_logs');

        try {
            DB::transaction(function (): void {
                DB::table('geste')->insert(['n' => 1]);
                $this->journal()->ajoute(1, 'trace impossible');
            });
            $this->fail('la trace manquante doit remonter');
        } catch (\Illuminate\Database\QueryException) {
        }

        $this->assertSame(0, DB::table('geste')->count());
    }

    public function test_hors_transaction_l_echec_est_rendu_sans_lever(): void
    {
        $this->assertTrue($this->journal()->ajoute(1, 'temoin'));
        Schema::drop('user_logs');
        Log::spy();

        $this->assertFalse($this->journal()->ajoute(1, 'trace impossible'));

        Log::shouldHaveReceived('error')->once();
    }

    public function test_le_verrou_est_celui_du_backend(): void
    {
        $python = (string) file_get_contents(base_path('../backend/audit_chain.py'));
        $this->assertSame(1, preg_match("/^VERROU = '([^']+)'$/m", $python, $m));
        $this->assertSame($m[1], JournalAudit::VERROU);
    }
}
