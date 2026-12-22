<?php

namespace Tests\Feature;

use App\Services\Conformite;
use App\Services\DeploiementCles;
use App\Services\ExportRgpd;
use App\Services\Machines;
use App\Services\Serveurs;
use Dompdf\Dompdf;
use Dompdf\Options;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°2, rapport du lot 5, §3 : des gardes dont la mutation laissait TOUTE
 * la suite verte. Chaque test ici fait jouer la garde par son effet :
 *
 *   C24, D25, D26  `Serveurs::adresseUtilisable` (anti-SSRF)
 *   C40            preflight : `ssh_ok` faux SANS erreur refuse la machine
 *   C50            export RGPD : le jeton de session est tronque
 *   C52            rendu PDF : aucune ressource distante n'est chargee
 *   D01-D07        indicateurs d'affichage par role
 *   L5-16, L5-17, L5-18 (lecture du rapport)
 */
class GardesSansTemoinAudit2Test extends TestCase
{
    use ParcDeTest;

    /* ═══ C24, D25, D26 : l'adresse d'un serveur ════════════════════════════ */

    /** @return array<string, array{string}> */
    public static function adressesRefusees(): array
    {
        return [
            'bouclage IPv4' => ['127.0.0.1'],
            'bouclage IPv6' => ['::1'],
            'non specifiee' => ['0.0.0.0'],
            // D26 : la metadonnee d'instance des nuages.
            'lien-local IPv4' => ['169.254.169.254'],
            'lien-local IPv6' => ['fe80::1'],
            // D25 : le bouclage deguise en IPv6.
            'IPv4 mappee IPv6 vers le bouclage' => ['::ffff:127.0.0.1'],
            'IPv4 mappee IPv6 vers le lien-local' => ['::ffff:169.254.169.254'],
            'IPv4 compatible IPv6 vers le bouclage' => ['::127.0.0.1'],
            'multicast' => ['224.0.0.1'],
        ];
    }

    #[Test]
    #[DataProvider('adressesRefusees')]
    public function une_adresse_interne_au_portail_est_refusee(string $ip): void
    {
        $this->assertContains('serveurs.champ_ip', app(Serveurs::class)->champsRefuses(['ip' => $ip]));
    }

    /** @return array<string, array{string}> */
    public static function adressesAcceptees(): array
    {
        return [
            'IPv4 de documentation' => ['192.0.2.10'],
            'IPv4 d un autre reseau de documentation' => ['198.51.100.20'],
            'IPv4 mappee IPv6 ordinaire' => ['::ffff:192.0.2.10'],
            'IPv6 de documentation' => ['2001:db8::10'],
        ];
    }

    #[Test]
    #[DataProvider('adressesAcceptees')]
    public function temoin_une_adresse_de_machine_est_acceptee(string $ip): void
    {
        $this->assertNotContains('serveurs.champ_ip', app(Serveurs::class)->champsRefuses(['ip' => $ip]));
    }

    /* ═══ C40 : le preflight ════════════════════════════════════════════════ */

    #[Test]
    public function une_machine_injoignable_sans_message_est_refusee(): void
    {
        // `ssh_ok` faux et AUCUNE erreur : le cas que le test existant n'avait
        // jamais. Ne regarder que `errors` deploierait sur une machine muette.
        config(['rootwarden.backend.url' => 'https://python:5000']);
        Http::fake(['*' => Http::response(['success' => true, 'users_with_keys' => 3, 'results' => [[
            'machine_id' => 3, 'name' => 'srv-muet', 'ip' => '192.0.2.3', 'ssh_ok' => false,
            'os_version' => null, 'disk_free' => null, 'audit_inventaire' => false, 'errors' => [],
        ]]])]);

        $v = app(DeploiementCles::class)->preflight([3], 1, 3, []);

        $this->assertNull($v['concluant']);
        $this->assertSame(['srv-muet'], $v['echecs']);
    }

    /* ═══ C50 : l'export RGPD ═══════════════════════════════════════════════ */

    #[Test]
    public function l_export_rgpd_ne_livre_pas_le_jeton_de_session(): void
    {
        $jeton = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6';
        Schema::create('active_sessions', function (Blueprint $t) {
            $t->string('session_id');
            $t->integer('user_id');
            $t->string('ip_address')->nullable();
            $t->string('user_agent')->nullable();
            $t->dateTime('last_activity')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        DB::table('active_sessions')->insert(['session_id' => $jeton, 'user_id' => 90701, 'ip_address' => '192.0.2.7']);

        $export = app(ExportRgpd::class)->pour(90701, 1);

        $this->assertSame('a1b2c3d4...', $export['active_sessions'][0]['session_id']);
        $this->assertStringNotContainsString($jeton, (string) json_encode($export));
    }

    /* ═══ C52 : dompdf ne va rien chercher ══════════════════════════════════ */

    #[Test]
    public function le_rendu_pdf_ne_charge_aucune_ressource_distante(): void
    {
        $this->poseLeParc(self::COMPTE);
        [$serveur, $journal, $port] = $this->sondeHttp();
        try {
            $gabarits = sys_get_temp_dir() . '/gabarits-' . bin2hex(random_bytes(4));
            mkdir($gabarits);
            file_put_contents($gabarits . '/rapport-conformite-pdf.blade.php',
                '<html><body><p>rapport</p><img src="http://127.0.0.1:' . $port . '/sonde.png"></body></html>');
            app('view')->getFinder()->prependLocation($gabarits);
            $this->mock(Conformite::class, fn ($m) => $m->shouldReceive('rapport')->andReturn([]));

            $r = $this->connecte(2, ['can_view_compliance'])->get('/rapport-conformite/pdf');
            $r->assertOk();
            $this->assertStringStartsWith('%PDF-', (string) $r->getContent());
            // L5-13 : le PDF ne reste pas en cache.
            $this->assertStringContainsString('no-store', (string) $r->headers->get('Cache-Control'));
            $this->assertSame('', (string) @file_get_contents($journal), 'le rendu a joint une adresse distante');

            // TEMOIN DANS LA MESURE : la meme page, rendue avec le chargement
            // distant ACTIF, joint bien la sonde. Sans lui, une sonde morte
            // ferait passer le test pour une bonne raison qui n'existe pas.
            $options = new Options();
            $options->set('isRemoteEnabled', true);
            $temoin = new Dompdf($options);
            $temoin->loadHtml('<img src="http://127.0.0.1:' . $port . '/temoin.png">');
            $temoin->render();
            $this->assertStringContainsString('/temoin.png', (string) file_get_contents($journal));
        } finally {
            proc_terminate($serveur);
        }
    }

    /**
     * Un serveur HTTP sur le bouclage, qui note chaque chemin demande.
     *
     * @return array{resource, string, int}
     */
    private function sondeHttp(): array
    {
        $dossier = sys_get_temp_dir() . '/sonde-' . bin2hex(random_bytes(4));
        mkdir($dossier);
        $journal = $dossier . '/demandes.log';
        touch($journal);
        file_put_contents($dossier . '/routeur.php',
            '<?php file_put_contents(' . var_export($journal, true) . ', $_SERVER["REQUEST_URI"] . "\n", FILE_APPEND); http_response_code(404);');

        $prise = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr(strrchr((string) stream_socket_get_name($prise, false), ':'), 1);
        fclose($prise);

        $serveur = proc_open([PHP_BINARY, '-S', '127.0.0.1:' . $port, $dossier . '/routeur.php'],
            [['pipe', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']], $tuyaux);
        for ($i = 0; $i < 50; $i++) {
            $c = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1);
            if ($c !== false) {
                fclose($c);
                break;
            }
            usleep(50000);
        }

        return [$serveur, $journal, $port];
    }

    /* ═══ D01-D07 : les indicateurs d'affichage par role ════════════════════ */

    /** @return array<string, array{string, list<string>, string, int, int}> */
    public static function indicateurs(): array
    {
        // page, permissions, variable, role SOUS le seuil, role AU seuil
        return [
            'D01 cle plateforme' => ['/cle-plateforme', ['can_manage_platform_key'], 'estSuperadmin', 2, 3],
            'D02 sauvegardes' => ['/sauvegardes', ['can_admin_portal'], 'estSuperadmin', 2, 3],
            'D04 scan CVE' => ['/scan-cve', ['can_scan_cve'], 'peutPlanifier', 1, 2],
            'D06 fail2ban' => ['/fail2ban', ['can_manage_fail2ban'], 'peutParc', 1, 2],
            'D07 serveurs' => ['/serveurs', ['can_admin_portal'], 'peutOublierCleHote', 2, 3],
        ];
    }

    /** @param  list<string>  $permissions */
    #[Test]
    #[DataProvider('indicateurs')]
    public function l_indicateur_suit_le_role(string $page, array $permissions, string $variable, int $sous, int $au): void
    {
        $this->poseLeParc(self::COMPTE);
        Schema::create('server_notes', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('machine_id');
            $t->string('author', 100);
            $t->text('content');
            $t->timestamp('created_at')->nullable();
        });

        $this->connecte($sous, $permissions)->get($page)->assertOk()->assertViewHas($variable, false);
        $this->connecte($au, $permissions)->get($page)->assertOk()->assertViewHas($variable, true);
    }

    #[Test]
    public function d05_les_frequences_d_audit_ne_partent_qu_a_l_administration(): void
    {
        $this->poseLeParc(self::COMPTE);

        $this->connecte(1, ['can_audit_ssh'])->get('/audit-ssh')->assertOk()->assertViewHas('frequences', []);
        $this->connecte(2, ['can_audit_ssh'])->get('/audit-ssh')->assertOk()
            ->assertViewHas('frequences', fn ($f) => is_array($f) && $f !== []);
    }

    /* ═══ L5-16 : le lien de soutien est traduit ════════════════════════════ */

    #[Test]
    public function le_lien_de_soutien_suit_la_langue(): void
    {
        $this->poseLeParc(self::COMPTE);

        // Le libelle etait ecrit en dur, en anglais, dans les deux langues.
        $this->connecte(1)->get('/cgu?lang=fr')->assertOk()
            ->assertSee('Offrir un café')->assertDontSee('Buy me a coffee');
        $this->connecte(1)->get('/cgu?lang=en')->assertOk()->assertSee('Buy me a coffee');
    }

    /* ═══ L5-17 : une base muette se journalise ═════════════════════════════ */

    #[Test]
    public function un_parc_illisible_est_journalise_et_non_tu(): void
    {
        // Aucune table `machines` : la lecture echoue.
        Log::spy();

        $this->assertSame([], app(Machines::class)->liste());
        $this->assertSame([], app(Machines::class)->etiquettes(2, self::COMPTE));

        Log::shouldHaveReceived('error')->with(\Mockery::pattern('/Machines::liste/'))->once();
        Log::shouldHaveReceived('error')->with(\Mockery::pattern('/Machines::etiquettes/'))->once();
    }

    /* ═══ L5-18 : le rapport ne porte plus les secrets ══════════════════════ */

    #[Test]
    public function le_rapport_ne_rend_ni_courriel_ni_secret_totp_et_garde_son_empreinte(): void
    {
        Schema::create('roles', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name');
        });
        Schema::create('users', function (Blueprint $t) {
            $t->increments('id');
            $t->string('name');
            $t->string('email')->nullable();
            $t->integer('role_id')->default(1);
            $t->tinyInteger('active')->default(1);
            $t->tinyInteger('sudo')->default(0);
            $t->text('totp_secret')->nullable();
            $t->dateTime('password_updated_at')->nullable();
            $t->dateTime('created_at')->nullable();
        });
        Schema::create('user_ssh_keys', function (Blueprint $t) {
            $t->increments('id');
            $t->integer('user_id');
            $t->text('cle');
            $t->dateTime('created_at')->nullable();
        });
        DB::table('roles')->insert(['id' => 1, 'name' => 'user']);
        DB::table('users')->insert([
            ['id' => 1, 'name' => 'avec-2fa', 'email' => 'a@example.com', 'totp_secret' => 'totp:sodium:SECRET'],
            ['id' => 2, 'name' => 'sans-2fa', 'email' => 'b@example.com', 'totp_secret' => null],
        ]);

        $conformite = $this->partialMock(Conformite::class, function ($m): void {
            $m->shouldReceive('serveurs')->andReturn([]);
            $m->shouldReceive('remediation')->andReturn([]);
            $m->shouldReceive('auditSsh')->andReturn([]);
            $m->shouldReceive('agentsSupervision')->andReturn([]);
            $m->shouldReceive('historiqueParefeu')->andReturn([]);
        });
        $rapport = $conformite->rapport('22/12/2026 10:00');

        $rendu = (string) json_encode($rapport['comptes']);
        $this->assertStringNotContainsString('SECRET', $rendu);
        $this->assertStringNotContainsString('example.com', $rendu);
        $parNom = collect($rapport['comptes'])->keyBy('name');
        $this->assertTrue($parNom['avec-2fa']->deux_facteurs);
        $this->assertFalse($parNom['sans-2fa']->deux_facteurs);
        $this->assertSame(1, $rapport['nbAvec2fa']);
        // L'empreinte (D-2) est INCHANGEE : calculee sur les lignes completes.
        $this->assertSame($conformite->empreinte([], $conformite->comptes(), [], '22/12/2026 10:00'), $rapport['empreinte']);
    }
}
