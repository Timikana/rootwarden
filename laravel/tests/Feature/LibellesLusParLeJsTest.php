<?php

namespace Tests\Feature;

use App\Services\ComptesDistants;
use App\Services\JournalAudit;
use App\Services\Permissions;
use App\Services\Comptes;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * UN LIBELLE QUE LE JS LIT DOIT ETRE DANS LA PAGE (audit n°2, suites des lots C et D).
 *
 * Les ecrans composent leurs messages en JS a partir d'un bloc JSON que le
 * controleur rend. Une cle lue par le script et absente du bloc ne casse rien
 * de visible : elle rend `undefined`, et le script retombe sur une chaine vide
 * ou sur « motif inconnu ». C'est le defaut mesure ici, sur la PAGE RENDUE :
 *
 * - `/cles-ssh` : `cles-ssh.js` lit `L.err_reseau` quand la reponse n'arrive
 *   pas ; le controleur ne le rendait pas, la zone de message restait vide.
 * - `/comptes-distants` : le backend refuse desormais un nom tout en
 *   majuscules (`nom_reserve`, un alias sudoers) ; sans libelle, l'ecran le
 *   disait « motif non reconnu ».
 */
class LibellesLusParLeJsTest extends TestCase
{
    use ParcDeTest;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
    }

    /** @return array<string, mixed> */
    private function libellesDeLaPage(string $url, int $role, string $permission, string $idBloc): array
    {
        // L'inventaire des comptes distants vit dans des tables que ce parc ne
        // pose pas ; seuls les libelles sont mesures ici.
        $this->instance(ComptesDistants::class, $this->createStub(ComptesDistants::class));
        $journal = $this->createStub(JournalAudit::class);
        $journal->method('filtres')->willReturn(['utilisateur' => '', 'action' => '', 'du' => '', 'au' => '']);
        $this->instance(JournalAudit::class, $journal);
        $this->instance(Permissions::class, $this->createStub(Permissions::class));
        $this->instance(Comptes::class, $this->createStub(Comptes::class));
        $html = $this->connecte($role, [$permission])->get($url)->assertOk()->getContent();
        $motif = '#<script id="' . preg_quote($idBloc, '#') . '" type="application/json">(.*?)</script>#s';
        $this->assertSame(1, preg_match($motif, $html, $m), "bloc $idBloc absent de $url");

        return json_decode($m[1], true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, array{string, int, string, string, string, string}> */
    public static function ecrans(): array
    {
        return [
            'cles-ssh' => ['/cles-ssh', 1, 'can_deploy_keys', 'ssh-libelles', 'public/js/cles-ssh.js', '/\bL\.([A-Za-z_]+)/'],
            'comptes-distants' => ['/comptes-distants', 2, 'can_manage_remote_users', 'distants-libelles',
                'public/js/comptes-distants.js', '/\blibelles\.([A-Za-z_]+)/'],
            'journal-audit' => ['/journal-audit', 2, 'can_admin_portal', 'audit-libelles',
                'public/js/journal-audit.js', '/\bL\.([A-Za-z_]+)/'],
            'permissions' => ['/permissions', 3, 'can_admin_portal', 'perms-libelles', 'public/js/permissions.js', '/\bL\.([A-Za-z_]+)/'],
            'derive-config' => ['/derive-config', 2, 'can_view_compliance', 'drift-libelles',
                'public/js/derive-config.js', '/\blibelles\.([A-Za-z_]+)/'],
            // Audit n°3 : ces deux ilots sont composes a la main dans la vue.
            'mises-a-jour' => ['/mises-a-jour', 1, 'can_update_linux', 'maj-libelles',
                'public/js/mises-a-jour.js', '/\blibelles\.([a-z_]+)/'],
            'mises-a-jour, planification' => ['/mises-a-jour', 1, 'can_update_linux', 'maj-planif-libelles',
                'public/js/mises-a-jour.js', '/\bplanif\.([a-z_]+)/'],
            'audit-ssh' => ['/audit-ssh', 2, 'can_audit_ssh', 'audit-ssh-libelles',
                'public/js/audit-ssh.js', "/\\bt\\('([a-z_]+)'/"],
            'cles distantes' => ['/comptes-distants/1/cles/deploy', 2, 'can_manage_remote_users',
                'distants-cles-libelles', 'public/js/distants-cles.js', "/\\bt\\('([A-Za-z_]+)'\\)/"],
        ];
    }

    /**
     * Les cles que les ecrans liront apres l'audit n°2 (scripts du lot
     * ecrans) : chacune doit etre DANS l'ilot de sa page, traduite, et porter
     * les parametres que le script remplit. Absente, le script retombe sur
     * l'ancienne phrase — un « rien n'a ete modifie » sur un etat inconnu.
     *
     * @return array<string, array{string, int, string, string, string, string, list<string>}>
     */
    public static function clesAttendues(): array
    {
        return [
            'distants geste incertain' => ['/comptes-distants', 2, 'can_manage_remote_users', 'distants-libelles',
                'geste_incertain', 'distants.geste_incertain', []],
            'distants nom reserve' => ['/comptes-distants', 2, 'can_manage_remote_users', 'distants-libelles',
                'motif_nom_reserve', 'distants.motif_nom_reserve', []],
            'cle distante incertaine' => ['/comptes-distants/1/cles/deploy', 2, 'can_manage_remote_users', 'distants-cles-libelles',
                'incertain', 'distants.cle_incertain', []],
            'cles ssh reseau' => ['/cles-ssh', 1, 'can_deploy_keys', 'ssh-libelles', 'err_reseau', 'ssh.err_reseau', []],
            'permissions incertain' => ['/permissions', 3, 'can_admin_portal', 'perms-libelles',
                'err_incertain', 'perms.err_incertain', [':statut']],
            'audit sans cle' => ['/journal-audit', 2, 'can_admin_portal', 'audit-libelles', 'sans_cle', 'audit.sans_cle', []],
            'audit purge' => ['/journal-audit', 2, 'can_admin_portal', 'audit-libelles',
                'verif_purge', 'audit.verif_purge', [':ligne']],
            'audit ancre alteree' => ['/journal-audit', 2, 'can_admin_portal', 'audit-libelles',
                'ancre_alteree', 'audit.ancre_alteree', [':ligne', ':type', ':attendu', ':trouve']],
            'derive bilan' => ['/derive-config', 2, 'can_view_compliance', 'drift-libelles',
                'scan_bilan', 'drift.scan_bilan', [':scannees', ':machines', ':categories']],
        ];
    }

    #[Test]
    #[DataProvider('clesAttendues')]
    public function la_cle_est_dans_l_ilot_de_sa_page(string $url, int $role, string $permission, string $idBloc,
                                                     string $cle, string $cleLangue, array $parametres): void
    {
        $libelles = $this->libellesDeLaPage($url, $role, $permission, $idBloc);

        $this->assertArrayHasKey($cle, $libelles);
        $this->assertSame(__($cleLangue), $libelles[$cle]);
        $this->assertNotSame($cleLangue, $libelles[$cle], 'cle non traduite');
        foreach ($parametres as $parametre) {
            $this->assertStringContainsString($parametre, $libelles[$cle]);
        }
    }

    #[Test]
    public function graylog_rend_tout_son_catalogue_dont_les_gabarits_refuses(): void
    {
        // La vue Graylog pose `__('graylog')` entier : la cle y est des qu'elle
        // est au catalogue. Mesure sur le catalogue, dans les deux langues.
        foreach (['fr', 'en'] as $langue) {
            $texte = __('graylog.gabarits_echec', [], $langue);
            $this->assertNotSame('graylog.gabarits_echec', $texte);
            $this->assertStringContainsString(':noms', $texte);
        }
    }

    #[Test]
    #[DataProvider('ecrans')]
    public function chaque_libelle_lu_par_le_script_est_rendu(string $url, int $role, string $permission,
                                                           string $idBloc, string $script, string $lecture): void
    {
        $libelles = $this->libellesDeLaPage($url, $role, $permission, $idBloc);
        preg_match_all($lecture, file_get_contents(base_path($script)), $lus);
        $this->assertNotEmpty($lus[1], "aucune lecture $lecture dans $script");

        $this->assertSame([], array_values(array_diff(array_unique($lus[1]), array_keys($libelles))));
    }

    #[Test]
    public function l_erreur_reseau_des_cles_ssh_est_traduite(): void
    {
        $libelles = $this->libellesDeLaPage('/cles-ssh', 1, 'can_deploy_keys', 'ssh-libelles');

        $this->assertSame("Erreur réseau : la réponse n'est pas parvenue.", $libelles['err_reseau'] ?? null);
    }

    #[Test]
    public function le_motif_nom_reserve_des_comptes_distants_est_traduit(): void
    {
        $libelles = $this->libellesDeLaPage('/comptes-distants', 2, 'can_manage_remote_users', 'distants-libelles');

        $this->assertSame(__('distants.motif_nom_reserve'), $libelles['motif_nom_reserve'] ?? null);
        $this->assertStringContainsString('ALL', $libelles['motif_nom_reserve']);
    }

    /* ═══ L'aide du prereglage read_logs decrit la liste fermee ═══════════ */

    /** @return array<string, array{string}> */
    public static function langues(): array
    {
        return ['fr' => ['fr'], 'en' => ['en']];
    }

    #[Test]
    #[DataProvider('langues')]
    public function l_aide_read_logs_nomme_chaque_fichier_et_chaque_forme_de_journalctl(string $langue): void
    {
        $aide = __('politiques.aide_read_logs', [], $langue);

        foreach (['syslog', 'messages', 'auth.log', 'kern.log', 'daemon.log', 'dpkg.log',
                  '--no-pager', '-n 200', '-b', '-k', '-f'] as $element) {
            $this->assertStringContainsString($element, $aide);
        }
        // L'ancienne aide annoncait tout /var/log : ce n'est plus vrai.
        $this->assertStringNotContainsString('under /var/log', $aide);
        $this->assertStringNotContainsString('sous /var/log', $aide);
    }

    /* ═══ GeoIP : le panneau dit le service reellement appele ═════════════ */

    #[Test]
    #[DataProvider('langues')]
    public function le_panneau_geoip_nomme_ipwho_is_et_le_tiers(string $langue): void
    {
        $conf = __('fail2ban.geo_conf_texte', ['ip' => '203.0.113.7'], $langue);
        $off = __('fail2ban.geo_off_texte', [], $langue);

        foreach ([$conf, $off] as $texte) {
            $this->assertStringContainsString('ipwho.is', $texte);
            $this->assertStringNotContainsString('ip-api', $texte);
        }
        // Le transport n'est plus en clair : l'ecran ne doit plus le dire.
        $this->assertDoesNotMatchRegularExpression('/\(HTTP\)|en clair|clear text/i', $conf);
        $this->assertStringContainsString('203.0.113.7', $conf);
        // Eteint, il dit ce que l'activer enverrait, et a qui.
        $this->assertMatchesRegularExpression('/GEOIP_ENABLED=true/', $off);
        $this->assertMatchesRegularExpression($langue === 'fr' ? '/service tiers/' : '/third-party/', $off);
    }
}
