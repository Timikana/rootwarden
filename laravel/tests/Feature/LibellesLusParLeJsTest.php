<?php

namespace Tests\Feature;

use App\Services\ComptesDistants;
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
        $html = $this->connecte($role, [$permission])->get($url)->assertOk()->getContent();
        $motif = '#<script id="' . preg_quote($idBloc, '#') . '" type="application/json">(.*?)</script>#s';
        $this->assertSame(1, preg_match($motif, $html, $m), "bloc $idBloc absent de $url");

        return json_decode($m[1], true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, array{string, int, string, string, string, string}> */
    public static function ecrans(): array
    {
        return [
            'cles-ssh' => ['/cles-ssh', 1, 'can_deploy_keys', 'ssh-libelles', 'public/js/cles-ssh.js', 'L'],
            'comptes-distants' => ['/comptes-distants', 2, 'can_manage_remote_users', 'distants-libelles',
                'public/js/comptes-distants.js', 'libelles'],
        ];
    }

    #[Test]
    #[DataProvider('ecrans')]
    public function chaque_libelle_lu_par_le_script_est_rendu(string $url, int $role, string $permission,
                                                           string $idBloc, string $script, string $objet): void
    {
        $libelles = $this->libellesDeLaPage($url, $role, $permission, $idBloc);
        preg_match_all('/\b' . $objet . '\.([A-Za-z_]+)/', file_get_contents(base_path($script)), $lus);
        $this->assertNotEmpty($lus[1], "aucune lecture de $objet.* dans $script");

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
