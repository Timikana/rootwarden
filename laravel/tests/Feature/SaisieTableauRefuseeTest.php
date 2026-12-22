<?php

namespace Tests\Feature;

use App\Support\Saisie;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Tests\TestCase;

/**
 * Audit 2026-11-24, BUG-PHP-11 — un tableau la ou un texte est attendu rend un
 * 422 qui le DIT, plus un 500.
 *
 * `?q[]=x` faisait arriver un tableau dans `(string) $requete->query('q')` :
 * « Array to string conversion », converti en `ErrorException` par le cadre.
 * Chaque route ci-dessous rendait 500 avant `App\Support\Saisie`.
 *
 * La reponse est demandee en JSON pour lire son MESSAGE : un 422 venu d'une
 * autre validation ne porterait pas ce texte, et le test passerait sans
 * mesurer le bon refus.
 */
class SaisieTableauRefuseeTest extends TestCase
{
    /** @return array<string, array{string, string, array<string, mixed>, int, list<string>}> */
    public static function routes(): array
    {
        return [
            'recherche (GET)'          => ['GET', '/recherche?q[]=x', [], 2, ['can_admin_portal']],
            'apercu cron (GET)'        => ['GET', '/scan-cve/apercu-cron?expr[]=x', [], 2, ['can_scan_cve']],
            'cle API'                  => ['POST', '/cles-api', ['nom' => ['x']], 3, []],
            'compte distant'           => ['POST', '/comptes-distants/7/classer', ['username' => ['x'], 'statut' => 'x'], 2, ['can_manage_remote_users']],
            'etiquette de serveur'     => ['POST', '/serveurs/7/etiquettes', ['etiquette' => ['x']], 2, ['can_admin_portal']],
            'courriel du profil'       => ['POST', '/profil/courriel', ['courriel' => ['x']], 1, []],
            'mot de passe du profil'   => ['POST', '/profil/mot-de-passe', ['current_password' => 'a', 'new_password' => ['x'], 'confirm_password' => 'x'], 1, []],
        ];
    }

    /**
     * @param  array<string, mixed>  $corps
     * @param  list<string>  $permissions
     */
    #[Test]
    #[DataProvider('routes')]
    public function un_tableau_rend_422_et_non_500(string $methode, string $uri, array $corps, int $role, array $permissions): void
    {
        $reponse = $this->connecte($role, $permissions)
            ->json($methode, $uri, $corps);

        $reponse->assertStatus(422);
        $reponse->assertJson(['message' => __('acces.saisie_invalide')]);
    }

    /* ═══ La regle seule ════════════════════════════════════════════════════ */

    #[Test]
    public function les_scalaires_sont_rendus_comme_le_faisait_le_cast(): void
    {
        foreach (['abc', '', null, 22, 1.5, true, false] as $v) {
            $this->assertSame((string) $v, Saisie::texte($v), var_export($v, true));
        }
    }

    #[Test]
    public function un_tableau_est_refuse_en_422(): void
    {
        try {
            Saisie::texte(['x']);
            $this->fail('un tableau doit etre refuse');
        } catch (HttpException $e) {
            $this->assertSame(422, $e->getStatusCode());
        }
    }

    /* ═══ L'inventaire ══════════════════════════════════════════════════════ */

    /**
     * Les sites laisses a d'AUTRES lots de correctifs, qui travaillent dans ces
     * fichiers au meme moment : les y corriger ici fabriquerait un conflit.
     * Une ligne se retire de cette liste quand son fichier passe a `Saisie`.
     *
     * VIDE depuis l'integration de l'audit du 2026-11-24 : les 18 sites laisses
     * (Auth/ 7, ComptesController 4, SupervisionController 7) sont passes a
     * `Saisie` une fois les lots concernes fusionnes. Ne pas la remplir pour
     * faire passer un nouveau cast : corriger le cast.
     *
     * @var list<string>
     */
    private const LAISSES_A_D_AUTRES_LOTS = [];

    private const CAST = '/\(string\)\s*\(?\$requete->(query|input)\(/';

    #[Test]
    public function aucun_cast_nu_ne_subsiste_hors_des_fichiers_laisses(): void
    {
        // TEMOIN : le motif doit reconnaitre les deux formes qu'il cherche. Un
        // motif casse rendrait zero partout et ce test passerait sans mesurer.
        $this->assertMatchesRegularExpression(self::CAST, "(string) \$requete->query('q', '')");
        $this->assertMatchesRegularExpression(self::CAST, "(string) (\$requete->input('x') ?? '')");

        $restants = [];
        $fichiers = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(app_path()));
        foreach ($fichiers as $f) {
            if ($f->getExtension() !== 'php') {
                continue;
            }
            $relatif = str_replace(app_path() . '/', '', $f->getPathname());
            foreach (self::LAISSES_A_D_AUTRES_LOTS as $prefixe) {
                if (str_starts_with($relatif, $prefixe)) {
                    continue 2;
                }
            }
            // Le CODE seul : un commentaire qui cite le defaut (celui de
            // `Saisie.php`, par exemple) n'est pas un site. Chaque commentaire
            // est remplace par ses fins de ligne, pour garder les numeros.
            $code = '';
            foreach (token_get_all((string) file_get_contents($f->getPathname())) as $j) {
                $code .= is_array($j)
                    ? (in_array($j[0], [T_COMMENT, T_DOC_COMMENT], true) ? str_repeat("\n", substr_count($j[1], "\n")) : $j[1])
                    : $j;
            }
            foreach (explode("\n", $code) as $n => $ligne) {
                if (preg_match(self::CAST, $ligne)) {
                    $restants[] = $relatif . ':' . ($n + 1);
                }
            }
        }

        $this->assertSame([], $restants,
            'un `(string)` sur une valeur de requete rend 500 pour `?x[]=` : passer par App\\Support\\Saisie::texte');
    }
}
