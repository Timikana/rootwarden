<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit 2026-11-24, INJ-5 / INF-15 — `script-src 'self'` est APPLIQUEE, et
 * aucune vue ne porte ce qu'elle bloquerait.
 *
 * Les deux moities vont ensemble : appliquer la politique sans vider les vues
 * casse le theme, l'impression et quatre selecteurs ; vider les vues sans
 * appliquer la politique ne protege de rien. Et la seconde moitie se perime en
 * silence — un `onclick=` ajoute demain ne casse aucun test fonctionnel, il
 * rend juste un bouton mort en production. D'ou ce fichier.
 *
 * Les vues sont lues par l'analyseur HTML5 de PHP 8.4 (`Dom\HTMLDocument`) et
 * non par une expression reguliere : un attribut se reconnait a sa POSITION
 * dans une balise, pas a sa ressemblance avec `on…=` dans un commentaire.
 */
class CspScriptsTest extends TestCase
{
    /** Les types qu'un navigateur EXECUTE. `application/json` n'en est pas. */
    private const TYPES_EXECUTES = ['', 'text/javascript', 'application/javascript', 'module'];

    /**
     * Ce que `script-src 'self'` bloquerait dans un source Blade.
     *
     * @return list<string>
     */
    private function bloques(string $source): array
    {
        // Un commentaire Blade n'est jamais rendu, mais il n'est pas un
        // commentaire HTML : l'analyseur y lirait des balises.
        $source = (string) preg_replace('/\{\{--.*?--\}\}/s', '', $source);
        $doc = \Dom\HTMLDocument::createFromString($source, LIBXML_NOERROR);
        $trouves = [];
        foreach ($doc->querySelectorAll('*') as $el) {
            $nom = strtolower($el->localName);
            if ($nom === 'script' && ! $el->hasAttribute('src')
                && in_array(strtolower(trim((string) $el->getAttribute('type'))), self::TYPES_EXECUTES, true)) {
                $trouves[] = 'script en ligne';
            }
            foreach ($el->attributes as $attr) {
                $a = strtolower($attr->name);
                if (str_starts_with($a, 'on')) {
                    $trouves[] = 'gestionnaire ' . $a;
                }
                if (in_array($a, ['href', 'src', 'action', 'formaction'], true)
                    && str_starts_with(strtolower(ltrim($attr->value)), 'javascript:')) {
                    $trouves[] = 'url javascript:';
                }
            }
        }

        return $trouves;
    }

    #[Test]
    public function l_analyse_reconnait_ce_qu_elle_cherche(): void
    {
        // TEMOIN, dans la syntaxe Blade REELLE des vues : des directives dans
        // la balise, un `@json` dans un bloc de donnees. Une analyse qui ne
        // verrait rien ici rendrait zero partout et ferait passer le test.
        $source = <<<'BLADE'
            @extends('layouts.portail')
            <select name="m" @disabled(count($c) === 0) onchange="this.form.submit()">
                @foreach ($l as $x)<option value="{{ $x }}" @selected($x === 1)>{{ $x }}</option>@endforeach
            </select>
            <script>var a = 1;</script>
            <script id="d" type="application/json">@json($libelles)</script>
            <script src="/js/x.js"></script>
            <a href="javascript:void(0)">x</a>
            {{-- <b onclick="commentaire()"> --}}
            BLADE;

        $trouves = $this->bloques($source);
        sort($trouves);
        $this->assertSame(['gestionnaire onchange', 'script en ligne', 'url javascript:'], $trouves);
    }

    #[Test]
    public function aucune_vue_ne_porte_ce_que_la_csp_bloque(): void
    {
        $fautes = [];
        $lus = 0;
        $fichiers = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(resource_path('views')));
        foreach ($fichiers as $f) {
            if (! str_ends_with($f->getFilename(), '.blade.php')) {
                continue;
            }
            $lus++;
            $relatif = str_replace(resource_path('views') . '/', '', $f->getPathname());
            foreach ($this->bloques((string) file_get_contents($f->getPathname())) as $quoi) {
                $fautes[] = "$relatif : $quoi";
            }
        }

        $this->assertGreaterThan(50, $lus, 'le parcours ne lit pas les vues : il ne mesure rien');
        $this->assertSame([], $fautes,
            "`script-src 'self'` bloquerait ces elements : les deplacer dans public/js "
            . '(voir public/js/socle.js pour les comportements communs)');
    }

    #[Test]
    public function la_csp_appliquee_interdit_le_script_en_ligne(): void
    {
        $conf = (string) file_get_contents(base_path('apache-securite.conf'));
        $this->assertSame(1, preg_match_all(
            '/^Header always set Content-Security-Policy "([^"]*)"/m', $conf, $m),
            'une et une seule CSP APPLIQUEE (la ligne Report-Only ne compte pas)');
        $csp = $m[1][0];

        $this->assertMatchesRegularExpression("/(^|;)\s*script-src 'self'\s*(;|$)/", $csp);
        // `'unsafe-*'` interdit partout SAUF dans `style-src` : depuis l'audit n°2,
        // `default-src 'self'` s'applique aussi aux styles, et les vues portent
        // encore des attributs `style=` (ecart CSP-05 documente dans
        // apache-securite.conf). Ce qui protege de l'EXECUTION reste strict.
        foreach (array_map('trim', explode(';', $csp)) as $directive) {
            if (str_starts_with($directive, 'style-src')) {
                $this->assertStringNotContainsString('unsafe-eval', $directive);
                continue;
            }
            $this->assertStringNotContainsString('unsafe-', $directive, "directive trop permissive : $directive");
        }
        // Audit n°2 (L6-16, L7-11) : `default-src 'self'` et `base-uri 'none'`.
        foreach (["default-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "object-src 'none'", "form-action 'self'"] as $d) {
            $this->assertStringContainsString($d, $csp, "directive perdue : $d");
        }
    }

    /**
     * Audit n°2, P07 : les directives qui SURCHARGENT `script-src` pour une
     * famille d'elements. Un `script-src-elem 'self' https://cdn.example.com`
     * ajoute apres `script-src 'self'` rouvre le chargement de scripts tiers
     * sans toucher a la directive que le test precedent lit.
     *
     * @return list<string> les surcharges qui elargissent
     */
    private function surchargesElargies(string $csp): array
    {
        $fautes = [];
        foreach (explode(';', $csp) as $directive) {
            $mots = preg_split('/\s+/', trim($directive)) ?: [];
            $nom = strtolower((string) array_shift($mots));
            if (! in_array($nom, ['script-src-elem', 'script-src-attr', 'default-src', 'script-src'], true)) {
                continue;
            }
            $sources = array_values(array_filter($mots, fn ($m) => $m !== ''));
            if ($sources !== ["'self'"] && $sources !== ["'none'"]) {
                // `default-src` n'agit sur les scripts qu'a defaut de `script-src`,
                // qui est exige plus haut : on ne le juge que s'il est seul.
                if ($nom === 'default-src' && preg_match("/(^|;)\s*script-src\s/", $csp)) {
                    continue;
                }
                $fautes[] = trim($directive);
            }
        }

        return $fautes;
    }

    #[Test]
    public function aucune_directive_n_elargit_script_src(): void
    {
        // TEMOINS : la surcharge forgee de l'audit est vue, la politique sobre ne l'est pas.
        $this->assertSame(["script-src-elem 'self' https://cdn.example.com"],
            $this->surchargesElargies("script-src 'self'; script-src-elem 'self' https://cdn.example.com"));
        $this->assertSame(["script-src-attr 'unsafe-inline'"],
            $this->surchargesElargies("script-src 'self'; script-src-attr 'unsafe-inline'"));
        $this->assertSame([], $this->surchargesElargies("frame-ancestors 'none'; script-src 'self'; script-src-attr 'none'"));

        $conf = (string) file_get_contents(base_path('apache-securite.conf'));
        $this->assertSame(1, preg_match_all(
            '/^Header always set Content-Security-Policy "([^"]*)"/m', $conf, $m));
        $this->assertSame([], $this->surchargesElargies($m[1][0]),
            'une directive de la CSP appliquee rouvre les scripts au-dela de \'self\'');
    }

    /**
     * Audit n°2, P06 : CE QUE LA CSP BLOQUERAIT, POSE PAR LE JS. Les vues sont
     * lues plus haut ; un `setAttribute('onclick', ...)` ou un gabarit HTML
     * portant `onclick=` dans public/js donnerait un bouton mort en production
     * sans qu'aucune vue ne change.
     *
     * @return list<string>
     */
    private function gestionnairesPosesParLeJs(string $source): array
    {
        $trouves = [];
        if (preg_match_all('/setAttribute(?:NS)?\s*\(\s*(?:[^,]+,\s*)?([\'"`])on[a-z]+\1/i', $source, $m)) {
            foreach ($m[0] as $x) { $trouves[] = $x; }
        }
        // Un gabarit HTML (chaine) qui porte un attribut `on...=`.
        if (preg_match_all('/<[a-z][^<>]*\son[a-z]+\s*=/i', $source, $m)) {
            foreach ($m[0] as $x) { $trouves[] = $x; }
        }

        return $trouves;
    }

    #[Test]
    public function aucun_script_ne_pose_de_gestionnaire_en_ligne(): void
    {
        $this->assertCount(1, $this->gestionnairesPosesParLeJs("a.setAttribute('onclick', 'x()');"), 'temoin setAttribute');
        $this->assertCount(1, $this->gestionnairesPosesParLeJs('z.innerHTML = \'<b onmouseover="x()">\';'), 'temoin gabarit');
        $this->assertCount(0, $this->gestionnairesPosesParLeJs("a.setAttribute('data-rw', 'x'); a.onclick = f;"), 'temoin sain');

        $fautes = [];
        $lus = 0;
        foreach (glob(public_path('js/*.js')) ?: [] as $f) {
            $lus++;
            foreach ($this->gestionnairesPosesParLeJs((string) file_get_contents($f)) as $x) {
                $fautes[] = basename($f) . ' : ' . $x;
            }
        }
        $this->assertGreaterThan(30, $lus, 'le parcours ne lit pas public/js');
        $this->assertSame([], $fautes);
    }

    /**
     * Audit n°2, L6-17 : un script servi sans `?v=` peut rester masque par le
     * cache du navigateur apres un correctif — y compris un correctif de
     * securite. Toute balise `<script src>` d'une vue porte sa version.
     */
    #[Test]
    public function chaque_script_des_vues_porte_sa_version_de_cache(): void
    {
        $fautes = [];
        $vus = 0;
        $fichiers = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator(resource_path('views')));
        foreach ($fichiers as $f) {
            if (! str_ends_with($f->getFilename(), '.blade.php')) {
                continue;
            }
            $source = (string) file_get_contents($f->getPathname());
            if (! preg_match_all('/<script\b[^>]*\bsrc="([^"]*)"/i', $source, $m)) {
                continue;
            }
            foreach ($m[1] as $src) {
                $vus++;
                if (! preg_match('/\?v=\{\{.*filemtime\(public_path\(/', $src)) {
                    $fautes[] = str_replace(resource_path('views') . '/', '', $f->getPathname()) . ' : ' . $src;
                }
            }
        }
        $this->assertGreaterThan(40, $vus, 'le parcours ne trouve pas les balises script');
        $this->assertSame([], $fautes, 'script sans version de cache (`?v={{ filemtime(...) }}`)');
    }

    #[Test]
    public function le_socle_est_charge_en_tete_bloquant_par_les_deux_gabarits(): void
    {
        $tete = (string) file_get_contents(resource_path('views/composants/theme-tete.blade.php'));
        $this->assertSame(1, preg_match('#<script src="/js/socle\.js[^"]*"([^>]*)>#', $tete, $m),
            'le gabarit ne charge plus public/js/socle.js');
        // Ni `defer` ni `async` : le theme doit etre pose AVANT le premier rendu.
        $this->assertDoesNotMatchRegularExpression('/\b(defer|async)\b/', $m[1]);

        foreach (['layouts/portail', 'layouts/socle'] as $gabarit) {
            $source = (string) file_get_contents(resource_path("views/$gabarit.blade.php"));
            $tete = substr($source, 0, (int) strpos($source, '</head>'));
            $this->assertStringContainsString("@include('composants.theme-tete')", $tete,
                "$gabarit ne charge pas le socle dans son <head>");
        }
    }

    #[Test]
    public function chaque_attribut_de_comportement_a_son_ecouteur(): void
    {
        /*
         * Un attribut pose dans une vue et que `socle.js` n'ecoute pas donne un
         * bouton MORT, sans erreur nulle part. On relie donc les deux bouts.
         */
        $socle = (string) file_get_contents(public_path('js/socle.js'));
        $vues = [
            'data-soumet-au-changement' => ['acces-sftp', 'politiques'],
            'data-sans-envoi'           => ['cles-ssh', 'mises-a-jour', 'tickets'],
            'data-imprime'              => ['rapport-conformite'],
        ];
        foreach ($vues as $attribut => $pages) {
            $this->assertStringContainsString("[$attribut]", $socle, "socle.js n'ecoute pas $attribut");
            foreach ($pages as $page) {
                $this->assertStringContainsString($attribut,
                    (string) file_get_contents(resource_path("views/$page.blade.php")),
                    "$page ne porte plus $attribut");
            }
        }
        $this->assertStringContainsString('[data-rw="theme-bascule"]', $socle);
    }
}
