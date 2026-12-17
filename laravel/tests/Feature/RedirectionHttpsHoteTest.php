<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * Audit 2026-11-24, INJ-5 — la redirection HTTP -> HTTPS ne recopie l'en-tete
 * `Host` du client que s'il a la forme d'un hote ; sinon, `${SERVER_NAME}`.
 *
 * Le motif est LU dans `apache-ssl.conf.tmpl` et execute par PCRE, le moteur
 * d'Apache : le test porte sur la ligne servie, pas sur une copie.
 *
 * Mesure au banc (Apache de l'image, conteneur sans reseau), avant -> apres :
 *     Host: [2001:db8::1]:8080   https://[2001:8443/…        -> https://[2001:db8::1]:8443/…
 *     Host: mau_vais.example     https://mau_vais.example:… -> https://<SERVER_NAME>:…
 *     HTTP/1.0 sans Host         404 servi EN CLAIR          -> 301 vers <SERVER_NAME>
 */
class RedirectionHttpsHoteTest extends TestCase
{
    private function gabarit(): string
    {
        return (string) file_get_contents(base_path('apache-ssl.conf.tmpl'));
    }

    private function motifHote(): string
    {
        $this->assertSame(1, preg_match_all('/^\s*RewriteCond %\{HTTP_HOST\} (\S+)\s*$/m', $this->gabarit(), $m),
            'une et une seule condition sur HTTP_HOST dans le vhost de redirection');

        return '#' . str_replace('#', '\#', $m[1][0]) . '#';
    }

    /** @return array<string, array{string, ?string}> hote recu => hote recopie (null = repli) */
    public static function hotes(): array
    {
        return [
            'nom et port'           => ['portail.example:8080', 'portail.example'],
            'nom seul'              => ['localhost', 'localhost'],
            'IPv4 et port'          => ['192.0.2.10:8080', '192.0.2.10'],
            'IPv6 et port'          => ['[2001:db8::1]:8080', '[2001:db8::1]'],
            'IPv6 seule'            => ['[::1]', '[::1]'],
            'soulignement'          => ['mau_vais.example', null],
            'tiret en bord'         => ['-mauvais.example', null],
            'etiquette de 64'       => [str_repeat('a', 64) . '.example', null],
            'barre oblique'         => ['a.example/x', null],
            'port non numerique'    => ['a.example:80x', null],
            'deux ports'            => ['a.example:80:81', null],
        ];
    }

    #[Test]
    #[DataProvider('hotes')]
    public function seul_un_hote_bien_forme_est_recopie(string $recu, ?string $attendu): void
    {
        $ok = preg_match($this->motifHote(), $recu, $m);
        $this->assertNotFalse($ok, 'le motif du gabarit ne compile pas sous PCRE');

        $this->assertSame($attendu, $ok === 1 ? $m[1] : null);
    }

    #[Test]
    public function un_hote_refuse_retombe_sur_le_nom_configure(): void
    {
        // La regle de repli doit SUIVRE la regle conditionnelle : sans elle, une
        // requete au `Host` refuse serait servie en clair au lieu d'etre
        // redirigee.
        $vhost80 = substr($this->gabarit(), 0, (int) strpos($this->gabarit(), '<VirtualHost *:443>'));
        $regles = preg_match_all('/^\s*RewriteRule (.+)$/m', $vhost80, $m);
        $this->assertSame(2, $regles, 'deux regles : l\'hote recopie, puis le repli');
        $this->assertStringContainsString('https://%1:${LARAVEL_HTTPS_PORT}/', $m[1][0]);
        $this->assertStringContainsString('https://${SERVER_NAME}:${LARAVEL_HTTPS_PORT}/', $m[1][1]);
    }
}
