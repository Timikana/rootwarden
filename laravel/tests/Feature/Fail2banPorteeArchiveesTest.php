<?php

namespace Tests\Feature;

use App\Services\Fail2ban;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * UNE MACHINE ARCHIVEE N'EST PLUS UNE CIBLE DES GESTES DE PARC (audit n°2, L2-16).
 *
 * Le backend ecarte desormais les machines archivees de `install_all` et de
 * `ban_all` (`_NON_ARCHIVEE`). La portee que le portail affiche AVANT le geste
 * doit annoncer le meme parc : sinon l'ecran nomme une machine que le geste
 * n'atteindra pas, et le total n'est plus celui du geste.
 *
 * Mesure dans les deux sens : la machine archivee disparait, la machine en
 * service, dans le meme etat fail2ban, reste (temoin).
 */
class Fail2banPorteeArchiveesTest extends TestCase
{
    use ParcDeTest;

    private const ARCHIVEE = 3;

    protected function setUp(): void
    {
        parent::setUp();
        $this->poseLeParc(self::COMPTE);
        DB::table('machines')->insert(['id' => self::ARCHIVEE, 'name' => 'srv-archivee',
            'ip' => '192.0.2.3', 'lifecycle_status' => 'archived']);
        DB::table('user_machine_access')->insert(['user_id' => self::COMPTE, 'machine_id' => self::ARCHIVEE]);
    }

    /** @param list<array{id:int}> $cibles @return list<int> */
    private static function ids(array $cibles): array
    {
        return array_map(static fn (array $c) => $c['id'], $cibles);
    }

    #[Test]
    public function une_machine_archivee_sans_fail2ban_n_est_pas_a_installer(): void
    {
        // Aucune ligne fail2ban_status : les trois machines sont « jamais relevees ».
        $portee = app(Fail2ban::class)->portee(self::COMPTE, 2);

        $this->assertNotContains(self::ARCHIVEE, self::ids($portee['installer']));
        $this->assertContains(self::A_MOI, self::ids($portee['installer']));
    }

    #[Test]
    public function une_machine_archivee_ou_fail2ban_tourne_n_est_pas_a_bannir(): void
    {
        DB::table('fail2ban_status')->insert([
            ['server_id' => self::A_MOI, 'installed' => 1, 'running' => 1],
            ['server_id' => self::ARCHIVEE, 'installed' => 1, 'running' => 1],
        ]);

        $portee = app(Fail2ban::class)->portee(self::COMPTE, 2);

        $this->assertSame([self::A_MOI], self::ids($portee['bannir']));
    }

    #[Test]
    public function le_parc_annonce_ne_compte_pas_la_machine_archivee(): void
    {
        $this->assertSame(2, app(Fail2ban::class)->portee(self::COMPTE, 2)['parc']);
    }

    #[Test]
    public function le_parc_d_un_role_1_ne_compte_pas_sa_machine_archivee(): void
    {
        // Les deux machines attribuees au compte : `srv-a-moi` et l'archivee.
        $portee = app(Fail2ban::class)->portee(self::COMPTE, 1);

        $this->assertSame(1, $portee['parc']);
        $this->assertSame([self::A_MOI], self::ids($portee['installer']));
    }
}
