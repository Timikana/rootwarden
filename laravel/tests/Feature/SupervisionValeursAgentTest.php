<?php

namespace Tests\Feature;

use App\Services\Supervision;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * SEC-PY-2 / INJ-6 (audit 2026-11-24) : une valeur ecrite dans le fichier de
 * l'agent tient sur UNE ligne, et un serveur est une liste d'hotes.
 *
 * Le portail ecrit `supervision_config` et `supervision_metadata_profiles`
 * DIRECTEMENT : la garde posee au backend ne le couvre pas. Un saut de ligne
 * dans les metadonnees d'un profil devenait, au deploiement suivant, la
 * directive `AllowKey=system.run[*]` dans `zabbix_agent2.conf` — l'execution de
 * commandes par l'agent.
 *
 * La propriete mesuree est l'ABSENCE D'ECRITURE : le service n'est jamais
 * appele pour une valeur refusee, et il l'est pour une valeur conforme.
 */
class SupervisionValeursAgentTest extends TestCase
{
    private const INJECTION = "linux\nAllowKey=system.run[*]";

    /** @return array<string, array{string, string}> */
    public static function profilsRefuses(): array
    {
        return [
            'metadonnees multiligne' => ['host_metadata', self::INJECTION],
            'serveur multiligne' => ['zabbix_server', "10.0.0.1\nAllowKey=system.run[*]"],
            'serveur actif multiligne' => ['zabbix_server_active', "10.0.0.1\rAllowKey=x"],
            'mandataire multiligne' => ['zabbix_proxy', "10.0.0.1\nAllowKey=x"],
            'serveur qui n est pas une liste d hotes' => ['zabbix_server', '10.0.0.1 UserParameter=x'],
        ];
    }

    #[Test]
    #[DataProvider('profilsRefuses')]
    public function un_profil_non_conforme_n_est_pas_ecrit(string $champ, string $valeur): void
    {
        $supervision = $this->createMock(Supervision::class);
        $supervision->expects($this->never())->method('enregistreProfil');
        $this->instance(Supervision::class, $supervision);

        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils', ['plateforme' => 'zabbix', 'name' => 'Profil1', $champ => $valeur])
            ->assertRedirect('/supervision')
            ->assertSessionHas('superv_profil_erreur');
    }

    #[Test]
    public function temoin_un_profil_conforme_est_ecrit(): void
    {
        $supervision = $this->createMock(Supervision::class);
        $supervision->expects($this->once())->method('enregistreProfil')->willReturn('ok');
        $this->instance(Supervision::class, $supervision);

        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/profils', [
                'plateforme' => 'zabbix', 'name' => 'Profil1', 'host_metadata' => 'linux web',
                'zabbix_server' => '10.0.0.1, 192.0.2.0/24, zbx.example.com',
                'zabbix_server_active' => 'zbx-a.example.com:10051;zbx-b.example.com:10051',
            ])
            ->assertRedirect('/supervision')
            ->assertSessionMissing('superv_profil_erreur');
    }

    /** @return array<string, array{string, string}> */
    public static function configurationsRefusees(): array
    {
        return [
            'modele de metadonnees' => ['host_metadata_template', self::INJECTION],
            'serveur' => ['zabbix_server', "10.0.0.1\nAllowKey=system.run[*]"],
            'serveur actif' => ['zabbix_server_active', "10.0.0.1\nAllowKey=system.run[*]"],
            'motif de nom' => ['hostname_pattern', "{machine.name}\nAllowKey=x"],
            'identite psk' => ['tls_psk_identity', "id\nAllowKey=x"],
            'identite psk trop longue' => ['tls_psk_identity', str_repeat('x', 129)],
        ];
    }

    #[Test]
    #[DataProvider('configurationsRefusees')]
    public function une_configuration_non_conforme_n_est_pas_ecrite(string $champ, string $valeur): void
    {
        $supervision = $this->createMock(Supervision::class);
        $supervision->expects($this->never())->method('enregistreConfiguration');
        $this->instance(Supervision::class, $supervision);

        $corps = ['plateforme' => 'zabbix', 'zabbix_server' => '10.0.0.1'];
        $corps[$champ] = $valeur;

        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/configuration', $corps)
            ->assertRedirect('/supervision')
            ->assertSessionHas('superv_erreur');
    }

    #[Test]
    public function temoin_la_configuration_supplementaire_reste_libre(): void
    {
        // `extra_config` est multiligne PAR CONCEPTION : la garde ne la touche pas.
        $supervision = $this->createMock(Supervision::class);
        $supervision->expects($this->once())->method('enregistreConfiguration');
        $this->instance(Supervision::class, $supervision);

        $this->connecte(2, ['can_manage_supervision'])
            ->post('/supervision/configuration', [
                'plateforme' => 'zabbix', 'zabbix_server' => '10.0.0.1',
                'extra_config' => "Timeout=5\nLogFileSize=10",
            ])
            ->assertRedirect('/supervision')
            ->assertSessionMissing('superv_erreur');
    }
}
