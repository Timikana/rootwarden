<?php

namespace Tests\Feature;

use App\Services\ClesPubliques;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Audit n°2, L4-13 : `ssh-dss` etait accepte, et le corps base64 n'etait
 * jamais decode ; `ssh-ed25519 <corps d'une cle RSA>` passait pour une cle
 * ed25519.
 */
class ClePubliqueContenuTest extends TestCase
{
    private static function blob(string $algo, int $taille = 32): string
    {
        return base64_encode(pack('N', strlen($algo)) . $algo . pack('N', $taille) . str_repeat("\x2a", $taille));
    }

    /** @return array<string, array{string}> */
    public static function clesBienFormees(): array
    {
        return [
            'ed25519' => ['ssh-ed25519 ' . self::blob('ssh-ed25519') . ' poste@atelier'],
            'rsa' => ['ssh-rsa ' . self::blob('ssh-rsa', 256)],
            'ecdsa' => ['ecdsa-sha2-nistp256 ' . self::blob('ecdsa-sha2-nistp256', 65)],
            'cle materielle' => ['sk-ssh-ed25519@openssh.com ' . self::blob('sk-ssh-ed25519@openssh.com')],
        ];
    }

    #[DataProvider('clesBienFormees')]
    public function test_TEMOIN_une_cle_coherente_est_acceptee(string $cle): void
    {
        $this->assertNull(ClesPubliques::verifieForme($cle));
    }

    public function test_une_cle_DSA_est_refusee(): void
    {
        $this->assertSame('comptes.err_cle_algo', ClesPubliques::verifieForme('ssh-dss ' . self::blob('ssh-dss', 400)));
    }

    public function test_un_corps_RSA_annonce_ed25519_est_refuse(): void
    {
        $this->assertSame('comptes.err_cle_contenu', ClesPubliques::verifieForme('ssh-ed25519 ' . self::blob('ssh-rsa', 256)));
    }

    public function test_un_corps_DSA_annonce_rsa_est_refuse(): void
    {
        $this->assertSame('comptes.err_cle_contenu', ClesPubliques::verifieForme('ssh-rsa ' . self::blob('ssh-dss', 400)));
    }

    public function test_un_corps_trop_court_est_refuse(): void
    {
        $this->assertSame('comptes.err_cle_base64', ClesPubliques::verifieForme('ssh-ed25519 AAAA'));
    }

    public function test_une_longueur_absurde_est_refusee(): void
    {
        $corps = base64_encode(pack('N', 0xFFFFFFF0) . 'ssh-ed25519' . str_repeat("\x2a", 40));

        $this->assertSame('comptes.err_cle_contenu', ClesPubliques::verifieForme('ssh-ed25519 ' . $corps));
    }

    public function test_le_message_existe_dans_les_deux_langues(): void
    {
        foreach (['fr', 'en'] as $langue) {
            $this->assertNotSame('comptes.err_cle_contenu', __('comptes.err_cle_contenu', [], $langue));
        }
    }
}
