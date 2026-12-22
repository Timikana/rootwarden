<?php

namespace Tests\Feature;

use App\Services\Serveurs;
use App\Services\Supervision;
use App\Support\CleSecreteInvalide;
use App\Support\SecretExploitation;
use App\Support\TotpCrypto;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\ParcDeTest;
use Tests\TestCase;

/**
 * Audit n°2, L5-03 / L4-02 : une `SECRET_KEY` qui n'est pas 64 caracteres
 * hexadecimaux ne chiffre plus rien.
 *
 * Avant : une cle non hexadecimale devenait 32 octets NULS (`@hex2bin` rend
 * false, remplace par '', complete par des zeros) — le mot de passe root d'un
 * serveur, le PSK Zabbix et le secret TOTP d'un compte etaient chiffres sous
 * une cle connue de tous, sans un message. Une cle vide faisait rendre `null`
 * a `SecretExploitation`, et le mot de passe saisi etait abandonne en silence.
 *
 * Trois proprietes mesurees :
 *   - l'ecriture REFUSE, par une exception nommee, et les appelants le disent ;
 *   - la derivation d'une cle VALIDE est inchangee (temoin recalcule a la main,
 *     c'est elle que `backend/encryption.py` relit) ;
 *   - la LECTURE reste tolerante : ce qui fut chiffre sous la cle nulle se
 *     relit encore, avec un signalement critique.
 */
class CleSecreteEcritureTest extends TestCase
{
    use ParcDeTest;

    private const CLE_VALIDE = 'ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12';

    /** @return array<string, array{string}> */
    public static function clesInvalides(): array
    {
        return [
            'non hexadecimale' => [str_repeat('z', 64)],
            'phrase de passe' => ['une-phrase-de-passe-choisie-par-un-humain'],
            'hexadecimale courte' => ['abcd'],
            'hexadecimale de 63' => [str_repeat('a', 63)],
            'hexadecimale de 66' => [str_repeat('a', 66)],
            'vide' => [''],
        ];
    }

    #[Test]
    #[DataProvider('clesInvalides')]
    public function le_secret_d_exploitation_n_est_pas_chiffre_sous_une_cle_invalide(string $cle): void
    {
        config(['rootwarden.secret_key' => $cle]);

        $this->expectException(CleSecreteInvalide::class);
        SecretExploitation::chiffre('mot-de-passe-root');
    }

    #[Test]
    #[DataProvider('clesInvalides')]
    public function le_secret_totp_n_est_pas_chiffre_sous_une_cle_invalide(string $cle): void
    {
        config(['rootwarden.secret_key' => $cle]);

        $this->expectException(CleSecreteInvalide::class);
        TotpCrypto::chiffre('JBSWY3DPEHPK3PXP');
    }

    #[Test]
    public function un_secret_vide_reste_sans_objet_quelle_que_soit_la_cle(): void
    {
        // « Rien a chiffrer » precede le controle de la cle : un enregistrement
        // de routine (PSK laisse vide) ne doit pas echouer pour une cle fausse.
        config(['rootwarden.secret_key' => 'pas-hexadecimale']);

        $this->assertNull(SecretExploitation::chiffre(''));
        $this->assertSame('', TotpCrypto::chiffre(''));
    }

    #[Test]
    public function temoin_une_cle_valide_derive_comme_avant(): void
    {
        config(['rootwarden.secret_key' => self::CLE_VALIDE]);
        $brut = hex2bin(self::CLE_VALIDE);

        $blob = SecretExploitation::chiffre('mot-de-passe-root');
        $this->assertStringStartsWith('sodium:', $blob);
        $this->assertSame('mot-de-passe-root',
            $this->ouvre(substr($blob, strlen('sodium:')), hash_hkdf('sha256', $brut, 32, 'rootwarden-aes')));

        $totp = TotpCrypto::chiffre('JBSWY3DPEHPK3PXP');
        $this->assertStringStartsWith('totp:sodium:', $totp);
        $this->assertSame('JBSWY3DPEHPK3PXP',
            $this->ouvre(substr($totp, strlen('totp:sodium:')), hash_hkdf('sha256', $brut, 32, 'rootwarden-totp')));
        $this->assertSame('JBSWY3DPEHPK3PXP', TotpCrypto::dechiffre($totp));
    }

    #[Test]
    public function la_lecture_d_un_secret_ecrit_sous_la_cle_nulle_reste_possible_et_signalee(): void
    {
        // Ce qu'ecrivait l'ancien code avec une cle non hexadecimale.
        $nulle = hash_hkdf('sha256', str_repeat("\0", 32), 32, 'rootwarden-totp');
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ancien = 'totp:sodium:' . base64_encode($nonce . sodium_crypto_secretbox('JBSWY3DPEHPK3PXP', $nonce, $nulle));

        config(['rootwarden.secret_key' => str_repeat('z', 64)]);
        Log::spy();

        $this->assertSame('JBSWY3DPEHPK3PXP', TotpCrypto::dechiffre($ancien));
        Log::shouldHaveReceived('critical')->atLeast()->once();
    }

    #[Test]
    #[DataProvider('clesInvalides')]
    public function l_ajout_d_un_serveur_refuse_avec_la_raison_et_n_ecrit_rien(string $cle): void
    {
        $this->poseLeParc(self::COMPTE);
        config(['rootwarden.secret_key' => $cle]);
        $avant = DB::table('machines')->count();

        $erreur = app(Serveurs::class)->ajoute([
            'name' => 'srv-neuf', 'ip' => '192.0.2.50', 'user' => 'admin', 'port' => 22,
            'password' => 'mdp', 'root_password' => 'mdp-root',
            'environment' => 'PROD', 'criticality' => 'CRITIQUE', 'network_type' => 'INTERNE',
        ]);

        $this->assertSame('serveurs.err_cle_secrete', $erreur);
        $this->assertSame($avant, DB::table('machines')->count());
    }

    #[Test]
    public function la_modification_d_un_serveur_refuse_et_ne_change_rien(): void
    {
        $this->poseLeParc(self::COMPTE);
        config(['rootwarden.secret_key' => str_repeat('z', 64)]);

        $erreur = app(Serveurs::class)->modifie(self::A_MOI, [
            'name' => 'srv-renomme', 'ip' => '192.0.2.99', 'user' => 'admin', 'port' => 22,
            'password' => 'nouveau', 'root_password' => '',
            'environment' => 'PROD', 'criticality' => 'CRITIQUE', 'network_type' => 'INTERNE',
        ]);

        $this->assertSame('serveurs.err_cle_secrete', $erreur);
        $ligne = DB::table('machines')->where('id', self::A_MOI)->first();
        // Pas de modification PARTIELLE : le nom et l'adresse n'ont pas bouge.
        $this->assertSame('srv-a-moi', $ligne->name);
        $this->assertSame('192.0.2.1', $ligne->ip);
        $this->assertNull($ligne->password);
    }

    #[Test]
    public function temoin_la_modification_sans_mot_de_passe_passe_avec_une_cle_invalide(): void
    {
        // Un champ de mot de passe vide ne chiffre rien : la cle n'est pas
        // consultee, la modification passe.
        $this->poseLeParc(self::COMPTE);
        config(['rootwarden.secret_key' => str_repeat('z', 64)]);

        $erreur = app(Serveurs::class)->modifie(self::A_MOI, [
            'name' => 'srv-renomme', 'ip' => '192.0.2.99', 'user' => 'admin', 'port' => 22,
            'password' => '', 'root_password' => '',
            'environment' => 'PROD', 'criticality' => 'CRITIQUE', 'network_type' => 'INTERNE',
        ]);

        $this->assertNull($erreur);
        $this->assertSame('srv-renomme', DB::table('machines')->where('id', self::A_MOI)->value('name'));
    }

    #[Test]
    public function la_supervision_dit_pourquoi_le_psk_n_est_pas_enregistre(): void
    {
        $supervision = $this->createStub(Supervision::class);
        $supervision->method('enregistreConfiguration')
            ->willThrowException(new CleSecreteInvalide('SECRET_KEY invalide'));
        $this->instance(Supervision::class, $supervision);

        parent::connecte(2, ['can_manage_supervision'])
            ->post('/supervision/configuration', [
                'plateforme' => 'zabbix', 'zabbix_server' => '192.0.2.10', 'tls_psk_value' => 'abcdef0123456789',
            ])
            ->assertRedirect('/supervision')
            ->assertSessionHas('superv_erreur', __('superv.err_cle_secrete'));
    }

    #[Test]
    public function le_service_de_supervision_n_ecrit_rien_sous_une_cle_invalide(): void
    {
        config(['rootwarden.secret_key' => str_repeat('z', 64)]);
        $ecritures = 0;
        DB::listen(function ($requete) use (&$ecritures): void {
            if (preg_match('/^\s*(insert|update)/i', $requete->sql)) {
                $ecritures++;
            }
        });

        try {
            app(Supervision::class)->enregistreConfiguration('zabbix', ['zabbix_server' => '192.0.2.10'], 'psk-en-clair', self::COMPTE);
            $this->fail('le PSK aurait du etre refuse');
        } catch (CleSecreteInvalide) {
            $this->assertSame(0, $ecritures);
        }
    }

    private function ouvre(string $b64, string $cle): string|false
    {
        $donnees = base64_decode($b64, true);

        return sodium_crypto_secretbox_open(
            substr($donnees, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            substr($donnees, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES),
            $cle,
        );
    }
}
