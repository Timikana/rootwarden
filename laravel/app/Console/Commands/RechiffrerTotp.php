<?php

namespace App\Console\Commands;

use App\Support\CleSecreteInvalide;
use App\Support\TotpCrypto;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

/**
 * Rechiffre sous SECRET_KEY les secrets TOTP du portail (`users.totp_secret`).
 *
 * Audit n°2, L3-01 : la rotation de SECRET_KEY pose SECRET_KEY = nouvelle et
 * OLD_SECRET_KEY = ancienne. Le portail sait RELIRE sous l'ancienne, mais rien
 * ne reecrivait les secrets : OLD_SECRET_KEY devait rester configuree pour
 * toujours. Pendant du backend `rechiffrer_secrets.py`, qui traite les secrets
 * d'exploitation (machines, supervision, Wazuh) ; les secrets TOTP ont leur
 * propre etiquette de derivation (`rootwarden-totp`), d'ou un outil du portail.
 *
 * Simulation par defaut : compte, n'ecrit rien. Avec --appliquer, une ecriture
 * par compte, conditionnee a l'ANCIENNE valeur (une reinscription concurrente
 * n'est pas ecrasee). Une valeur illisible n'est JAMAIS modifiee : elle est
 * nommee (id du compte) et le code de sortie vaut 2.
 *
 * Usage, sur l'hote :
 *     docker exec -u www-data rootwarden_laravel php artisan rootwarden:rechiffrer-totp
 *     docker exec -u www-data rootwarden_laravel php artisan rootwarden:rechiffrer-totp --appliquer
 */
class RechiffrerTotp extends Command
{
    protected $signature = 'rootwarden:rechiffrer-totp {--appliquer : reecrit les valeurs (sans cette option : simulation)}';

    protected $description = 'Rechiffre sous SECRET_KEY les secrets TOTP lus avec OLD_SECRET_KEY (simulation par defaut)';

    public function handle(): int
    {
        $appliquer = (bool) $this->option('appliquer');
        $lues = 0;
        $aRechiffrer = 0;
        $rechiffrees = 0;
        $illisibles = [];

        $lignes = DB::table('users')
            ->whereNotNull('totp_secret')
            ->where('totp_secret', '!=', '')
            ->orderBy('id')
            ->get(['id', 'totp_secret']);

        foreach ($lignes as $ligne) {
            $lues++;
            try {
                $nouveau = TotpCrypto::rechiffre((string) $ligne->totp_secret);
            } catch (CleSecreteInvalide $e) {
                // La CLE est en cause, pas la valeur : tout s'arrete.
                $this->error($e->getMessage());

                return 3;
            } catch (\UnexpectedValueException) {
                $illisibles[] = (int) $ligne->id;
                continue;
            }
            if ($nouveau === null) {
                continue;
            }
            $aRechiffrer++;
            if ($appliquer) {
                $rechiffrees += DB::table('users')
                    ->where('id', $ligne->id)
                    ->where('totp_secret', $ligne->totp_secret)
                    ->update(['totp_secret' => $nouveau]);
            }
        }

        $this->info(sprintf(
            'users.totp_secret : %d valeur(s) lue(s), %d a rechiffrer, %d rechiffree(s)%s',
            $lues, $aRechiffrer, $rechiffrees, $appliquer ? '' : ' (SIMULATION, rien n\'est ecrit)'
        ));
        foreach ($illisibles as $id) {
            $this->error("users.totp_secret id={$id} : illisible sous SECRET_KEY comme sous OLD_SECRET_KEY");
        }

        return $illisibles === [] ? 0 : 2;
    }
}
