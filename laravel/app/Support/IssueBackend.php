<?php

namespace App\Support;

use GuzzleHttp\Exception\ConnectException;

/**
 * Un appel au backend qui n'a pas rendu de reponse : a-t-il pu agir ?
 *
 * Passe le delai, le backend travaille peut-etre encore (cle posee, base en
 * cours de restauration). Repondre « injoignable, reessayez » fait relancer un
 * geste en cours. Seul un echec de CONNEXION prouve que rien n'est parti ; tout
 * le reste — delai, connexion coupee, erreur inconnue — est une issue inconnue.
 */
final class IssueBackend
{
    public static function rienNEstParti(\Throwable $e): bool
    {
        // Le client HTTP du cadre enveloppe l'exception de Guzzle.
        for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
            if ($cause instanceof ConnectException) {
                return true;
            }
        }

        return false;
    }
}
