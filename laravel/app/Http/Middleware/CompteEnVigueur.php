<?php

namespace App\Http\Middleware;

use App\Services\SessionsActives;
use App\Support\AppelDeScript;
use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;

/**
 * L'etat du compte est RELU EN BASE a chaque requete — audit du 2026-11-24,
 * AUTH-1 et BUG-PHP-19.
 *
 * ══ LE DEFAUT ════════════════════════════════════════════════════════════
 *
 * `role_id` est pose en session UNE fois, au second facteur
 * (`SecondFacteurController::ouvreLaSession`), puis lu par `ExigeRole`,
 * `ExigePermission` (le role 3 y passe tout) et `Machines`. Rien ne le relisait.
 * Suspendre un compte ou le retrograder laissait donc la session ouverte avec
 * ses droits d'AVANT : un superadmin suspendu restait superadmin jusqu'a
 * l'expiration de sa session. (Le retrait du second facteur n'est pas relu
 * ici : `Comptes::reinitialiseTotp` ferme les sessions et les jetons du compte
 * par `purgeLesAcces`.)
 *
 * `session.revoquee` ne le rattrape pas : il ne teste que l'EXISTENCE de la
 * ligne `active_sessions`, pas l'etat du compte.
 *
 * ══ CE QUE FAIT CE GARDE ═════════════════════════════════════════════════
 *
 * Une lecture par cle primaire, `users.active` et `users.role_id` :
 *
 *   compte absent ou inactif   -> la session est FERMEE (fichier detruit,
 *                                 ligne `active_sessions` retiree) et la
 *                                 requete renvoyee a la connexion ;
 *   role different             -> la session PREND LE ROLE DE LA BASE.
 *
 * ⚠ POURQUOI LE ROLE EST RECOPIE ET NON SANCTIONNE PAR UNE DECONNEXION. Le
 * defaut est que la session decide avec un role PERIME ; le remede est qu'elle
 * decide avec le role COURANT, des cette requete — les gardes `role:` et
 * `perm:` qui suivent lisent la valeur recopiee. Une retrogradation retire donc
 * l'acces aux routes `role:3` a la requete suivante, ce qui est la propriete
 * demandee. Deconnecter en plus ne fermerait rien de plus, et punirait une
 * PROMOTION. Les gestes d'administration ferment de toute facon les sessions du
 * compte vise (`Comptes::purgeLesAcces`) : ce garde est le filet pour ce qui
 * n'y passe pas — une ecriture directe en base, le backend, un ancien chemin.
 *
 * ══ PLACE ════════════════════════════════════════════════════════════════
 *
 * Juste apres `session.authentifiee`, AVANT les gardes de route : c'est sa
 * raison d'etre. Une session sans `utilisateur_id` ne l'atteint pas.
 *
 * ══ FAIL-OPEN SUR UNE BASE INJOIGNABLE, COMME `session.revoquee` ═════════
 *
 * Une exception de lecture laisse passer et se journalise. Deconnecter tout le
 * monde sur un incident de base serait un deni de service ; et sans base, les
 * gardes de permission et presque toutes les pages echouent deja. « Ligne
 * absente » n'est PAS une exception : c'est un compte supprime, et il sort.
 */
class CompteEnVigueur
{
    public function __construct(private readonly SessionsActives $sessions)
    {
    }

    public function handle(Request $requete, Closure $suite): Response
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte <= 0) {
            return $suite($requete);
        }

        try {
            $compte = DB::table('users')->where('id', $idCompte)->first(['active', 'role_id']);
        } catch (\Throwable $e) {
            Log::warning('etat du compte illisible : session laissee en l etat', [
                'compte' => $idCompte,
                'erreur' => $e->getMessage(),
            ]);

            return $suite($requete);
        }

        if ($compte === null || (int) $compte->active !== 1) {
            Log::info('session fermee : compte absent ou suspendu', ['compte' => $idCompte]);
            $this->sessions->ferme($requete->session()->getId());
            $requete->session()->invalidate();
            $requete->session()->regenerateToken();
            // Un script suivrait la redirection et lirait la page de connexion en 200.
            if (AppelDeScript::est($requete)) {
                return AppelDeScript::sessionAbsente();
            }

            return redirect()->route('connexion', ['expiree' => 1]);
        }

        $roleEnBase = (int) $compte->role_id;
        if ($roleEnBase !== (int) $requete->session()->get('role_id', 0)) {
            Log::info('role de session realigne sur la base', [
                'compte' => $idCompte,
                'avant'  => (int) $requete->session()->get('role_id', 0),
                'apres'  => $roleEnBase,
            ]);
            $requete->session()->put('role_id', $roleEnBase);
        }

        return $suite($requete);
    }
}
