<?php

namespace App\Http\Middleware;

use App\Services\SessionsActives;
use App\Support\AppelDeScript;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Refuse toute requete dont la session n'est pas COMPLETEMENT authentifiee.
 *
 * « Completement » veut dire : mot de passe ET second facteur. Entre les deux,
 * la session ne porte qu'un `compte_temporaire` — elle ne donne acces a rien.
 * C'est l'invariant B du test de caracterisation : il n'existe aucun chemin
 * sans second facteur.
 *
 * La decision d'acces vit ICI et nulle part ailleurs. Recopiee dans un
 * controleur, elle finirait par diverger.
 */
class SessionAuthentifiee
{
    public function handle(Request $requete, Closure $suite): Response
    {
        if (! $requete->session()->has('utilisateur_id')) {
            // JS-6 : un script recoit un REFUS lisible, pas la page de
            // connexion en 200 — que `fetch` aurait prise pour une reussite.
            if (AppelDeScript::est($requete)) {
                return AppelDeScript::sessionAbsente();
            }

            return redirect()->route('connexion');
        }

        /*
         * DUREE ABSOLUE — audit n°2, L4-09. L'horloge part du second facteur
         * (`session_ouverte_a`, pose par `SecondFacteurController`). Une session
         * ouverte AVANT cette regle n'a pas de marque : son horloge part
         * maintenant, plutot que de fermer d'un coup toutes les sessions au
         * deploiement.
         */
        $max = (int) config('session.duree_absolue', 720) * 60;
        if ($max > 0) {
            $ouverte = $requete->session()->get('session_ouverte_a');
            if (! is_int($ouverte)) {
                $requete->session()->put('session_ouverte_a', time());
            } elseif (time() - $ouverte > $max) {
                app(SessionsActives::class)->ferme($requete->session()->getId());
                $requete->session()->invalidate();
                $requete->session()->regenerateToken();

                if (AppelDeScript::est($requete)) {
                    return AppelDeScript::sessionAbsente();
                }

                return redirect()->route('connexion', ['expiree' => 1]);
            }
        }

        $reponse = $suite($requete);

        /*
         * `no-store` sur TOUT ce qui sort d'une session authentifiee — audit
         * n°2, L4-10 (partie portail) et L5-13. Le cadre n'envoie que
         * `no-cache, private` : la page reste ecrite dans le cache du
         * navigateur (et d'un relais mal regle), et se relit apres la
         * deconnexion. Une reponse qui pose deja `no-store` est laissee telle
         * quelle.
         */
        if (! str_contains((string) $reponse->headers->get('Cache-Control'), 'no-store')) {
            $reponse->headers->set('Cache-Control', 'no-store, private');
        }

        return $reponse;
    }
}
