<?php

namespace App\Http\Controllers\Concerns;

use App\Services\StepUp;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Un code recent pour un geste porte par un FORMULAIRE.
 *
 * La reponse de ces gestes est une page qui montre un secret une seule fois :
 * elle ne peut pas passer par `fetch`. Le script (`step-up.js`, `garde`) envoie
 * donc d'abord le formulaire avec `verifier_code`, fichier compris : la reponse
 * dit si un code manque, RIEN n'est ecrit. Le code donne, le formulaire part
 * normalement — le fichier choisi est toujours dans son champ.
 */
trait DefiDeFormulaire
{
    /**
     * `null` : le geste peut avoir lieu. Sinon, la reponse a rendre.
     *
     * @param  bool  $requis  ce geste-ci, avec ces valeurs, exige-t-il un code ?
     */
    private function defi(Request $requete, StepUp $stepUp, string $action, bool $requis): ?Response
    {
        $verification = $requete->boolean('verifier_code');
        $auteur = (int) $requete->session()->get('utilisateur_id', 0);

        if ($requis && ! $stepUp->valide($auteur, $action)) {
            return $verification || $requete->expectsJson()
                ? response()->json([
                    'success' => false,
                    'step_up_required' => true,
                    'action' => $action,
                    'message' => __('step_up.requis'),
                ], 403)
                : back()->withInput()->with('erreur', __('step_up.requis_formulaire'));
        }

        return $verification ? response()->json(['success' => true]) : null;
    }
}
