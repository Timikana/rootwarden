<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\DefiDeFormulaire;
use App\Services\ClesApi;
use App\Services\JournalAudit;
use App\Services\StepUp;
use App\Support\Saisie;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;

/**
 * Les cles d'API — module `adm/`, sous-lot D7.
 *
 * LA CREATION NE REDIRIGE PAS, ET C'EST DELIBERE. La cle en clair n'existe
 * qu'une fois ; la faire transiter par un message de session la deposerait sur
 * le disque du conteneur (pilote `file`), la ou le legacy ne l'ecrit nulle
 * part. La vue est donc rendue DIRECTEMENT en reponse au POST.
 *
 * Le prix est connu et assume : recharger la page apres une creation repropose
 * le formulaire au navigateur. Le legacy a exactement le meme comportement, et
 * la deuxieme soumission echouerait de toute facon sur l'unicite du nom.
 */
class ClesApiController extends Controller
{
    use DefiDeFormulaire;

    public function __construct(
        private readonly ClesApi $cles,
        private readonly JournalAudit $journal,
        private readonly StepUp $stepUp,
    ) {}

    public function __invoke(): View
    {
        return $this->rendu();
    }

    public function creer(Request $requete): View|SymfonyResponse
    {
        $nom = Saisie::texte($requete->input('nom', ''));
        if (($refus = $this->defi($requete, $this->stepUp, 'cle_api_creer', true)) !== null) {
            return $refus;
        }

        $modules = $requete->input('modules', []);
        $resultat = $this->cles->cree(
            $nom,
            is_array($modules) ? array_map('strval', $modules) : [],
            $requete->input('indice') === null ? null : Saisie::texte($requete->input('indice')),
            (int) $requete->session()->get('utilisateur_id', 0),
        );

        if (isset($resultat['erreur'])) {
            return $this->rendu(erreur: __($resultat['erreur']));
        }

        // Audit n°2, L5-04 : une cle d'API ouvre le backend sans session ni
        // second facteur. Sa creation se signe — le NOM et les modules, jamais
        // la valeur.
        $this->journal->ajoute((int) $requete->session()->get('utilisateur_id', 0),
            sprintf("Cle d'API creee: '%s' (modules: %s)", $nom,
                is_array($modules) && $modules !== [] ? implode(', ', array_map('strval', $modules)) : 'aucun'));

        // LA VALEUR EN CLAIR NE VA PAS PLUS LOIN QUE CETTE REPONSE — et elle
        // ne reste pas dans un cache (audit n°2, L5-21) : `no-store` interdit au
        // navigateur et aux mandataires de la garder, y compris dans
        // l'historique « precedent ».
        return response($this->rendu(cleUnique: $resultat['cle'], succes: __('cles.creee')))
            ->header('Cache-Control', 'no-store, private');
    }

    public function revoquer(Request $requete, int $id): RedirectResponse
    {
        // Le nom se lit AVANT : apres, « cle revoquee » sans son nom ne dit pas
        // laquelle. Et une revocation ne rend jamais de secret : redirection.
        $nom = $this->cles->nom($id);

        if (! $this->cles->revoque($id)) {
            return redirect()->route('cles-api')->with('erreur', __('cles.err_revocation'));
        }
        $this->journal->ajoute((int) $requete->session()->get('utilisateur_id', 0),
            "Cle d'API revoquee: '{$nom}' (#{$id})");

        return redirect()->route('cles-api')->with('succes', __('cles.revoquee', ['nom' => (string) $nom]));
    }

    /** Le rendu commun. `cleUnique` n'est jamais lue depuis la session. */
    private function rendu(?string $cleUnique = null, ?string $succes = null, ?string $erreur = null): View
    {
        return view('cles-api', [
            'cles' => $this->cles->liste(),
            'modules' => array_keys(ClesApi::MODULES),
            'motifsParModule' => ClesApi::MODULES,
            'cleUnique' => $cleUnique,
            'succesDirect' => $succes,
            'erreurDirecte' => $erreur,
        ]);
    }
}
