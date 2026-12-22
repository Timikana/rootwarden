<?php

namespace App\Http\Controllers;

use App\Services\JournalAudit;
use App\Services\ListeBlancheCve;
use App\Services\Machines;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

/**
 * La liste blanche des CVE — l'ecran rendu au portage.
 *
 * Meme forme que `PlanificationsCveController` : le controleur ne DECIDE de rien.
 * Il lit la requete, la passe au service, et traduit le refus. Toute la
 * validation vit dans `ListeBlancheCve::valide()`, et c'est ce qui rend
 * impossible un chemin d'ecriture qui sauterait un controle.
 *
 * ⚠ `whitelisted_by` N'EST JAMAIS LU DANS LA REQUETE. Le legacy le prenait du
 * client avec « admin » en repli (`cve.py:673`) ; ici l'identifiant vient de la
 * SESSION et le service resout le nom. Un champ `whitelisted_by` envoye par un
 * client est donc simplement ignore — il n'existe aucun chemin pour l'ecrire.
 */
class ListeBlancheCveController extends Controller
{
    public function __construct(
        private readonly ListeBlancheCve $listeBlanche,
        private readonly Machines $machines,
        private readonly JournalAudit $journal,
    ) {
    }

    public function index(): JsonResponse
    {
        return response()->json([
            'success' => true,
            'entrees' => $this->listeBlanche->liste(),
        ]);
    }

    public function store(Request $requete): JsonResponse
    {
        $saisie = $requete->only(['cve_id', 'reason', 'machine_id', 'expires_at', 'sans_expiration']);

        if ($refus = $this->listeBlanche->valide($saisie)) {
            return $this->refuse($refus);
        }

        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $id = $this->listeBlanche->pose($saisie, $idCompte);

        // Audit n°2, L5-04 : blanchir une CVE retire une alerte a tout le parc
        // (ou a une machine) — et `whitelisted_by` est ecrase a chaque pose.
        // Le journal garde CHAQUE geste et son auteur.
        $machine = $saisie['machine_id'] ?? null;
        $this->journal->ajoute($idCompte, sprintf('Liste blanche CVE: %s posee (%s, echeance %s)',
            strtoupper(trim((string) $saisie['cve_id'])),
            ($machine === null || $machine === '') ? 'tout le parc' : 'machine #' . (int) $machine,
            ! empty($saisie['sans_expiration']) ? 'aucune' : trim((string) ($saisie['expires_at'] ?? ''))));

        return response()->json([
            'success' => true,
            'id' => $id,
        ]);
    }

    public function destroy(Request $requete, int $id): JsonResponse
    {
        $cve = DB::table('cve_whitelist')->where('id', $id)->value('cve_id');

        /*
         * Le legacy rend `{'deleted': rowcount > 0}` avec un 200 meme quand
         * l'entree n'existait pas (`cve.py:705`). Ici l'absence est un 404 : un
         * 200 sur une suppression qui n'a rien supprime laisse croire que le
         * geste a eu lieu — la meme forme que le « 200 + la liste » corrige sur
         * les planifications.
         */
        if (! $this->listeBlanche->supprime($id)) {
            return response()->json([
                'success' => false,
                'message' => __('liste_blanche.err_introuvable'),
            ], 404);
        }

        $this->journal->ajoute((int) $requete->session()->get('utilisateur_id', 0),
            "Liste blanche CVE: entree #{$id} ({$cve}) retiree");

        return response()->json(['success' => true, 'deleted' => true]);
    }

    /**
     * Un refus de validation, en 400, avec le motif de CHAQUE champ.
     *
     * @param  array<string,string>  $refus
     */
    private function refuse(array $refus): JsonResponse
    {
        $messages = [];
        foreach ($refus as $champ => $motif) {
            $messages[$champ] = __('liste_blanche.err_' . $motif);
        }

        return response()->json([
            'success' => false,
            'champs' => $messages,
            'message' => implode(' · ', $messages),
        ], 400);
    }
}
