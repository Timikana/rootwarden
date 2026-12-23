<?php

namespace App\Services;

use App\Support\IssueBackend;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

/**
 * Le déploiement des clés SSH — sous-lot K4, le geste que le legacy ne gardait
 * que dans un `.then()`.
 *
 * ══ CE QUE CE SERVICE DÉPLACE, ET IL NE L'AJOUTE PAS ═════════════════════
 *
 * Le legacy enchaîne `/preflight_check` puis `/deploy` **dans la même chaîne
 * `fetch`** (`legacy/ssh/js/main.js:110` puis `:194`). Le garde qui empêche une
 * révocation générale y est donc un `.then()` de navigateur.
 *
 * Mesure du 2026-09-07 sur `backend/routes/ssh.py` (`/deploy`, 93 lignes de code) :
 *
 *     « preflight »        ABSENT
 *     « users_with_keys »  ABSENT
 *     « scan_required »    ABSENT
 *
 * **Le backend ne vérifie rien.** `POST /deploy {machines:[…]}` déploie sans
 * qu'aucun preflight n'ait jamais tourné — et `MODULE-SSH.md:280` dit ce que ça
 * coûte : sans ce garde, un déploiement **révoquerait les clés de toutes les
 * machines cochées**. Ce n'est pas une absence d'effet, c'est une révocation.
 *
 * > **La capacité « on ne déploie pas sans avoir vérifié » existe dans le legacy ;
 * > c'est son EMPLACEMENT qui ne tient pas.** Un garde côté client ne garde que
 * > ceux qui passent par le client. Porter le bouton avec son `.then()` aurait
 * > offert un chemin de révocation que la page du legacy n'offre pas.
 *
 * *L'iso-périmètre porte des CAPACITÉS, pas des implémentations.*
 *
 * ══ LA GARDE EST PAR CONSTRUCTION, PAS PAR DISCIPLINE ════════════════════
 *
 * `deploie()` n'accepte pas une liste de machines : elle accepte un
 * `PreflightConcluant`, que **seul** `preflight()` sait fabriquer, et seulement
 * quand toutes les machines passent. *Il n'existe aucun chemin d'appel qui
 * déploie sans preflight — pas parce qu'on y pense, parce que c'est
 * inexprimable.*
 *
 * ══ ⛔ CE QUE CE SERVICE NE FERME PAS, ET IL FAUT LE LIRE ═════════════════
 *
 * **Quiconque détient une clé d'API joint `/deploy` directement**, sans passer
 * par le portage. Ce trou existe aujourd'hui, ce service ne le creuse pas et ne
 * le referme pas : le refermer demande une garde DANS `ssh.py`, donc une décision
 * sur le backend, hors de ce lot.
 *
 * ══ TOUT OU RIEN, ET LA MACHINE FAUTIVE EST NOMMÉE ═══════════════════════
 *
 * Si une machine sur cinq échoue au preflight, **rien n'est déployé** et son nom
 * est rendu. C'est ce que fait le legacy (`main.js:186-191` : `allOk=false` puis
 * `return`, avec `failedNames`), et c'est aussi le seul comportement défendable —
 * *un déploiement partiel silencieux laisse croire que cinq machines ont été
 * traitées.*
 */
class DeploiementCles
{
    /**
     * Lance le preflight et rend un verdict.
     *
     * @param  list<int>  $machines
     * @return array{concluant: ?PreflightConcluant, echecs: list<string>, raisons: array<string, list<string>>, brut: array, erreur: ?string}
     */
    public function preflight(array $machines, int $idCompte, int $role, array $permissions): array
    {
        $vide = ['concluant' => null, 'echecs' => [], 'raisons' => [], 'brut' => [], 'erreur' => null];

        if ($machines === []) {
            // `array_merge` et pas `+` : l'union garde la clé de GAUCHE, et `$vide`
            // porte déjà `erreur => null` — `+` rendait donc une erreur NULLE et
            // l'écran annonçait « en échec pour : . » (mesuré le 2026-10-05).
            return array_merge($vide, ['erreur' => 'aucune_machine']);
        }

        $reponse = $this->appelle('/preflight_check', ['machines' => array_values($machines)],
                                  $idCompte, $role, $permissions);

        if ($reponse === null) {
            return array_merge($vide, ['erreur' => 'backend_injoignable']);
        }
        if (($reponse['success'] ?? false) !== true) {
            return array_merge($vide, ['erreur' => 'preflight_refuse', 'brut' => $reponse]);
        }

        $resultats = $reponse['results'] ?? [];

        // Une liste de résultats VIDE n'est pas un succès : c'est une mesure qui
        // n'a pas eu lieu. Sans ce garde, zéro résultat vaudrait zéro échec.
        if ($resultats === []) {
            return array_merge($vide, ['erreur' => 'preflight_sans_resultat', 'brut' => $reponse]);
        }

        /*
         * LE COMPTE DES COMPTES À DÉPLOYER EST GLOBAL, ET IL SE LIT À LA RACINE.
         *
         * `backend/routes/ssh.py:791-795` le rend UNE fois, à côté de `results`,
         * jamais dans un résultat de machine. Le lire par machine (version
         * d'avant le 2026-10-05) rendait 0 partout et refusait TOUTES les
         * machines, y compris une machine saine, alors que la production en comptait 3.
         *
         * C'est son ZÉRO qui, dans le legacy, transforme le déploiement en
         * révocation générale (`MODULE-SSH.md:280`). Il porte sur le PARC : le
         * rendre comme l'échec d'une machine ferait chercher sur cette machine
         * un défaut qui n'y est pas. Absent, il vaut refus.
         */
        if ((int) ($reponse['users_with_keys'] ?? 0) <= 0) {
            return array_merge($vide, ['erreur' => 'aucun_compte_avec_cle', 'brut' => $reponse]);
        }

        $echecs = [];
        $raisons = [];

        foreach ($resultats as $r) {
            $nom = (string) ($r['name'] ?? ('#' . ($r['machine_id'] ?? '?')));
            $erreurs = array_values(array_map('strval', (array) ($r['errors'] ?? [])));

            /*
             * UNE ERREUR SUFFIT, MÊME QUAND SSH RÉPOND. Le backend signale dans
             * `errors` un audit d'inventaire échoué (`ssh.py:780-784`) sur une
             * machine dont `ssh_ok` vaut `true` : la liste des accès qui seront
             * RÉVOQUÉS n'a pas pu être établie. Les ignorer — ce que faisait la
             * version d'avant — acceptait exactement la machine que le backend
             * demande de ne pas déployer. C'était aussi la règle du legacy
             * (`legacy/_deprecated/ssh/main.js:132-138`).
             */
            if (($r['ssh_ok'] ?? false) !== true || $erreurs !== []) {
                $echecs[] = $nom;
                // La raison VOYAGE jusqu'à l'écran : sans elle, l'exploitant
                // cherche sur la machine ce qui a été refusé ailleurs.
                $raisons[$nom] = $erreurs;
            }
        }

        /*
         * CHAQUE MACHINE DEMANDEE DOIT AVOIR SON RESULTAT. Le backend lit les
         * machines par `WHERE id IN (...)` : un identifiant inconnu ou retire
         * entre-temps disparait de `results` sans erreur. Sans ce controle, une
         * machine jamais verifiee partait dans le laissez-passer, puisque zero
         * resultat la concernant valait zero echec.
         */
        $couvertes = array_map(static fn ($r) => (int) ($r['machine_id'] ?? 0), $resultats);
        foreach ($machines as $id) {
            if (! in_array((int) $id, $couvertes, true)) {
                $nom = '#' . (int) $id;
                $echecs[] = $nom;
                $raisons[$nom] = [__('ssh.preflight_machine_sans_resultat')];
            }
        }

        if ($echecs !== []) {
            return array_merge($vide, ['echecs' => $echecs, 'raisons' => $raisons, 'brut' => $reponse]);
        }

        return array_merge($vide, [
            'concluant' => new PreflightConcluant(array_values($machines)),
            'brut' => $reponse,
        ]);
    }

    /**
     * Relaie le déploiement. **Inappelable sans un preflight concluant.**
     *
     * `incertain` : la demande est partie sans reponse, le deploiement a pu
     * commencer. Ne jamais l'annoncer comme « rien n'a ete deploye ».
     *
     * @return array{success: bool, message: ?string, incertain?: bool}
     */
    public function deploie(PreflightConcluant $concluant, int $idCompte, int $role, array $permissions): array
    {
        $incertain = false;
        $reponse = $this->appelle('/deploy', ['machines' => $concluant->machines],
                                  $idCompte, $role, $permissions, $incertain);

        if ($reponse === null) {
            return ['success' => false, 'message' => null, 'incertain' => $incertain];
        }

        return [
            'success' => ($reponse['success'] ?? false) === true,
            'message' => isset($reponse['message']) ? (string) $reponse['message'] : null,
        ];
    }

    /**
     * Un appel au backend, avec les mêmes en-têtes que la passerelle.
     *
     * Les clés de configuration sont celles de `PasserelleController:121-131` :
     * une seconde source d'adresse finirait par diverger de la première.
     */
    private function appelle(string $chemin, array $corps, int $idCompte, int $role, array $permissions, bool &$incertain = false): ?array
    {
        $base = rtrim((string) config('rootwarden.backend.url'), '/');

        try {
            $reponse = Http::withHeaders([
                'X-API-KEY' => (string) config('rootwarden.backend.cle_api'),
                'X-User-ID' => (string) $idCompte,
                'X-User-Role' => (string) $role,
                'X-User-Permissions' => json_encode($permissions),
                'Content-Type' => 'application/json',
            ])
                // ⚠ LA LIGNE QUE LA RECOPIE AVAIT OUBLIÉE. Le backend présente un
                // certificat interne auto-signé, comme pour `PasserelleController`.
                // Sans elle, chaque preflight échouait en cURL 60 et « Déployer les
                // clés SSH » n'a jamais fonctionné en production (mesure du
                // 2026-10-05). Gardé par `VerificationTlsDuBackendTest`.
                ->withoutVerifying()
                ->timeout((int) config('rootwarden.backend.delai', 120))
                ->post($base . $chemin, $corps);

            return $reponse->json() ?? [];
        } catch (\Throwable $e) {
            $incertain = ! IssueBackend::rienNEstParti($e);
            Log::error('deploiement de cles : backend injoignable', [
                'chemin' => $chemin,
                'erreur' => $e->getMessage(),
            ]);

            return null;
        }
    }
}

/**
 * La preuve qu'un preflight a conclu — le seul laissez-passer de `deploie()`.
 *
 * ⚠ **NE PAS RENDRE CE CONSTRUCTEUR PUBLIC HORS DE CE FICHIER.** Il est
 * `final` et sa seule fabrique légitime est `DeploiementCles::preflight()`,
 * qui ne le construit que lorsque **toutes** les machines passent. *Une garde
 * par construction ne se périme pas ; une garde par discipline se périme au
 * premier appelant pressé.*
 */
final class PreflightConcluant
{
    /** @param list<int> $machines */
    public function __construct(public readonly array $machines)
    {
    }
}
