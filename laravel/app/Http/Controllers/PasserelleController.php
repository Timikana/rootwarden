<?php

namespace App\Http\Controllers;

use App\Services\Droits;
use App\Services\StepUp;
use App\Support\IssueBackend;
use App\Support\RelaisFlux;
use App\Support\RoutesBackend;
use Illuminate\Http\Request;
// Type de retour : l'ancetre commun de Response et JsonResponse. Annoncer
// Illuminate\Http\Response ferait echouer tout `response()->json()` — qui
// n'en herite PAS — avec une erreur 500 au lieu du refus attendu.
use Symfony\Component\HttpFoundation\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;

/**
 * Passerelle vers le backend Python.
 *
 * Le navigateur ne parle JAMAIS au backend directement : il passe par ici. La
 * cle d'API reste cote serveur, et chaque appel est filtre avant d'etre
 * transmis.
 *
 * L'ordre des controles n'est pas negociable, du moins couteux au plus
 * couteux, et fail-closed a chaque etape :
 *   1. session completement authentifiee  (middleware)
 *   2. jeton CSRF sur les methodes mutantes (middleware web)
 *   3. chemin bien forme : liste blanche de caracteres, sans traversee
 *   4. liste blanche
 *   5. reserve a l'administration
 *   6. re-authentification ponctuelle exigee
 *   7. transmission
 */
class PasserelleController extends Controller
{
    /** Methodes qui portent un corps a transmettre. */
    private const AVEC_CORPS = ['POST', 'PUT', 'PATCH'];

    public function __construct(
        private readonly Droits $droits,
        private readonly StepUp $stepUp,
    ) {
    }

    public function __invoke(Request $requete, string $chemin = ''): Response
    {
        $chemin = '/' . ltrim($chemin, '/');

        if ($chemin === '/') {
            return $this->refus(400, 'passerelle.aucune_route');
        }

        /*
         * 3. Forme du chemin : LISTE BLANCHE de caracteres, puis traversee.
         *
         * Audit 2026-11-24, FRT-3. Le cadre DECODE le segment avant de nous le
         * donner : `/policy/sudo/deploy%3F` arrive ici en `/policy/sudo/deploy?`.
         * Le motif ancre du step-up ne correspondait plus, la liste blanche
         * laissait passer (`/policy/` est un espace de noms), et le client HTTP
         * lisait le `?` de `$base . $chemin` comme le debut d'une chaine de
         * requete : le backend recevait `/policy/sudo/deploy`, SANS
         * re-authentification. `#`, `%` (double decodage), les blancs et les
         * caracteres de controle posent le meme probleme sous d'autres formes.
         *
         * D'ou une liste de caracteres PERMIS plutot que de caracteres refuses :
         * un caractere oublie reste refuse. `:` et `@` sont admis parce qu'un
         * identifiant de messagerie en porte (`29:…` chez Teams) et qu'ils
         * n'ont aucun sens special dans un CHEMIN relaye derriere `$base`.
         * Le modificateur `D` empeche `$` d'accepter un saut de ligne final.
         *
         * Audit n°2, L4-01 : refuser `..` et `//` ne suffisait pas. `/./` passait,
         * le motif ANCRE du step-up ne le reconnaissait pas, et libcurl retirait
         * le segment avant l'envoi : `/policy/./sudo/deploy` partait en
         * `/policy/sudo/deploy` sans re-authentification. Le chemin doit donc
         * etre CANONIQUE (aucun segment vide, `.` ou `..`) : ce qui est decide
         * ci-dessous est alors exactement ce qui est emis.
         */
        if (preg_match('#^/[A-Za-z0-9/_.:@\-]+$#D', $chemin) !== 1
            || str_contains($chemin, '..') || ! RoutesBackend::estCanonique($chemin)) {
            return $this->refus(400, 'passerelle.chemin_invalide');
        }

        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $roleId   = (int) $requete->session()->get('role_id', 0);

        // 4. Liste blanche, fail-closed : tout ce qui n'est pas liste est refuse.
        if (! RoutesBackend::autorisee($chemin)) {
            Log::warning('passerelle: route hors liste blanche', ['chemin' => $chemin, 'compte' => $idCompte]);

            return $this->refus(403, 'passerelle.route_non_autorisee');
        }

        // 5. Defense en profondeur : le backend garde deja ces routes, on ne
        //    depend jamais d'un seul rempart.
        if ($roleId < 2 && RoutesBackend::reserveeAdmin($chemin)) {
            Log::warning('passerelle: route admin refusee', ['chemin' => $chemin, 'role' => $roleId, 'compte' => $idCompte]);

            return $this->refus(403, 'passerelle.privileges_insuffisants');
        }

        /*
         * 6. Re-authentification ponctuelle.
         *
         * Portee par le sous-lot A5. L'action est NOMMEE PAR LA ROUTE : le
         * legacy fusionne les trois routes root sous `policy_action`, si bien
         * qu'un step-up consenti pour annuler une politique autorise un
         * deploiement sudo pendant quinze minutes.
         *
         * Le refus porte le nom de l'action pour que l'appelant sache quoi
         * faire valider — et rien d'autre : ni la duree restante, ni l'etat des
         * autres actions.
         */
        $action = $this->stepUp->actionPour($chemin, $requete->method());
        if ($action !== null && ! $this->stepUp->valide($idCompte, $action)) {
            return response()->json([
                'success'          => false,
                'message'          => __('passerelle.step_up_requis'),
                'step_up_required' => true,
                'action'           => $action,
            ], 403);
        }

        return $this->transmet($requete, $chemin, $idCompte, $roleId);
    }

    /** Transmet la requete au backend et rend sa reponse telle quelle. */
    private function transmet(Request $requete, string $chemin, int $idCompte, int $roleId): Response
    {
        $base = rtrim((string) config('rootwarden.backend.url'), '/');
        $cle  = (string) config('rootwarden.backend.cle_api');

        $entetes = [
            'X-API-KEY'           => $cle,
            'X-User-ID'           => (string) $idCompte,
            'X-User-Role'         => (string) $roleId,
            // Les permissions sont relues EN BASE, pas prises dans la session :
            // une permission revoquee cesse d'agir a la requete suivante.
            'X-User-Permissions'  => json_encode($this->droits->permissions($idCompte)),
        ];

        $methode = strtoupper($requete->method());

        // Une poignee de routes tiennent leur reponse ouverte pendant que la
        // commande tourne sur la machine. Elles sont relayees MORCEAU PAR
        // MORCEAU : lire tout le corps avant de repondre ferait attendre des
        // minutes devant un ecran immobile.
        $enFlux = RoutesBackend::estUnFlux($chemin);

        try {
            $client = Http::withHeaders($entetes)
                // Le backend presente un certificat interne : la verification
                // n'a pas de sens sur un reseau Docker prive, et le legacy la
                // desactive deja.
                ->withoutVerifying()
                ->timeout($enFlux
                    ? (int) config('rootwarden.backend.delai_flux', 900)
                    : (int) config('rootwarden.backend.delai', 120));

            if ($enFlux) {
                // Guzzle rend la main des les en-tetes recus ; le corps se lit
                // ensuite, au rythme ou le backend l'ecrit.
                $client = $client->withOptions(['stream' => true]);
            }

            $reponse = match (true) {
                in_array($methode, self::AVEC_CORPS, true) => $client
                    ->withBody($requete->getContent(), $requete->header('Content-Type', 'application/json'))
                    ->send($methode, $base . $chemin, ['query' => $requete->query()]),
                default => $client->send($methode, $base . $chemin, ['query' => $requete->query()]),
            };
        } catch (\Throwable $e) {
            Log::error('passerelle: backend injoignable', ['chemin' => $chemin, 'erreur' => $e->getMessage()]);

            if (IssueBackend::rienNEstParti($e)) {
                return $this->refus(502, 'passerelle.backend_injoignable');
            }

            // Contrat lu par les scripts : `incertain` se teste AVANT `success`.
            return response()->json([
                'success' => false,
                'incertain' => true,
                'message' => __(in_array($methode, ['GET', 'HEAD'], true)
                    ? 'passerelle.lecture_trop_longue' : 'passerelle.issue_inconnue'),
            ], 504);
        }

        if ($enFlux) {
            $corps = $reponse->toPsrResponse()->getBody();

            $inactiviteMax = (int) config('rootwarden.backend.delai_flux', 900);

            return response()->stream(function () use ($corps, $inactiviteMax) {
                // MESURE : sans ceci, rien n'arrive avant la fin. Apache
                // applique `AddOutputFilterByType DEFLATE text/plain`, et
                // compresser oblige a accumuler toute la reponse — les en-tetes
                // eux-memes n'atteignaient le navigateur qu'au bout de 8,9 s.
                if (function_exists('apache_setenv')) {
                    @apache_setenv('no-gzip', '1');
                }
                @ini_set('zlib.output_compression', '0');

                // Lecture NON BLOQUANTE : `read(8192)` sur la socket TLS du
                // backend attendait 8 Ko ou la fin. Voir `RelaisFlux`.
                RelaisFlux::relaie($corps, function (string $morceau): void {
                    echo $morceau;
                    // Sans ces deux appels, le morceau reste dans les tampons
                    // de PHP et d'Apache jusqu'a la fin de la reponse — ce qui
                    // annulerait tout l'interet du relais morceau par morceau.
                    if (ob_get_level() > 0) {
                        @ob_flush();
                    }
                    flush();
                }, $inactiviteMax, fn (): bool => connection_aborted() === 1);
            }, $reponse->status(), [
                'Content-Type'      => self::typeRelaye($reponse->header('Content-Type'), 'text/plain'),
                'Cache-Control'     => 'no-cache',
                // Demande explicite aux relais de ne pas accumuler.
                'X-Accel-Buffering' => 'no',
            ]);
        }

        // Le statut du backend est PROPAGE : un 404 qui deviendrait 200 ferait
        // croire au frontend que l'appel a reussi.
        return response(
            $reponse->body(),
            $reponse->status(),
            ['Content-Type' => self::typeRelaye($reponse->header('Content-Type'), 'application/json')],
        );
    }

    /**
     * Les types de contenu que la passerelle accepte de RELAYER tels quels.
     *
     * Audit n°2, L5-14 : le `Content-Type` du backend etait recopie sans
     * condition. Le backend n'emet aujourd'hui que ces trois types (releve des
     * `mimetype=` / `content_type=` de `backend/routes/`), mais un `text/html`
     * ou un `image/svg+xml` emis un jour — par une route, une page d'erreur
     * d'un composant tiers — serait servi SOUS L'ORIGINE DU PORTAIL, avec ses
     * cookies et sa politique : un script stocke deviendrait executable. Liste
     * FERMEE : un type absent est rendu en texte brut, jamais interprete.
     */
    private const TYPES_RELAYES = ['application/json', 'text/plain', 'text/event-stream'];

    /** Le type a servir : celui du backend s'il est dans la liste, sinon du texte brut. */
    private static function typeRelaye(?string $type, string $defaut): string
    {
        $type = trim((string) $type);
        if ($type === '') {
            return $defaut;
        }
        $media = strtolower(trim(explode(';', $type)[0]));

        return in_array($media, self::TYPES_RELAYES, true) ? $type : 'text/plain; charset=UTF-8';
    }

    private function refus(int $statut, string $cle): Response
    {
        return response()->json(['success' => false, 'message' => __($cle)], $statut);
    }
}
