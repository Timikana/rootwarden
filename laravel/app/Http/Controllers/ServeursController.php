<?php

namespace App\Http\Controllers;

use App\Services\ClesHoteSsh;
use App\Services\JournalAudit;
use App\Services\Serveurs;
use App\Support\Saisie;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\View\View;

/**
 * L'onglet « Serveurs » d'`admin_page.php` — module `adm/`, sous-lot D6a.
 *
 * TROIS GESTES, TROIS ROUTES, TROIS FORMULAIRES. Le legacy les distingue par la
 * presence d'un `name` de bouton dans le meme POST (`add_server`,
 * `update_server`, `delete_server`) : la page entiere repond a une URL unique, et
 * c'est le nom du bouton clique qui decide du geste. Un bouton renomme, un
 * `name` oublie sur un `<button>`, et la modification devient une creation.
 *
 * Ici chaque geste a sa route. Le routeur ne peut plus se tromper de branche, et
 * une suite peut viser un geste sans en traverser un autre.
 */
class ServeursController extends Controller
{
    /** Plafond de taille du CSV importe, en kio. Le legacy n'en a aucun. */
    private const IMPORT_MAX_KO = 512;

    /** Le plafond, pour que la vue l'ANNONCE au lieu de le laisser decouvrir au refus. */
    public static function importMaxKo(): int
    {
        return self::IMPORT_MAX_KO;
    }

    public function __construct(
        private readonly Serveurs $serveurs,
        private readonly JournalAudit $journal,
        private readonly ClesHoteSsh $clesHote,
    ) {}

    public function __invoke(Request $requete): View
    {
        $machines = $this->serveurs->liste();

        return view('serveurs', [
            'machines' => $machines,
            // Audit 2026-10-13, H-3 : la cle d'hote memorisee de chaque machine,
            // et le droit de l'oublier (role 3 seulement, comme la route).
            'clesHote' => $this->clesHote->parMachine($machines),
            'peutOublierCleHote' => (int) $requete->session()->get('role_id', 0) >= 3,
            'etiquettes' => $this->serveurs->etiquettesParMachine(),
            'notes' => $this->serveurs->notesParMachine(),
            'borneNotes' => Serveurs::NOTES_PAR_MACHINE,
            'serveurs' => $this->serveurs,
            'environnements' => Serveurs::ENVIRONNEMENTS,
            'criticites' => Serveurs::CRITICITES,
            'reseaux' => Serveurs::RESEAUX,
            // Les libelles que le JS compose lui-meme. Ils partent en JSON, pas
            // en interpolation : un nom de machine peut porter une apostrophe,
            // et le legacy s'y est casse (E-114).
            'libelles' => [
                'suppr_titre' => __('serveurs.suppr_titre', ['nom' => '__NOM__']),
                'filtre_resultat' => __('serveurs.filtre_resultat', ['n' => '__N__']),
                'test_en_cours' => __('serveurs.test_en_cours'),
                'test_en_ligne' => __('serveurs.test_en_ligne', ['ip' => '__IP__']),
                'test_hors_ligne' => __('serveurs.test_hors_ligne', ['ip' => '__IP__']),
                'test_echec' => __('serveurs.test_echec'),
            ],
        ]);
    }

    public function ajouter(Request $requete): RedirectResponse
    {
        $brut = $this->brut($requete);

        $refuses = $this->serveurs->champsRefuses($brut);
        if ($refuses !== []) {
            return back()->with('erreur', $this->messageRefus($refuses));
        }

        $brut['password'] = Saisie::texte($requete->input('password', ''));
        $brut['root_password'] = Saisie::texte($requete->input('root_password', ''));

        $erreur = $this->serveurs->ajoute($brut);
        if ($erreur !== null) {
            return back()->with('erreur', __($erreur));
        }
        $this->journalise($this->auteur($requete),
            "Serveur ajoute: '{$brut['name']}' ({$brut['ip']}:{$brut['port']}, compte {$brut['user']})");

        return back()->with('succes', __('serveurs.ajoutee', ['nom' => $brut['name']]));
    }

    /**
     * L'import CSV — sous-lot D6e.
     *
     * ══ LE FICHIER EST LA SEULE ENTREE LIBRE, ET ELLE EST BORNEE ════════════
     *
     * Le formulaire ne porte que deux commandes : un champ fichier et une case
     * a cocher. Aucun champ de texte : les colonnes du CSV sont connues
     * d'avance et validees par `champsRefuses()`, le predicat du formulaire
     * d'ajout. Une entree libre validee se contourne par une requete forgee ;
     * une entree libre absente, non.
     *
     * `mimes:csv,txt` se lit sur le CONTENU par Laravel, pas sur l'extension
     * envoyee. Un CSV est du texte : `text/plain` et `text/csv` sont tous deux
     * legitimes, et un `.csv` renomme depuis un binaire est refuse ici plutot
     * que de finir dans `fgetcsv`.
     */
    public function importer(Request $requete): RedirectResponse
    {
        $valide = $requete->validate([
            'fichier' => ['required', 'file', 'mimes:csv,txt', 'max:' . self::IMPORT_MAX_KO],
        ], [], ['fichier' => __('serveurs.imp_champ')]);

        $bilan = $this->serveurs->importeCsv(
            $valide['fichier']->getRealPath(),
            $requete->boolean('ignore_doublons'),
        );

        if ($bilan['crees'] > 0) {
            $this->journalise(
                (int) $requete->session()->get('utilisateur_id', 0),
                'Import CSV: ' . $bilan['crees'] . ' serveurs importes',
            );
        }

        return back()->with('import', $bilan);
    }

    /**
     * Journalise dans `user_logs` en DELEGUANT au seul ecrivain qui verrouille.
     *
     * ⚠ CETTE METHODE LISAIT LA TETE DE CHAINE SANS VERROU — corrige le
     * 2026-09-05. Elle faisait `orderByDesc('id')->value('self_hash')` hors
     * transaction, la ou `JournalAudit::ajoute()` prend `lockForUpdate()` sur la
     * tete DANS une transaction.
     *
     * > *Deux ecritures concurrentes qui lisent la meme tete produisent deux
     * > lignes portant le MEME `prev_hash`, donc une chaine FOURCHUE, que
     * > `verifie()` signalera comme rompue sans pouvoir dire laquelle des deux
     * > branches est la bonne.*
     *
     * C'etait l'une des « trois copies restant a migrer » que le docblock
     * d'`ajoute()` annonce lui-meme. *Une copie qui delegue ne peut plus
     * diverger.*
     */
    private function journalise(int $auteur, string $action): void
    {
        $this->journal->ajoute($auteur, $action);
    }

    public function modifier(Request $requete, int $id): RedirectResponse
    {
        $brut = $this->brut($requete);

        $refuses = $this->serveurs->champsRefuses($brut);
        if ($refuses !== []) {
            return back()->with('erreur', $this->messageRefus($refuses));
        }

        $brut['password'] = Saisie::texte($requete->input('password', ''));
        $brut['root_password'] = Saisie::texte($requete->input('root_password', ''));

        // Lu AVANT : la trace dit ce qui a change, pas seulement « modifie ».
        $avant = DB::table('machines')->where('id', $id)
            ->first(['name', 'ip', 'port', 'user', 'platform_key_deployed', 'service_account_deployed']);

        // `cleanup_users` n'est plus offert (option sans effet) : null laisse la
        // colonne telle quelle au lieu de la remettre a 0 a chaque enregistrement.
        $erreur = $this->serveurs->modifie($id, $brut, null);
        if ($erreur !== null) {
            return back()->with('erreur', __($erreur));
        }
        $this->journalise($this->auteur($requete),
            "Serveur modifie: '{$brut['name']}' (#{$id})" . $this->ecarts($avant, $brut));

        return back()->with('succes', trim(__('serveurs.modifiee', ['nom' => $brut['name']]) . ' '
            . $this->suiteDeLaCle($id, $avant, $brut)));
    }

    /**
     * Ce qu'un changement d'adresse ou de compte SSH laisse a faire pour la cle de plateforme.
     *
     * @param  array<string, mixed>  $brut
     */
    private function suiteDeLaCle(int $id, ?object $avant, array $brut): string
    {
        $portait = $avant !== null && ((int) $avant->platform_key_deployed || (int) $avant->service_account_deployed);
        $deplacee = $portait && ((string) $avant->ip !== trim((string) $brut['ip']) || (int) $avant->port !== (int) $brut['port']
            || (string) $avant->user !== trim((string) $brut['user']));
        if (! $deplacee) {
            return '';
        }
        $reste = (int) DB::table('machines')->where('id', $id)->value('platform_key_deployed');

        return __($reste ? 'serveurs.cle_a_tester' : 'serveurs.cle_a_redeployer');
    }

    /**
     * Oublie la cle d'hote SSH d'une machine REINSTALLEE — audit 2026-10-13, H-3.
     *
     * Le backend refuse toute connexion dont la cle differe de celle vue au
     * premier usage. C'est la protection contre l'usurpation ; c'est aussi une
     * impasse pour une machine legitimement reinstallee, sans ce geste.
     *
     * Role 3 seulement (la ROUTE), confirmation EXIGEE (case `required` a
     * l'ecran, revalidee ici) : oublier une cle, c'est accepter la prochaine
     * qu'on presentera — y compris celle d'un usurpateur.
     */
    public function oublierCleHote(Request $requete, int $id): RedirectResponse
    {
        if (! $requete->boolean('confirme')) {
            return back()->with('erreur', __('serveurs.cle_hote_confirmation_requise'));
        }
        $ligne = DB::table('machines')->where('id', $id)->first(['name', 'ip', 'port']);
        $m = $ligne === null ? null : (array) $ligne;
        if ($m === null) {
            return back()->with('erreur', __('serveurs.err_introuvable'));
        }

        $n = $this->clesHote->oublie((string) $m['ip'], (int) $m['port']);
        $this->journal->ajoute((int) $requete->session()->get('utilisateur_id', 0),
            "Cle d'hote SSH oubliee pour '{$m['name']}' ({$m['ip']}:{$m['port']}) — {$n} ligne(s)");

        return back()->with('succes', __('serveurs.cle_hote_oubliee', ['nom' => (string) $m['name']]));
    }

    public function supprimer(Request $requete, int $id): RedirectResponse
    {
        // Le nom se lit AVANT la suppression : apres, il n'y a plus rien a
        // nommer, et « machine supprimee » sans son nom ne dit pas laquelle.
        $nom = $this->serveurs->nom($id);
        $ip = DB::table('machines')->where('id', $id)->value('ip');

        $erreur = $this->serveurs->supprime($id);
        if ($erreur !== null) {
            return back()->with('erreur', __($erreur));
        }
        $this->journalise($this->auteur($requete), "Serveur supprime: '{$nom}' (#{$id}, {$ip})");

        return back()->with('succes', __('serveurs.supprimee', ['nom' => (string) $nom]));
    }

    /* ═══ Etiquettes et notes — sous-lot D6b ════════════════════════════════ */

    /*
     * QUATRE FORMULAIRES, PAS UN `fetch`. Les quatre gestes du legacy passent
     * par `fetch('/adm/includes/server_actions.php')`, et les quatre sont
     * INERTES : l'enrobage de `window.fetch` n'injecte le jeton CSRF que pour
     * trois familles d'URL, dont `/adm/includes/` ne fait pas partie. Chaque
     * clic recoit « Token CSRF invalide » (PARITE E-125).
     *
     * Un formulaire n'a pas ce probleme : `@csrf` pose le champ, le cadre le
     * verifie, et le geste marche SANS une ligne de JavaScript. Le legacy
     * rechargeait la page apres chaque succes (`location.reload()`) — le rendu
     * est donc le meme, pour une piece mobile en moins.
     */

    public function poserEtiquette(Request $requete, int $id): RedirectResponse
    {
        $etiquette = Saisie::texte($requete->input('etiquette', ''));
        $erreur = $this->serveurs->poseEtiquette($id, $etiquette);
        if ($erreur !== null) {
            return back()->with('erreur', __($erreur));
        }
        $this->journalise($this->auteur($requete), "Serveur #{$id}: etiquette '" . trim($etiquette) . "' posee");

        return back()->with('succes', __('serveurs.etiquette_posee'));
    }

    public function retirerEtiquette(Request $requete, int $id): RedirectResponse
    {
        $etiquette = Saisie::texte($requete->input('etiquette', ''));
        $this->serveurs->retireEtiquette($id, $etiquette);
        $this->journalise($this->auteur($requete), "Serveur #{$id}: etiquette '" . trim($etiquette) . "' retiree");

        return back()->with('succes', __('serveurs.etiquette_retiree'));
    }

    public function poserNote(Request $requete, int $id): RedirectResponse
    {
        // L'AUTEUR VIENT DE LA SESSION. Le legacy fait de meme
        // (`$_SESSION['username']`), et c'est le seul choix defendable : une
        // trace dont on choisit la signature ne trace rien.
        $auteur = (string) $requete->session()->get('utilisateur_nom', '');
        $erreur = $this->serveurs->poseNote($id, Saisie::texte($requete->input('note', '')), $auteur);
        if ($erreur !== null) {
            return back()->with('erreur', __($erreur));
        }
        // Le CONTENU de la note n'est pas recopie : il vit dans `server_notes`,
        // et une note peut porter ce qu'un journal n'a pas a garder.
        $this->journalise($this->auteur($requete), "Serveur #{$id}: note ajoutee");

        return back()->with('succes', __('serveurs.note_posee'));
    }

    public function supprimerNote(Request $requete, int $id, int $note): RedirectResponse
    {
        // Resolue par le COUPLE machine + note : viser la note d'une autre
        // machine ne supprime rien. Le legacy resout par le seul identifiant.
        if (! $this->serveurs->supprimeNote($id, $note)) {
            return back()->with('erreur', __('serveurs.err_note_introuvable'));
        }
        $this->journalise($this->auteur($requete), "Serveur #{$id}: note #{$note} supprimee");

        return back()->with('succes', __('serveurs.note_supprimee'));
    }

    /* ═══ Cycle de vie — sous-lot D6d ═══════════════════════════════════════ */

    /**
     * TROIS ISSUES, TROIS MESSAGES. Le backend n'en distingue que deux, et l'une
     * des deux est un mensonge : son `updated: false` recouvre « rien a changer »
     * et « machine absente » (PARITE E-133). Ici la machine est resolue avant
     * d'etre mutee, donc on sait laquelle des trois on a.
     */
    public function cycle(Request $requete, int $id): RedirectResponse
    {
        $etat = Saisie::texte($requete->input('etat', ''));

        $issue = $this->serveurs->definitCycle($id, $etat);
        if (! in_array($issue, ['etat_refuse', 'introuvable', 'inchange'], true)) {
            $this->journalise($this->auteur($requete), "Serveur #{$id}: cycle de vie -> {$etat}");
        }

        return match ($issue) {
            'etat_refuse' => back()->with('erreur', __('serveurs.err_cycle_inconnu')),
            'introuvable' => back()->with('erreur', __('serveurs.err_introuvable')),
            'inchange' => back()->with('succes', __('serveurs.cycle_inchange')),
            default => back()->with('succes', __('serveurs.cycle_' . $etat . '_fait')),
        };
    }

    private function auteur(Request $requete): int
    {
        return (int) $requete->session()->get('utilisateur_id', 0);
    }

    /**
     * Ce que la modification a change, pour la trace (audit n°2, L5-04). Les
     * SECRETS ne sont jamais recopies : seul le fait qu'ils changent l'est.
     *
     * @param  array<string, mixed>  $brut
     */
    private function ecarts(?object $avant, array $brut): string
    {
        $ecarts = [];
        foreach (['name' => 'nom', 'ip' => 'adresse', 'port' => 'port', 'user' => 'compte'] as $colonne => $libelle) {
            $ancien = $avant === null ? '' : (string) $avant->{$colonne};
            $nouveau = trim((string) $brut[$colonne]);
            if ($ancien !== $nouveau) {
                $ecarts[] = "{$libelle} {$ancien} -> {$nouveau}";
            }
        }
        if ((string) $brut['password'] !== '') {
            $ecarts[] = 'mot de passe change';
        }
        if ((string) $brut['root_password'] !== '') {
            $ecarts[] = 'mot de passe root change';
        }

        return $ecarts === [] ? '' : ' — ' . implode(', ', $ecarts);
    }

    /** @return array<string, mixed> */
    private function brut(Request $requete): array
    {
        return [
            'name' => Saisie::texte($requete->input('name', '')),
            'ip' => Saisie::texte($requete->input('ip', '')),
            'user' => Saisie::texte($requete->input('user', '')),
            'port' => Saisie::texte($requete->input('port', '')),
            'environment' => Saisie::texte($requete->input('environment', '')),
            'criticality' => Saisie::texte($requete->input('criticality', '')),
            'network_type' => Saisie::texte($requete->input('network_type', '')),
        ];
    }

    /** @param  list<string>  $refuses */
    private function messageRefus(array $refuses): string
    {
        return __('serveurs.err_champs', [
            'champs' => implode(', ', array_map(static fn ($c) => __($c), $refuses)),
        ]);
    }
}
