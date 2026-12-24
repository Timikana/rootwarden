<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\DefiDeFormulaire;
use App\Services\ClesApi;
use App\Services\Comptes;
use App\Services\MotDePasse;
use App\Services\JournalAudit;
use App\Services\LienAcces;
use App\Services\StepUp;
use App\Support\AdresseDesCourriels;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\View\View;
use App\Support\Saisie;
use Symfony\Component\HttpFoundation\Response;

/**
 * Les comptes du portail — module `adm/`, sous-lot D3.
 *
 * ══ CE QUE CE CONTROLEUR REFUSE, ET QUE LE LEGACY ACCEPTE ══════════════════
 *
 * Un mot de passe que la politique refuse. Le legacy n'exige que huit
 * caracteres quand c'est un administrateur qui fixe le mot de passe d'autrui
 * (E-112) ; ici `Comptes::definitMotDePasse()` est le seul chemin d'ecriture, et
 * il applique la meme politique pour tout le monde.
 *
 * ══ CE QU'IL N'AFFICHE PAS ═════════════════════════════════════════════════
 *
 * Le mot de passe genere. Le legacy le place dans le HTML de la page
 * (`manage_roles.php:93`), d'ou il part dans l'historique du navigateur et dans
 * tout cache intermediaire — et `strip_tags` l'ampute au passage (E-113). Ici il
 * est rendu UNE fois, dans la reponse JSON du geste qui l'a demande, et la page
 * le montre dans un champ prevu pour cela. Il ne traverse aucun filtre.
 *
 * ══ AUCUNE BOITE NATIVE ════════════════════════════════════════════════════
 *
 * E-114 : deux chaines de langue francaises portent une apostrophe, placee dans
 * un `confirm('…')` — le litteral se ferme, l'`onclick` ne s'analyse pas, et
 * DEUX actions destructrices partent sans confirmation. En anglais elles
 * demandent bien confirmation. Le portage n'a pas de boite native : le texte
 * traduit y est du CONTENU, jamais du code, et le probleme ne peut pas exister.
 *
 * ══ CHAQUE ECRITURE EST JOURNALISEE, QUELLE QUE SOIT LA PORTE ══════════════
 *
 * E-115 : le legacy a trois ecrivains pour `users.ssh_key`, dont un qui ne
 * journalise rien. Ici il n'y a qu'un chemin par geste, et chacun journalise.
 */
class ComptesController extends Controller
{
    use DefiDeFormulaire;

    /** Borne de taille du fichier importe, en kio — meme valeur que `serveurs`. */
    private const IMPORT_MAX_KO = 512;

    public function __construct(
        private readonly Comptes $comptes,
        private readonly JournalAudit $journal,
        private readonly StepUp $stepUp,
        private readonly MotDePasse $motDePasse,
        private readonly LienAcces $lienAcces,
        private readonly ClesApi $clesApi,
    ) {
    }

    private function qui(Request $requete): array
    {
        return [
            (int) $requete->session()->get('utilisateur_id', 0),
            (int) $requete->session()->get('role_id', 0),
        ];
    }

    /**
     * Journalise dans `user_logs` en reprenant la chaine de hachage.
     *
     * ══ ⚠ CETTE COPIE LISAIT LA TETE SANS VERROU, ET ELLE EST RETIREE ═════
     *
     * Elle faisait `orderByDesc('id')->value('self_hash')` **hors transaction et
     * sans `lockForUpdate()`**, la ou `JournalAudit::ajoute()` fait les deux. Le
     * docblock de cette derniere dit exactement ce que ma copie risquait :
     *
     * > *deux ecritures concurrentes qui lisent la meme tete produisent deux
     * > lignes portant le MEME `prev_hash`, donc une chaine FOURCHUE, que
     * > `verifie()` signalera comme rompue sans pouvoir dire laquelle des deux
     * > branches est la bonne.*
     *
     * **Et c'est moi qui ai ecrit ce docblock**, en annoncant que « trois copies
     * restent a migrer ». *Celle-ci en etait une, dans un fichier que je touche
     * depuis deux jours sans la voir.* Un portail servi par huit sessions est
     * precisement le contexte ou deux ecritures concurrentes arrivent — releve
     * par une autre session, pas par moi.
     *
     * La methode reste, parce qu'elle borne l'action a 255 caracteres et donne
     * un seul point d'appel aux quinze gestes de ce controleur ; **mais elle
     * DELEGUE.** *Une copie qui delegue ne peut plus diverger.*
     */
    private function journalise(int $auteur, string $action): void
    {
        $this->journal->ajoute($auteur, $action);
    }

    public function __invoke(Request $requete): View
    {
        return $this->rendu($requete);
    }

    /**
     * Le rendu commun. `secretsImport` n'est JAMAIS lu depuis la session.
     *
     * ══ L'IMPORT NE REDIRIGE PAS, ET C'EST DELIBERE ═══════════════════════
     *
     * Chaque compte importe recoit un mot de passe genere qui n'existe qu'une
     * fois. Le faire transiter par un message de session le deposerait sur le
     * disque du conteneur — le pilote est `file`. Meme motif que
     * `ClesApiController`, et meme prix, connu et assume : recharger la page
     * apres un import repropose le formulaire au navigateur.
     *
     * @param  list<array{nom: string, mdp: string}>  $secretsImport
     */
    private function rendu(
        Request $requete,
        ?array $import = null,
        array $secretsImport = [],
    ): View {
        [, $roleId] = $this->qui($requete);

        return view('comptes', [
            'comptes' => $this->comptes->liste(),
            'roles' => Comptes::ROLES,
            'estSuperadmin' => $roleId >= 3,
            // Le role NUMERIQUE de l'auteur, et pas seulement `estSuperadmin` :
            // le selecteur de role n'offre a un role 2 que les roles
            // STRICTEMENT inferieurs au sien, comme la garde 4 du service.
            // Offrir une option que le service refusera serait un controle mort.
            'roleAuteur' => $roleId,
            'longueurMinimale' => Comptes::longueurMinimale(),
            'importMaxKo' => self::IMPORT_MAX_KO,
            'importColonnes' => Comptes::IMPORT_COLONNES,
            'importRoles' => array_keys(Comptes::IMPORT_ROLES),
            'import' => $import,
            'secretsImport' => $secretsImport,
        ]);
    }

    /**
     * L'import CSV de comptes — sous-lot D6c, la moitie COMPTES de
     * `legacy/adm/includes/import_csv.php`. La moitie SERVEURS est portee
     * ailleurs (`ServeursController::importer`).
     *
     * `mimes:csv,txt` se lit sur le CONTENU par Laravel, pas sur l'extension : un
     * `.csv` renomme depuis un binaire est refuse ici plutot que de finir dans
     * `fgetcsv`.
     */
    public function importer(Request $requete): View|Response
    {
        $valide = $requete->validate([
            'fichier' => ['required', 'file', 'mimes:csv,txt', 'max:' . self::IMPORT_MAX_KO],
        ], [], ['fichier' => __('comptes.imp_champ')]);

        [$auteur, $roleAuteur] = $this->qui($requete);
        $chemin = $valide['fichier']->getRealPath();
        $refus = $this->defi($requete, $this->stepUp, 'compte_importer',
            $this->comptes->csvPrivilegie($chemin, $roleAuteur));
        if ($refus !== null) {
            return $refus;
        }

        $resultat = $this->comptes->importeCsv($chemin, $roleAuteur);

        if ($resultat['bilan']['crees'] > 0) {
            // Le NOMBRE, jamais les noms ni les secrets : le journal est lisible
            // par qui peut lire le journal, et un mot de passe n'y a pas sa place.
            $this->journalise($auteur, 'Import CSV: ' . $resultat['bilan']['crees'] . ' comptes importes');
        }

        return $this->rendu($requete, $resultat['bilan'], $resultat['secrets']);
    }

    /* ═══ Creation ═════════════════════════════════════════════════════════ */

    public function creer(Request $requete): View|Response
    {
        [$auteur, $roleAuteur] = $this->qui($requete);
        $roleBrut = $requete->input('role_id');
        $pose = $this->comptes->rolePose(
            $roleBrut === null ? Comptes::ROLE_PLANCHER : (int) $roleBrut,
            $roleAuteur,
        );
        if (($refus = $this->defi($requete, $this->stepUp, 'compte_creer', $pose->role >= 2)) !== null) {
            return $refus;
        }
        $nom = trim(Saisie::texte($requete->input('name', '')));
        if ($nom === '' || mb_strlen($nom) > 255) {
            return back()->with('erreur', __('comptes.err_nom'));
        }
        if (DB::table('users')->where('name', $nom)->exists()) {
            return back()->with('erreur', __('comptes.err_nom_pris'));
        }
        /*
         * L'adresse est FACULTATIVE, mais une adresse SAISIE est validee : le
         * `?: null` d'avant creait en silence un compte SANS courriel — donc sans
         * canal de reinitialisation — pour une simple faute de frappe.
         *
         * Et elle ne sert qu'UN compte, comme dans `Comptes::changeCourriel` :
         * `ReinitialisationMotDePasse::compteParCourriel` cherche par adresse.
         */
        $courriel = trim(Saisie::texte($requete->input('email', '')));
        if ($courriel !== '' && (mb_strlen($courriel) > 255
                || filter_var($courriel, FILTER_VALIDATE_EMAIL) === false)) {
            return back()->withInput()->with('erreur', __('comptes.err_courriel_forme'));
        }
        if ($courriel !== '' && DB::table('users')->where('email', $courriel)->exists()) {
            return back()->withInput()->with('erreur', __('comptes.err_courriel_pris'));
        }
        $courriel = $courriel !== '' ? $courriel : null;
        /*
         * La liste fermee ET l'anti-escalade, en UN appel : `rolePose()` porte les
         * deux, et l'import CSV appelle la meme. Deux copies divergeraient — le
         * legacy en a TROIS, dont une muette.
         *
         * ⚠ `null` PLUTOT QU'UN REPLI A 1 QUAND LE CHAMP EST ABSENT.
         * `input('role_id', 1)` fabriquait `1` pour un champ absent **et** pour
         * `role_id=99`, sans distinguer les deux : le premier est un defaut
         * legitime, le second une valeur qui n'est pas un role. Ici l'absence
         * garde le plancher — personne n'a rien demande — et **toute valeur
         * presente est jugee**, `(int) 'abc'` valant 0 et sortant de `ROLES`.
         *
         * *`ConvertEmptyStringsToNull` rend `role_id=""` comme `null` : c'est
         * donc l'absence, pas une valeur invalide. Le `<select>` de la vue est une
         * liste FERMEE — atteindre ce chemin demande une requete forgee, et c'est
         * precisement pour celle-la que le signal existe.*
         */
        $role = $pose->role;

        /*
         * ══ ANTI-ESCALADE — REPRISE DU LEGACY, ELLE MANQUAIT ICI ══════════
         *
         * La liste fermee `Comptes::ROLES` bornait le role a [1,2,3] et rien ne
         * le bornait au role de l'AUTEUR. Or cette route est gardee `role:2`,
         * et `ExigeRole` compare avec `<` : un compte de role 2 porteur de
         * `can_admin_portal` la franchit. Il pouvait donc creer un
         * SUPERADMINISTRATEUR.
         *
         * Le legacy s'en protege, et son commentaire dit l'incident qui l'a fait
         * ecrire (`manage_users.php:88-89`) : quelqu'un *« creait un superadmin,
         * recevait le magic-link sur son email et prenait le controle »*. La
         * regle est a `:92` — un non-superadmin ne cree qu'un role
         * STRICTEMENT inferieur au sien.
         *
         * ⚠ ET LA FORME COMPTE. Le legacy pose ici une COERCITION, pas un refus,
         * et il l'ANNONCE : son propre commentaire dit *« feedback utilisateur
         * (toast) au lieu d'un clamp silencieux »*. On reprend les deux — la
         * coercition ET l'annonce. Un rang ramene sans le dire ferait croire au
         * demandeur qu'il a cree un administrateur.
         *
         * *La MODIFICATION de role, elle, REFUSE (`manage_roles.php:154`). Les
         * deux formes sont voulues : creer avec un rang moindre reste utile,
         * modifier vers un rang interdit n'a aucun sens.*
         */

        // Genere par le SERVICE, qui porte la politique : vingt caracteres par
        // defaut — jamais moins que `LONGUEUR_MINIMALE`, 15 — et une de chaque
        // classe GARANTIE plutot que probable. Son alphabet exclut aussi les
        // caracteres de balisage, pour qu'aucun filtre d'affichage n'ampute la
        // valeur remise (E-113).
        $mdpGenere = $this->comptes->genereMotDePasse();

        $id = DB::table('users')->insertGetId([
            'name' => $nom,
            /*
             * ⚠ UN MOT DE PASSE GENERE ET REMIS, plus un hache dont personne ne
             * connait le clair.
             *
             * Cette ligne posait `bin2hex(random_bytes(32))` hache : le compte
             * existait et **aucune connexion n'etait possible**, alors que
             * `force_password_change` etait pose a 1 juste dessous. *Deux
             * exigences qui s'annulent : « change ton mot de passe » sur un
             * compte dont le mot de passe est inconnu.*
             *
             * Le recours existait — un administrateur peut en fixer un apres
             * coup (`web.php:622`) — **mais rien a l'ecran ne le disait**, et le
             * chemin voisin, l'import CSV, faisait l'inverse. **Deux chemins de
             * creation du meme produit, aux comportements opposes.**
             *
             * Le mot de passe est donc genere par le service — donc il satisfait
             * la politique — remis UNE FOIS, et `force_password_change` reste a
             * 1 : il a transite par un ecran et sera transmis de la main a la
             * main, il ne doit pas rester celui du compte.
             */
            'password' => password_hash($mdpGenere, PASSWORD_BCRYPT,
                ['cost' => (int) config('rootwarden.bcrypt_cost', 12)]),
            'email' => $courriel,
            'company' => trim(Saisie::texte($requete->input('company', ''))) ?: null,
            'role_id' => $role,
            'active' => 1,
            'sudo' => 0,
            'force_password_change' => 1,
        ]);
        // La coercition entre dans la TRACE : une decision de rang qui n'est pas
        // journalisee ne se retrouve pas, et c'en est une.
        // La trace distingue les deux coercitions comme l'ecran les distingue : une
        // trace qui dit « anti-escalade » sur une faute de frappe ferait chercher
        // une tentative d'escalade la ou il n'y en a pas eu.
        $this->journalise($auteur, "Creation du compte '{$nom}' (role={$role})"
            . ($pose->rangRamene ? ' [rang ramene au plancher : anti-escalade]' : '')
            . ($pose->valeurInvalide ? ' [valeur de role invalide : plancher pose]' : ''));

        /*
         * ⚠ UN SEUL MESSAGE, ET IL PASSE PAR `succes`.
         *
         * Mon premier jet posait un `avertissement` — une cle que
         * `comptes.blade.php` NE RENDAIT PAS (elle n'affiche que `succes` et
         * `erreur`, `:36-37`), et qui n'avait qu'une seule occurrence dans tout
         * le portage : la mienne. La coercition aurait donc ete SILENCIEUSE,
         * derriere une annonce qui n'atteignait aucun ecran — exactement le
         * defaut que cette annonce existe pour eviter.
         */
        /*
         * ⚠ RENDU DIRECT, PAS DE REDIRECTION — le meme motif que
         * `ClesApiController` et que l'import CSV. Le mot de passe en clair
         * n'existe qu'une fois : le faire transiter par un message de session le
         * deposerait sur le disque du conteneur (pilote `file`).
         *
         * `now()` et non `flash()` pour le message : il doit etre lisible DANS
         * cette reponse, pas a la suivante — et ce message-la n'est pas un
         * secret, seul le mot de passe l'est.
         */
        /*
         * DEUX COERCITIONS, DEUX PHRASES, ET ELLES S'AJOUTENT.
         *
         * `cree_rang_ramene` est une phrase de SECURITE — *« vous ne pouvez creer
         * qu'un rang inferieur au votre »*. `cree_valeur_role` est une phrase de
         * VALIDITE — *« la valeur soumise n'est pas un role »*. Les rendre
         * exclusives aurait tu l'une des deux quand les deux ont joue.
         */
        $annonce = $pose->rangRamene
            ? __('comptes.cree_rang_ramene', ['nom' => $nom, 'id' => $id])
            : __('comptes.cree', ['nom' => $nom, 'id' => $id]);
        if ($pose->valeurInvalide) {
            $annonce .= ' ' . __('comptes.cree_valeur_role');
        }
        $requete->session()->now('succes', $annonce);

        return $this->rendu($requete, secretsImport: [['nom' => $nom, 'mdp' => $mdpGenere]]);
    }

    /* ═══ Mot de passe ═════════════════════════════════════════════════════ */

    /**
     * Fixe le mot de passe d'un compte, ou en genere un.
     *
     * Le mot de passe genere est rendu DANS CETTE REPONSE et nulle part
     * ailleurs : ni dans une page, ni dans un journal, ni dans un message de
     * session qui survivrait a la requete.
     */
    public function motDePasse(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleId] = $this->qui($requete);
        $cible = $this->comptes->trouve($id);
        if (! $cible) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        // GARDE HIERARCHIQUE. Le legacy (`manage_roles.php:80`) ne protegeait
        // que le role 3 : un role 2 fixait le mot de passe d'un AUTRE role 2.
        // Audit 2026-11-24, AUTH-2 : rang STRICTEMENT inferieur seulement.
        if (Comptes::horsDeRang((int) $cible['role_id'], $roleId)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_hierarchie')], 403);
        }
        // Audit n°2, L4-04 : fixer le mot de passe d'autrui prend son compte.
        if (($refus = $this->exigeStepUp($auteur, 'compte_mot_de_passe')) !== null) {
            return $refus;
        }

        $genere = $requete->boolean('generer');
        $mdp = $genere ? $this->comptes->genereMotDePasse() : Saisie::texte($requete->input('mot_de_passe', ''));

        $err = $this->comptes->definitMotDePasse($id, $mdp);
        if ($err !== null) {
            return response()->json([
                'success' => false,
                'message' => __($err, ['minimum' => Comptes::longueurMinimale()]),
            ], 422);
        }
        $this->journalise($auteur, "Mot de passe redefini pour le compte #{$id}");

        return response()->json([
            'success' => true,
            'message' => __('comptes.mdp_change'),
            // Rendu UNE fois, ici. Absent quand l'administrateur a saisi le mot
            // de passe : il le connait deja, l'echo serait gratuit.
            'genere' => $genere ? $mdp : null,
        ]);
    }

    /**
     * Envoie au compte un lien a usage unique pour choisir son mot de passe —
     * l'alternative au mot de passe genere, qui transite par l'ecran.
     *
     * Le mot de passe actuel reste valable tant que le lien n'a pas servi : le
     * geste ne coupe donc l'acces de personne.
     */
    public function lienAcces(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleId] = $this->qui($requete);
        /*
         * Audit n°2, L4-04 : le lien permet de CHOISIR le mot de passe du
         * compte. Existence et rang d'abord — un refus de garde ne doit pas
         * demander un code pour rien —, puis la re-authentification ; `envoie()`
         * rejoue ses propres controles ensuite.
         */
        $cible = $this->comptes->trouve($id);
        if (! $cible) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        if (Comptes::horsDeRang((int) $cible['role_id'], $roleId)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_hierarchie')], 403);
        }
        /*
         * INJ-1 (audit du 2026-11-24) : le lien est bati sur `APP_URL`, jamais
         * sur l'hote de la requete. Sans `APP_URL` utilisable, aucun jeton n'est
         * emis : on le dit a l'administrateur plutot que d'envoyer un lien qui
         * ne mene nulle part — et AVANT de lui demander un code pour rien.
         */
        $err = AdresseDesCourriels::origine() === null ? 'comptes.lien_sans_url' : null;
        if ($err === null && ($refus = $this->exigeStepUp($auteur, 'compte_lien_acces')) !== null) {
            return $refus;
        }
        $err ??= $this->lienAcces->envoie($id, $roleId, (string) $requete->ip(),
            fn (int $uid, string $jeton) => (string) AdresseDesCourriels::lien('reinit.formulaire', ['uid' => $uid, 'jeton' => $jeton]));

        if ($err !== null) {
            if ($err === 'comptes.lien_echec') {
                $this->journalise($auteur, "Echec d'envoi du lien d'acces au compte #{$id}");
            }
            $statut = match ($err) {
                'comptes.err_inconnu' => 404,
                'comptes.err_hierarchie' => 403,
                'comptes.lien_trop_tot' => 429,
                'comptes.lien_echec' => 502,
                'comptes.lien_sans_url' => 503,
                default => 422,
            };

            return response()->json(['success' => false, 'message' => __($err)], $statut);
        }

        // Un transport local n'envoie rien : le dire, plutot qu'annoncer un
        // courriel que personne ne recevra.
        $local = $this->lienAcces->transportLocal();
        $this->journalise($auteur, "Lien d'acces " . ($local ? 'prepare (transport local, rien envoye)' : 'envoye')
            . " au compte #{$id}, valable " . intdiv(LienAcces::DUREE_SECONDES, 3600) . ' h');

        return response()->json([
            'success' => true,
            // `false` : le geste a reussi mais rien n'est parti. L'ecran
            // l'affiche en avertissement, pas en reussite.
            'envoye' => ! $local,
            'message' => __($local ? 'comptes.lien_prepare_local' : 'comptes.lien_envoye',
                ['heures' => intdiv(LienAcces::DUREE_SECONDES, 3600)]),
        ]);
    }

    /* ═══ Etats ════════════════════════════════════════════════════════════ */

    public function deverrouiller(Request $requete, int $id): JsonResponse
    {
        [$auteur] = $this->qui($requete);
        if (! $this->comptes->trouve($id)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        $this->comptes->deverrouille($id);
        $this->journalise($auteur, "Compte #{$id} deverrouille");

        return response()->json(['success' => true, 'message' => __('comptes.deverrouille')]);
    }

    /**
     * Active ou SUSPEND un compte — le geste que l'extinction du legacy avait
     * emporte (`legacy/adm/api/toggle_user.php`).
     *
     * ⚠ L'ETAT VOULU EST DIT, IL N'EST PAS DEDUIT. Le legacy lisait `active`
     * puis l'inversait ; deux appels concurrents s'annulaient et un rejeu ne
     * rendait pas le meme etat. Ici `actif` est un booleen explicite, donc le
     * geste est idempotent.
     *
     * ⚠ ET L'ABSENCE DU PARAMETRE N'EST PAS UNE SUSPENSION. `boolean()` de
     * Laravel rend `false` sur une cle absente : sans ce controle, un appel mal
     * forme SUSPENDRAIT le compte au lieu d'echouer. Le repli d'un geste
     * destructeur ne doit pas etre le geste.
     */
    public function activite(Request $requete, int $id): JsonResponse
    {
        [$auteur] = $this->qui($requete);
        if (! $requete->has('actif')) {
            return response()->json([
                'success' => false, 'message' => __('comptes.err_actif_requis'),
            ], 422);
        }
        $actif = $requete->boolean('actif');
        // REACTIVER rend un acces, et exige un code ; suspendre ferme.
        if ($actif && ($refus = $this->exigeStepUp($auteur, 'compte_reactiver')) !== null) {
            return $refus;
        }
        $err = $this->comptes->definitActivite($id, $actif, $auteur);
        if ($err !== null) {
            // `err_inconnu` est un 404, les deux refus de garde sont des 422 :
            // « ce compte n'existe pas » et « ce geste est refuse » ne se
            // diagnostiquent pas au meme endroit.
            return response()->json(['success' => false, 'message' => __($err)],
                $err === 'comptes.err_inconnu' ? 404 : 422);
        }
        $this->journalise($auteur, ($actif ? 'Activation' : 'Suspension') . " du compte #{$id}");

        return response()->json([
            'success' => true,
            'message' => __($actif ? 'comptes.active' : 'comptes.suspendu'),
            'actif' => $actif,
        ]);
    }

    /**
     * Change le ROLE d'un compte — second geste perdu a l'extinction du legacy
     * (`legacy/adm/includes/manage_roles.php:124-163`).
     *
     * ⚠ LE ROLE DE L'AUTEUR EST TRANSMIS AU SERVICE, PAS RELU PAR LUI.
     *    Deux des six gardes en dependent (« un role 2 ne touche pas un role 3 »
     *    et « n'assigne qu'un role strictement inferieur au sien »). Le relire
     *    en base ouvrirait une fenetre entre la session et la decision ; le
     *    prendre de la session, comme `qui()` le fait pour tous les autres
     *    gestes de ce controleur, ferme cette fenetre.
     *
     * ⚠ ET L'ABSENCE DU PARAMETRE N'EST PAS UN ROLE. `integer()` rendrait `0`
     *    sur une cle absente — un role qui n'existe pas, donc un refus par la
     *    garde 2. Le controle explicite rend un message qui NOMME le probleme
     *    plutot qu'un « role inconnu » qui ferait chercher dans la table.
     */
    public function role(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleAuteur] = $this->qui($requete);
        if (! $requete->has('role')) {
            return response()->json([
                'success' => false, 'message' => __('comptes.err_role_requis'),
            ], 422);
        }
        $role = (int) $requete->input('role');
        // Audit n°2, L4-04 : un role est un ensemble de droits sur le parc.
        if (($refus = $this->exigeStepUp($auteur, 'compte_role')) !== null) {
            return $refus;
        }
        $err = $this->comptes->definitRole($id, $role, $auteur, $roleAuteur);
        if ($err !== null) {
            return response()->json(['success' => false, 'message' => __($err)],
                $err === 'comptes.err_inconnu' ? 404 : 422);
        }
        $this->journalise($auteur, "Role du compte #{$id} porte a {$role}");

        return response()->json([
            'success' => true,
            'message' => __('comptes.role_change'),
            'role' => $role,
        ]);
    }

    /**
     * Accorde ou retire le sudo GLOBAL — troisieme et dernier geste perdu.
     *
     * ⚠ L'ABSENCE DU PARAMETRE N'EST PAS UN RETRAIT. `boolean()` rend `false`
     *    sur une cle absente. Ici l'enjeu est inverse de la suspension : un
     *    appel mal forme RETIRERAIT le sudo, ce qui est le cote SUR — mais il le
     *    ferait en silence, et le geste ne serait pas celui qu'on a demande.
     */
    public function sudoGlobal(Request $requete, int $id): JsonResponse
    {
        [$auteur] = $this->qui($requete);
        if (! $requete->has('sudo')) {
            return response()->json([
                'success' => false, 'message' => __('comptes.err_sudo_requis'),
            ], 422);
        }
        $sudo = $requete->boolean('sudo');
        // Audit n°2, L4-04 : ACCORDER le repli `NOPASSWD ALL` exige un code ;
        // le retirer ferme, et n'en demande pas.
        if ($sudo && ($refus = $this->exigeStepUp($auteur, 'compte_sudo_global')) !== null) {
            return $refus;
        }
        $err = $this->comptes->definitSudoGlobal($id, $sudo, $auteur);
        if ($err !== null) {
            return response()->json(['success' => false, 'message' => __($err)],
                $err === 'comptes.err_inconnu' ? 404 : 422);
        }
        $this->journalise($auteur, ($sudo ? 'Octroi' : 'Revocation') . " du sudo global sur le compte #{$id}");

        return response()->json([
            'success' => true,
            'message' => __($sudo ? 'comptes.sudo_accorde' : 'comptes.sudo_retire'),
            'sudo' => $sudo,
        ]);
    }

    /**
     * L'exemption d'expiration de mot de passe d'un compte.
     *
     * ══ SUPERADMINISTRATEUR SEULEMENT, ET LA GARDE EST DANS LA ROUTE ══════
     *
     * `legacy/adm/api/update_user.php:31` pose `checkAuth([ROLE_SUPERADMIN])`.
     * La route porte donc `role:3`, et rien n'est recopie ici.
     *
     * ══ ⚠ ET L'ANTI-AUTO-EDITION EST ECRITE, PAS SEULEMENT ANNONCEE ═══════
     *
     * Le legacy porte ce commentaire a `:42` :
     *
     *     // Anti-escalation : pas de self-edit sur role/password_expiry
     *
     * **Mesure : ZERO comparaison avec `$_SESSION['user_id']` dans tout le
     * fichier.** *Le commentaire annonce une protection que le code ne fait
     * pas* — et c'est la troisieme fois aujourd'hui que cette forme se
     * presente, la premiere sur un controle de SECURITE.
     *
     * Ce qu'elle empeche est reel quoique borne : un superadministrateur peut
     * s'exempter LUI-MEME de l'expiration, en silence. *Il peut deja presque
     * tout ; ce que le commentaire promet, c'est precisement que ce geste-la ne
     * se fasse pas sans temoin.* Ici il est refuse, et le refus se dit.
     */
    public function expiration(Request $requete, int $id): JsonResponse
    {
        [$auteur] = $this->qui($requete);
        if (! $this->comptes->trouve($id)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        if ($id === $auteur) {
            return response()->json(['success' => false, 'message' => __('comptes.exp_pas_soi')], 403);
        }

        /*
         * ⚠ `has()` ET NON `input() === null`. `ConvertEmptyStringsToNull` rend
         * un champ VIDE comme `null`, donc indiscernable d'un champ ABSENT — et
         * ici les deux ont un sens OPPOSE : absent = « ne change rien »,
         * vide = « retire l'exemption ». Le portage a deja paye ce piege (V10a).
         */
        if (! $requete->has('override')) {
            return response()->json(['success' => false, 'message' => __('comptes.exp_valeur')], 422);
        }

        $brut = $requete->input('override');
        /*
         * UN ENTIER DECIMAL, RIEN D'AUTRE — audit du 2026-11-24, AUTH-11.
         * `(int) 'abc'` vaut 0, et 0 signifie « EXEMPTE » : une valeur mal
         * formee posait donc l'exemption la plus large au lieu d'etre refusee.
         */
        if ($brut !== null && $brut !== '' && ! is_int($brut)
            && ! (is_string($brut) && preg_match('/^\d{1,6}$/', $brut) === 1)) {
            return response()->json(['success' => false, 'message' => __('comptes.exp_valeur')], 422);
        }
        $override = ($brut === null || $brut === '') ? null : (int) $brut;

        if (! $this->motDePasse->poseOverride($id, $override)) {
            return response()->json(['success' => false, 'message' => __('comptes.exp_valeur')], 422);
        }

        $libelle = $override === null ? 'globale' : ($override === 0 ? 'exempte' : $override . ' jours');
        $this->journalise($auteur, "Expiration de mot de passe du compte #{$id} : {$libelle}");

        // Une echeance se compte depuis le dernier changement : elle peut etre deja
        // passee, et le compte est alors arrete des sa prochaine page. Le dire.
        $echeance = DB::table('users')->where('id', $id)->value('password_expires_at');
        $message = match (true) {
            $echeance === null => __('comptes.exp_pose'),
            $this->motDePasse->changementExige($id) === 'expire' => __('comptes.exp_pose_echue'),
            default => __('comptes.exp_pose_echeance', ['date' => \Illuminate\Support\Carbon::parse((string) $echeance)->format('Y-m-d')]),
        };

        return response()->json(['success' => true, 'message' => $message]);
    }

    /* ═══ Suppression et anonymisation — sous-lot D4 ═══════════════════════ */

    /**
     * Ce que la page a besoin de savoir AVANT de proposer un geste : le compte
     * porte-t-il un journal ? Si oui, la suppression l'emporterait (E-116), et
     * c'est l'anonymisation qu'il faut proposer.
     */
    public function etatSuppression(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleAuteur] = $this->qui($requete);
        if (! $this->comptes->trouve($id)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        $refus = $this->comptes->refusePourquoi($id, $auteur, $roleAuteur);
        $journaux = $this->comptes->journauxDe($id);

        return response()->json([
            'success' => true,
            'journaux' => $journaux,
            // Ce qui s'arrete avec le compte et que l'ecran doit annoncer.
            'cles_api' => $this->clesApi->nombreDe($id),
            'supprimable' => $refus === null && $journaux === 0,
            'anonymisable' => $refus === null,
            'refus' => $refus === null ? null : __($refus),
        ]);
    }

    /**
     * PREMIER CONSOMMATEUR DU STEP-UP PORTE EN `v1.37.50`.
     *
     * Le sous-lot A5 avait explicitement differe le panneau de decision en page,
     * faute de consommateur : « il sera porte AVEC son premier consommateur ».
     * Le voici. Tant qu'aucune marque fraiche n'existe pour ce compte et cette
     * action, la reponse est un 403 qui NOMME l'action — la page ouvre alors son
     * panneau, demande un code, et rejoue le geste.
     */
    private function exigeStepUp(int $auteur, string $action): ?JsonResponse
    {
        if ($this->stepUp->valide($auteur, $action)) {
            return null;
        }

        return response()->json([
            'success' => false,
            'step_up_required' => true,
            'action' => $action,
            'message' => __('comptes.err_step_up'),
        ], 403);
    }

    public function supprimer(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleAuteur] = $this->qui($requete);
        if (! $this->comptes->trouve($id)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        if (($refus = $this->comptes->refusePourquoi($id, $auteur, $roleAuteur)) !== null) {
            return response()->json(['success' => false, 'message' => __($refus)], 403);
        }
        // LA GARDE QUI N'EXISTE PAS DANS LE LEGACY : un compte qui porte un
        // journal ne se supprime pas, parce que la cascade l'emporterait et
        // romprait la chaine que D1 verifie. On oriente vers l'anonymisation.
        if (! $this->comptes->supprimableSansPerte($id)) {
            return response()->json([
                'success' => false,
                'journaux' => $this->comptes->journauxDe($id),
                'anonymiser_plutot' => true,
                'message' => __('comptes.err_journal_present',
                    ['nombre' => $this->comptes->journauxDe($id)]),
            ], 409);
        }
        if (($refus = $this->exigeStepUp($auteur, 'compte_supprimer')) !== null) {
            return $refus;
        }

        $nom = $this->comptes->trouve($id)['name'] ?? ('#' . $id);
        // Le journal AVANT la suppression, comme le legacy — mais ici la ligne
        // ne peut pas creuser de trou : le compte n'a aucun journal a emporter,
        // c'est la condition qu'on vient de verifier.
        $cles = $this->clesApi->nombreDe($id);
        $this->journalise($auteur, "Suppression du compte '{$nom}' (#{$id})"
            . ($cles > 0 ? " - {$cles} cle(s) d'API revoquee(s)" : ''));
        if (($err = $this->comptes->supprime($id)) !== null) {
            return response()->json(['success' => false, 'message' => __($err)], 409);
        }

        return response()->json(['success' => true, 'message' => __('comptes.supprime', ['nom' => $nom])]);
    }

    public function anonymiser(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleAuteur] = $this->qui($requete);
        if (! $this->comptes->trouve($id)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        if (($refus = $this->comptes->refusePourquoi($id, $auteur, $roleAuteur)) !== null) {
            return response()->json(['success' => false, 'message' => __($refus)], 403);
        }
        if (($refus = $this->exigeStepUp($auteur, 'compte_anonymiser')) !== null) {
            return $refus;
        }

        $nom = $this->comptes->trouve($id)['name'] ?? ('#' . $id);
        $journaux = $this->comptes->journauxDe($id);
        $cles = $this->clesApi->nombreDe($id);
        $this->comptes->anonymise($id);
        $this->journalise($auteur,
            "[rgpd] Anonymisation du compte '{$nom}' (#{$id}) - donnees personnelles effacees, journal conserve"
            . ($cles > 0 ? ", {$cles} cle(s) d'API revoquee(s)" : ''));

        return response()->json([
            'success' => true,
            'journaux_conserves' => $journaux,
            'message' => __('comptes.anonymise', ['nom' => $nom, 'nombre' => $journaux]),
        ]);
    }

    public function reinitialiserTotp(Request $requete, int $id): JsonResponse
    {
        [$auteur, $roleId] = $this->qui($requete);
        $cible = $this->comptes->trouve($id);
        if (! $cible) {
            return response()->json(['success' => false, 'message' => __('comptes.err_inconnu')], 404);
        }
        if (Comptes::horsDeRang((int) $cible['role_id'], $roleId)) {
            return response()->json(['success' => false, 'message' => __('comptes.err_hierarchie')], 403);
        }
        // Audit n°2, L4-04 : retirer le second facteur d'autrui, puis lui fixer
        // un mot de passe, prenait son compte sans aucun code.
        if (($refus = $this->exigeStepUp($auteur, 'compte_second_facteur')) !== null) {
            return $refus;
        }
        $this->comptes->reinitialiseTotp($id);
        $this->journalise($auteur, "Second facteur reinitialise pour le compte #{$id}");

        return response()->json(['success' => true, 'message' => __('comptes.totp_reinitialise')]);
    }
}
