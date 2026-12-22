<?php

namespace App\Http\Controllers;

use App\Services\Onboarding;
use App\Services\AlertesAccueil;
use App\Services\SessionsActives;
use App\Services\Droits;
use App\Services\ClesPubliques;
use App\Services\Comptes;
use App\Services\JournalAudit;
use App\Services\Machines;
use App\Services\MotDePasse;
use App\Services\StepUp;
use App\Support\Navigation;
use App\Support\Saisie;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\View\View;

/**
 * Pages du portail deja atteignables apres authentification.
 *
 * Elles sont volontairement minimales : seul le SOCLE est porte a ce stade.
 * Mais elles ORIENTENT — un ecran vide qui ne dit ni ce qui existe ni ou aller
 * laisse croire que la fonction a disparu.
 */
class PortailController extends Controller
{
    public function __construct(
        private readonly Droits $droits,
        private readonly Machines $machines,
        private readonly Comptes $comptes,
        private readonly AlertesAccueil $alertes,
        private readonly SessionsActives $sessions,
        private readonly Onboarding $onboarding,
        private readonly JournalAudit $journal,
        private readonly StepUp $stepUp,
        private readonly ClesPubliques $cles,
    ) {
    }

    /**
     * LES TROIS GESTES DE LIBRE-SERVICE.
     *
     * Leur cote ADMINISTRATIF etait porte, et porte avec soin — c'est l'ACTEUR
     * qui distinguait, et l'acteur n'apparait QUE dans la garde de la route.
     * Une passe par table, par route ou par libelle les voyait donc couverts.
     *
     * AUCUNE GARDE DE ROLE NI DE PERMISSION sur les trois : chacun agit sur SON
     * compte, et l'identifiant vient de la SESSION, jamais de la requete. C'est
     * la meme forme que `changerMotDePasse`.
     */
    public function changerCourriel(Request $requete): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }

        /*
         * LE MOT DE PASSE ACTUEL EST EXIGE — audit du 2026-11-24, AUTH-4.
         *
         * Cette adresse recoit le lien de reinitialisation : la changer sans
         * re-authentification permettait a quiconque tient une session ouverte
         * (poste laisse deverrouille, session derobee) de la detourner, puis de
         * demander un lien et de prendre le compte DURABLEMENT. Meme exigence,
         * meme message que `changerMotDePasse`, plutot qu'un step-up TOTP : le
         * geste est du libre-service, sur la meme page, et le mot de passe est
         * justement ce que l'adresse permettrait de remplacer.
         */
        // Les deux saisies sont validees AVANT toute lecture en base : un
        // tableau a la place d'une chaine rend 422, jamais une requete inutile.
        $courriel = Saisie::texte($requete->input('courriel') ?? '');
        $motDePasse = Saisie::texte($requete->input('courriel_mot_de_passe') ?? '');

        // Audit n°2, L4-06 : compteur d'essais PAR COMPTE, partage avec le
        // changement de mot de passe, et echecs journalises.
        $hache = DB::table('users')->where('id', $idCompte)->value('password');
        if (($cle = app(MotDePasse::class)->verifieActuel($idCompte, is_string($hache) ? $hache : null, $motDePasse)) !== MotDePasse::OK) {
            return redirect()->route('profil')->with('courriel_erreur', __($cle));
        }

        $err = $this->comptes->changeCourriel($idCompte, $courriel);
        if ($err !== null) {
            return redirect()->route('profil')->with('courriel_erreur', __($err));
        }

        $this->journal->ajoute($idCompte, 'profil: adresse de courriel modifiee');

        return redirect()->route('profil')->with('courriel_message', __('profil.courriel_ok'));
    }

    /**
     * Ajouter une de SES cles SSH — migration 067 : plusieurs cles par compte,
     * chacune valable sur toutes ses machines ou restreinte a certaines.
     *
     * Le compte vise EST le demandeur : l'identifiant vient de la SESSION. La
     * portee ne peut designer que des machines auxquelles il a acces (regle du
     * service) ; elle restreint, elle n'ouvre rien.
     */
    public function ajouterCleSsh(Request $requete): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }

        $toutes = $requete->input('portee', 'toutes') !== 'machines';
        if (($refus = $this->reauthentifiePourCle($requete, $idCompte)) !== null) {
            return $refus->withInput($requete->only('libelle', 'cle_ssh', 'portee', 'machines'));
        }
        $err = $this->cles->ajoute($idCompte, Saisie::texte($requete->input('libelle', '')),
            Saisie::texte($requete->input('cle_ssh', '')), $toutes, (array) $requete->input('machines', []));
        if ($err !== null) {
            return redirect()->route('profil')->withInput($requete->only('libelle', 'cle_ssh', 'portee', 'machines'))
                ->with('cle_erreur', __($err));
        }

        $this->journal->ajoute($idCompte, 'profil: cle SSH ajoutee (' . ($toutes ? 'toutes ses machines' : 'portee restreinte') . ')');

        return redirect()->route('profil')->with('cle_message', __('profil.cle_ajoutee'));
    }

    /** Retirer une de SES cles. Une cle d'un autre compte n'est pas trouvee. */
    public function retirerCleSsh(Request $requete, int $cle): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }
        if (! $this->cles->retire($idCompte, $cle)) {
            return redirect()->route('profil')->with('cle_erreur', __('profil.err_cle_introuvable'));
        }
        $this->journal->ajoute($idCompte, "profil: cle SSH #{$cle} retiree");

        return redirect()->route('profil')->with('cle_message', __('profil.cle_retiree'));
    }

    /**
     * Changer la portee d'une de SES cles sans la retirer. Le journal porte
     * l'avant et l'apres : « portee restreinte » ne dirait pas QUELLES machines
     * ont perdu la cle.
     */
    public function changerPorteeCleSsh(Request $requete, int $cle): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }

        $avant = $this->cles->portee($idCompte, $cle);
        $toutes = $requete->input('portee', 'toutes') !== 'machines';
        $machines = (array) $requete->input('machines', []);
        // Audit n°2, L4-05 : ELARGIR la portee pose la cle sur des machines de
        // plus. Restreindre ferme, et reste sans code.
        if ($avant !== null && self::elargit($avant, $toutes, $machines)
            && ($refus = $this->reauthentifiePourCle($requete, $idCompte)) !== null) {
            return $refus;
        }
        $err = $this->cles->changePortee($idCompte, $cle, $toutes, $machines);
        if ($err !== null) {
            return redirect()->route('profil')->with('cle_erreur', __($err));
        }

        $apres = (array) $this->cles->portee($idCompte, $cle);
        $this->journal->ajoute($idCompte, "profil: portee de la cle SSH #{$cle} modifiee ("
            . ClesPubliques::decrit((array) $avant) . ' → ' . ClesPubliques::decrit($apres) . ')');

        return redirect()->route('profil')->with('cle_message', __('profil.cle_portee_modifiee'));
    }

    /**
     * ══ AUDIT N°2, L4-05 : POSER SA CLE EXIGE LE SECOND FACTEUR ══════════
     *
     * Une session derobee ajoutait une cle SSH au compte — ou elargissait la
     * portee d'une cle — et devenait un acces SSH DURABLE a toutes ses
     * machines, au-dela de la vie de la session. Le meme geste fait par un
     * administrateur exigeait deja `cle_ssh_poser`.
     *
     * Meme forme que l'effacement : le code est un champ du formulaire (pas de
     * modale), et une marque fraiche dispense de le ressaisir. Marque PROPRE au
     * geste : celle de `cle_ssh_poser` n'ouvre pas celui-ci.
     *
     * @return RedirectResponse|null le refus, ou null si la marque est la
     */
    private function reauthentifiePourCle(Request $requete, int $idCompte): ?RedirectResponse
    {
        if (! $this->stepUp->valide($idCompte, 'profil_cle_ssh')) {
            $verdict = $this->stepUp->verifie($idCompte, 'profil_cle_ssh',
                Saisie::texte($requete->input('code_2fa') ?? ''));
            if ($verdict !== StepUp::OK) {
                return redirect()->route('profil')->with('cle_erreur', __($verdict));
            }
        }

        return null;
    }

    /**
     * La portee demandee pose-t-elle la cle sur une machine ou elle n'etait pas ?
     *
     * @param  array{toutes:bool, machines:list<array{id:int, name:string}>}  $avant
     * @param  list<int|string>  $machines
     */
    private static function elargit(array $avant, bool $toutes, array $machines): bool
    {
        if ($avant['toutes']) {
            return false;
        }
        if ($toutes) {
            return true;
        }

        return array_diff(array_map('intval', $machines), array_column($avant['machines'], 'id')) !== [];
    }

    /**
     * ⚠ CE N'EST PAS UNE SUPPRESSION, ET C'EST LA PARTIE QUI COMPTE.
     *
     * `user_logs` est une chaine de hachage : retirer une ligne casse la
     * verification de TOUTES les suivantes. `supprimableSansPerte():504-507` le
     * dit deja — « l'anonymisation est le geste juste : elle efface les donnees
     * personnelles et PRESERVE le journal ».
     *
     * « Effacez-moi » contre « la chaine ne doit pas rompre » est un vrai
     * conflit, et l'anonymisation est la reponse que le droit admet. Le geste
     * execute est donc `anonymise()`, deja porte, et la DEMANDE est tracee avant
     * — pour qu'il reste une ligne disant que le sujet a exerce son droit, meme
     * une fois son identite detachee du compte.
     *
     * ⚠ ORDRE CONTRAINT : on journalise AVANT d'anonymiser. Apres, la session
     * est morte et le compte inactif ; une ecriture qui echouerait laisserait un
     * effacement sans trace, ce qui est le pire des deux mondes.
     */
    public function demanderEffacement(Request $requete): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }

        $compte = $this->comptes->trouve($idCompte);
        if (! $compte) {
            return redirect()->route('profil')->with('effacement_erreur', __('comptes.err_inconnu'));
        }

        /*
         * LA CONFIRMATION EST UNE SAISIE, PAS UNE CASE. Le nom du compte doit
         * etre retape : un geste irreversible ne doit pas etre a un clic d'un
         * geste ordinaire.
         */
        if (trim(Saisie::texte($requete->input('confirmation') ?? '')) !== (string) $compte['name']) {
            return redirect()->route('profil')->with('effacement_erreur', __('profil.eff_err_confirmation'));
        }

        /*
         * ⚠ LE DERNIER SUPERADMINISTRATEUR NE PEUT PAS SE RETIRER. Le legacy
         * porte cette protection, le portage ne l'avait pas. Sur un portail
         * d'administration, un compte ne doit pas pouvoir retirer le dernier
         * acces privilegie — le portail deviendrait inadministrable.
         */
        if ((int) $compte['role_id'] === 3 && $this->comptes->superadminsActifs() <= 1) {
            return redirect()->route('profil')->with('effacement_erreur', __('comptes.err_dernier_sa'));
        }

        /*
         * ══ LA RE-AUTHENTIFICATION, ET ELLE COMBLE UNE ASYMETRIE ═════════
         *
         *     ComptesController:479   anonymiser le compte d'AUTRUI  -> step-up EXIGE
         *     ici                     anonymiser le SIEN             -> rien
         *
         * Le meme geste, gardé d'un cote et pas de l'autre. **Ce n'est pas une
         * capacite qu'on ajoute, c'est un motif deja etabli dans le depot que
         * cette route n'avait pas suivi.**
         *
         * ⚠ ET LES DEUX CONTROLES NE PROTEGENT PAS DE LA MEME CHOSE — le dire
         * ici, sinon le prochain lecteur verra deux gardes et conclura qu'il y
         * en a deux du meme genre :
         *
         *     retaper le nom   protege du geste ACCIDENTEL. Rien de plus : le
         *                      nom est AFFICHE sur la page qui le demande.
         *     le second facteur protege d'une session VOLEE — c'est le seul des
         *                      deux qui exige quelque chose que le voleur n'a pas.
         *
         * ⚠ ET LE CODE EST DANS LE MEME FORMULAIRE, pas dans une modale. Les
         * trois consommateurs existants rendent `step_up_required` en JSON a une
         * modale branchee sur `fetch` ; celui-ci est un `<form method="POST">`.
         * *Un second ecran ajouterait un etat a perdre entre les deux
         * soumissions, pour un geste qui doit en avoir le moins possible.*
         *
         * `verifie()` porte la liste fermee, le quota, l'anti-rejeu et la pose de
         * la marque. On ne reimplemente rien — la marque posee ici ne sert a
         * personne d'autre, mais passer par le service garde UNE seule mecanique.
         */
        /*
         * ⚠ LA MARQUE D'ABORD, LE CODE ENSUITE — c'est le motif des trois autres
         * consommateurs, et mon premier jet ne l'avait pas.
         *
         * J'exigeais le code a CHAQUE fois. C'est plus strict, et c'etait le
         * mauvais arbitrage : **une garde qui refuse une re-authentification
         * qu'on vient de faire n'est pas plus sure, elle est plus penible** — et
         * la penibilite d'un geste de sortie se paie en personnes qui renoncent
         * a exercer un droit.
         *
         * La marque est cherchee pour CETTE action seule. Une marque obtenue
         * pour anonymiser le compte d'autrui n'ouvre pas celle-ci : c'est le
         * defaut du legacy que `StepUp` corrige deja (`:68`, `:156` — il pose
         * `_step_up_<ce que le client envoie>`, si bien qu'un step-up consenti
         * pour annuler une politique autorisait un deploiement).
         */
        if (! $this->stepUp->valide($idCompte, 'profil_effacement')) {
            $verdict = $this->stepUp->verifie(
                $idCompte,
                'profil_effacement',
                Saisie::texte($requete->input('code_2fa') ?? ''),
            );
            if ($verdict !== StepUp::OK) {
                return redirect()->route('profil')->with('effacement_erreur', __($verdict));
            }
        }

        $this->journal->ajoute($idCompte, 'profil: effacement demande par le sujet (anonymisation)');
        if (($refus = $this->comptes->anonymise($idCompte)) !== null) {
            // Le controle ci-dessus, REJOUE sous verrou : un autre superadmin
            // s'est efface entre-temps.
            return redirect()->route('profil')->with('effacement_erreur', __($refus));
        }

        $requete->session()->flush();
        $requete->session()->invalidate();

        return redirect()->route('connexion')->with('message', __('profil.eff_fait'));
    }

    public function cgu(Request $requete): View
    {
        return view('cgu');
    }

    public function accepterCgu(Request $requete): RedirectResponse
    {
        $requete->session()->put('cgu_acceptees', true);

        return redirect()->route('accueil');
    }

    /**
     * L'ORDRE DES RACCOURCIS, repris de `legacy/index.php:363-385`.
     *
     * Douze tuiles, dans cet ordre. Ce ne sont pas les douze premieres entrees
     * du menu : c'est une selection, et l'ordre du legacy est conserve parce
     * qu'un exploitant qui connait la page retrouve ses reperes au meme endroit.
     *
     * `documentation` est la douzieme et le legacy l'affiche SANS condition.
     * Elle est ici soumise au menu comme les autres — ce qui ne change rien en
     * pratique (l'entree est accessible a tous les roles) et evite une regle
     * particuliere pour une seule tuile.
     */
    private const RACCOURCIS = [
        'ssh_keys', 'updates', 'iptables', 'cve_scan', 'admin', 'supervision',
        'bashrc', 'graylog', 'wazuh', 'ssh_audit', 'compliance', 'documentation',
    ];

    public function accueil(Request $requete): View
    {
        $menu = $this->menuDuCompte($requete);
        $entrees = collect($menu)->flatten(1);

        /*
         * ══ LES TUILES SE DERIVENT DU MENU, ELLES NE RECOPIENT PAS SES GARDES ══
         *
         * `legacy/index.php` reecrit ONZE tests de permission pour ses douze
         * tuiles — les memes que son menu, une seconde fois. Deux copies d'une
         * regle de droits finissent par diverger, et c'est le motif que ce
         * portage refuse partout ailleurs.
         *
         * Ici `Navigation::pour()` a deja applique le role, les permissions ET
         * le drapeau de fonctionnalite (`wazuh`) : on FILTRE son resultat. Une
         * tuile ne peut donc pas apparaitre sans son entree de menu, ni viser
         * l'ancien portail quand la page est portee — les deux se lisent au meme
         * endroit.
         *
         * Le LIBELLE vient de `nav.<cle>`, pas d'un second jeu de cles : le
         * legacy en a deux (`dashboard.sc_*` et son menu) qui disent la meme
         * chose. Seule la DESCRIPTION est propre aux tuiles.
         */
        $parCle = $entrees->keyBy('cle');
        $raccourcis = collect(self::RACCOURCIS)
            ->map(fn (string $cle) => $parCle->get($cle))
            ->filter()
            ->values()
            ->all();

        $role = (int) $requete->session()->get('role_id', 0);
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);

        // Calcules UNE fois : les tuiles les affichent, la region d'alertes les
        // derive. Deux appels donneraient deux nombres a un instant different.
        $indicateurs = $this->machines->indicateurs($role, $idCompte);
        $cve = $this->machines->indicateursCve($role, $idCompte);
        $comptesInd = $this->comptes->indicateursComptes($role);

        /*
         * ══ LE LIEN D'UNE ALERTE SE RESOUT PAR LE MENU ══════════════════
         *
         * Le service ne rend qu'une CLE de navigation ; la destination et le
         * DROIT d'y aller se lisent ici, dans `$parCle`, exactement comme pour
         * les tuiles. Deux consequences, toutes deux voulues :
         *
         *  - `ssh_audit` n'est pas porte : son entree porte `legacy`, donc
         *    l'alerte pointe l'ancien portail avec le marqueur, comme le menu ;
         *  - une personne SANS le droit correspondant n'a pas l'entree, donc
         *    l'alerte s'affiche SANS lien. Le fait reste dit — on ne cache pas
         *    un probleme parce que sa page est fermee — mais on n'offre pas une
         *    porte qui refusera. Aucune garde n'est recopiee ici.
         */
        $alertes = $this->alertes->pour($role, $idCompte, $indicateurs, $cve, $comptesInd);

        $alertes['alertes'] = array_map(function (array $a) use ($parCle) {
            $entree = $a['nav'] !== null ? $parCle->get($a['nav']) : null;

            $a['lien'] = null;
            $a['externe'] = false;

            if ($entree !== null) {
                if (isset($entree['route'])) {
                    $a['lien'] = route($entree['route']);
                } else {
                    $a['lien'] = rtrim((string) config('app.url_legacy'), '/') . $entree['legacy'];
                    $a['externe'] = true;
                }
            }

            return $a;
        }, $alertes['alertes']);

        /*
         * ══ L'ASSISTANT DE PREMIERE CONFIGURATION ════════════════════════
         *
         * `null` = rien a rendre, et le gabarit n'a AUCUN predicat a recopier.
         * Trois raisons de ne rien rendre, et une seule est un choix :
         *
         *   - le role est inferieur au minimum (le legacy l'inclut a partir du
         *     role 2, `index.php:162`) ;
         *   - la personne l'a masque ;
         *   - il n'y a pas de session (aucun identifiant a mesurer).
         *
         * ⚠ ET LA MESURE NE SE FAIT QUE SI ON REND. Huit `COUNT(*)` sur chaque
         * chargement de l'accueil pour un bloc masque seraient huit requetes
         * pour rien — et l'accueil est la page la plus servie du portail.
         */
        $assistant = null;
        if ($idCompte > 0
            && $role >= Onboarding::ROLE_MINIMAL
            && ! $this->onboarding->masque($idCompte)) {
            $etapes = Onboarding::etapes($this->onboarding->mesures($idCompte));

            /*
             * LE LIEN D'UNE ETAPE SE RESOUT PAR LE MENU, exactement comme celui
             * d'une alerte quinze lignes plus haut — meme `$parCle`, meme regle.
             * Une etape dont la page est fermee au compte n'affiche AUCUN lien
             * plutot qu'un lien vers un 403, et une page NON PORTEE renvoie vers
             * l'ancien portail avec son marqueur.
             */
            $etapes = array_map(function (array $e) use ($parCle) {
                $entree = $e['nav'] !== null ? $parCle->get($e['nav']) : null;
                $e['lien'] = null;
                $e['externe'] = false;
                if ($entree !== null) {
                    if (isset($entree['route'])) {
                        $e['lien'] = route($entree['route']);
                    } else {
                        $e['lien'] = rtrim((string) config('app.url_legacy'), '/') . $entree['legacy'];
                        $e['externe'] = true;
                    }
                }

                return $e;
            }, $etapes);

            $assistant = Onboarding::progression($etapes) + ['etapes' => $etapes];
        }

        return view('accueil', [
            'onboarding' => $assistant,
            'modulesAccessibles' => $entrees->count(),
            'libelleRole'        => $this->libelleRole((int) $requete->session()->get('role_id', 0)),
            'raccourcis'         => $raccourcis,
            /*
             * ══ LES NEUF INDICATEURS DU LEGACY, TOUS BORNES ══════════════
             *
             * `legacy/index.php:78-104` les calcule SANS borne. Trois familles,
             * trois bornes differentes, et c'est ce que l'arbitrage §1 ne
             * couvrait qu'a moitie :
             *
             *   - les indicateurs de MACHINES  -> bornes au perimetre ;
             *   - ceux de VULNERABILITES       -> bornes au perimetre aussi,
             *     parce que `cve_scans` porte `machine_id` (mesure) — le DSI
             *     les donnait pour non bornables, la donnee dit le contraire ;
             *   - ceux de COMPTES              -> bornes par ROLE, parce qu'un
             *     perimetre de machines ne borne pas une population d'usagers.
             *
             * Le gel de role des trois derniers vit DANS le service, pas ici :
             * une garde posee dans le controleur serait a reecrire au second
             * appelant.
             */
            'indicateurs'        => $indicateurs,
            'cve'                => $cve,
            'comptes'            => $comptesInd,
            /*
             * ══ LA REGION D'ALERTES SE DERIVE, ELLE NE RELIT PAS ══════════
             *
             * E-264. Cinq des huit alertes du legacy comptent un fait deja
             * affiche par les tuiles ci-dessus — et le legacy les relit sans
             * borne. Les passer ici, plutot que de les recalculer, garantit que
             * l'alerte et la tuile portent LE MEME NOMBRE : la coherence n'est
             * plus une propriete a surveiller, elle est structurelle.
             *
             * Le service ajoute les trois faits qu'aucune tuile ne montre, et
             * NOMME les familles qu'il n'a pas su lire — une region vide se lit
             * « tout va bien », et c'est le mensonge le plus couteux d'un
             * tableau de bord de securite.
             */
            'alertes'            => $alertes,
            // E-208 : borne au perimetre, ET le total du parc avec.
            'parc'               => $this->machines->compteursPerimetre(
                (int) $requete->session()->get('role_id', 0),
                (int) $requete->session()->get('utilisateur_id', 0),
            ),
        ]);
    }

    public function profil(Request $requete): View
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $etat = $this->sessions->pour($idCompte);

        /*
         * E-203 — l'ecran ne recoit QUE des empreintes.
         *
         * La page de profil du legacy publie l'identifiant de session complet.
         * Un identifiant de session est un identifiant d'acces : il ne sort
         * pas du serveur, ni en clair ni dans un champ cache. La revocation
         * vise donc l'empreinte, et le service la resout parmi les sessions
         * DE CE COMPTE.
         */
        $empreinteCourante = $this->sessions->empreinte($requete->session()->getId());
        $sessions = array_map(function ($ligne) use ($empreinteCourante) {
            $empreinte = $this->sessions->empreinte((string) $ligne->session_id);

            return [
                'empreinte' => $empreinte,
                'courante'  => hash_equals($empreinteCourante, $empreinte),
                'ip'        => (string) ($ligne->ip_address ?? ''),
                'agent'     => (string) ($ligne->user_agent ?? ''),
                'vue'       => (string) ($ligne->last_activity ?? ''),
                'ouverte'   => (string) ($ligne->created_at ?? ''),
            ];
        }, $etat['sessions']);

        return view('profil', [
            /*
             * LE COMPTE LUI-MEME, pour les trois gestes de libre-service. Il
             * manquait : la vue ne lisait que des donnees de SESSION, ce qui
             * suffisait tant qu'aucun champ ne pre-remplissait une valeur
             * STOCKEE. `trouve()` lit par identifiant de session, jamais par un
             * parametre de requete.
             *
             * ⚠ Sans cette ligne, `$compte['name'] ?? ''` rendrait une chaine
             * VIDE et non une erreur — l'etiquette de confirmation
             * d'effacement demanderait de saisir un nom qu'elle n'afficherait
             * pas. Un `??` sur une variable absente ne se signale nulle part.
             */
            'compte'           => $this->comptes->trouve((int) $requete->session()->get('utilisateur_id', 0)) ?? [],
            'cles'             => $this->cles->duCompte((int) $requete->session()->get('utilisateur_id', 0)),
            'machinesCles'     => $this->cles->machinesAccessibles((int) $requete->session()->get('utilisateur_id', 0)),
            'sessions'         => $sessions,
            'sessionsLisibles' => $etat['lisible'],
            'sessionsTotal'    => (int) ($etat['total'] ?? 0),
            'changementRequis' => (bool) $requete->session()->get('changement_mot_de_passe_requis', false),
            'libelleRole'      => $this->libelleRole((int) $requete->session()->get('role_id', 0)),
            // La politique s'ANNONCE avant d'etre appliquee : personne ne devrait
            // decouvrir une regle en s'y cognant.
            'longueurMinimale' => (int) config('rootwarden.mot_de_passe.longueur_minimale', 15),
            'tailleHistorique' => (int) config('rootwarden.mot_de_passe.taille_historique', 5),
        ]);
    }

    /**
     * Le changement de mot de passe — sous-lot A2.
     *
     * L'un des DEUX blocages de la v2.0 : six comptes actifs sur dix portent
     * `force_password_change = 1`, dont `superadmin`. La page annoncait
     * l'exigence sans l'offrir.
     *
     * Les trois champs sont OBLIGATOIRES et lus par `input()` : ils portent des
     * secrets, donc rien n'est journalise, rien n'est renvoye a la vue, et le
     * formulaire est REVIDE a chaque retour — `withInput()` republierait un mot
     * de passe dans la reponse.
     */
    public function changerMotDePasse(Request $requete, MotDePasse $politique): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return redirect()->route('connexion');
        }

        $cle = $politique->change(
            $idCompte,
            Saisie::texte($requete->input('current_password') ?? ''),
            Saisie::texte($requete->input('new_password') ?? ''),
            Saisie::texte($requete->input('confirm_password') ?? ''),
            $requete->session()->getId(),
        );

        if ($cle !== MotDePasse::OK) {
            return redirect()->route('profil')->with('mdp_erreur', __($cle));
        }

        /*
         * L'EXIGENCE EST LEVEE EN SESSION AUSSI. La base ne porte plus
         * `force_password_change`, mais le drapeau de session survivrait a la
         * redirection et le bandeau reapparaitrait sur une exigence satisfaite.
         */
        $requete->session()->forget('changement_mot_de_passe_requis');
        /*
         * ⚠ E-203 — SANS LES DEUX LIGNES QUI SUIVENT, CE `regenerate()` MET
         * DEHORS CELUI QUI VIENT DE CHANGER SON MOT DE PASSE.
         *
         * L'identifiant change, la ligne de `active_sessions` reste sur
         * l'ancien, et `session.revoquee` ne retrouve plus la session au
         * passage suivant : un dispositif de securite qui ejecte la personne
         * qui vient de se securiser.
         */
        $ancienIdentifiant = $requete->session()->getId();

        // La session courante a survecu a la purge ; on la regenere quand meme,
        // un changement de secret etant le bon moment pour changer d'identifiant.
        $requete->session()->regenerate();

        $this->sessions->suitLaRegeneration(
            $requete,
            $ancienIdentifiant,
            (int) $requete->session()->get('utilisateur_id', 0),
        );

        return redirect()->route('profil')->with('mdp_message', __(MotDePasse::OK));
    }

    /**
     * La re-authentification ponctuelle : verifie un code et pose la marque.
     *
     * Rend du JSON, comme le `step_up_verify.php` du legacy : l'appelant est un
     * script de page, pas une navigation. Le refus ne dit JAMAIS pourquoi il a
     * echoue au-dela du message — ni si le compte a un second facteur, ni
     * combien de tentatives restent.
     *
     * Aucune garde de role : l'exigence porte sur l'action, et l'identifiant du
     * compte vient de la SESSION, jamais du corps de la requete. Un compte de
     * role 1 qui valide un step-up n'obtient rien de plus : la passerelle lui
     * refusera la route pour une autre raison.
     */
    public function verifieStepUp(Request $requete, StepUp $stepUp): JsonResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return response()->json(['success' => false, 'message' => __('step_up.session_absente')], 403);
        }

        $cle = $stepUp->verifie(
            $idCompte,
            Saisie::texte($requete->input('action') ?? ''),
            Saisie::texte($requete->input('totp_code') ?? $requete->input('code') ?? ''),
        );

        if ($cle !== StepUp::OK) {
            /*
             * 429 POUR LE SEUL DEPASSEMENT DE QUOTA. Les autres refus rendent
             * 200 avec `success: false`, comme le legacy : un code faux n'est pas
             * une erreur de protocole, et distinguer les statuts renseignerait
             * l'attaquant sur la nature du refus.
             */
            $statut = $cle === 'step_up.trop_de_tentatives' ? 429 : 200;

            return response()->json(['success' => false, 'message' => __($cle)], $statut);
        }

        return response()->json([
            'success'      => true,
            'message'      => __('step_up.valide'),
            'action'       => Saisie::texte($requete->input('action')),
            'expire_dans'  => (int) config('rootwarden.step_up_ttl', 900),
        ]);
    }

    /**
     * Rend ses privileges : efface les marques de step-up du compte.
     *
     * Sans garde de role : renoncer a une autorisation n'en demande aucune. Le
     * legacy n'offre aucun equivalent — sa marque vit quinze minutes et rien ne
     * permet de l'abreger.
     */
    public function revoqueStepUp(Request $requete, StepUp $stepUp): JsonResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idCompte === 0) {
            return response()->json(['success' => false, 'message' => __('step_up.session_absente')], 403);
        }

        return response()->json([
            'success'   => true,
            'message'   => __('step_up.revoque'),
            'revoquees' => $stepUp->revoque($idCompte),
        ]);
    }

    /** Le menu tel que le compte connecte le voit — meme source que la vue. */
    private function menuDuCompte(Request $requete): array
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);

        return Navigation::pour(
            (int) $requete->session()->get('role_id', 0),
            $this->droits->permissions($idCompte),
            $this->droits->fonctionnalites(),
        );
    }

    /**
     * Libelle du role. Les identifiants numeriques (1, 2, 3) sont ceux du
     * legacy : ils ne se traduisent pas, ils s'affichent.
     */
    /**
     * Ferme UNE session du compte — E-203.
     *
     * Vise une EMPREINTE, jamais un identifiant : c'est ce qui permet a
     * l'identifiant de ne pas figurer dans le HTML. Le service resout parmi
     * les sessions du compte, donc une empreinte d'un autre compte ne ferme
     * rien.
     *
     * La session COURANTE n'est pas fermable ici : le faire renverrait la
     * personne a la connexion sans qu'elle l'ait demande, et « Deconnexion »
     * existe pour ca. Refus explicite plutot que bouton absent — un bouton
     * qui manque se lit comme un defaut.
     */
    public function revoquerSession(Request $requete): RedirectResponse
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $empreinte = Saisie::texte($requete->input('empreinte', ''));

        if (hash_equals($this->sessions->empreinte($requete->session()->getId()), $empreinte)) {
            return redirect()->route('profil')->with('message', __('profil.sessions_pas_la_sienne'));
        }

        $ferme = $this->sessions->revoqueParEmpreinte($empreinte, $idCompte);

        // On annonce ce qui s'est REELLEMENT passe : `0` ligne supprimee n'est
        // pas une fermeture, et le dire evite de promettre un effet absent.
        return redirect()->route('profil')->with(
            'message',
            $ferme > 0 ? __('profil.sessions_revoquee') : __('profil.sessions_introuvable'),
        );
    }

    private function libelleRole(int $roleId): string
    {
        return match (true) {
            $roleId >= 3 => __('accueil.role_superadmin'),
            $roleId === 2 => __('accueil.role_admin'),
            default => __('accueil.role_lecteur'),
        };
    }
}
