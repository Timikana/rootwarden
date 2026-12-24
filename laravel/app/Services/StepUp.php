<?php

namespace App\Services;

use App\Support\RoutesBackend;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\Str;

/**
 * La re-authentification ponctuelle — le « step-up ».
 *
 * Une session valide ne doit pas suffire a declencher un geste qui donne root.
 * Le legacy l'exige sur quatre chemins (`legacy/auth/step_up.php`) ; ce service
 * porte la meme exigence, sans reprendre ses quatre defauts.
 *
 * ══ CE QUI CHANGE PAR RAPPORT AU LEGACY ═════════════════════════════════════
 *
 * **1. L'anti-rejeu est par COMPTE, et il est PARTAGE avec la connexion.** Le
 * legacy pose sa garde dans `$_SESSION['_step_up_last_totp']` : une session
 * NEUVE ne la voit pas, et le rejeu passe — mesure le 2026-08-24, le meme code a
 * ete accepte deux fois. Ici la garde est celle de `Totp::verifie`, un compteur
 * de fenetre MONOTONE par compte. Un code ne sert donc qu'UNE FOIS, pour quoi
 * que ce soit : un code observe a la connexion ne peut pas etre retourne en
 * step-up. C'est precisement l'escalade que le step-up existe pour empecher, et
 * le legacy la laisse ouverte.
 *
 * Consequence assumee : deux step-up dans la MEME fenetre de 30 s sont
 * impossibles, il faut attendre le code suivant. Le legacy refuse deja ce cas
 * (sa cle est unique pour toutes les actions) — mais pour la mauvaise raison, et
 * de façon contournable. Voir `PARITE.md`.
 *
 * **2. Le quota est par COMPTE, et remis a zero sur succes.** Le legacy empile
 * la tentative AVANT toute verification et ne vide jamais le tableau : cinq
 * step-up REUSSIS en une minute rendent 429. Mesure : apres un succes, la
 * cinquieme tentative suivante est deja refusee.
 *
 * **3. Un nom d'action PAR ROUTE.** `api_proxy.php:63` fusionne trois routes
 * root sous `policy_action`, si bien qu'un step-up consenti pour ANNULER une
 * politique autorise un DEPLOIEMENT sudo pendant quinze minutes. Ici le nom est
 * derive du chemin : `/policy/sudo/deploy` -> `policy_sudo_deploy`.
 *
 * **4. La duree de validite est LUE.** `config('rootwarden.step_up_ttl')`
 * existait deja et n'etait lu par personne.
 *
 * ══ OU VIT LA MARQUE ════════════════════════════════════════════════════════
 *
 * Dans le cache applicatif (pilote fichier), comme la garde anti-rejeu de
 * `Totp`. Le schema appartient au backend Python et ne recoit pas de migration
 * depuis ici. Contrepartie assumee, la meme que pour `Totp` : la marque ne
 * survit pas a une purge du cache — ce qui **referme** une autorisation au lieu
 * de l'ouvrir, donc le defaut est du bon cote.
 *
 * ══ AUDIT DU 2026-11-24, AUTH-3 ═════════════════════════════════════════════
 *
 * **La marque est liee a la SESSION qui l'a obtenue.** Elle etait nommee par le
 * compte et l'action seulement : un code saisi dans une session ouvrait le geste
 * a TOUTES les sessions du compte pendant quinze minutes — une session derobee
 * profitait de la re-authentification consentie ailleurs par son titulaire. La
 * cle porte desormais un PORTEUR aleatoire range dans la session
 * (`step_up_porteur`) ; une session qui ne le porte pas ne voit aucune marque.
 *
 * **Le quota est de dix tentatives sur DIX minutes** (`step_up_tentatives`),
 * et non plus cinq par minute indefiniment renouvelees — soit 7 200 essais par
 * jour. Remis a zero sur succes, comme avant.
 *
 * **Chaque echec est journalise** dans le journal d'audit : une recherche du
 * code par essais successifs ne passait jusque-la par aucune trace.
 *
 * **`revoque()` ne depend plus d'un index relu puis reecrit** (deux succes
 * concurrents pouvaient en perdre une entree, et la marque correspondante
 * survivait a la revocation) : il change le porteur de la session, ce qui rend
 * TOUTES ses marques inatteignables d'un coup, index ou pas.
 */
class StepUp
{
    public const OK = 'ok';

    /**
     * Les gestes DU PORTAGE qui exigent une re-authentification.
     *
     * `RoutesBackend::MOTIFS_STEP_UP` ne couvre que les chemins transmis au
     * backend Python — c'est son objet, et l'y elargir brouillerait son sens.
     * Le portage a desormais ses propres gestes destructeurs, qui ne passent par
     * aucune passerelle : le sous-lot D4 est le premier a en porter.
     *
     * La liste reste FERMEE, pour la meme raison qu'elle l'est cote backend :
     * le legacy accepte n'importe quel nom d'action, le nettoie au caractere
     * puis pose `_step_up_<ce que le client a envoye>` — on peut donc y poser
     * une marque qui n'ouvre rien aujourd'hui, et quelque chose demain.
     */
    public const ACTIONS_PORTAGE = [
        // Supprime un compte, et avec lui tout ce que les cles etrangeres
        // emportent en cascade — son journal d'audit compris (PARITE E-116).
        'compte_supprimer',
        // Efface les donnees personnelles d'un compte en PRESERVANT son journal.
        'compte_anonymiser',
        // Accorde ou retire un droit fonctionnel. Le legacy garde deja ce geste
        // par un step-up ; ce que le portage ajoute, c'est un chemin pour y
        // repondre (PARITE E-119).
        'permission_definir',
        /*
         * ⚠ QUATRIEME ENTREE — ET ELLE COMBLE UNE ASYMETRIE, PAS UN OUBLI DE
         * FONCTIONNALITE.
         *
         *     ComptesController:479   anonymiser le compte d'AUTRUI  -> step-up EXIGE
         *     PortailController       anonymiser le SIEN             -> aucun
         *
         * **Le meme geste, sur le meme compte, gardé d'un cote et pas de
         * l'autre.** Le motif `compte_anonymiser` existe deja pour la voie
         * administrative ; celle du sujet l'avait saute. *Il n'y a donc pas une
         * capacite a porter : il y a un motif ETABLI dans le depot qu'une route
         * n'a pas suivi.*
         *
         * ⚠ ET UNE ENTREE DISTINCTE PLUTOT QUE `compte_anonymiser` REUTILISE.
         * Les marques sont posees PAR ACTION : partager le nom ferait qu'une
         * re-authentification donnee pour anonymiser le compte d'autrui
         * ouvrirait aussi l'effacement du sien, pendant quinze minutes, sans que
         * personne l'ait demande. *Deux gestes distincts, deux marques.*
         *
         * ⚠ ET LE COUT EST NUL EN ACCES : atteindre cette route exige une
         * session, avoir une session exige d'avoir franchi la connexion, et
         * `ConnexionController` force l'enrolement quand `totp_secret` est vide.
         * **Quiconque atteint la route dispose donc d'un second facteur.** *Les
         * comptes sans secret n'ont pas zero acces a ce geste : ils ont zero
         * connexion — un compte dormant et un compte vulnerable ont la meme
         * ligne dans un releve qui ne compte que les secrets.*
         */
        'profil_effacement',
        /*
         * Poser une cle SSH dans le compte d'AUTRUI. Ce n'est pas un geste
         * destructeur, c'est pire : la cle posee ouvre une connexion SSH SOUS
         * LE NOM de ce compte, sur chacune de ses machines, au deploiement
         * suivant. Nom propre : la marque de `permission_definir` ne doit pas
         * l'ouvrir. Le RETRAIT d'une cle n'en exige pas — il ferme, il n'ouvre
         * rien, comme le retrait d'un acces machine.
         */
        'cle_ssh_poser',
        /*
         * ══ AUDIT N°2, L4-04 ET L4-05 : LES GESTES QUI PRENNENT UN COMPTE ═════
         *
         * Le step-up gardait supprimer, anonymiser, accorder un droit et poser
         * une cle — mais pas les gestes qui, combines, PRENNENT un compte : une
         * session d'administrateur derobee reinitialisait le second facteur
         * d'autrui puis lui generait un mot de passe rendu en clair, sans aucun
         * code. Chaque geste a SA marque (voir `profil_effacement` : une marque
         * partagee ouvrirait les autres gestes pendant quinze minutes).
         *
         * Seuls les gestes qui OUVRENT sont gardes : retirer le sudo, retirer
         * une cle d'une machine ou restreindre une portee ferment, et n'en
         * demandent pas — la regle deja suivie par `retirerCle`.
         */
        // Fixer ou generer le mot de passe d'un autre compte.
        'compte_mot_de_passe',
        // Envoyer un lien qui permet de choisir le mot de passe d'un compte.
        'compte_lien_acces',
        // Changer le role d'un compte.
        'compte_role',
        // ACCORDER le sudo global (repli `NOPASSWD ALL`).
        'compte_sudo_global',
        // Reinitialiser le second facteur d'un autre compte.
        'compte_second_facteur',
        // REACTIVER un compte suspendu : il se reconnecte, et ses cles
        // reviennent sur ses machines au deploiement suivant.
        'compte_reactiver',
        // Accorder un prereglage sudo (autre que `none`) sur une machine.
        'acces_sudo',
        // POSER une cle existante d'un compte sur une machine de plus.
        'cle_ssh_basculer',
        // Ajouter SA cle SSH, ou en elargir la portee, depuis le profil.
        'profil_cle_ssh',
        // Creer un compte de role 2 ou 3 : son mot de passe est affiche, donc
        // c'est un compte d'administrateur de plus, tout de suite utilisable.
        'compte_creer',
        // Importer un fichier qui porte un role 2 ou 3, ou `sudo=1`.
        'compte_importer',
        // Creer une cle d'API : un acces durable au nom de l'auteur.
        'cle_api_creer',
    ];

    /**
     * L'action que ce chemin exige, ou `null` s'il n'exige rien.
     *
     * Le nom est DERIVE du chemin, et non pris dans une table : une route
     * ajoutee aux motifs obtient donc automatiquement son propre nom, sans
     * qu'on puisse oublier de l'y declarer — c'est l'oubli qui a produit le
     * quatrieme defaut du legacy.
     */
    public function actionPour(string $chemin, ?string $methode = null): ?string
    {
        return RoutesBackend::actionStepUp($chemin, $methode);
    }

    /**
     * L'action est-elle l'une de celles qu'on garde ? Soit un chemin REELLEMENT
     * garde cote backend, soit un geste destructeur du portage. Dans les deux
     * cas la liste est fermee : une marque ne se pose jamais sur un nom libre.
     */
    private function actionConnue(string $action): bool
    {
        return RoutesBackend::cheminStepUp($action) !== null
            || in_array($action, self::ACTIONS_PORTAGE, true);
    }

    /** Une marque fraiche existe-t-elle pour ce compte, cette action et CETTE session ? */
    public function valide(int $idCompte, string $action): bool
    {
        if (! $this->actionConnue($action)) {
            return false;
        }

        $porteur = $this->porteur(false);
        if ($porteur === null) {
            return false;
        }

        return Cache::get($this->cleMarque($idCompte, $porteur, $action)) !== null;
    }

    /**
     * Verifie un code et, s'il est bon, pose la marque.
     *
     * @return string  self::OK, ou la cle i18n du refus
     */
    public function verifie(int $idCompte, string $action, string $code): string
    {
        /*
         * L'ACTION EST VALIDEE CONTRE UNE LISTE FERMEE, ET D'ABORD.
         *
         * Le legacy accepte n'importe quel nom d'action : il le nettoie au
         * caractere puis pose `_step_up_<ce que le client a envoye>`. Ici le nom
         * doit correspondre a un chemin REELLEMENT garde, faute de quoi on
         * poserait une marque qui n'ouvre rien — ou qui ouvrira quelque chose
         * plus tard, quand un motif changera.
         */
        if (! $this->actionConnue($action)) {
            return 'step_up.action_inconnue';
        }

        $code = trim($code);
        /*
         * LA FORME AVANT LE QUOTA. Une requete mal formee ne peut pas deviner un
         * code : la faire consommer un jeton n'ajoute rien et permettrait a un
         * tiers de bruler le quota d'un compte sans jamais tenter un code.
         */
        if (! preg_match('/^\d{6}$/', $code)) {
            return 'step_up.code_invalide';
        }

        /*
         * DIX TENTATIVES SUR DIX MINUTES (AUTH-3). La tentative est comptee
         * AVANT la verification puis effacee sur succes : des requetes
         * paralleles ne peuvent pas passer toutes sous le seuil avant que le
         * premier echec soit inscrit.
         */
        $cleQuota = 'step_up:quota:' . $idCompte;
        $maximum  = (int) config('rootwarden.step_up_tentatives', 10);
        if (RateLimiter::tooManyAttempts($cleQuota, $maximum)) {
            $this->journaliseEchec($idCompte, $action, 'quota atteint');

            return 'step_up.trop_de_tentatives';
        }
        RateLimiter::hit($cleQuota, self::FENETRE_QUOTA);

        $secret = DB::table('users')->where('id', $idCompte)->value('totp_secret');
        if (empty($secret)) {
            return 'step_up.sans_second_facteur';
        }

        $verdict = $this->totp->verifie($idCompte, $secret, $code);
        if ($verdict === 'rejeu') {
            $this->journaliseEchec($idCompte, $action, 'code deja utilise');

            return 'step_up.code_deja_utilise';
        }
        if ($verdict !== 'ok') {
            $this->journaliseEchec($idCompte, $action, 'code faux');

            return 'step_up.code_invalide';
        }

        /*
         * LE QUOTA EST REMIS A ZERO. Sans cela, cinq gestes sensibles legitimes
         * dans la meme minute finissent en 429 — c'est le troisieme defaut du
         * legacy, et il frappe l'exploitant, pas l'attaquant.
         */
        RateLimiter::clear($cleQuota);
        $duree = (int) config('rootwarden.step_up_ttl', 900);
        Cache::put($this->cleMarque($idCompte, (string) $this->porteur(true), $action), time(), $duree);

        /*
         * LES ACTIONS MARQUEES, DANS LA SESSION. Elles ne servent qu'a compter
         * et a nettoyer le cache dans `revoque()` : la revocation elle-meme
         * tient au changement de porteur, pas a cette liste.
         */
        $marquees = (array) session()->get(self::CLE_ACTIONS, []);
        if (! in_array($action, $marquees, true)) {
            $marquees[] = $action;
        }
        session()->put(self::CLE_ACTIONS, $marquees);

        return self::OK;
    }

    /**
     * Rend ses privileges : efface toutes les marques du compte.
     *
     * Strictement DE-escaladant, donc sans garde de role — on n'a jamais besoin
     * d'une permission pour renoncer a une autorisation. Le legacy n'offre rien
     * de tel : sa marque vit quinze minutes et rien ne permet de l'abreger, pas
     * meme la fermeture du panneau.
     *
     * @return int  nombre de marques effacees
     */
    public function revoque(int $idCompte): int
    {
        $efacees = 0;
        $porteur = $this->porteur(false);
        if ($porteur !== null) {
            foreach ((array) session()->get(self::CLE_ACTIONS, []) as $action) {
                if (Cache::forget($this->cleMarque($idCompte, $porteur, (string) $action))) {
                    $efacees++;
                }
            }
        }
        // Le porteur change : toute marque oubliee par la liste ci-dessus
        // devient inatteignable quand meme.
        session()->forget([self::CLE_PORTEUR, self::CLE_ACTIONS]);

        return $efacees;
    }

    public function __construct(private readonly Totp $totp)
    {
    }

    /** Fenetre du quota de tentatives, en secondes (AUTH-3). */
    private const FENETRE_QUOTA = 600;

    /** Le porteur aleatoire des marques de CETTE session. */
    private const CLE_PORTEUR = 'step_up_porteur';

    private const CLE_ACTIONS = 'step_up_actions';

    /**
     * La marque est nommee par le COMPTE, la SESSION (son porteur) et l'ACTION.
     * Depuis l'audit du 2026-11-24 (AUTH-3) : sans la session, une marque
     * valait pour toutes les sessions du compte.
     */
    private function cleMarque(int $idCompte, string $porteur, string $action): string
    {
        return 'step_up:marque:' . $idCompte . ':' . $porteur . ':' . $action;
    }

    /**
     * Le porteur de la session courante ; cree a la demande quand `$creer`.
     * Aleatoire plutot que l'identifiant de session : celui-ci change a chaque
     * regeneration, et le porteur doit pouvoir etre change SEUL (`revoque`).
     */
    private function porteur(bool $creer): ?string
    {
        $porteur = session()->get(self::CLE_PORTEUR);
        if (is_string($porteur) && $porteur !== '') {
            return $porteur;
        }
        if (! $creer) {
            return null;
        }
        $porteur = Str::random(40);
        session()->put(self::CLE_PORTEUR, $porteur);

        return $porteur;
    }

    /**
     * Un echec de re-authentification laisse une trace (AUTH-3). Le journal
     * d'audit est deja best-effort : un echec d'ecriture n'empeche pas le refus.
     */
    private function journaliseEchec(int $idCompte, string $action, string $motif): void
    {
        app(JournalAudit::class)->ajoute($idCompte, "step-up: echec ({$action}, {$motif})");
    }
}
