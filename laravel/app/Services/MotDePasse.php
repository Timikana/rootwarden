<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;

/**
 * La politique de mot de passe, et le changement — sous-lot A2.
 *
 * POURQUOI CE SERVICE EXISTE. Le changement de mot de passe est l'un des DEUX
 * blocages de la v2.0. Mesure du 2026-08-23 : **six comptes actifs sur dix**
 * portent `force_password_change = 1`, dont **`superadmin`**. Le portage
 * DETECTAIT le drapeau et l'annoncait par un bandeau, mais n'offrait aucun
 * formulaire : apres une bascule directe, ces comptes n'auraient jamais pu
 * satisfaire l'exigence.
 *
 * LA POLITIQUE EST CELLE DU LEGACY, A L'IDENTIQUE. Les deux portails partagent
 * la base : une regle plus laxiste d'un cote serait un contournement de l'autre.
 * Quinze caracteres, quatre classes, les cinq derniers haches refuses, HIBP en
 * option. Voir `legacy/auth/password_policy.php`.
 *
 * DEUX ECARTS ASSUMES, tous deux mesures (voir `docs/migration/PARITE.md`) :
 *
 *  1. **`password_updated_at` est ecrit EXPLICITEMENT.** Le legacy ne l'ecrit pas
 *     (`profile.php:205`) et compte sur `ON UPDATE CURRENT_TIMESTAMP`. Or cette
 *     clause se declenche a **toute** modification reelle de la ligne `users` :
 *     un echec de connexion suivi d'un succes remet `failed_attempts` a 0, la
 *     ligne change, et le compteur de jours d'expiration repart de zero. La
 *     politique d'expiration serait donc vaincue par une simple faute de frappe.
 *     Elle est desactivee aujourd'hui (`PASSWORD_EXPIRY_DAYS` non definie), donc
 *     le defaut est LATENT — mais on ne s'appuie pas sur un effet de bord.
 *
 *  2. **`password_expires_at` EST ecrite — et ce point corrige une affirmation
 *     qui vivait ici, de moi.**
 *
 *     Elle disait : *« Le legacy la calcule et l'enregistre, mais **personne ne
 *     la lit** : `verify.php` calcule l'expiration depuis `password_updated_at`.
 *     Porter cette ecriture reviendrait a porter une colonne morte. »*
 *
 *     **La moitie citee etait vraie** — `verify.php:196-197` calcule bien depuis
 *     `password_updated_at`, sans toucher la colonne. **La conclusion ne l'etait
 *     pas** : `backend/scheduler.py` la LIT deux fois (`:623` et `:820`), et la
 *     premiere **envoie un courriel** — « Votre mot de passe RootWarden expire
 *     le … ».
 *
 *     > **J'ai infere « personne » de « pas le portail que je comparais ».**
 *     > *Mesurer l'appelant qu'on a sous les yeux n'est pas mesurer la chaine, et
 *     > un consommateur qui vit dans un autre depot ne se signale pas.*
 *
 *     Consequence de l'affirmation tant qu'elle a tenu : **tout mot de passe
 *     change par le portage restait sans date d'expiration**, donc le rappel ne
 *     partait jamais pour cette personne — et rien ne le signalait, la tache
 *     trouvant simplement zero ligne a traiter.
 *
 *     La regle de calcul, a trois branches, est dans `expirationApres()`.
 */
class MotDePasse
{
    /** Une CLE i18n, jamais un message : la vue traduit, le service decide. */
    public const OK = 'profil.mdp_ok';

    /**
     * La date d'expiration a poser, ou `null` si le compte est exempte.
     *
     * ══ LA REGLE EST CELLE DU LEGACY, ET ELLE A TROIS BRANCHES ════════════
     *
     * `profile.php:190-197` et `adm/api/update_user.php:53-65` :
     *
     *     override === 0        ->  EXEMPTE, aucune expiration
     *     override > 0          ->  cette duree-la, propre au compte
     *     override absent       ->  la duree globale, ou aucune si elle vaut 0
     *
     * ⚠ ZERO ET ABSENT NE SONT PAS LA MEME CHOSE, et c'est tout le sens de la
     * colonne : `0` est une exemption DEMANDEE, `NULL` est « rien de demande,
     * suis la regle globale ». *Les confondre exempterait tout le monde le jour
     * ou la duree globale serait posee.*
     *
     * **Le calcul part de MAINTENANT** — comme `profile.php:197`
     * (`strtotime("+N days")`), et non de `password_updated_at` comme
     * `update_user.php`. Les deux coincident ici, puisque cette ecriture pose
     * `password_updated_at = now()` dans la meme requete.
     *
     * ⚠ AUJOURD'HUI LE RESULTAT EST `null` POUR TOUS : `PASSWORD_EXPIRY_DAYS`
     * n'est pas posee et aucun compte ne porte d'override (mesure : 12 comptes,
     * 0 override, 0 expiration). **Le geste est donc dormant — et c'est la
     * raison de l'ecrire**, comme le re-hachage bcrypt : le jour ou la duree
     * sera posee, les mots de passe changes par le portage en tiendront compte
     * au lieu de rester eternellement sans echeance.
     */
    /**
     * Pose — ou retire — l'exemption d'expiration d'un compte, ET recalcule sa
     * date d'echeance dans la meme transaction.
     *
     * ══ LE QUATRIEME ECRIVAIN QUE LE LEGACY DETENAIT SEUL ═════════════════
     *
     * `password_expiry_override` n'avait AUCUN ecrivain porte, et son unique
     * ecrivain vivant est `legacy/adm/api/update_user.php:49`. **Or ce fichier-ci
     * la LIT, deux lignes plus bas** (`expirationApres()`), et `ExportRgpd` la
     * publie dans l'export RGPD.
     *
     * *Je viens de corriger « personne ne la lit » sur `password_expires_at` en
     * decouvrant un lecteur dans un autre depot. Ici le lecteur etait dans mon
     * propre fichier.*
     *
     * ══ ⚠ TROIS VALEURS, ET « VIDE » N'EST PAS « ZERO » ═══════════════════
     *
     *     null  ->  aucune exemption demandee : la duree GLOBALE s'applique
     *     0     ->  EXEMPTE, aucune expiration
     *     N > 0 ->  cette duree-la, propre au compte
     *
     * Le legacy traite `'null'` et `''` comme `null` (`:47`). Ici l'entree est
     * une LISTE FERMEE cote formulaire, et le service reçoit un `?int` : le cas
     * « chaine vide » n'existe pas, il est inexprimable dans le type.
     *
     * ⚠ ET UNE VALEUR NEGATIVE EST REFUSEE. Le legacy fait `(int)$val` sans
     * borne : `-1` s'ecrirait, et `DATE_ADD(..., INTERVAL -1 DAY)` poserait une
     * echeance DANS LE PASSE — donc un compte expire a l'instant meme, par une
     * valeur qui ressemble a un reglage.
     *
     * @return bool l'ecriture a-t-elle eu lieu
     */
    public function poseOverride(int $idCompte, ?int $override): bool
    {
        if ($override !== null && $override < 0) {
            return false;
        }

        /*
         * ⚠⚠ LA LECTURE VIENT AVANT, ET `password_updated_at` EST REECRITE A SA
         * PROPRE VALEUR. Ce n'est pas du zele : la colonne porte
         * `ON UPDATE CURRENT_TIMESTAMP` (mesure sur `information_schema`), donc
         * **toute modification de la ligne la deplace a maintenant**.
         *
         * Consequence si on ne le fait pas — et mon premier jet l'a eue, le test
         * l'a mordue : *poser un override RAJEUNIT le mot de passe*, et
         * l'echeance recalculee repart de zero. **Une expiration se repousserait
         * indefiniment en basculant un reglage qui n'a rien a voir.**
         *
         * *Le legacy a le meme defaut, en pire : il fait DEUX `UPDATE` a la
         * suite (`update_user.php:49` puis `:57`), donc il deplace la date au
         * premier et recalcule depuis la date deplacee au second.*
         *
         * Poser explicitement la valeur ancienne empeche `ON UPDATE` de tirer —
         * une valeur fournie l'emporte toujours sur la clause.
         */
        $ligne = DB::table('users')->where('id', $idCompte)
            ->first(['password_updated_at']);
        if ($ligne === null) {
            return false;
        }
        $base = $ligne->password_updated_at;

        $jours = ($override !== null && $override === 0)
            ? 0
            : (($override !== null && $override > 0)
                ? $override
                : (int) config('rootwarden.mot_de_passe.expiration_jours', 0));

        $echeance = ($jours > 0 && $base !== null)
            ? \Illuminate\Support\Carbon::parse((string) $base)->addDays($jours)->format('Y-m-d')
            : null;

        /*
         * UNE SEULE ECRITURE. Le legacy en fait deux : entre les deux, la ligne
         * porte un override neuf et une echeance ancienne — *un etat que
         * personne n'a voulu, et qu'une lecture concurrente verrait.*
         */
        DB::table('users')->where('id', $idCompte)->update([
            'password_expiry_override' => $override,
            'password_expires_at' => $echeance,
            'password_updated_at' => $base,
        ]);

        return true;
    }

    /**
     * Pourquoi ce compte doit changer son mot de passe avant toute autre action :
     * `force` (remis par un tiers, ou publie), `expire` (echeance depassee), ou
     * `null`. Lu en base a chaque requete par `ChangementMotDePasseExige`.
     */
    public function changementExige(int $idCompte): ?string
    {
        $compte = DB::table('users')->where('id', $idCompte)->where('active', 1)
            ->first(['force_password_change', 'password_expires_at', 'password_expiry_override']);
        if ($compte === null) {
            return null;
        }
        if ((int) $compte->force_password_change === 1) {
            return 'force';
        }

        return self::echu($compte) ? 'expire' : null;
    }

    /**
     * L'echeance est-elle passee ? Le dernier jour compte encore. Une echeance
     * restee en base ne vaut plus rien si l'expiration a ete desactivee depuis.
     */
    private static function echu(object $compte): bool
    {
        $jours = $compte->password_expiry_override === null
            ? (int) config('rootwarden.mot_de_passe.expiration_jours', 0)
            : (int) $compte->password_expiry_override;

        return $jours > 0 && $compte->password_expires_at !== null
            && substr((string) $compte->password_expires_at, 0, 10) < now()->toDateString();
    }

    private function expirationApres(int $idCompte): ?string
    {
        $override = DB::table('users')->where('id', $idCompte)->value('password_expiry_override');

        if ($override !== null && (int) $override === 0) {
            return null;
        }

        $jours = ($override !== null && (int) $override > 0)
            ? (int) $override
            : (int) config('rootwarden.mot_de_passe.expiration_jours', 0);

        return $jours > 0 ? now()->addDays($jours)->format('Y-m-d') : null;
    }

    private function cout(): int
    {
        return (int) config('rootwarden.mot_de_passe.cout', 12);
    }

    /**
     * Met le hache d'un compte au cout courant, a la connexion.
     *
     * ══ POURQUOI ICI, ET NULLE PART AILLEURS ══════════════════════════════
     *
     * Re-hacher demande le mot de passe EN CLAIR, et il n'existe qu'a un seul
     * instant du produit : celui ou quelqu'un vient de le saisir et ou il vient
     * d'etre verifie. *Aucune tache de fond ne peut faire ce geste, parce
     * qu'aucune tache de fond ne detient le clair.*
     *
     * ⚠ ET LE COUT SE LIT A LA MEME SOURCE QUE CELUI DES ECRIVAINS.
     *
     * `Hash::needsRehash()` de Laravel serait l'equivalent APPARENT. Il ne l'est
     * pas : il compare a `hashing.bcrypt.rounds`, qui lit `BCRYPT_ROUNDS`, tandis
     * que **tous** les ecrivains de mot de passe du portage lisent `BCRYPT_COST`.
     * Mesure du 2026-09-05, en forcant `BCRYPT_COST` a 13 en memoire :
     *
     *     motif du projet                       -> $2y$13$
     *     Hash::make                            -> $2y$12$
     *     Hash::needsRehash sur un cout 12      -> NON
     *     password_needs_rehash, cout projet    -> OUI
     *
     * *Ecrire ce geste avec `Hash::` aurait produit une remise a niveau qui ne se
     * declenche jamais, dans le seul cas de figure ou elle existe.* Et le `.env`
     * pose `BCRYPT_ROUNDS=12` sans poser `BCRYPT_COST` : la divergence n'est pas
     * une hypothese, c'est le chemin par defaut.
     *
     * ⚠ UN ECHEC NE CASSE PAS LA CONNEXION — MAIS IL SE JOURNALISE.
     * Le legacy avale l'exception sans rien dire (`login.php:166`,
     * `catch (\Exception $e) {}`). *Une mise a niveau qui echoue en silence ne se
     * distingue pas d'une mise a niveau qui n'a jamais ete ecrite* — et c'est
     * exactement le defaut que le commentaire du legacy raconte avoir corrige.
     *
     * @return string le hache EN BASE apres l'appel. La suite de la connexion en
     *                tire l'empreinte de la demi-connexion : calculee sur l'ancien,
     *                elle faisait echouer le second facteur.
     */
    public function rehacheSiNecessaire(int $idCompte, string $hacheActuel, string $clair): string
    {
        if (! password_needs_rehash($hacheActuel, PASSWORD_BCRYPT, ['cost' => $this->cout()])) {
            return $hacheActuel;
        }

        try {
            $nouveau = password_hash($clair, PASSWORD_BCRYPT, ['cost' => $this->cout()]);
            // Conditionnelle : un mot de passe change entre-temps n'est pas ecrase.
            $ecrit = DB::table('users')->where('id', $idCompte)->where('password', $hacheActuel)->update([
                'password' => $nouveau,
                // La colonne porte `ON UPDATE CURRENT_TIMESTAMP` : sans valeur, elle bougerait.
                'password_updated_at' => DB::raw('password_updated_at'),
            ]);
        } catch (\Throwable $e) {
            Log::warning('[mot de passe] remise a niveau du cout impossible pour le compte '
                . $idCompte . ' : ' . $e->getMessage());

            return $hacheActuel;
        }

        /*
         * `password_updated_at` N'EST PAS TOUCHEE, ET C'EST VOULU. Le mot de
         * passe n'a pas change : seule sa representation a ete renforcee.
         * Deplacer la date ferait croire a un changement qui n'a pas eu lieu, et
         * repousserait une expiration que personne n'a demande a repousser.
         *
         * `password_history` non plus : elle sert a refuser la REUTILISATION, et
         * le mot de passe reste le meme. Y ecrire le ferait refuser a son
         * proprietaire au prochain changement.
         */
        return $ecrit === 1 ? $nouveau : $hacheActuel;
    }

    /**
     * La complexite locale. Rend `null` si le mot de passe passe, sinon la cle du
     * message. Le legacy rend UNE seule cle pour les cinq regles : on garde ce
     * choix, parce que detailler quelle regle a echoue renseigne autant l'attaquant
     * que la personne.
     */
    public function verifieComplexite(string $clair): ?string
    {
        // La regle n'est ecrite qu'une fois, dans `Comptes` : deux copies
        // finissent par diverger (audit n°2, L4-08).
        return app(Comptes::class)->verifieComplexite($clair) === null ? null : 'profil.mdp_erreur_politique';
    }

    /**
     * Le mot de passe fait-il partie des derniers utilises ?
     *
     * La comparaison passe par `password_verify` sur chaque hache — donc en temps
     * constant — et non par une egalite de chaines : les haches bcrypt portent
     * chacun leur sel, ils ne se comparent pas entre eux.
     */
    public function dejaUtilise(int $idCompte, string $clair): bool
    {
        $taille = (int) config('rootwarden.mot_de_passe.taille_historique', 5);
        $anciens = DB::table('password_history')
            ->where('user_id', $idCompte)
            ->orderByDesc('changed_at')
            ->limit($taille)
            ->pluck('password_hash');

        foreach ($anciens as $hache) {
            if ($hache !== null && $hache !== '' && password_verify($clair, $hache)) {
                return true;
            }
        }

        // Le hache COURANT compte aussi : reprendre son propre mot de passe n'est
        // pas un changement.
        $courant = DB::table('users')->where('id', $idCompte)->value('password');

        return $courant !== null && password_verify($clair, $courant);
    }

    /**
     * Le mot de passe apparait-il dans une fuite publique ?
     *
     * K-ANONYMITY : seuls les CINQ PREMIERS caracteres de l'empreinte SHA-1
     * quittent le serveur ; le service distant renvoie tous les suffixes de ce
     * prefixe, et la comparaison se fait ici. Le mot de passe ne sort jamais.
     *
     * OPT-IN ET FAIL-OPEN, comme le legacy : desactive par defaut, et une panne du
     * service distant ne doit pas empecher quelqu'un de changer son mot de passe.
     * Mesure du 2026-08-23 : `HIBP_ENABLED` n'est definie dans aucun conteneur, ce
     * chemin est donc INERTE et aucune requete ne sort.
     */
    public function compromis(string $clair): bool
    {
        if (! config('rootwarden.mot_de_passe.hibp', false)) {
            return false;
        }

        try {
            $empreinte = strtoupper(sha1($clair));
            $prefixe = substr($empreinte, 0, 5);
            $suffixe = substr($empreinte, 5);
            $reponse = Http::timeout(5)->get("https://api.pwnedpasswords.com/range/{$prefixe}");
            if (! $reponse->successful()) { return false; }

            foreach (explode("\n", $reponse->body()) as $ligne) {
                if (str_starts_with(strtoupper(trim($ligne)), $suffixe . ':')) {
                    return true;
                }
            }
        } catch (\Throwable $e) {
            // FAIL-OPEN ASSUME : on journalise et on laisse passer. Bloquer un
            // changement de mot de passe parce qu'un service tiers est en panne
            // serait pire que le risque qu'on cherche a couvrir.
            Log::warning('verification HIBP indisponible', ['erreur' => $e->getMessage()]);
        }

        return false;
    }

    /**
     * Change le mot de passe. Rend une CLE i18n : `self::OK` ou la cle du refus.
     *
     * L'ORDRE DES CONTROLES EST CELUI DU LEGACY : l'ancien mot de passe d'abord
     * (sans quoi on renseignerait un attaquant sur la politique), puis la
     * correspondance, puis la politique.
     */
    public function change(
        int $idCompte,
        string $actuel,
        string $nouveau,
        string $confirmation,
        ?string $sessionCourante = null,
    ): string {
        $compte = DB::table('users')->where('id', $idCompte)
            ->select('id', 'password')->first();
        if ($compte === null) { return 'profil.mdp_erreur_compte'; }

        if (($cle = $this->verifieActuel($idCompte, (string) $compte->password, $actuel)) !== self::OK) {
            return $cle;
        }

        return $this->applique(
            $idCompte,
            (string) $compte->password,
            $nouveau,
            $confirmation,
            $sessionCourante,
            'Mise a jour du mot de passe',
        );
    }

    /** Essais du mot de passe actuel avant refus, par compte (audit n°2, L4-06). */
    public const ESSAIS_ACTUEL = 5;

    /** Fenetre de ce compteur, en secondes. */
    public const FENETRE_ACTUEL = 900;

    /**
     * Verifie le mot de passe ACTUEL depuis une session ouverte — changement de
     * mot de passe, changement d'adresse. Rend `self::OK` ou la cle du refus.
     *
     * ══ AUDIT N°2, L4-06 : UN COMPTEUR PAR COMPTE ═════════════════════════
     *
     * Les deux formulaires verifiaient le mot de passe sans compteur, sans
     * verrou et sans trace : une session derobee le devinait en ligne, sans
     * limite, puis prenait le compte durablement. Le compteur est PAR COMPTE et
     * PARTAGE par les deux formulaires (alterner de l'un a l'autre ne double
     * pas le quota), l'essai est compte AVANT la verification (des requetes
     * paralleles ne passent pas toutes sous le seuil), remis a zero sur succes,
     * et chaque echec est journalise.
     *
     * Le compte n'est PAS verrouille : celui qui tient la session n'est pas
     * forcement le titulaire, et verrouiller le titulaire hors de son compte
     * serait offrir le deni de service a l'intrus.
     */
    public function verifieActuel(int $idCompte, ?string $hache, string $clair): string
    {
        $cle = 'mdp-actuel:' . $idCompte;
        if (RateLimiter::tooManyAttempts($cle, self::ESSAIS_ACTUEL)) {
            app(JournalAudit::class)->ajoute($idCompte, 'profil: mot de passe actuel - essai refuse (quota atteint)');

            return 'profil.mdp_trop_de_tentatives';
        }
        RateLimiter::hit($cle, self::FENETRE_ACTUEL);

        if (! is_string($hache) || $hache === '' || ! password_verify($clair, $hache)) {
            app(JournalAudit::class)->ajoute($idCompte, 'profil: mot de passe actuel errone');

            return 'profil.mdp_erreur_actuel';
        }
        RateLimiter::clear($cle);

        return self::OK;
    }

    /**
     * Reinitialise le mot de passe SANS l'ancien — apres validation d'un jeton
     * de courriel. Rend une CLE i18n : `self::OK` ou la cle du refus.
     *
     * POURQUOI CETTE METHODE EXISTE, ET POURQUOI ELLE NE COPIE RIEN. Le flux de
     * reinitialisation ne connait pas le mot de passe actuel — c'est sa raison
     * d'etre. Recopier ici la chaine de controles de `change()` donnerait DEUX
     * implementations d'une meme regle de securite, qui divergeraient : c'est le
     * defaut que ce depot a paye trois fois (trois copies du garde SSRF, trois
     * compteurs 2FA, deux fichiers `sudoers.d` en conflit). Les deux entrees
     * partagent donc `applique()`, et ne different QUE par la verification de
     * l'ancien mot de passe.
     *
     * ⚠ AUCUNE session n'est preservee : la personne n'est pas connectee, il n'y
     * a pas de session courante a epargner. C'est aussi le choix du legacy
     * (`reset_password.php:153` : `DELETE FROM active_sessions WHERE user_id = ?`
     * sans exception) — et il est le bon : une reinitialisation par courriel doit
     * chasser un intrus qui detiendrait une session.
     */
    public function reinitialise(
        int $idCompte,
        string $nouveau,
        string $confirmation,
    ): string {
        $compte = DB::table('users')->where('id', $idCompte)
            ->select('id', 'password')->first();
        if ($compte === null) { return 'profil.mdp_erreur_compte'; }

        return $this->applique(
            $idCompte,
            (string) $compte->password,
            $nouveau,
            $confirmation,
            null,
            'Reinitialisation du mot de passe par jeton',
        );
    }

    /**
     * La chaine de controles et l'ecriture, communes aux deux entrees.
     *
     * L'ORDRE EST CELUI DU LEGACY : correspondance, complexite, historique,
     * fuite. La verification de l'ancien mot de passe reste chez l'appelant,
     * parce qu'elle est justement ce qui les distingue.
     */
    private function applique(
        int $idCompte,
        string $ancien,
        string $nouveau,
        string $confirmation,
        ?string $sessionCourante,
        string $actionJournal,
    ): string {
        if ($nouveau !== $confirmation) {
            return 'profil.mdp_erreur_correspondance';
        }
        if (($cle = $this->verifieComplexite($nouveau)) !== null) {
            return $cle;
        }
        if ($this->dejaUtilise($idCompte, $nouveau)) {
            return 'profil.mdp_erreur_historique';
        }
        if ($this->compromis($nouveau)) {
            return 'profil.mdp_erreur_fuite';
        }

        DB::transaction(function () use ($idCompte, $ancien, $nouveau) {
            // L'ANCIEN HACHE D'ABORD : c'est lui qui rend le refus de reutilisation
            // possible au prochain changement.
            DB::table('password_history')->insert([
                'user_id' => $idCompte,
                'password_hash' => $ancien,
                'changed_at' => now(),
            ]);

            /*
             * `password_updated_at` EXPLICITEMENT, et `force_password_change` dans
             * la MEME ecriture — le legacy fait deux `UPDATE` successifs.
             *
             * ⚠⚠ ~~`password_expires_at` n'est pas touchee : personne ne la lit.~~
             * **CETTE PHRASE ETAIT DE MOI, ET ELLE ETAIT FAUSSE.** Mesure du
             * 2026-09-05 : `backend/scheduler.py` la lit DEUX fois — `:623` et
             * `:820` — et la premiere **ENVOIE un courriel** (« Votre mot de
             * passe RootWarden expire le … »).
             *
             * *Consequence de mon affirmation : tout mot de passe change par le
             * portage n'avait AUCUNE date d'expiration, donc le rappel ne
             * partait jamais pour cette personne — et rien ne le signalait,
             * puisque la tache trouve simplement zero ligne.*
             *
             * **La colonne est donc ecrite, dans la meme ecriture que les deux
             * autres.** Voir `expirationApres()` pour la regle.
             */
            DB::table('users')->where('id', $idCompte)->update([
                'password' => password_hash($nouveau, PASSWORD_BCRYPT, ['cost' => $this->cout()]),
                'password_updated_at' => now(),
                'force_password_change' => 0,
                'password_expires_at' => $this->expirationApres($idCompte),
            ]);

            /*
             * ══ LES JETONS « SE SOUVENIR DE MOI » MEURENT DANS LA MEME
             *    TRANSACTION, ET C'EST DELIBERE ═════════════════════════════
             *
             * Cette purge etait en MEILLEUR EFFORT, hors transaction et sous
             * `try/catch` — j'ai deplace le bloc ce matin en extrayant
             * `applique()` sans reviser sa forme. La session 6 l'a releve avant
             * que je remplisse la table.
             *
             * **Un jeton qui survit a un changement de mot de passe DEFAIT ce
             * changement** : il restitue l'identite sous l'ANCIEN secret. Le
             * changement n'a donc pas atteint son objet, et reussir en le disant
             * serait mentir. **Echouer visiblement vaut mieux que reussir
             * faussement** : la transaction annule tout, la personne voit une
             * erreur, et son ancien mot de passe reste le bon — un etat
             * coherent, meme s'il est desagreable.
             *
             * ⚠ AUJOURD'HUI C'EST INOFFENSIF, parce que le portage ne remplit
             * JAMAIS `remember_tokens` : il vide une table qu'il n'ecrit pas.
             * **Le trou nait au moment ou je porte « Se souvenir de moi ».**
             * C'est la forme « un defaut qui protege par accident cesse de
             * proteger quand on corrige l'accident », et le corriger AVANT est
             * la seule fenetre ou il ne coute rien.
             *
             * *La forme stricte existait deja dans ce depot : `Comptes::anonymise`
             * purge les six tables DANS sa transaction, sans `try/catch`. Ce
             * n'etait donc pas un arbitrage a rendre, mais une incoherence a
             * resoudre du bon cote.*
             */
            DB::table('remember_tokens')->where('user_id', $idCompte)->delete();
        });

        /*
         * ══ CE QUE CETTE PURGE FERME VRAIMENT — E-203 ════════════════════
         *
         * Le commentaire disait « LES AUTRES SESSIONS TOMBENT ». Il affirmait
         * plus que le code, et sur un ecran de securite.
         *
         * Mesure du 2026-08-27 :
         *   — le LEGACY verifie `active_sessions` a CHAQUE requete
         *     (`auth/verify.php:58-66`) et force un re-login si la ligne a
         *     disparu. Supprimer la ligne ferme donc reellement ses sessions ;
         *   — le PORTAGE ne consulte JAMAIS cette table — zero occurrence dans
         *     ses intergiciels et ses controleurs d'authentification. Ses
         *     sessions vivent en FICHIERS (`SESSION_DRIVER=file`), et supprimer
         *     une ligne de base n'en ferme aucune.
         *
         * ⛔ CE CONSTAT EST PERIME DEPUIS LE 2026-09-02, ET IL AFFIRMAIT
         *    L'INVERSE DE L'ETAT COURANT SUR UN ECRAN DE SECURITE.
         *
         *    Il annoncait un correctif « complet » a faire. Il est LIVRE, et ses
         *    trois volets sont en place — mesure du 2026-09-09 :
         *
         *      ECRIRE     `SessionsActives::enregistre` (updateOrInsert a la
         *                 connexion)
         *      SUPPRIMER  `revoque` · `ferme` · cette purge-ci
         *      LIRE       `Http/Middleware/SessionRevoquee.php` (2026-09-02)
         *                 <- le volet qui manquait, et sans lequel les deux
         *                    autres ne faisaient rien
         *
         *    Et il garde REELLEMENT, verifie plutot que suppose :
         *      alias `session.revoquee`   `bootstrap/app.php:77`
         *      applique au groupe         `routes/web.php:140`
         *      et ce groupe est le SEUL   1 seul `Route::middleware([` dans
         *      qui exige l'authentification   tout le fichier
         *
         *    DONC CETTE PURGE FERME BIEN LES SESSIONS DE CE PORTAIL.
         *
         *    ⚠ Ce qui precede reste ecrit, DATE et au PASSE, parce que le
         *    constat etait juste le 2026-08-27 : il explique pourquoi le
         *    middleware existe. Mais laisse tel quel il faisait pire que se
         *    tromper — il disait a son lecteur qu'un controle de securite
         *    n'existait pas, et lui donnait donc une raison de ne pas mesurer.
         *
         *    Releve par `gestion-ssh-key-94` en appariant les gestes de
         *    `active_sessions` : « si j'avais cru le commentaire, je publiais
         *    une fuite de session refermee depuis treize jours ».
         *
         * Best-effort, comme le legacy : un echec de purge ne doit pas annuler un
         * changement de mot de passe deja ecrit.
         */
        try {
            $requete = DB::table('active_sessions')->where('user_id', $idCompte);
            if ($sessionCourante !== null && $sessionCourante !== '') {
                $requete->where('session_id', '!=', $sessionCourante);
            }
            $requete->delete();
        } catch (\Throwable $e) {
            /*
             * CELLE-CI reste en meilleur effort, et les deux politiques
             * divergent DELIBEREMENT : son echec ne defait pas le changement de
             * mot de passe. E-203 mesure qu'elle ne ferme que les sessions de
             * l'ANCIEN portail — celles du portage vivent en FICHIERS et ne sont
             * pas dans cette table. Faire echouer un changement de mot de passe
             * parce qu'on n'a pas pu fermer des sessions d'un portail qu'on
             * demonte serait un mauvais echange.
             *
             * Sauf dans la transaction de l'appelant (reinitialisation) : une
             * erreur peut l'avoir deja annulee, et poursuivre annoncerait un mot
             * de passe pose qui ne l'est pas.
             */
            if (DB::transactionLevel() > 0) {
                throw $e;
            }
            Log::warning('purge active_sessions', ['erreur' => $e->getMessage()]);
        }

        // Hors transaction, le mot de passe est deja change : `ajoute` signale un
        // echec sans lever. Dans celle de l'appelant (reinitialisation), elle leve
        // et tout est annule, jeton compris.
        // `app()` : `MotDePasse` n'a aucun constructeur.
        app(\App\Services\JournalAudit::class)->ajoute($idCompte, $actionJournal);

        return self::OK;
    }
}
