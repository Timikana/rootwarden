<?php

namespace App\Http\Controllers\Auth;

use App\Http\Controllers\Controller;
use Illuminate\Http\RedirectResponse;
use App\Services\HistoriqueConnexions;
use App\Services\MotDePasse;
use App\Services\SessionsActives;
use App\Support\EmpreinteMotDePasse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\View\View;
use Illuminate\Support\Facades\Log;

/**
 * Etape mot de passe.
 *
 * Cette etape n'authentifie PERSONNE. Elle ne fait que poser un
 * `compte_temporaire` en session et renvoyer vers le second facteur. Aucun
 * chemin ne mene ailleurs : c'est l'invariant B du test de caracterisation.
 */
class ConnexionController extends Controller
{
    /**
     * ══ IDENTIFIANTS PUBLIES — audit du 2026-10-13, C-1 ═══════════════════
     *
     * Le depot est PUBLIC. Il publie les mots de passe ET les secrets TOTP des
     * comptes `rw-test-*` (dont un role 3), et plusieurs mots de passe par
     * defaut (110 occurrences). Les retirer de l'arbre ne les retire pas de
     * l'historique git : la protection doit tenir MEME SI ces comptes existent
     * en production.
     *
     * EMPREINTES SHA-256, jamais le clair : recopier ici le mot de passe en
     * ferait une 111e publication. Mesure du 2026-10-13 sur `tests/e2e/` :
     * trois valeurs par defaut distinctes (95, 8 et 4 occurrences).
     */
    public const EMPREINTES_PUBLIEES = [
        '9bd368eac311e6330a38a5117d9ef9cdb8700afb7cc0ed7bdfd4a45b895f1fb1',
        'd0ad095134a0969108b8b22dd53b72b4febb9cf6594fe05643f01a4065c3ade7',
        '186cf774c97b60a1c106ef718d10970a6a06e06bef89553d9ae65d938a886eae',
    ];

    /** Comptes de banc dont les deux facteurs sont publies. */
    private const PREFIXE_COMPTES_DE_TEST = 'rw-test-';

    public function __construct(
        private readonly MotDePasse $motDePasse,
        private readonly HistoriqueConnexions $historique,
    ) {
    }

    /** Duree du verrouillage apres trop d'echecs, en secondes. */
    private const VERROU_SECONDES = 900;

    /** Nombre d'echecs consecutifs avant verrouillage du compte. */
    private const ECHECS_AVANT_VERROU = 5;

    /**
     * Un hache bcrypt LEURRE, au cout courant (12), d'un secret aleatoire jete.
     * Audit du 2026-11-24, AUTH-5 : verifie quand le compte est inconnu ou
     * verrouille, pour que ces deux refus coutent le meme temps qu'un mauvais
     * mot de passe — sans quoi la duree de la reponse dit si le compte existe.
     */
    private const HACHE_LEURRE = '$2y$12$CsNU3omQGNznXKn6Su8cxexlvay8LoUUEV/gAZ1bCOTx.LZXaeIk.';

    public function formulaire(Request $requete): View|RedirectResponse
    {
        if ($requete->session()->has('utilisateur_id')) {
            return redirect()->route('accueil');
        }

        return view('auth.connexion');
    }

    public function soumettre(Request $requete): RedirectResponse
    {
        $donnees = $requete->validate([
            'username' => ['required', 'string', 'max:190'],
            'password' => ['required', 'string'],
        ]);

        /*
         * LE COMPTEUR PAR IP EST LU — audit du 2026-11-24, AUTH-5. Les echecs de
         * cette etape etaient inscrits dans `login_attempts` et lus par personne :
         * le seul frein etait le verrou PAR COMPTE, qu'on contourne en essayant
         * un mot de passe courant sur beaucoup de comptes. Avant toute lecture
         * du compte, pour ne rien en reveler.
         */
        if ($this->ipBloquee($requete)) {
            return back()->withErrors(['username' => __('auth.erreur_trop_d_echecs')])->onlyInput('username');
        }

        $compte = DB::table('users')
            ->select('id', 'name', 'password', 'role_id', 'totp_secret', 'active', 'failed_attempts', 'locked_until')
            ->where('name', $donnees['username'])
            ->first();

        /*
         * Compte verrouille : refuse sans regarder le mot de passe, mais avec le
         * MEME message et le MEME cout qu'un mauvais mot de passe (AUTH-5). Un
         * message propre au verrou disait que le compte existe — cinq essais
         * suffisaient a le faire apparaitre pour n'importe quel identifiant.
         */
        if ($compte && $compte->locked_until !== null && strtotime((string) $compte->locked_until) > time()) {
            password_verify($donnees['password'], self::HACHE_LEURRE);
            $this->journalise($requete, $donnees['username'], false);

            return back()->withErrors(['username' => __('auth.erreur_identifiants')])->onlyInput('username');
        }

        /*
         * UN COMPTE DE BANC N'ENTRE PAS (C-1). Ses deux facteurs sont publies :
         * s'il existe ici, n'importe qui l'ouvre. Le refus porte le MEME message
         * (et le meme cout) qu'un mauvais mot de passe — sinon il revelerait que
         * le compte existe.
         *
         * ⚠ FERME PAR DEFAUT, QUEL QUE SOIT `APP_ENV` — audit du 2026-11-24,
         * INF-1. Le refus ne valait qu'en `production` : une installation
         * laissee en `APP_ENV=local` (la valeur de `.env.example`) ouvrait ces
         * comptes. Seul le banc E2E les ouvre, en le DECLARANT
         * (`RW_COMPTES_DE_BANC=1`) — et jamais en production, drapeau ou non.
         */
        $bancOuvert = (bool) config('rootwarden.comptes_de_banc', false) && ! app()->isProduction();
        if ($compte && ! $bancOuvert
            && str_starts_with((string) $compte->name, self::PREFIXE_COMPTES_DE_TEST)) {
            password_verify($donnees['password'], self::HACHE_LEURRE);
            Log::warning('connexion refusee : compte de banc hors banc declare', ['compte' => $compte->name]);
            $this->journalise($requete, $donnees['username'], false);

            return back()->withErrors(['username' => __('auth.erreur_identifiants')])->onlyInput('username');
        }

        if ($compte) {
            $motDePasseValide = password_verify($donnees['password'], (string) $compte->password);
        } else {
            // Compte inconnu : le meme calcul qu'un compte connu (AUTH-5).
            password_verify($donnees['password'], self::HACHE_LEURRE);
            $motDePasseValide = false;
        }

        if (! $motDePasseValide || ! $compte->active) {
            if ($compte) {
                $this->compteEchec($compte);
                /*
                 * ⚠ L'HISTORIQUE N'EST ECRIT QUE SI LE COMPTE EXISTE, et c'est
                 * une contrainte du SCHEMA, pas un choix : `login_history`
                 * porte `user_id NOT NULL` avec une cle etrangere vers `users`.
                 * *Un echec sur un identifiant inconnu n'a donc aucune ligne ou
                 * s'attacher* — c'est aussi ce que fait le legacy (`:267`, dans
                 * la branche ou `$user` existe), et le compteur par IP qui
                 * borne l'enumeration vit ailleurs, dans `login_attempts`.
                 */
                $this->historique->enregistre(
                    (int) $compte->id,
                    'failed_password',
                    $requete->ip(),
                    $requete->userAgent(),
                );
            }
            $this->journalise($requete, $donnees['username'], false);

            // Message IDENTIQUE que le compte existe ou non : un message
            // different revelerait quels identifiants existent.
            return back()->withErrors(['username' => __('auth.erreur_identifiants')])->onlyInput('username');
        }

        // Mot de passe bon : on remet les compteurs a zero, on regenere la
        // session (anti-fixation) et on passe la main au second facteur.
        DB::table('users')->where('id', $compte->id)
            ->update(['failed_attempts' => 0, 'locked_until' => null]);

        // UN MOT DE PASSE PUBLIE NE RESTE PAS CELUI D'UN COMPTE (C-1). La
        // personne entre — le mot de passe est bon — mais doit en changer,
        // comme apres une remise par un administrateur. C'est le seul instant
        // ou le clair existe : aucune tache de fond ne pourrait faire ce controle.
        if (in_array(hash('sha256', (string) $donnees['password']), self::EMPREINTES_PUBLIEES, true)) {
            DB::table('users')->where('id', $compte->id)->update(['force_password_change' => 1]);
            Log::warning('connexion avec un mot de passe PUBLIE dans le depot : changement impose',
                ['compte' => $compte->name]);
        }

        /*
         * ══ LA REMISE A NIVEAU DU COUT BCRYPT ════════════════════════════
         *
         * **C'est le seul instant du produit ou le mot de passe en clair
         * existe** — quelqu'un vient de le saisir, et il vient d'etre verifie.
         * Aucune tache de fond ne peut faire ce geste : aucune ne detient le
         * clair. C'est pour cela qu'il vit ici et nulle part ailleurs.
         *
         * ⚠ IL EST DORMANT AUJOURD'HUI, ET C'EST LA RAISON DE L'ECRIRE. Les
         * douze comptes de cette base portent tous `$2y$12$`, et le cout courant
         * vaut 12 : la condition ne se declenche jamais. *Son absence serait donc
         * indetectable jusqu'au jour ou quelqu'un releve le cout — et ce jour-la
         * les comptes existants garderaient l'ancien, indefiniment, sans que rien
         * ne le signale.*
         *
         * ⚠⚠ ET LE COMMENTAIRE DU LEGACY RACONTE PRECISEMENT CE PIEGE :
         * *« Avant, le commentaire l'annoncait mais ce n'etait pas fait »*
         * (`login.php:159-161`). Le portage avait herite de la version corrigee
         * du commentaire et pas du geste. **Le geste est ici, et une assertion le
         * mord sur un compte FORGE au cout 10** — un test sur les douze comptes
         * deja au cout courant passerait a vide.
         *
         * L'echec ne casse pas la connexion : le mot de passe est bon, la
         * personne entre. Il se JOURNALISE — voir le service.
         */
        /*
         * ══ L'HISTORIQUE DES CONNEXIONS ══════════════════════════════════
         *
         * `login_history` porte 5 067 lignes et **un seul ecrivain : le
         * legacy**. `ExportRgpd` la LIT — c'est une section d'un livrable
         * d'exercice du droit d'acces. *Eteindre le legacy sans cette ligne
         * figerait la donnee au jour de l'extinction, et l'export continuerait
         * de la presenter comme complete.*
         *
         * ⚠ ET C'EST ICI, PAS APRES LE SECOND FACTEUR. Le legacy l'ecrit au
         * meme endroit (`login.php:206`) : le statut `success` de cette table
         * dit « le mot de passe etait bon », pas « la session est ouverte ».
         * *Le deplacer apres la 2FA changerait le sens de 4 957 lignes deja
         * ecrites, et l'export melangerait deux definitions.*
         */
        $this->historique->enregistre(
            (int) $compte->id,
            'success',
            $requete->ip(),
            $requete->userAgent(),
        );

        $hacheEnBase = $this->motDePasse->rehacheSiNecessaire(
            (int) $compte->id,
            (string) $compte->password,
            (string) $donnees['password'],
        );

        $requete->session()->regenerate();
        $requete->session()->put('compte_temporaire', [
            'id'   => (int) $compte->id,
            'nom'  => (string) $compte->name,
            'role' => (int) $compte->role_id,
            /*
             * ⚠ SEULE L'INTENTION VOYAGE ICI, JAMAIS UN JETON.
             *
             * Le legacy emet le jeton A CET INSTANT (`login.php:176`), juste
             * apres avoir pose `2fa_required` — donc AVANT que le second facteur
             * soit presente. On ne porte pas ce choix : voir
             * `JetonMemorisation`, divergence 2. Ici on ne retient que le
             * souhait, et l'emission attend la reussite du defi.
             */
            'memoriser' => $requete->boolean('memorisation'),
            // AUTH-7 : la demi-connexion meurt si le mot de passe change avant
            // le second facteur. Voir `EmpreinteMotDePasse`.
            'empreinte' => EmpreinteMotDePasse::de($hacheEnBase),
        ]);

        // Aucun secret TOTP : le compte doit d'abord en enroler un. Il n'existe
        // pas de porte de sortie sans second facteur.
        if (empty($compte->totp_secret)) {
            return redirect()->route('second-facteur.enrolement');
        }

        return redirect()->route('second-facteur');
    }

    public function deconnexion(Request $requete): RedirectResponse
    {
        // E-203 : retirer la ligne AVANT de detruire la session — apres
        // `regenerate()` l'identifiant a change, et l'ancienne ligne
        // resterait en base a decrire une session qui n'existe plus.
        app(SessionsActives::class)->ferme($requete->session()->getId());

        /*
         * Le jeton de memorisation meurt avec la deconnexion, et le cookie avec
         * lui. Se deconnecter en laissant vivre un jeton qui restitue l'identite
         * serait un mensonge d'interface : la personne a demande a sortir.
         */
        $idSortant = (int) $requete->session()->get('utilisateur_id', 0);
        if ($idSortant > 0) {
            app(\App\Services\JetonMemorisation::class)->revoque($idSortant);
        }

        /*
         * `invalidate()` ET NON `flush()` + `regenerate()` — audit n°2, L4-03.
         *
         * `regenerate()` sans argument change l'identifiant SANS detruire
         * l'ancien enregistrement : il gardait en base sa derniere charge,
         * `utilisateur_id` compris, et seule la ligne `active_sessions` retiree
         * ci-dessus empechait le rejeu de l'ancien cookie — une garde qui ouvre
         * quand la base ne repond pas. `invalidate()` vide la session ET detruit
         * l'ancien enregistrement : le cookie rejoue ne designe plus rien.
         * Le jeton CSRF change avec.
         */
        $requete->session()->invalidate();
        $requete->session()->regenerateToken();

        /*
         * `Clear-Site-Data: "cache"` (L4-10, partie portail) : les pages
         * authentifiees deja en cache du navigateur ne se relisent plus apres la
         * sortie. Ni `"cookies"` (il effacerait aussi le cookie de la NOUVELLE
         * session, celle qui porte le jeton de la page de connexion) ni
         * `"storage"` (il n'y vit que le theme d'affichage).
         */
        return redirect()->route('connexion')
            ->withoutCookie(\App\Services\JetonMemorisation::COOKIE)
            ->header('Clear-Site-Data', '"cache"');
    }

    /**
     * Incremente les echecs et verrouille au-dela du seuil.
     *
     * L'INCREMENT EST FAIT PAR LA BASE — audit du 2026-11-24, AUTH-5
     * (BUG-PHP-13a). Il etait calcule ici a partir de la valeur LUE en debut de
     * requete : N essais paralleles lisaient tous 0 et ecrivaient tous 1, et le
     * verrou des cinq echecs ne tombait jamais sous une rafale. Le seuil se
     * juge sur la valeur RELUE apres l'increment.
     */
    private function compteEchec(object $compte): void
    {

        /*
         * `last_failed_login_at` DANS LA MEME ECRITURE. Le legacy la pose aux
         * deux endroits ou il touche `failed_attempts` (`login.php:249` et
         * `:260`) ; ici il n'y a qu'un point d'ecriture, donc une seule ligne.
         *
         * **Elle est lue par les DEUX exports de donnees personnelles**
         * (`ExportRgpd:103`) et n'avait AUCUN ecrivain dans le portage : deux
         * comptes seulement la portent aujourd'hui, tous deux ecrits par le
         * legacy. *Une colonne exportee que plus personne n'ecrit devient un
         * champ qui dit « jamais » pour tout le monde.*
         */
        DB::table('users')->where('id', $compte->id)
            ->increment('failed_attempts', 1, ['last_failed_login_at' => now()]);

        $echecs = (int) DB::table('users')->where('id', $compte->id)->value('failed_attempts');
        if ($echecs >= self::ECHECS_AVANT_VERROU) {
            DB::table('users')->where('id', $compte->id)
                ->update(['locked_until' => date('Y-m-d H:i:s', time() + self::VERROU_SECONDES)]);
            // Audit n°2, L4-11 : le passage a l'etat VERROUILLE avait pour
            // seule trace la colonne elle-meme, ecrasee au verrou suivant.
            // Best-effort : la trace ne doit jamais empecher le verrou.
            try {
                app(\App\Services\JournalAudit::class)->ajoute((int) $compte->id,
                    "Compte verrouille apres {$echecs} echecs de mot de passe (" . intdiv(self::VERROU_SECONDES, 60) . ' min)');
            } catch (\Throwable) {
            }
        }
    }

    /**
     * Trop d'echecs de mot de passe depuis cette adresse sur dix minutes ?
     * Meme forme que le compteur du second facteur, et meme FAIL-OPEN : une
     * panne de base ne doit pas fermer la porte a tout le monde.
     */
    private function ipBloquee(Request $requete): bool
    {
        try {
            $echecs = DB::table('login_attempts')
                ->where('ip_address', $requete->ip() ?? '0.0.0.0')
                ->where('step', 'password')
                ->where('success', 0)
                ->where('attempted_at', '>', now()->subMinutes(10))
                ->count();

            return $echecs >= (int) config('rootwarden.connexion.max_echecs_ip_mot_de_passe', 20);
        } catch (\Throwable) {
            return false;
        }
    }

    /** Trace la tentative pour le compteur par IP, partage avec le legacy. */
    private function journalise(Request $requete, string $nom, bool $succes): void
    {
        try {
            DB::table('login_attempts')->insert([
                'ip_address'   => $requete->ip() ?? '0.0.0.0',
                'username'     => $nom,
                'success'      => $succes ? 1 : 0,
                'step'         => 'password',
                'attempted_at' => now(),
            ]);
        } catch (\Throwable) {
            // Le compteur par IP est une defense supplementaire, pas la
            // principale : son indisponibilite ne doit pas bloquer la connexion.
        }
    }
}
