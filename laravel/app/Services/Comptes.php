<?php

namespace App\Services;

use App\Support\RolePose;

use App\Support\TotpCrypto;
use Illuminate\Support\Facades\DB;

/**
 * Les comptes du portail — module `adm/`, sous-lot D3.
 *
 * ══ UN SEUL CHEMIN D'ECRITURE DU MOT DE PASSE, ET IL APPLIQUE LA POLITIQUE ══
 *
 * Le legacy en a plusieurs, et un seul echappe a la politique : celui par lequel
 * un administrateur fixe le mot de passe de QUELQU'UN D'AUTRE
 * (`manage_roles.php:65-88`). Mesure du 2026-08-26, au clic :
 *
 *   exigence            | libre-service | administrateur
 *   longueur            | >= 15         | >= 8
 *   quatre classes      | oui           | non
 *   non reutilise       | oui           | non
 *   ecrit l'historique  | oui           | non
 *
 * `password123` est donc refuse a quelqu'un pour lui-meme et accepte a un
 * administrateur pour autrui, et `password_history` reste vide — si bien que le
 * mot de passe pose peut etre repose aussitot, la politique n'en ayant aucune
 * trace. C'est E-112.
 *
 * `definitMotDePasse()` est le seul point d'ecriture ici. Il applique la
 * politique et ecrit l'historique, quel que soit l'auteur du geste.
 *
 * ══ LA MESURE A DEDOUANE SUR LE COUT, ET C'EST DIT ═════════════════════════
 *
 * `manage_roles.php:85` emploie `PASSWORD_DEFAULT` la ou tout le reste emploie
 * `BCRYPT_COST`. Sur ce PHP les deux rendent `$2y$12$` : le hache n'est PAS plus
 * faible aujourd'hui. Mais `BCRYPT_COST` se lit dans une variable
 * d'environnement (`auth/password_policy.php:28`, defaut 12) : si l'exploitant
 * la releve, tous les chemins suivent SAUF celui-la. Ici le cout est lu au meme
 * endroit que le legacy, donc les deux portails restent d'accord.
 *
 * ══ LA CLE SSH : UN SEUL ECRIVAIN, ET IL VALIDE ════════════════════════════
 *
 * Le legacy en a TROIS, qui ne s'accordent ni sur la validation, ni sur le
 * journal, ni sur la forme stockee (E-115) — dont un qui applique
 * `htmlspecialchars` A L'ECRITURE, sur une valeur que `ssh/` deploie ensuite
 * dans `authorized_keys`. L'echappement appartient au RENDU.
 */
class Comptes
{
    /** Les roles, en liste FERMEE. Le legacy fait de meme (`manage_users.php:84`). */
    public const ROLES = [1, 2, 3];

    /**
     * Les colonnes EXIGEES par l'import de comptes.
     *
     * ⚠ `email` est exigee ici alors que le legacy la laisse FACULTATIVE
     * (`import_csv.php:159`, `trim($data['email'] ?? '')`). C'est une divergence
     * VOULUE : un compte importe sans adresse et sans mot de passe connu n'a ni
     * acces ni recuperation — le legacy en fabriquait en serie (E-131). Le
     * portage exige donc l'adresse ET rend le mot de passe genere une fois.
     *
     * `role`, `ssh_key`, `active` et `sudo` restent facultatives, comme dans le
     * legacy.
     */
    public const IMPORT_COLONNES = ['name', 'email'];

    /** Le plafond que le legacy n'a pas. Ce qui depasse est DIT, pas tronque en silence. */
    public const IMPORT_MAX_LIGNES = 500;

    /**
     * La table des roles du CSV — LISTE FERMEE, reprise du legacy
     * (`import_csv.php:150`). Un nom inconnu ne cree pas un compte privilegie :
     * il retombe sur le role le plus faible. **Pas d'entree libre a valider,
     * donc pas d'entree libre.**
     */
    public const IMPORT_ROLES = ['user' => 1, 'admin' => 2, 'superadmin' => 3];

    /** Le libelle retenu quand la colonne `role` est ABSENTE ou sa cellule VIDE. */
    public const IMPORT_ROLE_DEFAUT = 'user';

    /**
     * Le role retenu quand aucune valeur valide n'a ete soumise, ET celui que
     * l'anti-escalade impose. C'est le MOINS privilegie de `ROLES` — et c'est
     * ce qui rend la coercition sure sans la rendre muette : elle echoue du bon
     * cote, et elle se DIT.
     */
    public const ROLE_PLANCHER = 1;

    /** Longueur minimale — celle de la politique, pas celle de l'administrateur. */
    public const LONGUEUR_MINIMALE = 15;

    /**
     * La longueur exigee : `rootwarden.mot_de_passe.longueur_minimale`, jamais
     * en dessous du plancher. Une seule source pour les deux portes (compte
     * administre ici, profil et reinitialisation via `MotDePasse`).
     */
    public static function longueurMinimale(): int
    {
        return max(self::LONGUEUR_MINIMALE,
            (int) config('rootwarden.mot_de_passe.longueur_minimale', self::LONGUEUR_MINIMALE));
    }

    /** Nombre de mots de passe passes qu'on refuse de reutiliser. */
    public const HISTORIQUE = 5;

    /**
     * Les algorithmes que `sshd` accepte en tete d'une ligne `authorized_keys`.
     * Liste fermee : une cle est deployee sur des machines, ce n'est pas un
     * champ libre. Sans `ssh-dss` : DSA est desactive par OpenSSH depuis 7.0 et
     * retire depuis 9.8, une telle cle ne serait de toute facon plus acceptee.
     */
    public const ALGOS_SSH = [
        'ssh-rsa', 'ssh-ed25519',
        'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521',
        'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com',
    ];

    public function liste(): array
    {
        return DB::table('users')
            ->select('id', 'name', 'email', 'company', 'role_id', 'active', 'sudo',
                // Plus `ssh_key` : les cles vivent dans `user_ssh_keys` (migration 067).
                DB::raw('(SELECT COUNT(*) FROM user_ssh_keys k WHERE k.user_id = users.id) AS nb_cles'),
                'failed_attempts', 'locked_until',
                // La PRESENCE d'un second facteur, pas le secret (chiffre) :
                // la page n'a besoin que de ce booleen (audit n°2, L4-17).
                // `''` et NULL valent « sans second facteur », comme `empty()`.
                DB::raw("CASE WHEN totp_secret IS NULL OR totp_secret = '' THEN 0 ELSE 1 END AS a_totp"),
                'force_password_change', 'password_updated_at',
                // L'exemption d'expiration : la vue la RESTITUE dans son
                // selecteur, sinon rouvrir la page reproposerait « suivre la
                // regle globale » a un compte qu'on vient d'exempter.
                'password_expiry_override')
            ->orderBy('name')
            ->get()->map(static fn ($u) => (array) $u)->all();
    }

    public function trouve(int $id): ?array
    {
        $u = DB::table('users')->where('id', $id)->first();

        return $u ? (array) $u : null;
    }

    /* ═══ Mot de passe ══════════════════════════════════════════════════════ */

    /** Le cout, lu la ou le legacy le lit — les deux portails restent d'accord. */
    private function cout(): int
    {
        return (int) config('rootwarden.bcrypt_cost', 12);
    }

    /**
     * Les quatre classes et la longueur. Reprise mot pour mot de
     * `passwordPolicyCheckComplexity` (`auth/password_policy.php:35-41`) : une
     * regle de securite ne se recopie pas de memoire, elle se releve.
     *
     * @return string|null la cle du message d'erreur, ou null si conforme
     */
    public function verifieComplexite(string $mdp): ?string
    {
        if (mb_strlen($mdp) < self::longueurMinimale()) {
            return 'comptes.err_mdp_longueur';
        }
        if (! preg_match('/[a-z]/', $mdp)) {
            return 'comptes.err_mdp_classes';
        }
        if (! preg_match('/[A-Z]/', $mdp)) {
            return 'comptes.err_mdp_classes';
        }
        if (! preg_match('/[0-9]/', $mdp)) {
            return 'comptes.err_mdp_classes';
        }
        if (! preg_match('/[^a-zA-Z0-9]/', $mdp)) {
            return 'comptes.err_mdp_classes';
        }

        return null;
    }

    /**
     * La non-reutilisation : les N derniers hachés de `password_history`, PLUS
     * le haché courant — qui n'y est pas encore. Le legacy fait de meme
     * (`password_policy.php:67`), et l'oublier laisserait reposer le mot de
     * passe qu'on vient de remplacer.
     */
    public function verifieHistorique(int $id, string $mdp): ?string
    {
        $anciens = DB::table('password_history')->where('user_id', $id)
            ->orderByDesc('changed_at')->limit(self::HISTORIQUE)
            ->pluck('password_hash')->all();

        $courant = DB::table('users')->where('id', $id)->value('password');
        if ($courant) {
            $anciens[] = $courant;
        }
        foreach ($anciens as $hache) {
            if ($hache && password_verify($mdp, $hache)) {
                return 'comptes.err_mdp_reutilise';
            }
        }

        return null;
    }

    /**
     * L'UNIQUE ecriture d'un mot de passe. Elle applique la politique et ecrit
     * l'historique — que le geste vienne de la personne ou d'un administrateur.
     *
     * @return string|null la cle du message d'erreur, ou null si l'ecriture a eu lieu
     */
    public function definitMotDePasse(int $id, string $mdp, bool $forceChangement = true): ?string
    {
        if (($err = $this->verifieComplexite($mdp)) !== null) {
            return $err;
        }
        if (($err = $this->verifieHistorique($id, $mdp)) !== null) {
            return $err;
        }

        $ancien = DB::table('users')->where('id', $id)->value('password');

        DB::transaction(function () use ($id, $mdp, $ancien, $forceChangement): void {
            // L'ANCIEN d'abord : c'est lui qu'on archive, pour que la
            // verification de non-reutilisation retrouve la suite complete.
            if ($ancien) {
                DB::table('password_history')->insert([
                    'user_id' => $id, 'password_hash' => $ancien,
                ]);
                $garder = self::HISTORIQUE * 2;
                $ids = DB::table('password_history')->where('user_id', $id)
                    ->orderByDesc('changed_at')->limit($garder)->pluck('id')->all();
                if ($ids !== []) {
                    DB::table('password_history')->where('user_id', $id)
                        ->whereNotIn('id', $ids)->delete();
                }
            }
            DB::table('users')->where('id', $id)->update([
                'password' => password_hash($mdp, PASSWORD_BCRYPT, ['cost' => $this->cout()]),
                'force_password_change' => $forceChangement ? 1 : 0,
            ]);
            // AUTH-1 : l'ancien mot de passe ne laisse derriere lui ni session
            // ouverte ni jeton « se souvenir de moi ». Voir `purgeLesAcces()`.
            $this->purgeLesAcces($id);
        });

        return null;
    }

    /**
     * Un mot de passe genere qui SATISFAIT la politique.
     *
     * L'alphabet du legacy (`crypto.php:253`) contient `<` et `>`, et son message
     * de succes traverse `strip_tags` : un mot de passe contenant `<` est AMPUTE
     * a l'affichage (E-113). Ici l'alphabet exclut les caracteres de balisage —
     * non pour se proteger d'une injection, mais parce qu'un secret ne doit pas
     * dependre de ce qu'un filtre d'affichage voudra bien en laisser.
     */
    public function genereMotDePasse(int $longueur = 20): string
    {
        $minuscules = 'abcdefghijkmnopqrstuvwxyz';
        $majuscules = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        $chiffres = '23456789';
        $symboles = '!@#%^*()-_=+[]{}:,.?';
        $tout = $minuscules . $majuscules . $chiffres . $symboles;

        // Une de chaque classe D'ABORD : un tirage uniforme peut, rarement, ne
        // produire aucun symbole — et le mot de passe genere serait alors refuse
        // par notre propre politique.
        $car = [
            $minuscules[random_int(0, strlen($minuscules) - 1)],
            $majuscules[random_int(0, strlen($majuscules) - 1)],
            $chiffres[random_int(0, strlen($chiffres) - 1)],
            $symboles[random_int(0, strlen($symboles) - 1)],
        ];
        for ($i = count($car); $i < max($longueur, self::longueurMinimale()); $i++) {
            $car[] = $tout[random_int(0, strlen($tout) - 1)];
        }
        // Melange a tirage sur : `shuffle()` n'emploie pas un generateur
        // cryptographique.
        for ($i = count($car) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            [$car[$i], $car[$j]] = [$car[$j], $car[$i]];
        }

        return implode('', $car);
    }

    /* ═══ Clé SSH — la regle de forme et l ecrivain sont dans ClesPubliques ═ */

    // `definitCleSsh` et `verifieCleSsh` ont disparu : la forme se verifie par
    // `ClesPubliques::verifieForme`, et l'unique ecrivain des cles est `ClesPubliques`.

    /**
     * Change l'adresse de courriel d'un compte.
     *
     * ⚠ AUCUNE ECRITURE DE CETTE COLONNE N'EXISTAIT hors de la creation
     * (`ComptesController:244`, `importeCsv:788`) et de l'anonymisation
     * (`anonymise:574`, qui la met a NULL). Une adresse saisie de travers etait
     * donc definitive : le seul recours etait de recreer le compte.
     *
     * UNE ADRESSE VIDE EST REFUSEE, et c'est deliberе. Le courriel est le canal
     * de recuperation (`Auth/ReinitialisationController`) : l'effacer retirerait
     * au sujet son propre chemin de retour, sans que rien a l'ecran ne le dise.
     * L'effacement de l'adresse appartient a l'anonymisation, qui l'annonce.
     */
    public function changeCourriel(int $id, string $courriel): ?string
    {
        $courriel = trim($courriel);
        if ($courriel === '') {
            return 'profil.err_courriel_vide';
        }
        if (mb_strlen($courriel) > 255) {
            return 'profil.err_courriel_long';
        }
        if (filter_var($courriel, FILTER_VALIDATE_EMAIL) === false) {
            return 'profil.err_courriel_forme';
        }
        /*
         * UNE ADRESSE NE SERT QU'UN COMPTE. `compteParCourriel()` cherche par
         * adresse pour la reinitialisation : deux comptes la partageant rendraient
         * le resultat dependant de l'ordre des lignes, donc un lien de
         * reinitialisation pourrait viser l'autre compte.
         */
        $pris = DB::table('users')->where('email', $courriel)
            ->where('id', '!=', $id)->exists();
        if ($pris) {
            return 'profil.err_courriel_pris';
        }

        /*
         * ⚠ `password_updated_at` PORTE `on update CURRENT_TIMESTAMP` (mesure :
         * `SHOW COLUMNS` rend `DEFAULT_GENERATED on update CURRENT_TIMESTAMP`).
         * Toute modification REELLE de la ligne `users` la deplace donc — et
         * l'expiration du mot de passe se calcule depuis elle.
         *
         * Sans la ligne ci-dessous, changer son adresse REPOUSSERAIT l'echeance
         * de son propre mot de passe, en silence et sans rapport avec le geste.
         * `MotDePasse:26-33` decrivait deja ce defaut sur un autre declencheur —
         * un echec de connexion suivi d'un succes — et le disait LATENT parce que
         * `PASSWORD_EXPIRY_DAYS` n'est pas definie. **On ne s'appuie pas sur une
         * option desactivee : un geste de libre-service ne doit pas dependre
         * d'elle pour etre correct.**
         *
         * Eprouve dans les DEUX sens sur une table temporaire : sans la ligne, la
         * date est DEPLACEE ; avec elle, PRESERVEE.
         */
        DB::table('users')->where('id', $id)->update([
            'email' => $courriel,
            'password_updated_at' => DB::raw('password_updated_at'),
        ]);

        return null;
    }

    /* ═══ Etats du compte ══════════════════════════════════════════════════ */

    /** Un compte verrouille se deverrouille : compteur a zero, verrou leve. */
    public function deverrouille(int $id): void
    {
        DB::table('users')->where('id', $id)
            ->update(['failed_attempts' => 0, 'locked_until' => null]);
        $nom = DB::table('users')->where('id', $id)->value('name');
        if ($nom) {
            DB::table('login_attempts')->where('username', $nom)->where('success', 0)->delete();
        }
    }

    /**
     * Active ou SUSPEND un compte. Rend une cle d'erreur, ou `null` si c'est fait.
     *
     * ══ POURQUOI CE GESTE EXISTE : IL AVAIT ETE PERDU A L'EXTINCTION ═══════
     *
     * `legacy/adm/api/toggle_user.php` le portait. Apres l'archivage du legacy,
     * `users.active` n'etait plus ecrit que par deux `insert` (creation) et par
     * UNE `update` — celle de l'ANONYMISATION, irreversible. Suspendre un compte
     * le temps d'un preavis imposait donc de le DETRUIRE.
     *
     * Mesure du 2026-09-09 par `gestion-ssh-key-5f`, verifiee avant reprise :
     * 28 couples (verbe, colonnes) archives sur `users` contre 16 sites vivants.
     * Le grain qui trouve ce genre de trou n'est pas la TABLE — c'est le couple.
     *
     * Et `active` DECIDE : `backend/configure_servers.py:873` ne construit
     * `allowed_usernames` qu'avec `user['active']`. Suspendre retire donc
     * reellement l'acces aux machines au prochain deploiement.
     *
     * ══ UN BOOLEEN EXPLICITE, ET PAS LA BASCULE DU LEGACY ═════════════════
     *
     * `toggle_user.php:64-68` LISAIT `active` puis l'inversait. Deux appels
     * concurrents s'annulent, et un rejeu ne rend pas le meme etat : la bascule
     * n'est ni idempotente ni sure. Ici l'appelant DIT l'etat voulu.
     *
     * ══ LES TROIS GARDES SONT REPRISES, ET LA TROISIEME EST LA DECISIVE ═══
     *
     * 1. superadministrateur seulement — `checkAuth([ROLE_SUPERADMIN])` a
     *    `:26`. Elle est dans la ROUTE (`role:3`), pas recopiee ici.
     * 2. pas sur soi-meme — `:49`. Sans elle, un superadmin se ferme la porte
     *    et personne ne peut la rouvrir.
     * 3. ⛔ PAS LE DERNIER SUPERADMIN ACTIF — `:71-78`. C'est celle qui empeche
     *    de verrouiller le portail pour tout le monde. Elle ne joue QU'A la
     *    desactivation, et seulement si la cible est un role 3.
     *
     * ⚠ La garde 3 compte `role_id = 3 AND active = 1`. Si la cible est le seul
     * superadmin actif, le compte vaut 1 et le geste est refuse — la cible EST
     * comptee, c'est voulu, et c'est ce que fait le legacy.
     */
    /**
     * Reste-t-il un superadministrateur ACTIF si l'on retire celui-ci du compte ?
     *
     * ══ POURQUOI « SANS » ET NON UN SEUIL ════════════════════════════════════
     *
     * Ma premiere version comptait `role_id = 3 AND active = 1` et refusait a
     * `<= 1`. Juste sur le cas qui compte — suspendre le seul superadmin actif —
     * et FAUSSE sur un cas voisin :
     *
     *     cible = superadmin DEJA INACTIF, un AUTRE superadmin actif
     *       -> count = 1 -> `<= 1` -> REFUS
     *       or suspendre un compte deja suspendu est un no-op, et le message
     *          annoncait « le dernier superadmin ACTIF » a propos d'un compte
     *          qui ne l'etait pas.
     *
     * La question n'est pas « combien y en a-t-il » mais « en reste-t-il un
     * APRES ». `id <> cible` la pose directement, et elle vaut pour les DEUX
     * gestes — suspension et retrogradation — qui portent le meme danger.
     *
     * ⚠ Trouve en ECRIVANT la garde de la retrogradation, pas en relisant celle
     * de la suspension. Troisieme source : ni l'ecriture initiale, ni la revue.
     */
    /**
     * L'auteur peut-il assigner ce role ? La regle d'ANTI-ESCALADE, une fois.
     *
     * ══ POURQUOI ELLE VIT ICI ET PAS DEUX FOIS ════════════════════════════
     *
     * Elle etait ecrite a l'identique dans DEUX methodes de ce fichier :
     * `rolePose()` (le role a la CREATION) et `definitRole()` (le CHANGEMENT).
     * Trouve par une mutation qui n'a pas pu s'appliquer — son ancre matchait
     * deux lignes de code, ce qui m'a fait chercher pourquoi.
     *
     * Ce fichier porte deja la lecon, dans la docstring de
     * `_motif_nom_invalide` de `configure_servers.py` : « une regle recopiee
     * finit par diverger de celle qui decide ». Et le legacy en donne la preuve
     * a `manage_roles.php:154` : « Patch A01 : avant, `>` autorisait l'egalite
     * -> un admin pouvait promouvoir un user en admin ». **Ce correctif a du
     * etre applique a UN site ; l'autre aurait pu rester en `>`.**
     *
     * ⚠ Les deux appelants ne reagissent pas pareil, et c'est voulu : la
     * CREATION rabat au role plancher (`RolePose`), le CHANGEMENT refuse. C'est
     * la REGLE qui est partagee, pas la reponse.
     */
    private function assigneUnRoleTropHaut(int $role, int $roleAuteur): bool
    {
        return $roleAuteur < 3 && $role >= $roleAuteur;
    }

    /**
     * La cible est-elle HORS DE PORTEE de l'auteur ? — audit du 2026-11-24, AUTH-2.
     *
     * Un non-superadmin n'agit (mot de passe, lien d'acces, role, second
     * facteur) que sur un compte de rang STRICTEMENT inferieur au sien. La garde
     * portee du legacy (`manage_roles.php:80`) ne protegeait que la cible de
     * role 3 : un administrateur fixait donc le mot de passe d'un AUTRE
     * administrateur, ou le retrogradait — une prise de compte entre pairs. La
     * parite ne justifie pas de la reproduire ; c'est la regle que
     * `refusePourquoi()` applique deja a la suppression.
     *
     * Le superadmin reste libre ici : ses propres limites (soi-meme, dernier
     * superadmin) sont portees par chaque geste.
     */
    public static function horsDeRang(int $roleCible, int $roleAuteur): bool
    {
        return $roleAuteur < 3 && $roleCible >= $roleAuteur;
    }

    /**
     * Reste-t-il un superadmin actif AUTRE que `$id` ?
     *
     * ⚠ A APPELER DANS UNE TRANSACTION, juste avant l'ecriture qu'elle garde.
     * Elle VERROUILLE les lignes des superadmins actifs, cible comprise : deux
     * superadmins qui se retrogradent l'un l'autre au meme instant lisaient
     * chacun « il en reste un » puis ecrivaient, et le parc n'en avait plus
     * aucun. Sous le verrou, le second attend le premier et relit l'etat
     * qu'il a laisse.
     */
    private function resteUnSuperadminActifSans(int $id): bool
    {
        return DB::table('users')
            ->where('role_id', 3)->where('active', 1)
            ->lockForUpdate()->pluck('id')
            ->contains(static fn ($autre): bool => (int) $autre !== $id);
    }

    /** Tentatives des transactions gardees par le verrou des superadmins. */
    private const TENTATIVES_VERROU = 3;

    /**
     * Change le ROLE d'un compte. Rend une cle d'erreur, ou `null` si c'est fait.
     *
     * ══ GESTE PERDU A L'EXTINCTION, comme la suspension ═══════════════════════
     *
     * `legacy/adm/includes/manage_roles.php:124-163` le portait. Apres
     * l'archivage, `users.role_id` n'etait plus ecrit que par DEUX `insert` — et
     * il est LU par 39 fichiers de `laravel/app`. **Promouvoir ou retrograder
     * imposait de RECREER le compte**, donc de perdre son historique, ses
     * attributions de machines et ses permissions.
     *
     * ══ LES CINQ GARDES DU LEGACY, ET UNE SIXIEME QUI EST DE MOI ══════════════
     *
     *   1. role >= 2                 `:31`  -> la ROUTE
     *   2. le role cible EXISTE      `:131` -> ici, contre la table `roles`
     *   3. un role 2 ne touche pas
     *      un role 3                 `:148` -> ici, ELARGIE (AUTH-2) : un
     *                                 non-superadmin ne touche qu'un rang
     *                                 STRICTEMENT inferieur, pairs compris
     *   4. un non-superadmin
     *      n'assigne qu'un role
     *      STRICTEMENT inferieur     `:154` -> ici. Le legacy porte la trace de
     *                                 son propre defaut : « Patch A01 : avant,
     *                                 `>` autorisait l'egalite -> un admin
     *                                 pouvait promouvoir un user en admin ».
     *                                 Le superadmin reste libre.
     *   5. pas sur soi-meme          `:157` -> ici
     *
     *   6. ⛔ PAS LE DERNIER SUPERADMIN ACTIF — ABSENTE DU LEGACY, AJOUTEE ICI.
     *      Le legacy protege le dernier superadmin contre la SUSPENSION
     *      (`toggle_user.php:71`) et PAS contre la RETROGRADATION. Le danger est
     *      le meme : plus personne ne peut administrer, et aucun chemin ne
     *      rouvre. **C'est une garde AJOUTEE, pas portee**, et elle est nommee
     *      comme telle pour qu'on ne la prenne pas pour une reprise.
     */
    public function definitRole(int $id, int $role, int $auteur, int $roleAuteur): ?string
    {
        if ($id === $auteur) {
            return 'comptes.err_auto_role';
        }
        if (DB::table('roles')->where('id', $role)->doesntExist()) {
            return 'comptes.err_role_inconnu';
        }
        $cible = DB::table('users')->where('id', $id)->first(['active', 'role_id']);
        if ($cible === null) {
            return 'comptes.err_inconnu';
        }
        $roleCible = (int) $cible->role_id;
        if (self::horsDeRang($roleCible, $roleAuteur)) {
            return $roleCible >= 3 ? 'comptes.err_role_superadmin_intouchable' : 'comptes.err_rang';
        }
        if ($this->assigneUnRoleTropHaut($role, $roleAuteur)) {
            return 'comptes.err_role_trop_haut';
        }
        // La verification et l'ecriture sous le MEME verrou (voir
        // `resteUnSuperadminActifSans`).
        return DB::transaction(function () use ($id, $role, $roleCible): ?string {
            if ($roleCible === 3 && $role < 3 && ! $this->resteUnSuperadminActifSans($id)) {
                return 'comptes.err_dernier_superadmin';
            }
            DB::table('users')->where('id', $id)->update(['role_id' => $role]);
            // AUTH-1 : la session ouverte sous l'ancien role ne lui survit pas.
            $this->purgeLesAcces($id);

            return null;
        }, self::TENTATIVES_VERROU);
    }

    /**
     * Accorde ou RETIRE le sudo GLOBAL. Rend une cle d'erreur, ou `null`.
     *
     * ══ GESTE PERDU A L'EXTINCTION — le troisieme et le dernier ═══════════════
     *
     * `legacy/adm/api/toggle_sudo.php` le portait. Apres l'archivage,
     * `users.sudo` n'etait plus ecrit que par DEUX `insert` (la creation, gatee
     * `roleAuteur >= 3`). **Retirer le sudo global imposait de supprimer ou
     * d'anonymiser le compte.**
     *
     * ══ CE QUE CE DRAPEAU COMMANDE, MESURE ET NON SUPPOSE ═════════════════════
     *
     * Il est lu par le deploiement — `ssh_utils.py:937` le SELECT, et
     * `configure_servers.py:1058` le porte jusqu'ici (`:1086-1094`) :
     *
     *     preset par machine != 'none'  -> add_to_sudoers(policy)
     *     preset par machine == 'none'  -> remove_from_sudoers
     *     sinon SI users.sudo           -> add_to_sudoers() = NOPASSWD ALL
     *     sinon                         -> remove_from_sudoers
     *
     * C'est donc un REPLI : il ne decide QUE si le compte n'a aucune politique
     * pour CETTE machine. Mais quand il decide, il accorde `NOPASSWD ALL` — le
     * commentaire du code le dit : « bool users.sudo=1 -> NOPASSWD ALL ».
     *
     * ⚠ L'EFFET ETAIT DEJA REVOCABLE PAR DEUX VOIES, toutes deux portees :
     *     poser le preset de la machine a 'none'   `Permissions::definitAcces`
     *     retirer l'acces machine                  la meme, `$accorde = false`
     * **Ce qui n'etait pas revocable, c'est le DRAPEAU.** Un compte cree avec
     * `sudo = 1` gardait donc un `NOPASSWD ALL` permanent sur toute machine
     * accessible SANS politique par machine, et rien ne pouvait l'eteindre.
     *
     * ══ DEUX GARDES, C'EST TOUT CE QUE LE LEGACY EN AVAIT ════════════════════
     *
     *   1. superadministrateur seulement  `toggle_sudo.php:26` -> la ROUTE
     *   2. pas sur soi-meme               `:46`                -> ici
     *
     * ⚠ ET JE N'AJOUTE PAS DE TROISIEME GARDE. Le parallele avec la suspension
     * et la retrogradation serait « ne pas retirer le sudo du dernier
     * superadmin » — mais le sudo GLOBAL n'a rien a voir avec l'administration
     * du portail : un superadmin sans `users.sudo` administre toujours le
     * portail, il n'a simplement plus de repli sudo sur les machines. Ajouter la
     * garde serait raisonner par ANALOGIE de forme au lieu de regarder l'objet.
     *
     * Et comme pour les deux autres : un booleen EXPLICITE, pas la bascule du
     * legacy (`:52-58`, lire puis inverser).
     */
    public function definitSudoGlobal(int $id, bool $sudo, int $auteur): ?string
    {
        if ($id === $auteur) {
            return 'comptes.err_auto_sudo';
        }
        if (DB::table('users')->where('id', $id)->doesntExist()) {
            return 'comptes.err_inconnu';
        }
        DB::table('users')->where('id', $id)->update(['sudo' => $sudo ? 1 : 0]);

        return null;
    }

    public function definitActivite(int $id, bool $actif, int $auteur): ?string
    {
        if ($id === $auteur) {
            return 'comptes.err_auto_activite';
        }
        $cible = DB::table('users')->where('id', $id)->first(['active', 'role_id']);
        if ($cible === null) {
            return 'comptes.err_inconnu';
        }
        // La verification et l'ecriture sous le MEME verrou (voir
        // `resteUnSuperadminActifSans`).
        return DB::transaction(function () use ($id, $actif, $cible): ?string {
            if (! $actif && (int) $cible->role_id === 3
                && ! $this->resteUnSuperadminActifSans($id)) {
                return 'comptes.err_dernier_superadmin';
            }
            DB::table('users')->where('id', $id)->update(['active' => $actif ? 1 : 0]);
            // AUTH-1 : SUSPENDRE ferme ce qui est ouvert ; reactiver ne rouvre aucune session.
            if (! $actif) {
                $this->purgeLesAcces($id);
            }

            return null;
        }, self::TENTATIVES_VERROU);
    }

    /**
     * Reinitialise le second facteur : le secret est efface, la personne devra
     * s'enroler a nouveau. GARDE HIERARCHIQUE reprise du legacy
     * (`manage_roles.php:111`) : un role 2 ne touche pas un role 3.
     */
    public function reinitialiseTotp(int $id): void
    {
        DB::transaction(function () use ($id): void {
            DB::table('users')->where('id', $id)->update(['totp_secret' => null]);
            /*
             * AUTH-1 et AUTH-10 : un second facteur retire ferme les sessions ET
             * tue les jetons « se souvenir de moi ». Un jeton survivant menait,
             * sur un compte sans secret, a l'ENROLEMENT d'un nouveau TOTP par
             * le seul porteur du cookie — sans mot de passe.
             */
            $this->purgeLesAcces($id);
        });
    }

    /**
     * Ferme tout ce qui est ouvert pour ce compte : sessions et jetons
     * « se souvenir de moi » — audit du 2026-11-24, AUTH-1.
     *
     * Appelee DANS la transaction du geste qui la motive (mot de passe redefini
     * par un administrateur, role change, suspension, second facteur
     * reinitialise), et sans `try/catch` : un geste qui ne pourrait pas fermer
     * les acces qu'il invalide echoue en entier plutot que de reussir a moitie.
     * C'est la forme de `MotDePasse::applique()` pour `remember_tokens` et
     * d'`anonymise()` pour les six tables qu'il vide.
     *
     * `active_sessions` est la liste que `session.revoquee` lit a CHAQUE
     * requete : retirer la ligne ferme reellement la session du portage.
     */
    private function purgeLesAcces(int $id): void
    {
        DB::table('active_sessions')->where('user_id', $id)->delete();
        DB::table('remember_tokens')->where('user_id', $id)->delete();
    }

    /**
     * Les trois indicateurs de COMPTES du tableau de bord, bornes par ROLE.
     *
     * ══ POURQUOI PAR ROLE ET NON PAR PERIMETRE ═══════════════════════════
     *
     * L'arbitrage `DECISIONS-DSI.md` §1 borne cette page « au perimetre du
     * compte ». **Cette borne n'a aucun sens pour un compteur de comptes** : un
     * perimetre de MACHINES ne borne pas une population d'utilisateurs. Ces
     * trois-la se bornent donc par role, et l'arbitrage ne le disait pas —
     * decision n°12.
     *
     * ══ `sans_2fa` EST RESERVE AU ROLE 3, ET CE N'EST PAS DE LA PUDEUR ═══
     *
     * Mesure du 2026-09-01 : **8 comptes actifs sur 12 sont sans second
     * facteur.** Le legacy affiche ce nombre des le role 1.
     *
     * Ce n'est pas un chiffre genant, c'est **une carte de la surface
     * d'attaque** : un role 1 compromis apprend que les deux tiers des comptes
     * s'attaquent sans second facteur. Directement actionnable pour un
     * attaquant, d'aucune utilite pour lui-meme.
     *
     * **Et le geler ne coute rien** : la page porte deja une tuile qui dit a
     * chaque compte SON PROPRE etat (`accueil.securite_*`). *Une information sur
     * ses propres limites n'est pas une information sur des objets.* « Votre
     * compte n'a pas de second facteur » est actionnable et ne fuit rien ;
     * « 8 comptes n'en ont pas » est une liste de cibles.
     *
     * ══ `null` N'EST PAS `0` ═════════════════════════════════════════════
     *
     * Une valeur `null` veut dire « pas montre a ce role », jamais « zero ». Le
     * gel vit ICI, avec la donnee, pour qu'un second appelant ne puisse pas
     * l'oublier — une garde posee dans la vue serait a reecrire a chaque vue.
     *
     * ══ LA REGLE DU SECOND FACTEUR EST REPRISE, PAS REECRITE ═════════════
     *
     * `porteUnSecondFacteur()` ci-dessous decide par `!== null && !== ''`. Le
     * predicat SQL est le meme, ecrit une fois.
     *
     * RESERVE MESUREE : ce test porte sur les OCTETS de la colonne. Les colonnes
     * chiffrees de ce produit ont deja rendu « non vide » pour une valeur
     * reellement vide (PHP chiffre `''` en `sodium:…`). Verifie le 2026-09-01
     * **par les seules longueurs, sans dechiffrer aucun secret vivant** : 136
     * (x3) et 204 (x1), aucune proche d'un chiffre de chaine vide (~63 octets
     * sur la meme famille). Le compte est donc exact aujourd'hui. **Le jour ou
     * une longueur courte apparaitra, il SOUS-ESTIMERA** — la mauvaise direction
     * pour un indicateur de securite.
     *
     * @return array{lisible:bool,actifs:?int,sans_cle:?int,sans_2fa:?int}
     */
    public function indicateursComptes(int $roleId): array
    {
        if ($roleId < 2) {
            // Rien n'est lu : un role 1 ne declenche meme pas la requete.
            return ['lisible' => true, 'actifs' => null, 'sans_cle' => null, 'sans_2fa' => null];
        }

        try {
            $actifs = DB::table('users')->where('active', 1);

            $sansCle = DB::table('users')->where('active', 1)
                ->whereNotExists(function ($q) {
                    $q->select(DB::raw(1))->from('user_ssh_keys as k')->whereColumn('k.user_id', 'users.id');
                })->count();

            return [
                'lisible'  => true,
                'actifs'   => (clone $actifs)->count(),
                'sans_cle' => $sansCle,
                'sans_2fa' => $roleId >= 3
                    ? DB::table('users')->where('active', 1)
                        ->where(function ($q) {
                            $q->whereNull('totp_secret')->orWhere('totp_secret', '');
                        })->count()
                    : null,
            ];
        } catch (\Throwable $e) {
            // UNE LECTURE ECHOUEE N'EST PAS « AUCUN COMPTE ». Zero se lirait
            // comme un fait, et « 0 compte sans second facteur » est exactement
            // ce qu'on aimerait croire.
            \Illuminate\Support\Facades\Log::error(
                '[Comptes::indicateursComptes] lecture impossible : ' . $e->getMessage()
            );

            return ['lisible' => false, 'actifs' => null, 'sans_cle' => null, 'sans_2fa' => null];
        }
    }

    /*
     * ══ LES CLES DE COMPTE DE PLUS DE 90 JOURS — SANS NOMMER PERSONNE ═══
     *
     * E-264. `legacy/index.php:119-126` fait deux choses de trop :
     *
     *  1. il NOMME jusqu'a cinq comptes et l'age de leur cle, dans le message
     *     ET dans l'attribut `title=` du rendu (`:213`) — deux endroits pour la
     *     meme divulgation. Une alerte n'a pas besoin de nommer pour etre
     *     actionnable : le lien vers la page des comptes y mene, et cette page
     *     a ses propres droits ;
     *
     *  2. il COMPTE FAUX, et c'est une consequence du point 1. Sa requete porte
     *     `LIMIT 5` — posee pour ne recuperer que cinq noms — puis il fait
     *     `$oldKeys = count($oldKeysData)`. Le nombre annonce est donc plafonne
     *     a 5 : quarante comptes concernes s'affichent « 5 ». Retirer la liste
     *     nominative retire aussi le `LIMIT`, donc corrige le nombre. Les deux
     *     defauts n'en font qu'un.
     *
     * Meme gel de role que `indicateursComptes` : au-dessous de 2 rien n'est
     * lu, et `null` dit « ce role n'a pas a le voir » — pas « aucun ».
     * `ssh_key` est une cle PUBLIQUE, stockee en clair : le test `<> ''` mesure
     * donc bien une presence ici, contrairement aux colonnes chiffrees.
     */
    public function alertesCles(int $roleId): array
    {
        if ($roleId < 2) {
            return ['lisible' => true, 'cles_anciennes' => null];
        }

        try {
            // Un compte compte UNE fois, des qu'une de ses cles a plus de 90 jours.
            $n = DB::table('users')
                ->where('active', 1)
                ->whereExists(function ($q) {
                    $q->select(DB::raw(1))->from('user_ssh_keys as k')
                        ->whereColumn('k.user_id', 'users.id')
                        ->where('k.created_at', '<', now()->subDays(90));
                })
                ->count();

            return ['lisible' => true, 'cles_anciennes' => $n];
        } catch (\Throwable $e) {
            \Illuminate\Support\Facades\Log::error(
                '[Comptes::alertesCles] lecture impossible : ' . $e->getMessage()
            );

            return ['lisible' => false, 'cles_anciennes' => null];
        }
    }

    /* ═══ Suppression et anonymisation — sous-lot D4 ═══════════════════════ */

    /**
     * Combien de lignes de journal ce compte porte-t-il ?
     *
     * C'est la question qui decide du geste. `user_logs.user_id` est en
     * **ON DELETE CASCADE** — mesure du 2026-08-26 dans `information_schema` :
     * 34 cles etrangeres pointent vers `users`, douze en cascade, et celle-ci en
     * fait partie. Supprimer un compte efface donc son journal, et comme le
     * sous-lot D1 a rendu ce journal VERIFIABLE — chaque ligne chainee a la
     * precedente —, en retirer du milieu ROMPT la chaine.
     *
     * Voir PARITE E-116.
     */
    public function journauxDe(int $id): int
    {
        return (int) DB::table('user_logs')->where('user_id', $id)->count();
    }

    /**
     * Un compte est-il supprimable sans dommage ?
     *
     * Oui s'il ne porte aucune ligne de journal — un compte fraichement cree est
     * dans ce cas, `audit_log` ecrivant toujours avec l'identifiant de l'AUTEUR
     * et jamais de la cible. Sinon, l'anonymisation est le geste juste : elle
     * efface les donnees personnelles et PRESERVE le journal.
     */
    public function supprimableSansPerte(int $id): bool
    {
        return $this->journauxDe($id) === 0;
    }

    /**
     * Les refus communs aux deux gestes, dans l'ordre du legacy
     * (`delete_user.php:69-97`) : soi-meme, hierarchie, dernier role 3.
     *
     * @return string|null la cle du message de refus, ou null si le geste est permis
     */
    public function refusePourquoi(int $id, int $auteur, int $roleAuteur): ?string
    {
        if ($id === $auteur) {
            return 'comptes.err_soi_meme';
        }
        $cible = $this->trouve($id);
        if (! $cible) {
            return 'comptes.err_inconnu';
        }
        // Un role ne touche que des roles STRICTEMENT inferieurs. Repris tel
        // quel : deux administrateurs compromis pourraient sinon se purger.
        if ((int) $cible['role_id'] >= $roleAuteur) {
            return 'comptes.err_rang';
        }
        if ((int) $cible['role_id'] === 3 && $this->superadminsActifs() <= 1) {
            return 'comptes.err_dernier_sa';
        }

        return null;
    }

    /**
     * Supprime un compte. Les cles etrangeres font le reste — et c'est bien le
     * probleme : la cascade manuelle du legacy (`delete_user.php:104-113`) est du
     * CODE MORT, les deux tables qu'il supprime explicitement etant deja parties
     * avec la premiere ligne.
     *
     * L'appelant doit avoir verifie `supprimableSansPerte()`. On le REVERIFIE
     * ici : une garde qui n'existe qu'a l'appel n'est pas une garde.
     *
     * Ses cles d'API sont revoquees dans la meme transaction.
     */
    public function supprime(int $id): ?string
    {
        if (! $this->supprimableSansPerte($id)) {
            return 'comptes.err_journal_present';
        }
        DB::transaction(function () use ($id): void {
            (new ClesApi())->revoqueCellesDe($id);
            DB::table('users')->where('id', $id)->delete();
        });

        return null;
    }

    /**
     * Anonymise un compte : les donnees personnelles sont effacees, le JOURNAL
     * EST CONSERVE. C'est le geste que le legacy porte, commente, garde — et
     * qu'aucun element de son interface n'appelle (PARITE E-117).
     *
     * Ce qui part : sessions, jetons, preferences, permissions, acces machines.
     * Ce qui reste : `user_logs` et `login_history`, pour la tracabilite.
     *
     * Rend `comptes.err_dernier_sa` sans rien ecrire si le compte est le DERNIER
     * superadmin actif : le controle de l'appelant (effacement en libre-service)
     * est REJOUE ici sous verrou, sans quoi deux superadmins s'effacant au meme
     * instant passaient tous deux.
     */
    public function anonymise(int $id): ?string
    {
        $marque = 'compte-anonymise-' . $id;

        return DB::transaction(function () use ($id, $marque): ?string {
            $superadminActif = DB::table('users')->where('id', $id)
                ->where('role_id', 3)->where('active', 1)->exists();
            if ($superadminActif && ! $this->resteUnSuperadminActifSans($id)) {
                return 'comptes.err_dernier_sa';
            }
            (new ClesPubliques())->retireTout($id);
            (new ClesApi())->revoqueCellesDe($id);
            DB::table('users')->where('id', $id)->update([
                'name' => $marque,
                'email' => null,
                'company' => null,
                // L'ancienne colonne est videe aussi : une donnee personnelle
                // ne survit pas a l'anonymisation, meme dans une colonne abandonnee.
                'ssh_key' => null,
                'ssh_key_updated_at' => null,
                'totp_secret' => null,
                'active' => 0,
                // Un hache de 64 octets aleatoires : le compte ne peut plus
                // servir, et aucun clair n'existe pour y entrer.
                'password' => password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT,
                    ['cost' => $this->cout()]),
            ]);
            foreach (['active_sessions', 'remember_tokens', 'password_history',
                      'notification_preferences', 'permissions', 'user_machine_access'] as $table) {
                DB::table($table)->where('user_id', $id)->delete();
            }
            // `user_logs` et `login_history` ne sont PAS touches : c'est tout
            // l'objet de ce geste.

            return null;
        }, self::TENTATIVES_VERROU);
    }

    /** @return int le nombre de comptes de role 3 encore ACTIFS */
    /**
     * L'entier de role designe par un LIBELLE de CSV — ou `null` si le libelle
     * n'en designe aucun.
     *
     * ══ LE REPLI MUET ETAIT DANS L'EXPRESSION, PAS DANS LA REGLE ══════════
     *
     * L'import ecrivait
     * `self::IMPORT_ROLES[mb_strtolower($data['role'] ?? 'user')] ?? 1` : **deux
     * defauts dans une seule expression**, la colonne absente et le libelle
     * inconnu, qui rendaient tous deux `1` sans les distinguer. *Un import de
     * cinquante lignes dont la colonne `role` est mal orthographiee creait
     * cinquante comptes de role 1, et le bilan annoncait une reussite.*
     *
     * Ici le cas dangereux est INEXPRIMABLE dans le type de retour : « inconnu »
     * ne s'ecrit pas `1`, il s'ecrit `null`, et l'appelant ne peut pas le
     * confondre avec un role. La colonne absente ou vide reste un DEFAUT
     * legitime — personne n'a rien demande — et rend le role plancher.
     */
    public static function roleDuLibelle(string $libelle): ?int
    {
        $l = mb_strtolower(trim($libelle));
        if ($l === '') {
            return self::IMPORT_ROLES[self::IMPORT_ROLE_DEFAUT];
        }

        return self::IMPORT_ROLES[$l] ?? null;
    }

    /**
     * Le role qu'un auteur est REELLEMENT autorise a poser, et s'il a ete abaisse.
     *
     * ══ UNE SEULE IMPLEMENTATION, DEUX APPELANTS ══════════════════════════
     *
     * La creation unitaire (`ComptesController::creer`) et l'import CSV posent
     * la meme regle. La recopier en donnerait deux versions qui divergeraient :
     * le LEGACY en porte TROIS (`manage_users:92`, `manage_roles:154`,
     * `import_csv:156`) et elles n'ont deja pas la meme forme — deux annoncent
     * la coercition, la troisieme est muette.
     *
     * LA REGLE, reprise de `manage_users.php:92` : un non-superadministrateur ne
     * pose qu'un role STRICTEMENT INFERIEUR au sien. Le commentaire du legacy dit
     * l'incident qui l'a fait ecrire — quelqu'un *« creait un superadmin,
     * recevait le magic-link sur son email et prenait le controle »*.
     *
     * ⚠ La liste fermee `ROLES` borne a des valeurs VALIDES ; celle-ci borne a
     * des valeurs PERMISES. Ce sont deux proprietes, et E-385 vient de ce que
     * seule la premiere etait verifiee.
     *
     * ⚠ ELLE RENDAIT `array{int, bool}`, ET CE BOOLEEN NE DISAIT QU'UNE DES DEUX
     * COERCITIONS. Mesure de la QA :
     *
     *     auteur 3 ou 2, valeur hors liste  ->  role 1, EN SILENCE
     *     auteur 1, n'importe quelle valeur ->  role 1, ANNONCE
     *
     * *Un superadministrateur qui se trompe de valeur creait un utilisateur en
     * croyant creer un administrateur.* Elle rend desormais `RolePose`, qui porte
     * les deux signaux SOUS DEUX NOMS — voir la classe pour le pourquoi.
     *
     * `$demande` accepte `null` : c'est ainsi que `roleDuLibelle()` transmet
     * « ce libelle n'est pas un role » sans avoir a choisir un entier de repli.
     */
    public function rolePose(?int $demande, int $roleAuteur): RolePose
    {
        $valeurInvalide = $demande === null || ! in_array($demande, self::ROLES, true);
        $role = $valeurInvalide ? self::ROLE_PLANCHER : $demande;

        if ($this->assigneUnRoleTropHaut($role, $roleAuteur)) {
            return new RolePose(self::ROLE_PLANCHER, $valeurInvalide, true);
        }

        return new RolePose($role, $valeurInvalide, false);
    }

    /**
     * Importe des comptes depuis un CSV. Rend le bilan ET les secrets generes.
     *
     * ══ POURQUOI LES SECRETS SORTENT A PART ═══════════════════════════════
     *
     * Chaque compte cree recoit un mot de passe genere que PERSONNE ne connait
     * encore. Le legacy le jette (`import_csv.php:148`) : ses comptes importes
     * sont inutilisables, sans acces ni recuperation (E-131). Ici il est rendu a
     * l'appelant, qui l'affichera UNE FOIS — et il ne doit transiter par aucun
     * stockage, donc ni par le bilan qu'on pourrait flasher en session, ni par
     * le journal d'audit, ni par le compte-rendu par ligne.
     *
     * @return array{bilan: array<string, mixed>, secrets: list<array{nom: string, mdp: string}>}
     */
    public function importeCsv(string $chemin, int $roleAuteur): array
    {
        $bilan = ['lignes' => 0, 'crees' => 0, 'manquantes' => [], 'tronque' => false, 'erreurs' => []];
        $secrets = [];

        $flux = @fopen($chemin, 'r');
        if ($flux === false) {
            $bilan['erreurs'][] = ['ligne' => 0, 'nom' => '', 'texte' => __('comptes.imp_err_illisible')];

            return ['bilan' => $bilan, 'secrets' => $secrets];
        }

        try {
            $entete = fgetcsv($flux);
            if ($entete === false || $entete === [null]) {
                $bilan['erreurs'][] = ['ligne' => 0, 'nom' => '', 'texte' => __('comptes.imp_err_vide')];

                return ['bilan' => $bilan, 'secrets' => $secrets];
            }
            $entete = self::enteteCsv($entete);

            $manquantes = array_values(array_diff(self::IMPORT_COLONNES, $entete));
            if ($manquantes !== []) {
                $bilan['manquantes'] = $manquantes;

                return ['bilan' => $bilan, 'secrets' => $secrets];
            }

            $ligne = 1;
            while (($brut = fgetcsv($flux)) !== false) {
                if ($brut === [null]) {      // ligne vide : fgetcsv rend [null]
                    continue;
                }
                $ligne++;
                if ($bilan['lignes'] >= self::IMPORT_MAX_LIGNES) {
                    $bilan['tronque'] = true;
                    break;
                }
                $bilan['lignes']++;
                $this->importeUnCompte($entete, $brut, $ligne, $roleAuteur, $bilan, $secrets);
            }
        } finally {
            fclose($flux);
        }

        return ['bilan' => $bilan, 'secrets' => $secrets];
    }

    /**
     * Le fichier cree-t-il un compte privilegie : role 2 ou 3, ou sudo global,
     * une fois les droits de l'auteur appliques ? Meme lecture qu'`importeCsv`,
     * sans rien ecrire. Un fichier illisible rend `false` : l'import dira pourquoi.
     */
    public function csvPrivilegie(string $chemin, int $roleAuteur): bool
    {
        $flux = @fopen($chemin, 'r');
        if ($flux === false) {
            return false;
        }
        try {
            $entete = fgetcsv($flux);
            if ($entete === false || $entete === [null]) {
                return false;
            }
            $entete = self::enteteCsv($entete);
            while (($brut = fgetcsv($flux)) !== false) {
                $data = self::ligneCsv($entete, $brut);
                if ($this->rolePose(self::roleDuLibelle($data['role'] ?? ''), $roleAuteur)->role >= 2
                    || ($roleAuteur >= 3 && self::sudoDemande($data))) {
                    return true;
                }
            }
        } finally {
            fclose($flux);
        }

        return false;
    }

    /** @return list<string> */
    private static function enteteCsv(array $brut): array
    {
        return array_map(static fn ($c) => mb_strtolower(trim((string) $c)), $brut);
    }

    /** @return array<string, string> */
    private static function ligneCsv(array $entete, array $brut): array
    {
        $data = [];
        foreach ($entete as $i => $col) {
            $data[$col] = trim((string) ($brut[$i] ?? ''));
        }

        return $data;
    }

    private static function sudoDemande(array $data): bool
    {
        return ($data['sudo'] ?? '') !== '' && (int) $data['sudo'] === 1;
    }

    /**
     * Une ligne. Tout refus s'inscrit dans `erreurs` AVEC son numero de ligne :
     * un import qui cree 8 comptes sur 10 sans dire lesquels ont echoue se lit
     * comme une reussite.
     *
     * @param  list<string>  $entete
     * @param  list<string|null>  $brut
     */
    private function importeUnCompte(
        array $entete, array $brut, int $ligne, int $roleAuteur,
        array &$bilan, array &$secrets,
    ): void {
        $data = self::ligneCsv($entete, $brut);

        $nom = $data['name'] ?? '';
        if ($nom === '' || mb_strlen($nom) > 255) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.err_nom')];

            return;
        }
        if (DB::table('users')->where('name', $nom)->exists()) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_doublon')];

            return;
        }
        $courriel = filter_var($data['email'] ?? '', FILTER_VALIDATE_EMAIL);
        if ($courriel === false || mb_strlen($courriel) > 255) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_err_courriel')];

            return;
        }
        // Une adresse ne sert qu'UN compte (voir `changeCourriel`). Les lignes
        // etant inserees une a une, un doublon INTERNE au fichier est vu aussi.
        if (DB::table('users')->where('email', $courriel)->exists()) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_courriel_pris')];

            return;
        }

        $libelleRole = $data['role'] ?? '';
        $pose = $this->rolePose(self::roleDuLibelle($libelleRole), $roleAuteur);
        $role = $pose->role;

        /*
         * `sudo` EXIGE LE ROLE 3, ET LA COERCITION SE DIT.
         *
         * Le legacy ecrit `users.sudo` depuis le CSV sans AUCUN controle de role
         * (`import_csv.php:162,166`), alors que son geste dedie
         * (`api/toggle_sudo.php:26`) exige `ROLE_SUPERADMIN` et refuse meme de
         * modifier son propre sudo. C'est E-130.
         *
         * On coerce a 0 et on le DIT par ligne : un importeur qui croit avoir
         * accorde sudo et ne l'a pas accorde prendra la decision suivante sur une
         * croyance fausse.
         */
        $sudoDemande = self::sudoDemande($data);
        $sudo = ($sudoDemande && $roleAuteur >= 3) ? 1 : 0;

        $mdp = $this->genereMotDePasse();
        try {
            $idCree = DB::table('users')->insertGetId([
                'name' => $nom,
                'email' => $courriel,
                // `cout()` et non un `config()` recopie : ce service porte deja
                // le cout, « lu la ou le legacy le lit » dit son commentaire.
                'password' => password_hash($mdp, PASSWORD_BCRYPT, ['cost' => $this->cout()]),
                'role_id' => $role,
                'active' => ($data['active'] ?? '') === '' ? 1 : (int) $data['active'],
                'sudo' => $sudo,
                /*
                 * ⚠ `force_password_change` A 1 — ET C'EST UNE CORRECTION DE MON
                 * PROPRE COMMIT D'HIER (E-386).
                 *
                 * J'avais ecrit ici « PAS de force_password_change », au motif
                 * que forcer un changement sans canal de delivrance fabriquerait
                 * un compte inaccessible. **Ce motif etait juste du cas ou
                 * PERSONNE ne connait le mot de passe. Il est faux ici** : le
                 * mot de passe genere est REMIS a l'importeur, donc il est
                 * connu, transmis, et la personne peut se connecter puis le
                 * changer — `/profil` et `/profil/mot-de-passe` sont les DEUX
                 * exemptions de `ChangementMotDePasseExige`, et
                 * `changerMotDePasse` n'exige que le mot de passe ACTUEL.
                 *
                 * **Et un mot de passe qui a transite par l'ecran d'un tiers,
                 * puis par un courriel ou une conversation, ne doit pas rester
                 * celui du compte.** *Le laisser vivre indefiniment etait le
                 * defaut symetrique de celui que ce meme arbitrage corrigeait
                 * sur la creation manuelle.*
                 */
                'force_password_change' => 1,
                /*
                 * AUCUNE ligne dans `permissions` : `Permissions::pour()` traite
                 * l'absence comme « aucun droit », et `definit()` en cree une au
                 * premier reglage. Le legacy insere 15 colonnes NOMMEES a zero —
                 * une liste qui omettrait silencieusement une permission ajoutee
                 * apres coup, alors que `Permissions::toutes()` lit le SCHEMA.
                 */
            ]);
        } catch (\Throwable $e) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_err_ecriture')];

            return;
        }

        $bilan['crees']++;
        /*
         * LA CLE DU CSV PASSE PAR LA REGLE. Avant la migration 067, elle etait
         * inseree TELLE QUELLE dans `users.ssh_key` — sans la validation que le
         * profil et l'ecriture administrative imposent (options `command=`,
         * `from=`...). Une cle refusee laisse le compte cree, sans cle, et le dit.
         */
        $cleCsv = $data['ssh_key'] ?? '';
        if ($cleCsv !== '') {
            $errCle = (new ClesPubliques())->remplaceParUneSeule($idCree, $cleCsv, 'import CSV');
            if ($errCle !== null) {
                $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_cle_refusee', ['raison' => __($errCle)])];
            }
        }
        // LE SECRET NE VA QUE LA. Ni dans `erreurs`, ni dans le journal.
        $secrets[] = ['nom' => $nom, 'mdp' => $mdp];
        /*
         * DEUX SIGNAUX DISTINCTS, ET ILS PEUVENT PARAITRE TOUS LES DEUX.
         *
         * `imp_rang_ramene` dit *« votre autorisation ne permettait pas ce
         * rang »*. `imp_err_role` dit *« cette valeur n'est pas un role »*.
         * Confondre les deux ferait chercher un probleme de droits la ou il y a
         * une faute de frappe — et l'inverse.
         *
         * La valeur soumise est CITEE, bornee a 40 caracteres : sans elle,
         * l'importeur d'un fichier de 500 lignes ne sait pas quoi corriger. Elle
         * est rendue par Blade, donc echappee.
         */
        if ($pose->valeurInvalide) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_err_role', [
                'valeur' => mb_substr($libelleRole, 0, 40),
                'roles' => implode(', ', array_keys(self::IMPORT_ROLES)),
            ])];
        }
        if ($pose->rangRamene) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_rang_ramene')];
        }
        if ($sudoDemande && $sudo === 0) {
            $bilan['erreurs'][] = ['ligne' => $ligne, 'nom' => $nom, 'texte' => __('comptes.imp_sudo_refuse')];
        }
    }

    public function superadminsActifs(): int
    {
        return (int) DB::table('users')->where('role_id', 3)->where('active', 1)->count();
    }
}
