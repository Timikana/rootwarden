<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

/**
 * Les comptes distants d'une machine — module `adm/`, sous-lot D8.
 *
 * Porte `legacy/adm/server_users.php`. **PREMIERE ECRITURE DISTANTE d'`adm/`.**
 *
 * ══ CE QUI SE LIT EN BASE, ET CE QUI DOIT JOINDRE LA MACHINE ══════════════
 *
 * Le scan (`POST /scan_server_users`) ouvre une session SSH, enumere les comptes
 * de la machine et remplit `server_user_inventory` et `server_user_ssh_keys`.
 * **Tout l'affichage se lit ensuite en base** : la page n'a aucune raison de
 * joindre la machine pour montrer ce qu'un scan anterieur a deja releve.
 *
 * Seuls QUATRE gestes joignent la machine, et ils passent par la passerelle :
 *
 *   `/scan_server_users`   enumere              — LIT
 *   `/server_user_keys`    detaille les cles    — LIT
 *   `/remove_user_keys`    efface les cles      — **MODIFIE**
 *   `/sshd_allow_user`     modifie sshd_config  — **MODIFIE**
 *   `/delete_remote_user`  `userdel`            — **DETRUIT, irreversible**
 *
 * ══ LE CLASSEMENT S'ECRIT EN BASE, COMME LE CYCLE DE VIE ══════════════════
 *
 * `POST /admin/user_inventory/classify` ne fait qu'un `UPDATE` sur
 * `server_user_inventory` — aucun effet distant. Meme decision que D6d pour
 * `/server_lifecycle` et que V4 pour `supervision_config` : il n'y a rien a
 * heriter d'un aller-retour.
 *
 * UNE DIFFERENCE MERITE D'ETRE NOTEE, parce qu'elle explique pourquoi ce
 * geste-la n'a PAS le defaut E-133. La route de classement ecrit
 * `reviewed_at = NOW()` en plus du statut : une ligne existante compte donc
 * TOUJOURS comme modifiee, et son `rowcount == 0` ne peut signifier que
 * « ligne absente ». `/server_lifecycle`, qui n'ecrit que la valeur changee,
 * confond « rien a changer » et « machine absente ». La justesse vient ici d'un
 * effet de bord, pas d'une intention — on la garde, en la nommant.
 *
 * ══ TROIS STATUTS SE POSENT, QUATRE EXISTENT ══════════════════════════════
 *
 * `server_user_inventory.status` est un `enum` de QUATRE valeurs, et la liste
 * fermee du backend (`VALID_INVENTORY_STATUS`) n'en accepte que TROIS :
 * `pending_review` se pose au scan et **ne se repose jamais**. C'est coherent —
 * « pas encore examine » n'est pas une decision qu'on prend — mais cela veut
 * dire qu'un classement est SANS RETOUR : on ne remet pas un compte en attente
 * d'examen. La page doit le dire.
 */
class ComptesDistants
{
    /** Reprise de `VALID_INVENTORY_STATUS` (`backend/routes/admin.py:311`). */
    public const STATUTS = ['managed', 'excluded', 'unmanaged'];

    /**
     * Le statut que le scan pose et qu'aucun classement ne restaure.
     *
     * Il n'est pas dans `STATUTS` : le proposer serait offrir un geste que le
     * backend refuse, et que la base accepterait pourtant.
     */
    public const STATUT_INITIAL = 'pending_review';

    /*
     * ══ LA REGLE DE NOM DU BACKEND, ET SEULEMENT ELLE (audit n°2, L1-02) ══
     *
     * Miroir de `backend/identite_distante.py` (`motif_nom_invalide`,
     * `nom_utilisable_dans_sudoers`). Le backend REFUSE deja ces noms ; le
     * portail ne les PROPOSE plus. Un compte nomme `ALL` rendait
     * `ALL ALL=(root) NOPASSWD:ALL` : tous les comptes de la machine root sans
     * mot de passe. Un mot en majuscules est un ALIAS pour sudoers.
     *
     * Les codes sont ceux du backend (`comptes-distants.js` les traduit). Toute
     * evolution se fait des DEUX cotes : `ComptesDistantsNomsTest` rejoue les
     * memes cas que `backend/tests/test_audit2_sudoers.py`.
     */
    public const MOTIF_NOM_VIDE = 'vide';

    public const MOTIF_NOM_TROP_LONG = 'trop_long';

    public const MOTIF_NOM_COMPOSANT_DE_CHEMIN = 'composant_de_chemin';

    public const MOTIF_NOM_CARACTERES_INTERDITS = 'caracteres_interdits';

    public const MOTIF_NOM_RESERVE = 'nom_reserve';

    /** Le code du motif de refus d'un nom de compte distant, ou `null` s'il est valide. */
    public static function motifNomInvalide(mixed $nom): ?string
    {
        if (! is_string($nom) || $nom === '') {
            return self::MOTIF_NOM_VIDE;
        }
        if (strlen($nom) > 32) {
            return self::MOTIF_NOM_TROP_LONG;
        }
        if (trim($nom, '.') === '') {
            return self::MOTIF_NOM_COMPOSANT_DE_CHEMIN;
        }
        if (preg_match('/\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\z/', $nom) !== 1) {
            return self::MOTIF_NOM_CARACTERES_INTERDITS;
        }
        if (preg_match('/\A[A-Z][A-Z0-9_]*\z/', $nom) === 1) {
            return self::MOTIF_NOM_RESERVE;
        }

        return null;
    }

    /** Vrai si le backend accepte d'interpoler ce nom dans une commande. */
    public static function nomDeCompteValide(mixed $nom): bool
    {
        return self::motifNomInvalide($nom) === null;
    }

    /**
     * Vrai si l'on peut RETIRER quelque chose a ce compte : la forme sure suffit.
     *
     * Miroir de `nom_sur_pour_retrait` (backend). Un nom reserve (`DEV`)
     * n'interdit que de POSER un droit : masquer le compte otait le moyen de lui
     * reprendre ce qu'il a deja (audit n°3, P2-03).
     */
    public static function nomSurPourRetrait(mixed $nom): bool
    {
        return in_array(self::motifNomInvalide($nom), [null, self::MOTIF_NOM_RESERVE], true);
    }

    /**
     * Les comptes sur lesquels un ecran de politique agit.
     *
     * `pose_possible` a faux : rien ne peut leur etre accorde, mais une politique
     * en place se lit et se retire. Ils viennent en dernier, pour ne pas etre le
     * compte choisi par defaut.
     *
     * @param  list<object>  $comptes
     * @return list<object>
     */
    public static function pourPolitiques(array $comptes): array
    {
        $gardes = array_filter($comptes,
            static fn (object $c): bool => self::nomSurPourRetrait($c->username ?? null));
        foreach ($gardes as $c) {
            $c->pose_possible = self::nomPourSudoers($c->username);
        }
        usort($gardes, static fn (object $a, object $b): int => $b->pose_possible <=> $a->pose_possible);

        return $gardes;
    }

    /**
     * Le domaine des fichiers `sudoers.d` et `sshd_config.d` : la regle
     * generale, sans POINT (sudo ignore un fichier dont le nom en porte un) ni
     * CHIFFRE en tete.
     */
    public static function nomPourSudoers(mixed $nom): bool
    {
        return self::nomDeCompteValide($nom)
            && ! str_contains($nom, '.')
            && ! ctype_digit($nom[0]);
    }

    /** `managed_by` derive du statut, exactement comme le backend le derive. */
    private const GESTIONNAIRE = [
        'managed' => 'rootwarden',
        'excluded' => 'manual',
        'unmanaged' => 'external',
    ];

    /**
     * L'inventaire d'une machine, tel que le dernier scan l'a laisse.
     *
     * @return list<array<string, mixed>>
     */
    public function inventaire(int $machine): array
    {
        return DB::table('server_user_inventory')
            ->where('machine_id', $machine)
            ->select('id', 'username', 'uid', 'home_dir', 'shell', 'status', 'managed_by',
                'keys_count', 'has_platform_key', 'first_seen_at', 'last_seen_at',
                'reviewed_by', 'reviewed_at', 'notes')
            ->orderBy('username')
            ->get()->map(static fn ($u) => (array) $u)->all();
    }

    /**
     * Le compte des comptes en attente d'examen — ce qui justifie un geste.
     *
     * Un « 0 » s'enonce plutot que de s'afficher : « aucun compte n'attend
     * d'examen » dit quelque chose, un zero ne dit rien.
     */
    public function enAttente(int $machine): int
    {
        return (int) DB::table('server_user_inventory')
            ->where('machine_id', $machine)
            ->where('status', self::STATUT_INITIAL)
            ->count();
    }

    /**
     * Les cles d'un compte distant, telles que le dernier scan les a relevees.
     *
     * ON NE REND QUE L'EMPREINTE, JAMAIS LA CLE. La table ne stocke d'ailleurs
     * que `fingerprint_sha256` — il n'y a rien d'autre a rendre, et c'est le
     * bon choix : une cle publique n'est pas un secret, mais la lister en clair
     * dans une page d'administration n'apporte rien qu'une empreinte n'apporte.
     *
     * @return list<array<string, mixed>>
     */
    public function cles(int $machine, string $username): array
    {
        /*
         * A QUI EST CETTE CLE ? Migration 067 : un compte RootWarden a plusieurs
         * cles, et certaines ne visent qu'UN serveur. Une cle relevee sur une
         * machine est rapprochee, par son EMPREINTE, des cles des comptes — pour
         * dire « compte alice, cle automate-srv-web01 » au lieu de « tierce ».
         */
        $proprietaires = [];
        foreach (DB::table('user_ssh_keys as k')->join('users as u', 'u.id', '=', 'k.user_id')
                     ->get(['u.name', 'k.libelle', 'k.cle']) as $c) {
            $e = ClesPubliques::empreinte((string) $c->cle);
            if ($e !== '') {
                $proprietaires[$e] = ['compte' => (string) $c->name, 'cle' => (string) $c->libelle];
            }
        }

        return DB::table('server_user_ssh_keys')
            ->where('machine_id', $machine)->where('username', $username)
            ->select('id', 'key_type', 'fingerprint_sha256', 'comment', 'is_platform_key', 'last_seen_at')
            ->orderBy('id')
            ->get()->map(static fn ($k) => (array) $k + [
                'proprietaire' => $proprietaires[(string) $k->fingerprint_sha256] ?? null,
            ])->all();
    }

    /**
     * Classe un compte, EN BASE.
     *
     * @return string 'introuvable' | 'statut_refuse' | 'fait'
     */
    public function classe(int $machine, string $username, string $statut, int $auteur, string $notes = ''): string
    {
        if (! in_array($statut, self::STATUTS, true)) {
            return 'statut_refuse';
        }

        // LA LIGNE EST RESOLUE AVANT D'ETRE MUTEE. Le backend s'en remet a son
        // `rowcount`, ce qui marche ici par un effet de bord (`reviewed_at =
        // NOW()`) mais ne marche pas ailleurs (E-133). On ne s'appuie pas sur
        // un accident.
        $existe = DB::table('server_user_inventory')
            ->where('machine_id', $machine)->where('username', $username)->exists();
        if (! $existe) {
            return 'introuvable';
        }

        DB::table('server_user_inventory')
            ->where('machine_id', $machine)->where('username', $username)
            ->update([
                'status' => $statut,
                'managed_by' => self::GESTIONNAIRE[$statut],
                'notes' => $notes === '' ? null : mb_substr($notes, 0, 500),
                'reviewed_by' => $auteur,
                'reviewed_at' => now(),
            ]);

        return 'fait';
    }

    /**
     * Classe d'un coup tous les comptes EN ATTENTE d'une machine.
     *
     * @return int le nombre de comptes reellement classes
     */
    public function classeLesEnAttente(int $machine, string $statut, int $auteur): int
    {
        if (! in_array($statut, self::STATUTS, true)) {
            return 0;
        }

        return DB::table('server_user_inventory')
            ->where('machine_id', $machine)->where('status', self::STATUT_INITIAL)
            ->update([
                'status' => $statut,
                'managed_by' => self::GESTIONNAIRE[$statut],
                'reviewed_by' => $auteur,
                'reviewed_at' => now(),
            ]);
    }
}
