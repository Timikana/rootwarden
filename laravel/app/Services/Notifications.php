<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

/**
 * Les notifications in-app — module `adm/`, sous-lot D2.
 *
 * LECTURE ET ECRITURE EN BASE. `notifications` et `notification_preferences`
 * n'ont aucun effet de bord externe, et aucune route du backend Python ne les
 * expose en lecture : le portage les lit directement.
 *
 * ══ UNE SEULE REGLE DE PORTEE, POUR LA LECTURE **ET** POUR L'ECRITURE ═══════
 *
 * Le legacy en a deux, et c'est le defaut E-110. Sa lecture filtre bien — un
 * role 1 ne voit pas les lignes de diffusion (`user_id = 0`) — mais deux de ses
 * trois ecritures ne filtrent pas :
 *
 *   `delete`   (`notifications.php:125-130`)  scinde sur le role   -> correct
 *   `read`     (`:93`)   `id = ? AND (user_id = ? OR user_id = 0)` -> non
 *   `read_all` (`:108`)  `(user_id = ? OR user_id = 0)`            -> non
 *
 * Le commentaire du `case 'delete'` NOMME pourtant le probleme, et le corrige —
 * pour cette branche seulement. Mesure du 2026-08-26 : un role 1 ne voit pas la
 * ligne de diffusion et la marque pourtant lue.
 *
 * Ici la portee est calculee UNE fois, par `portee()`, et les quatre gestes s'y
 * adossent. Il ne peut plus y avoir de branche oubliee, parce qu'il n'y a plus
 * de branche.
 *
 * ══ UNE DIFFUSION EST PARTAGEE : SON ETAT NE L'EST PAS ═════════════════════
 *
 * Une diffusion (`user_id = 0`) est UNE ligne pour tous les administrateurs.
 * Marquer lue ou supprimer ecrivait sur cette ligne : un administrateur
 * effacait l'alerte pour TOUS, superadmins compris (audit 2026-11-24, AUTH-8).
 *
 * L'etat d'un compte sur une diffusion vit dans `notification_user_state`
 * (migration 068) : `read_at` (lue PAR LUI), `hidden_at` (retiree de SA liste).
 * La ligne partagee n'est plus jamais ecrite par le portail. Une notification
 * INDIVIDUELLE garde son comportement : `notifications.read_at`, et la
 * suppression retire la ligne. Un `read_at` pose sur une diffusion AVANT la
 * migration reste lu comme « lue pour tous » : rien ne reapparait.
 *
 * ══ LES DOUZE TYPES, ET LES DEUX CHEMINS QUI LES PRODUISENT ════════════════
 *
 * `notifications.type` est un `varchar(50)` sans contrainte, et QUATRE endroits
 * du legacy en enumeraient les valeurs sans s'accorder. Le partage n'est pas
 * arbitraire : il suit le chemin d'emission du backend.
 *
 *   `notify()` / `notify_admins()`  -> INSERT direct, IGNORE les preferences
 *       cve_critical · server_offline · perm_granted · perm_expired · password_expiry
 *   `notify_subscribed()`           -> filtre sur `notification_preferences`
 *       cve_scan · security_alert · ssh_audit · backup_status · update_status
 *
 * La page du legacy nomme exactement les cinq premiers et affiche « Autre » pour
 * les autres — donc precisement pour ceux dont on a regle la preference. Ici,
 * `TYPES` porte les DOUZE, et un type inconnu s'affiche sous son nom brut : un
 * libelle qu'on peut diagnostiquer vaut mieux qu'un « Autre » qui ne dit rien.
 *
 * `TYPES_REGLABLES` est la sous-liste que la page de reglages propose. Les cinq du chemin direct restent
 * inconfigurables tant que `notify()` ne consulte pas les preferences : c'est
 * une decision de comportement du backend, pas un detour de portage.
 */
class Notifications
{
    /** Les douze types que le backend peut emettre. Mesure, pas devinee. */
    public const TYPES = [
        // Chemin `notify_subscribed()` — gouverne par les preferences.
        'cve_scan', 'security_alert', 'ssh_audit', 'backup_status', 'update_status',
        // Jamais emis ; garde pour lire d'eventuelles anciennes lignes.
        'compliance_report',
        // Chemin direct `notify()` / `notify_admins()` — ignore les preferences.
        'cve_critical', 'server_offline', 'perm_granted', 'perm_expired',
        'password_expiry', 'info',
    ];

    /**
     * Ce que la page de reglages propose : les types que le backend emet VRAIMENT en
     * consultant les preferences. `compliance_report` n'y est plus (audit n°3, P4-19) :
     * un rapport se produit a la demande, a l'ecran, et rien ne l'a jamais notifie.
     */
    public const TYPES_REGLABLES = [
        'cve_scan', 'ssh_audit',
        'security_alert', 'backup_status', 'update_status',
    ];

    /** Les types que le backend emet SANS consulter les preferences. */
    public const TYPES_INCONDITIONNELS = [
        'cve_critical', 'server_offline', 'perm_granted', 'perm_expired', 'password_expiry',
    ];

    public const PAR_PAGE = 20;

    /**
     * La portee d'un compte, appliquee IDENTIQUEMENT en lecture et en ecriture.
     *
     * Role >= 2 : ses lignes et les diffusions. Role 1 : ses lignes seules — il
     * ne les voit pas, il ne doit donc pas les toucher.
     */
    private function portee(\Illuminate\Database\Query\Builder $q, int $userId, int $roleId): \Illuminate\Database\Query\Builder
    {
        // FAIL-CLOSED SUR L'ABSENCE D'IDENTIFIANT, et ce n'est pas une precaution
        // theorique : `user_id = 0` est la valeur des lignes de DIFFUSION. Sans
        // ce garde, une session dont l'identifiant ne se lit pas ne se voit pas
        // refuser l'acces — elle recoit EXACTEMENT les diffusions. Un garde sans
        // objet ne garde rien ; ici il accorderait. Mesure du 2026-08-26 : c'est
        // arrive, en lisant `user_id` la ou la session ecrit `utilisateur_id`.
        if ($userId <= 0) {
            return $q->whereRaw('1 = 0');
        }
        if ($roleId >= 2) {
            return $q->where(static fn ($w) => $w->where('n.user_id', $userId)->orWhere('n.user_id', 0));
        }

        return $q->where('n.user_id', $userId);
    }

    /**
     * La date de lecture VUE PAR CE COMPTE : la sienne pour une diffusion (ou
     * l'ancienne date partagee, posee avant la migration 068), celle de la
     * ligne pour une notification individuelle.
     */
    private const LUE_LE = 'CASE WHEN n.user_id = 0 THEN COALESCE(s.read_at, n.read_at) ELSE n.read_at END';

    /**
     * Les notifications dans la portee du compte, avec SON etat sur chaque
     * diffusion, sans celles qu'il a retirees de sa liste.
     */
    private function base(int $userId, int $roleId): \Illuminate\Database\Query\Builder
    {
        $q = DB::table('notifications as n')
            ->leftJoin('notification_user_state as s', static function ($j) use ($userId): void {
                $j->on('s.notification_id', '=', 'n.id')->where('s.user_id', '=', $userId);
            })
            ->whereNull('s.hidden_at');

        return $this->portee($q, $userId, $roleId);
    }

    /* ═══ Lecture ═══════════════════════════════════════════════════════════ */

    public function nonLues(int $userId, int $roleId): int
    {
        return (int) $this->base($userId, $roleId)->whereRaw(self::LUE_LE . ' IS NULL')->count();
    }

    public function compte(int $userId, int $roleId, array $filtres): int
    {
        return (int) $this->filtre($this->base($userId, $roleId), $filtres)->count();
    }

    public function liste(int $userId, int $roleId, array $filtres, int $page): array
    {
        return $this->filtre($this->base($userId, $roleId), $filtres)
            ->select('n.id', 'n.type', 'n.title', 'n.message', 'n.link', 'n.created_at')
            ->selectRaw(self::LUE_LE . ' as read_at')
            // `id` departage deux notifications de la meme seconde (une diffusion
            // en emet plusieurs d'un coup) : sans lui, la pagination peut en
            // montrer une deux fois et en perdre une autre.
            ->orderByDesc('n.created_at')->orderByDesc('n.id')
            ->offset(max(0, ($page - 1) * self::PAR_PAGE))->limit(self::PAR_PAGE)
            ->get()->map(static fn ($n) => (array) $n)->all();
    }

    /** `type` est compare a la liste FERMEE : pas d'entree libre sur un `varchar`. */
    public function filtres(array $brut): array
    {
        $type = is_string($brut['type'] ?? null) ? $brut['type'] : '';
        $etat = is_string($brut['status'] ?? null) ? $brut['status'] : '';

        return [
            'type' => in_array($type, self::TYPES, true) ? $type : '',
            'etat' => in_array($etat, ['unread', 'read'], true) ? $etat : '',
        ];
    }

    private function filtre(\Illuminate\Database\Query\Builder $q, array $filtres): \Illuminate\Database\Query\Builder
    {
        if ($filtres['type'] !== '') {
            $q->where('n.type', $filtres['type']);
        }
        if ($filtres['etat'] === 'unread') {
            $q->whereRaw(self::LUE_LE . ' IS NULL');
        }
        if ($filtres['etat'] === 'read') {
            $q->whereRaw(self::LUE_LE . ' IS NOT NULL');
        }

        return $q;
    }

    /* ═══ Ecriture — MEME portee ════════════════════════════════════════════ */

    /**
     * Rend le nombre de notifications reellement touchees : 0 dit « hors de ta
     * portee » (ou deja lue).
     */
    public function marqueLue(int $id, int $userId, int $roleId): int
    {
        return $this->marqueLues(
            $this->base($userId, $roleId)->where('n.id', $id)->whereRaw(self::LUE_LE . ' IS NULL'),
            $userId
        );
    }

    public function marqueToutLu(int $userId, int $roleId): int
    {
        return $this->marqueLues(
            $this->base($userId, $roleId)->whereRaw(self::LUE_LE . ' IS NULL'),
            $userId
        );
    }

    /**
     * Les lignes INDIVIDUELLES recoivent `read_at` ; les diffusions, un etat
     * PROPRE AU COMPTE. La ligne partagee n'est jamais ecrite.
     */
    private function marqueLues(\Illuminate\Database\Query\Builder $visees, int $userId): int
    {
        $lignes = $visees->select('n.id', 'n.user_id')->get();
        $individuelles = $lignes->where('user_id', '!=', 0)->pluck('id')->all();
        $diffusions = $lignes->where('user_id', 0)->pluck('id')->all();
        $maintenant = now();

        $touchees = $individuelles === [] ? 0 : DB::table('notifications')
            ->whereIn('id', $individuelles)->where('user_id', $userId)->whereNull('read_at')
            ->update(['read_at' => $maintenant]);

        if ($diffusions !== []) {
            DB::table('notification_user_state')->upsert(
                array_map(static fn ($id): array => [
                    'notification_id' => (int) $id, 'user_id' => $userId, 'read_at' => $maintenant,
                ], $diffusions),
                ['notification_id', 'user_id'],
                ['read_at']
            );
            $touchees += count($diffusions);
        }

        return $touchees;
    }

    /**
     * Une notification individuelle est SUPPRIMEE ; une diffusion est seulement
     * retiree de la liste DE CE COMPTE — les autres la gardent.
     */
    public function supprime(int $id, int $userId, int $roleId): int
    {
        $ligne = $this->base($userId, $roleId)->where('n.id', $id)->select('n.id', 'n.user_id')->first();
        if ($ligne === null) {
            return 0;
        }
        if ((int) $ligne->user_id !== 0) {
            return DB::table('notifications')->where('id', $id)->where('user_id', $userId)->delete();
        }
        DB::table('notification_user_state')->upsert(
            [['notification_id' => $id, 'user_id' => $userId, 'hidden_at' => now()]],
            ['notification_id', 'user_id'],
            ['hidden_at']
        );

        return 1;
    }

    /* ═══ Preferences ═══════════════════════════════════════════════════════ */

    /** @return array<string, bool> les types reglables, avec leur etat. */
    public function preferences(int $userId): array
    {
        return $this->preferencesDe([$userId])[$userId];
    }

    /**
     * Les preferences de PLUSIEURS comptes, en une requete : la page de
     * reglages lisait compte par compte.
     *
     * @param  list<int>  $ids
     * @return array<int, array<string, bool>>
     */
    public function preferencesDe(array $ids): array
    {
        $lues = [];
        if ($ids !== []) {
            foreach (DB::table('notification_preferences')->whereIn('user_id', $ids)
                ->select('user_id', 'event_type', 'enabled')->get() as $l) {
                $lues[(int) $l->user_id][(string) $l->event_type] = $l->enabled;
            }
        }

        $sortie = [];
        foreach ($ids as $id) {
            $sortie[(int) $id] = [];
            foreach (self::TYPES_REGLABLES as $type) {
                $sortie[(int) $id][$type] = (bool) ($lues[(int) $id][$type] ?? false);
            }
        }

        return $sortie;
    }

    /** Les comptes actifs, pour la page de reglages. */
    public function comptes(): array
    {
        return DB::table('users')->where('active', 1)
            ->select('id', 'name', 'role_id')->orderBy('name')
            ->get()->map(static fn ($u) => (array) $u)->all();
    }

    /**
     * Bascule une preference. Le type est verifie contre la liste FERMEE, comme
     * dans le legacy (`update_notification_prefs.php:46`) : une valeur hors
     * liste est refusee, jamais inseree.
     */
    public function definitPreference(int $userId, string $type, bool $actif): bool
    {
        if (! in_array($type, self::TYPES_REGLABLES, true)) {
            return false;
        }
        DB::table('notification_preferences')->updateOrInsert(
            ['user_id' => $userId, 'event_type' => $type],
            ['enabled' => $actif ? 1 : 0, 'updated_at' => now()],
        );

        return true;
    }
}
