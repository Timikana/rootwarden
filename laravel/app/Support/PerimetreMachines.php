<?php

namespace App\Support;

use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Le perimetre machine d'un compte — UNE seule definition pour tout le portail.
 *
 * La regle est celle que la plupart des modules appliquaient deja, chacun a sa
 * facon (mises a jour, pare-feu, fail2ban, cles SSH, scans CVE) :
 *
 *   role >= 2   voit le parc entier ;
 *   role <  2   ne voit que les machines de `user_machine_access` a son nom.
 *
 * Elle etait ecrite au moins six fois, et les copies divergeaient : quatre
 * pages (`/services`, `/cle-plateforme`, `/fail2ban`, `/mises-a-jour` pour les
 * etiquettes) l'avaient perdue en route, et un role 1 y lisait l'inventaire du
 * parc entier (audit n°2, L5-01 et L5-19). Chaque module DEMANDE desormais son
 * perimetre ici au lieu de le reecrire.
 *
 * CE QUE CETTE CLASSE NE DECIDE PAS : le cycle de vie. Exclure les machines
 * archivees est un choix d'AFFICHAGE propre a chaque page (certaines decrivent
 * l'etat de tout ce qui est connu) ; il reste chez l'appelant. Le perimetre,
 * lui, est une regle d'ACCES et n'a qu'une forme.
 *
 * Un role inconnu ou nul est traite comme le role 1 : borne. Un identifiant de
 * compte nul ne voit donc aucune machine — echec ferme.
 */
final class PerimetreMachines
{
    /** Le premier role qui voit le parc entier. */
    public const ROLE_PARC_ENTIER = 2;

    public static function voitToutLeParc(int $roleId): bool
    {
        return $roleId >= self::ROLE_PARC_ENTIER;
    }

    /**
     * Borne une requete au perimetre du compte.
     *
     * `$colonne` designe l'identifiant de machine DANS la requete de
     * l'appelant (`m.id`, `machines.id`, `server_id`...). La borne est un
     * `IN (SELECT ...)` plutot qu'une jointure : elle ne change ni les colonnes
     * rendues ni le nombre de lignes, et se pose donc sur n'importe quelle
     * requete sans la reecrire.
     */
    public static function borne(Builder $requete, string $colonne, int $roleId, int $userId): Builder
    {
        if (self::voitToutLeParc($roleId)) {
            return $requete;
        }

        return $requete->whereIn($colonne, static function ($sous) use ($userId): void {
            $sous->select('machine_id')->from('user_machine_access')->where('user_id', $userId);
        });
    }

    /**
     * Les identifiants visibles, ou `null` pour « tout le parc ».
     *
     * `null` et non la liste complete : un role 2 ne doit pas payer une
     * lecture du parc pour apprendre qu'il voit tout.
     *
     * @return list<int>|null
     */
    public static function identifiants(int $roleId, int $userId): ?array
    {
        if (self::voitToutLeParc($roleId)) {
            return null;
        }

        return DB::table('user_machine_access')->where('user_id', $userId)
            ->pluck('machine_id')->map(static fn ($id) => (int) $id)->unique()->values()->all();
    }

    /** Le compte a-t-il acces a CETTE machine ? */
    public static function accede(int $roleId, int $userId, int $machineId): bool
    {
        if (self::voitToutLeParc($roleId)) {
            return true;
        }

        return DB::table('user_machine_access')
            ->where('user_id', $userId)
            ->where('machine_id', $machineId)
            ->exists();
    }

    /**
     * Filtre une liste deja lue (objets ou tableaux portant l'identifiant sous
     * `$cle`). Pour les rares lectures qui ne passent pas par le Query Builder.
     *
     * @template T
     * @param  list<T>  $lignes
     * @return list<T>
     */
    public static function filtre(array $lignes, int $roleId, int $userId, string $cle = 'id'): array
    {
        $ids = self::identifiants($roleId, $userId);
        if ($ids === null) {
            return $lignes;
        }
        $permis = array_flip($ids);

        return array_values(array_filter($lignes, static function ($l) use ($permis, $cle): bool {
            $id = is_array($l) ? ($l[$cle] ?? null) : ($l->{$cle} ?? null);

            return $id !== null && isset($permis[(int) $id]);
        }));
    }
}
