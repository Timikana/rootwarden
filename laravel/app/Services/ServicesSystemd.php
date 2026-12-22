<?php

namespace App\Services;

use App\Support\MachineSensible;
use App\Support\PerimetreMachines;
use Illuminate\Support\Facades\DB;

/**
 * Le pilotage des services systemd distants — module `services/`, sous-lot S1.
 *
 * Porte `legacy/services/index.php`. S1 ne couvre que **la page** : son
 * inventaire de machines et ses gardes. Les lectures distantes sont S2, les
 * ecritures S3.
 *
 * ══ E-149 : LA GARDE EST SUR LA PAGE, PAS SUR LA REQUETE ═════════════════
 *
 * **Ce module porte le sixieme cas du motif le plus repandu du depot**, et le
 * portage ne le referme pas — il ne le peut pas seul.
 *
 * Les huit routes de `backend/routes/services.py` portent `@require_api_key`,
 * `@require_machine_access` et `@threaded_route` — **ni `@require_role`, ni
 * `@require_permission`**. Et `/services/` est absent des deux listes
 * « admin » : `$ADMIN_ONLY_PREFIXES` cote legacy, `ADMIN_SEULEMENT` cote
 * portage. `check_machine_access()` ouvrant par « role >= 2 : acces a tout », le
 * seul garde restant sur la requete est la cle d'API — que le proxy fournit.
 *
 * **Mesure du 2026-08-27 : le trou est reel dans le code et n'est exploitable
 * par aucun compte existant.** Le seul compte de role 2 du parc detient
 * `can_manage_services` ; le compte de role 1 qui ne l'a pas est arrete par
 * `@require_machine_access`, qui pour lui n'est PAS inerte.
 *
 * Le refermer pour les DEUX portails exige `@require_permission` sur les huit
 * routes backend, donc de toucher la production. C'est un correctif de securite :
 * branche dediee, jamais fusionne sans accord verbal. **Porte au §7 du plan.**
 *
 * ══ CE QUE LE PORTAGE CORRIGE, ET C'EST DE PRESENTATION ══════════════════
 *
 * Deux constats de S1, vus a l'image puis mesures :
 *
 * 1. **Les trois filtres sont presents mais INVISIBLES au chargement.** Une
 *    assertion d'existence les declarait bons ; ils ne paraissent qu'une fois un
 *    serveur charge. Le portage les montre des le depart, desactives, avec la
 *    raison — un filtre qui apparait sans prevenir se cherche.
 * 2. **Un panneau de journaux VIDE est affiche des le chargement** — un cadre
 *    noir qui ne dit rien. La convention du chantier veut qu'un etat vide DISE
 *    ce qui manque et pourquoi.
 */
class ServicesSystemd
{
    /**
     * Les machines proposables.
     *
     * `criticality` et `environment` sont retenues pour que l'ecran puisse
     * DISTINGUER la production — ce module pilote des services systemd, et
     * `srv-prod` en fait tourner. Meme raison qu'en `bashrc/` B1.
     */
    public function machines(int $idCompte, int $roleId): array
    {
        /*
         * BORNEES AU PERIMETRE DU COMPTE (audit n°2, L5-01). La page s'ouvre au
         * role 1 porteur de `can_manage_services`, et le backend borne deja ses
         * gestes par `@require_machine_access` : la page proposait pourtant
         * tout le parc, machines non attribuees comprises.
         */
        $requete = DB::table('machines')
            ->select('id', 'name', 'ip', 'port', 'environment', 'criticality')
            ->where(static function ($q) {
                $q->whereNull('lifecycle_status')->orWhere('lifecycle_status', '!=', 'archived');
            });
        PerimetreMachines::borne($requete, 'id', $roleId, $idCompte);

        return $requete->orderBy('name')->get()->all();
    }

    /**
     * Cette machine demande-t-elle une attention particuliere ?
     *
     * La regle vit dans `App\Support\MachineSensible` : `PROD` OU `CRITIQUE`,
     * et un environnement inconnu compte comme sensible. Elle y est UNE seule
     * fois pour les cinq pages qui l'avertissent.
     */
    public function estSensible(object $machine): bool
    {
        return MachineSensible::est($machine);
    }

    /** Le nombre de machines sensibles, pour l'annonce d'ensemble. */
    public function compteSensibles(array $machines): int
    {
        return count(array_filter($machines, fn ($m) => $this->estSensible($m)));
    }
}
