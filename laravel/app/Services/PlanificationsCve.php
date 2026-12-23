<?php

namespace App\Services;

use App\Support\Horodatage;
use Cron\CronExpression;
use Illuminate\Support\Facades\DB;

/**
 * Les planifications de scans CVE — module `security/`, sous-lot S4.
 *
 * TOUTE LA VALIDATION VIT ICI, et c'est le coeur du sous-lot : cinq defauts
 * mesures sur le legacy s'y referment, dont un qui est un risque d'exploitation.
 *
 * LE CLAMP ANTI-FREQUENCE EST REJOUE A LA MODIFICATION. Cote legacy il ne l'est
 * pas : a la creation (`backend/routes/cve.py:500-517`) le code valide
 * l'expression, calcule DEUX occurrences et refuse en dessous de 600 s — son
 * commentaire nomme le risque, « `* * * * *` lancait un scan par minute -> ban
 * OpenCVE upstream + DoS interne ». Au `PUT` (`cve.py:549-566`),
 * `cron_expression` est ajoute a la requete AVANT toute validation, le bloc
 * suivant ne recalcule que `next_run` sans `is_valid` ni comparaison, et un
 * `except Exception: pass` avale l'echec : l'`UPDATE` ecrit quand meme. MESURE EN
 * FONCTIONNEMENT : un `PUT` avec `* * * * *` rend 200 et la base porte
 * l'expression. Ici la MEME fonction valide les deux chemins — il n'existe pas
 * d'endroit ou le clamp puisse manquer.
 *
 * CE QUE CE SERVICE N'ECRIT JAMAIS. `last_run` appartient au scheduler Python
 * (`backend/scheduler.py:125-128`), qui l'ecrit AVANT d'executer et saute
 * l'execution si l'`UPDATE` echoue — c'est sa garantie anti-boucle (fix
 * v1.37.14). Y toucher la casserait. Et `next_run` n'est JAMAIS laisse a NULL sur
 * une ligne active : la requete de `scheduler.py:614` prend
 * `next_run IS NULL OR next_run <= now`, donc une ligne active sans echeance
 * declencherait un scan dans la minute.
 *
 * AUCUN SCAN N'EST DECLENCHE ICI. Creer ou modifier une planification n'ecrit que
 * la table ; le seul declencheur est la boucle du scheduler. C'est ce que fait le
 * legacy, et c'est ce qu'il faut continuer a faire.
 */
class PlanificationsCve
{
    /** Intervalle minimum entre deux executions, en secondes. */
    public const INTERVALLE_MINIMUM = 600;

    /** Les seules sources de scan acceptees. Deja en liste blanche cote legacy. */
    public const SOURCES = ['fast', 'hybrid', 'precise'];

    /**
     * Les seules cibles acceptees — c'est l'ENUM de la colonne
     * (`mysql/init.sql:312`). Le legacy ne le controle PAS cote code, alors que
     * `scan_source` juste a cote l'est : une cible hors liste produisait un 500
     * avec une page HTML au lieu d'un 400.
     */
    /**
     * Les portees ACCEPTEES A LA CREATION. `all` n'y est plus, et il en etait
     * aussi le DEFAUT — a quatre etages.
     *
     * ══ CE QUE `all` ARMAIT ═══════════════════════════════════════════════
     *
     *   etage 1  ce service            `all` dans la liste ET comme defaut
     *   etage 2  `planification-cve.js`  `let type = 'all'` en repli
     *   etage 3  `cve.py:490`          `data.get('target_type', 'all')`, 0 controle
     *   etage 4  `_run_scheduled_scan` 0 filtre `archived` -> LES 3 machines,
     *                                  dont `srv-prod`, qui est la PRODUCTION
     *
     * **Il n'y avait meme pas besoin d'ecrire `all` : OMETTRE le champ suffisait
     * a armer un scan SSH sur la production.**
     *
     * Le raisonnement etait deja ecrit vingt lignes plus bas, pour `machines` :
     * *« une cible dont la valeur ne se decode pas RETOMBE SUR TOUT LE PARC.
     * Accepter la ligne, c'est armer un scan complet. »* Il n'avait pas ete
     * applique au cas ou la retombee est la valeur ELLE-MEME.
     *
     * ⚠ UNE PORTEE NE SE DEVINE PLUS : elle est EXIGEE. Une chaine vide, un
     * `null` ou un champ absent tombent hors de cette liste, donc sont REFUSES.
     * C'est du fail-closed obtenu sans branche supplementaire.
     *
     * *La capacite « tout le parc » est RETIREE de la creation, et c'est declare
     * a l'ecran. Elle se reconstitue par une etiquette ou par une liste
     * explicite de machines — ce qui EST le point : nommer ce qu'on va joindre.*
     */
    public const CIBLES = ['tag', 'machines'];

    /** @return list<object> */
    public function liste(): array
    {
        return DB::table('cve_scan_schedules as s')
            ->leftJoin('users as u', 'u.id', '=', 's.created_by')
            ->select('s.id', 's.name', 's.cron_expression', 's.min_cvss', 's.scan_source',
                     's.target_type', 's.target_value', 's.enabled', 's.last_run', 's.next_run',
                     'u.name as auteur')
            ->orderByDesc('s.created_at')
            ->get()
            // `next_run` et `last_run` sont stockes en UTC par le planificateur
            // Python : ils s'affichent dans le fuseau d'AFFICHAGE, le meme que
            // celui de l'apercu, sans quoi les deux colonnes et l'apercu se
            // contrediraient de l'ecart entre les fuseaux.
            ->map(static function ($p) {
                $p->next_run = $p->next_run === null ? null : Horodatage::affiche((string) $p->next_run);
                $p->last_run = $p->last_run === null ? null : Horodatage::affiche((string) $p->last_run);

                return $p;
            })
            ->all();
    }

    public function parId(int $id): ?object
    {
        return DB::table('cve_scan_schedules')->where('id', $id)->first();
    }

    /**
     * Les cinq prochaines executions d'une expression, plus sa validite.
     *
     * ECART VOULU. Le legacy rend en plus une PHRASE en francais, fabriquee en
     * Python (`cve.py:460-474`) : « Tous les jours a 03:00 ». Elle n'est donc
     * traduisible par aucun mecanisme du portage. Les cinq dates reelles, mises
     * en forme dans la langue de la session, disent la meme chose et davantage.
     *
     * DEUX FUSEAUX, ET L'ECRAN LES NOMME. L'expression est evaluee dans celui du
     * planificateur (UTC, comme `app.timezone`) ; les dates rendues le sont dans
     * le fuseau d'AFFICHAGE (`Horodatage`). « 0 3 * * * » s'annonce donc 04:00
     * ou 05:00 a Paris — c'est l'heure a laquelle le scan partira vraiment.
     *
     * @return array{valide:bool,prochaines:list<string>,intervalle:?int}
     */
    public function apercu(string $expression): array
    {
        if (! CronExpression::isValidExpression($expression)) {
            return ['valide' => false, 'prochaines' => [], 'intervalle' => null];
        }

        $cron = new CronExpression($expression);
        $prochaines = [];
        $depuis = new \DateTime();
        for ($i = 0; $i < 5; $i++) {
            $depuis = $cron->getNextRunDate($depuis);
            $prochaines[] = Horodatage::instant($depuis);
        }

        return [
            'valide' => true,
            'prochaines' => $prochaines,
            'intervalle' => $this->intervalle($expression),
        ];
    }

    /**
     * Valide un jeu de champs. Rend la liste des refus, vide si tout va bien.
     *
     * `$creation` ne change QUE la liste des champs obligatoires — jamais la
     * severite des controles. C'est precisement la ou le legacy se relache : son
     * `PUT` ne revalide ni le cron, ni le nom, ni le seuil.
     *
     * `$cibleEnregistree` est la cible DEJA en base, a la modification : un
     * `target_value` envoye SEUL se valide contre elle. Sans cela, une liste de
     * machines vide ou illisible passait au `PUT` — et cote scheduler une cible
     * `machines` illisible retombe sur tout le parc.
     *
     * @param  array<string,mixed>  $d
     * @return array<string,string>  champ => raison
     */
    public function valide(array $d, bool $creation, ?string $cibleEnregistree = null): array
    {
        $refus = [];

        // Audit n°2, L5-08 : un champ envoye en TABLEAU (`{"name": ["x"]}`)
        // faisait lever `(string)` — un 500 au lieu d'un refus.
        foreach (['name', 'cron_expression', 'min_cvss', 'scan_source', 'target_type', 'target_value', 'enabled'] as $champ) {
            if (array_key_exists($champ, $d) && $d[$champ] !== null && ! is_scalar($d[$champ])) {
                $refus[$champ] = 'valeur_invalide';
            }
        }
        if ($refus !== []) {
            return $refus;
        }

        if ($creation || array_key_exists('name', $d)) {
            $nom = trim((string) ($d['name'] ?? ''));
            if ($nom === '') {
                $refus['name'] = 'nom_requis';
            } elseif (mb_strlen($nom) > 100) {
                // La colonne est un VARCHAR(100) : sans ce controle, MySQL en
                // mode strict rend une erreur 1406, donc un 500 et non un 400.
                $refus['name'] = 'nom_trop_long';
            }
        }

        if ($creation || array_key_exists('cron_expression', $d)) {
            $expr = trim((string) ($d['cron_expression'] ?? ''));
            if (mb_strlen($expr) > 50) {
                // `cron_expression` est un VARCHAR(50) (migration 007) : une
                // expression valide mais plus longue rendait une erreur 1406,
                // donc un 500 et non un 400.
                $refus['cron_expression'] = 'cron_trop_long';
            } elseif (! CronExpression::isValidExpression($expr)) {
                $refus['cron_expression'] = 'cron_invalide';
            } else {
                $intervalle = $this->intervalle($expr);
                if ($intervalle !== null && $intervalle < self::INTERVALLE_MINIMUM) {
                    $refus['cron_expression'] = 'cron_trop_frequent';
                }
            }
        }

        if ($creation || array_key_exists('min_cvss', $d)) {
            $seuil = $d['min_cvss'] ?? 0;
            if (! is_numeric($seuil) || (float) $seuil < 0 || (float) $seuil > 10) {
                // `DECIMAL(3,1)` : au-dela de 99,9 MySQL refuse et rend un 500.
                // Le vrai domaine d'un score CVSS est 0-10.
                $refus['min_cvss'] = 'seuil_hors_bornes';
            }
        }

        if ($creation || array_key_exists('scan_source', $d)) {
            if (! in_array((string) ($d['scan_source'] ?? 'hybrid'), self::SOURCES, true)) {
                $refus['scan_source'] = 'source_inconnue';
            }
        }

        if ($creation || array_key_exists('target_type', $d) || array_key_exists('target_value', $d)) {
            // PAS de defaut. Un champ absent rend '' , qui n'est pas dans
            // CIBLES, donc refuse. Le defaut `'all'` faisait de l'omission un
            // scan du parc entier. A la modification, la cible absente est
            // celle qui est enregistree.
            $cible = (string) (array_key_exists('target_type', $d)
                ? $d['target_type']
                : ($creation ? '' : ($cibleEnregistree ?? '')));
            if (! in_array($cible, self::CIBLES, true)) {
                $refus['target_type'] = 'cible_inconnue';
            } elseif ($cible === 'tag' && trim((string) ($d['target_value'] ?? '')) === '') {
                $refus['target_value'] = 'tag_requis';
            } elseif ($cible === 'machines') {
                // Une liste ILLISIBLE ou VIDE est refusee ici, et ce n'est pas du
                // zele : cote scheduler (`scheduler.py:198-209`) une cible
                // `machines` dont la valeur ne se decode pas RETOMBE SUR TOUT LE
                // PARC. Accepter la ligne, c'est armer un scan complet.
                $ids = json_decode((string) ($d['target_value'] ?? ''), true);
                if (! is_array($ids) || $ids === []) {
                    $refus['target_value'] = 'machines_requises';
                } elseif ($this->machinesInconnues($ids) !== []) {
                    $refus['target_value'] = 'machines_inconnues';
                }
            }
        }

        return $refus;
    }

    /** @param  array<string,mixed>  $d */
    public function creer(array $d, int $idCompte): int
    {
        $expr = trim((string) $d['cron_expression']);

        return (int) DB::table('cve_scan_schedules')->insertGetId([
            'name'            => trim((string) $d['name']),
            'cron_expression' => $expr,
            'min_cvss'        => (float) ($d['min_cvss'] ?? 0),
            'scan_source'     => (string) ($d['scan_source'] ?? 'hybrid'),
            // Ici non plus. `refus()` a deja exige une valeur de CIBLES ; si la
            // cle manquait malgre tout, on ecrit '' — visible et inerte — plutot
            // que `all`, qui serait silencieux et joindrait tout.
            'target_type'     => (string) ($d['target_type'] ?? ''),
            'target_value'    => (string) ($d['target_value'] ?? ''),
            // JAMAIS NULL sur une ligne active : le scheduler declencherait dans
            // la minute.
            'next_run'        => $this->prochaine($expr),
            // LE LEGACY NE L'ECRIT JAMAIS, alors que la colonne existe et pointe
            // vers `users(id)`. Une planification sans auteur ne se reproche a
            // personne.
            'created_by'      => $idCompte,
        ]);
    }

    /** @param  array<string,mixed>  $d */
    public function modifier(int $id, array $d): void
    {
        $champs = [];
        foreach (['name', 'cron_expression', 'min_cvss', 'scan_source', 'target_type', 'target_value'] as $c) {
            if (array_key_exists($c, $d)) {
                $champs[$c] = is_string($d[$c]) ? trim($d[$c]) : $d[$c];
            }
        }
        if (array_key_exists('enabled', $d)) {
            // La colonne est un TINYINT(1) : on ne relaie pas la valeur brute du
            // client, on la ramene a 0 ou 1.
            $champs['enabled'] = filter_var($d['enabled'], FILTER_VALIDATE_BOOLEAN) ? 1 : 0;
        }
        if (array_key_exists('min_cvss', $champs)) {
            $champs['min_cvss'] = (float) $champs['min_cvss'];
        }
        // L'echeance suit l'expression, et se recalcule a la REACTIVATION : celle
        // d'avant la suspension est passee, et le planificateur lancait le scan
        // dans la minute. Jamais ailleurs : recalculer `next_run` d'une ligne deja
        // active entrerait en concurrence avec `_advance_schedule`.
        $enBase = ($champs['enabled'] ?? 0) === 1 ? $this->parId($id) : null;
        $reactivee = $enBase !== null && (int) $enBase->enabled === 0;
        if (array_key_exists('cron_expression', $champs) || $reactivee) {
            $champs['next_run'] = $this->prochaine((string) ($champs['cron_expression'] ?? $enBase->cron_expression));
        }

        if ($champs !== []) {
            DB::table('cve_scan_schedules')->where('id', $id)->update($champs);
        }
    }

    public function supprimer(int $id): bool
    {
        return DB::table('cve_scan_schedules')->where('id', $id)->delete() > 0;
    }

    /** Les tags reellement portes par au moins une machine NON archivee. */
    public function tagsDisponibles(): array
    {
        return DB::table('machine_tags as mt')
            ->join('machines as m', 'm.id', '=', 'mt.machine_id')
            ->where(function ($q) {
                $q->whereNull('m.lifecycle_status')->orWhere('m.lifecycle_status', '!=', 'archived');
            })
            ->whereNotNull('mt.tag')->where('mt.tag', '!=', '')
            ->distinct()->orderBy('mt.tag')->pluck('mt.tag')->all();
    }

    /**
     * Le PLUS PETIT intervalle, en secondes, entre deux executions.
     *
     * ══ AUDIT N°2, L5-10 : L'ANCIEN CALCUL DEPENDAIT DE L'HEURE ═════════════
     *
     * Il mesurait l'ecart entre les DEUX PROCHAINES executions. `0,1 3 * * *`
     * etait refuse a 02:59 (60 s) et accepte a 03:00:30 (86 340 s) — et le scan
     * tournait ensuite deux fois a une minute d'ecart, chaque nuit.
     *
     * Le calcul porte desormais sur la JOURNEE TYPE : les minutes ou les champs
     * minute et heure declenchent, sur un jour de reference fixe (UTC, sans
     * changement d'heure). L'ecart minimal est le plus petit des ecarts entre
     * deux minutes consecutives, ET de l'ecart qui enjambe minuit (derniere
     * minute du jour -> premiere du lendemain). Ce dernier est compte meme si
     * les champs de jour ne retiennent jamais deux jours consecutifs : c'est le
     * choix prudent, le seul cas refuse a tort etant une expression qui
     * declenche a moins de 10 minutes de part et d'autre de minuit sur des jours
     * non contigus.
     *
     * Rend `null` si l'expression ne se calcule pas — l'appelant a deja
     * verifie sa validite.
     */
    private function intervalle(string $expression): ?int
    {
        try {
            $cron = new CronExpression($expression);
            $journee = new CronExpression($cron->getExpression(0) . ' ' . $cron->getExpression(1) . ' * * *');
            $reference = new \DateTimeImmutable('2024-01-01 00:00:00', new \DateTimeZone('UTC'));

            $minutes = [];
            for ($m = 0; $m < 1440; $m++) {
                if ($journee->isDue($reference->modify("+{$m} minutes"), 'UTC')) {
                    $minutes[] = $m;
                }
            }
            if ($minutes === []) {
                return null;
            }

            // Une seule minute par jour : un jour plein entre deux executions.
            $ecart = 1440 - end($minutes) + $minutes[0];
            for ($i = 1, $n = count($minutes); $i < $n; $i++) {
                $ecart = min($ecart, $minutes[$i] - $minutes[$i - 1]);
            }

            return $ecart * 60;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * La prochaine execution, au format de la base.
     *
     * MEME BASE HORAIRE QUE LE LEGACY : `datetime` naif, heure du processus
     * (`cve.py:504` fait `croniter(expr).get_next(datetime)` sans fuseau, et le
     * scheduler compare a `datetime.now()`). Poser un UTC ici decalerait le
     * declenchement de l'ecart de fuseau — dans le sens qui declenche tout de
     * suite si l'ecart est negatif.
     */
    private function prochaine(string $expression): string
    {
        return (new CronExpression($expression))->getNextRunDate()->format('Y-m-d H:i:s');
    }

    /** @param  list<mixed>  $ids */
    private function machinesInconnues(array $ids): array
    {
        $demandes = array_values(array_unique(array_map('intval', $ids)));
        $connues = DB::table('machines')
            ->whereIn('id', $demandes)
            ->where(function ($q) {
                $q->whereNull('lifecycle_status')->orWhere('lifecycle_status', '!=', 'archived');
            })
            ->pluck('id')->all();

        return array_values(array_diff($demandes, array_map('intval', $connues)));
    }
}
