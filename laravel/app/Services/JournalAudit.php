<?php

namespace App\Services;

use App\Support\Horodatage;
use Illuminate\Support\Facades\DB;

/**
 * Le journal d'audit — module `adm/`, sous-lot D1.
 *
 * LECTURE ET ECRITURE EN BASE. `user_logs` n'a aucun effet de bord externe et
 * aucune route du backend Python ne l'expose : le portage la lit directement,
 * comme il le fait deja pour `cve_remediation` (S5).
 *
 * ══ LE DEFAUT QUE CE SERVICE REFERME : DEUX LECTURES DE LA MEME CHAINE ══════
 *
 * Le legacy porte DEUX parcours de la chaine de hachage, et ils ne s'accordent
 * pas devant une ligne non scellee (`self_hash IS NULL`) :
 *
 *   - `adm/api/audit_verify.php:44-51` la SAUTE sans avancer la tete de chaine ;
 *   - `adm/api/audit_seal.php:79-84`  calcule son hachage et AVANCE la tete.
 *
 * Mesure du 2026-08-25 : sur la meme base, a la meme seconde, « Verifier
 * l'integrite » annonce une chaine intacte pendant que « Sceller les
 * orphelines » annonce une desynchronisation a la ligne 3 et refuse d'ecrire.
 *
 * QUI A RAISON SE LIT DANS LE CODE QUI ECRIT, pas dans les deux qui lisent.
 * `adm/includes/audit_log.php:111-115`, seul chemin d'insertion scellee :
 *
 *     SELECT self_hash FROM user_logs
 *      WHERE self_hash IS NOT NULL          <-- il SAUTE les orphelines
 *      ORDER BY id DESC LIMIT 1 FOR UPDATE
 *
 * La chaine reellement inscrite saute donc les lignes non scellees. Les donnees
 * le confirment ligne a ligne (la ligne 3 porte le `self_hash` de la ligne 1,
 * pas celui de la 2), et un `LAG()` SQL sur les seules lignes scellees rend
 * 0 rupture sur 3311 maillons. Trois mesures independantes, un seul verdict.
 *
 * Consequence du defaut, et c'est elle qui coute : `stopped_at_tamper` verrouille
 * le bloc d'`UPDATE` (`audit_seal.php:105`), si bien que le bouton « Sceller les
 * orphelines » du legacy ne peut sceller AUCUNE ligne — jamais — tout en ecrivant
 * une alarme `SECURITY … investigation requise` a chaque appel, pour une ligne
 * qui n'a pas ete alteree. Le trou grandit seul : 757 lignes annoncees au plan,
 * 868 mesurees.
 *
 * ICI, UNE SEULE LECTURE, partagee par la verification et le scellement :
 * `parcourt()`. Elles ne peuvent plus diverger, parce qu'il n'y a plus qu'un
 * parcours.
 *
 * ══ CE QUI EST REPRIS TEL QUEL, ET POURQUOI ════════════════════════════════
 *
 * - la FORMULE de hachage, au caractere pres : `hash_hmac('sha256', prev|user|
 *   action|ts, cle)`, avec le repli SHA-256 nu des lignes scellees avant le
 *   correctif A08-02. Un octet d'ecart rendrait toute la chaine illisible d'un
 *   portail a l'autre ;
 * - le REPLI DE CLE sur `SECRET_KEY` quand `AUDIT_HMAC_KEY` est absente — c'est
 *   l'etat mesure de cet environnement. Le portage ne choisit pas une autre cle
 *   que celle qui a signe les lignes existantes ;
 * - le refus d'ECRASER une ligne deja scellee, et le garde-fou SQL
 *   `WHERE self_hash IS NULL` qui l'accompagne. Ce sont les deux bonnes idees du
 *   fichier d'origine, et elles restent.
 */
class JournalAudit
{
    /** Valeur initiale de `prev_hash` quand la table est vide. Cle du legacy. */
    public const GENESE = 'GENESIS';

    /** Ce que le legacy pagine (`adm/audit_log.php:19`). */
    public const PAR_PAGE = 50;

    /**
     * Taille des lots des PARCOURS COMPLETS (chaine, export). `cursor()` ne
     * borne rien sous MySQL : PDO bufferise par defaut tout le resultat cote
     * client, donc la memoire suivait la taille de `user_logs` jusqu'a la
     * limite de 128 Mo. Un parcours par lots d'`id` la borne a un lot.
     */
    public const LOT = 1000;

    /**
     * Tentatives d'`ajoute()` en transaction propre. Le cadre ne rejoue que les
     * erreurs de concurrence (interblocage, attente de verrou depassee).
     */
    public const TENTATIVES = 3;

    /**
     * La ligne d'`audit_chain_settings` (migration 071) verrouillee AVANT de lire
     * la tete, par le portail comme par le backend (`audit_chain.VERROU`).
     *
     * Verrouiller la tete seule ne suffisait pas : deux ecrivains prennent
     * ensemble le verrou d'intervalle de fin de table, puis chacun attend
     * l'autre pour inserer. Un verrou de LIGNE plutot qu'un `GET_LOCK` : il vit
     * exactement aussi longtemps que la transaction, et InnoDB voit les
     * interblocages qui passent par lui.
     */
    public const VERROU = 'sha256_legacy_max_id';

    private ?string $cleHmac = null;

    private ?int $borneSha256 = null;

    /**
     * L'ancienne cle par defaut, PUBLIQUE. Lue en verification seulement, pour
     * les lignes qu'elle a deja signees ; jamais en ecriture (L3-15).
     */
    private const CLE_HISTORIQUE = 'rootwarden-audit-default';

    /* ═══ Lecture paginee ═══════════════════════════════════════════════════ */

    /**
     * Les filtres, normalises. Une date qui n'est pas au format `AAAA-MM-JJ` est
     * IGNOREE, comme dans le legacy (`audit_log.php:23`) : elle ne restreint
     * rien plutot que de faire echouer la page.
     */
    public function filtres(array $brut): array
    {
        // `?user[]=x` fait arriver un TABLEAU. Un `(string)` dessus leve une
        // TypeError, donc un 500 sur une page publique du portail : tout ce qui
        // n'est pas une chaine est traite comme absent, pas converti.
        $texte = static fn (string $cle): string => is_string($brut[$cle] ?? null)
            ? trim($brut[$cle]) : '';
        $date = static fn (string $v): string => preg_match('/^\d{4}-\d{2}-\d{2}$/', $v) === 1 ? $v : '';

        return [
            'utilisateur' => $texte('user'),
            'action' => $texte('action'),
            'du' => $date($texte('from')),
            'au' => $date($texte('to')),
        ];
    }

    public function compte(array $filtres): int
    {
        return (int) $this->requete($filtres)->count();
    }

    /** Une page de lignes, la plus recente d'abord. */
    public function lignes(array $filtres, int $page, int $parPage = self::PAR_PAGE): array
    {
        $decalage = max(0, ($page - 1) * $parPage);

        return $this->requete($filtres)
            ->select('l.id', 'l.action', 'l.created_at', 'u.name as utilisateur')
            // `id` DEPARTAGE les lignes de la meme seconde : sans lui, l'ordre
            // entre elles n'est pas defini, et une ligne peut apparaitre sur
            // deux pages ou sur aucune.
            ->orderByDesc('l.created_at')->orderByDesc('l.id')
            ->offset($decalage)->limit($parPage)
            ->get()->map(static fn ($l) => (array) $l)->all();
    }

    /**
     * TOUTES les lignes filtrees, pour l'export — jamais la seule page affichee.
     * Le legacy porte ici un defaut deja corrige chez lui, et le commentaire de
     * `audit_log.php:46` le dit : « l'export ne prenait que les 50 rows de la
     * page courante ». On garde la correction.
     *
     * Parcours PAR LOTS d'`id` decroissant (voir `LOT`) : la plus recente
     * d'abord, comme la page — `id` suit l'ordre d'insertion, et c'est lui qui
     * departage deja les lignes de la meme seconde a l'ecran.
     */
    public function toutesPourExport(array $filtres): \Generator
    {
        $requete = $this->requete($filtres)
            ->select('l.id', 'l.action', 'l.created_at', 'u.name as utilisateur');

        foreach ($requete->lazyByIdDesc(self::LOT, 'l.id', 'id') as $ligne) {
            yield (array) $ligne;
        }
    }

    private function requete(array $filtres): \Illuminate\Database\Query\Builder
    {
        $q = DB::table('user_logs as l')->join('users as u', 'l.user_id', '=', 'u.id');

        // `%` et `_` sont des JOKERS de LIKE : sans echappement, chercher « a_b »
        // trouve aussi « axb », et « % » trouve tout. La saisie est cherchee
        // TELLE QUELLE, `!` servant de caractere d'echappement.
        if ($filtres['utilisateur'] !== '') {
            $q->whereRaw("u.name LIKE ? ESCAPE '!'", ['%' . self::litteral($filtres['utilisateur']) . '%']);
        }
        if ($filtres['action'] !== '') {
            $q->whereRaw("l.action LIKE ? ESCAPE '!'", ['%' . self::litteral($filtres['action']) . '%']);
        }
        // Les jours saisis sont ceux du fuseau d'AFFICHAGE : leurs bornes sont
        // converties vers le fuseau du stockage (UTC) avant la comparaison.
        // Sans cela, « le 3 mars » commencait a 1 h ou 2 h, heure de Paris.
        if ($filtres['du'] !== '') {
            $q->where('l.created_at', '>=', Horodatage::versStockage($filtres['du'] . ' 00:00:00'));
        }
        if ($filtres['au'] !== '') {
            $q->where('l.created_at', '<=', Horodatage::versStockage($filtres['au'] . ' 23:59:59'));
        }

        return $q;
    }

    /** Neutralise les jokers de LIKE (`%`, `_`) et le caractere d'echappement `!`. */
    private static function litteral(string $saisie): string
    {
        return strtr($saisie, ['!' => '!!', '%' => '!%', '_' => '!_']);
    }

    /* ═══ La chaine — UN SEUL parcours ══════════════════════════════════════ */

    /**
     * Parcourt la chaine une fois et rend tout ce dont la verification ET le
     * scellement ont besoin.
     *
     * La regle est celle du CODE QUI ECRIT : une ligne non scellee ne participe
     * pas a la chaine, donc la tete n'avance pas dessus.
     *
     * @return array{total:int, scellees:int, orphelines:int, tete:?string,
     *               erreur:?array, aSceller:array<int, array{0:int,1:string,2:string}>}
     */
    public function parcourt(): array
    {
        $tete = self::GENESE;
        $total = 0;
        $scellees = 0;
        $orphelines = 0;
        $erreur = null;
        $aSceller = [];

        /*
         * ══ L'ANCRE DE PURGE (audit n°2, L8-04) ════════════════════════════
         *
         * La purge de retention (`backend/scheduler.py`, `_purge_old_logs`)
         * supprimait les lignes anciennes : le premier maillon restant pointait
         * alors sur une ligne disparue, et la chaine etait declaree ROMPUE pour
         * toujours apres la premiere purge. La purge scelle desormais une ANCRE
         * (`user_logs_anchors`) : l'identifiant jusqu'auquel elle a supprime et
         * la tete de chaine a cet endroit, signes par la cle HMAC. Le parcours
         * repart de cette tete, apres ce point.
         *
         * Une ancre se forge aussi mal qu'une ligne : sans la cle, pas de
         * signature valide, et une ancre ALTEREE arrete la verification. La
         * supprimer remet la tete a GENESIS, donc le premier maillon restant
         * rompt — l'effacement reste visible.
         */
        $depart = 0;
        $ancre = $this->derniereAncre();
        if ($ancre !== null) {
            if (! $this->verifieAncre($ancre)) {
                $erreur = [
                    'id' => (int) $ancre->purged_through_id,
                    'type' => 'ANCRE_ALTEREE',
                    'attendu' => $this->abrege($this->signatureAncre((int) $ancre->purged_through_id, (string) $ancre->head_hash)),
                    'trouve' => $this->abrege((string) $ancre->anchor_hash),
                ];
            }
            $depart = (int) $ancre->purged_through_id;
            $tete = (string) $ancre->head_hash;
        }

        // Par lots d'`id` croissant (voir `LOT`) : l'ordre de la chaine, sans
        // charger la table entiere en memoire.
        $lignes = DB::table('user_logs')
            ->selectRaw('id, user_id, action, UNIX_TIMESTAMP(created_at) as ts, prev_hash, self_hash')
            ->where('id', '>', $depart)
            ->lazyById(self::LOT, 'id');

        foreach ($lignes as $l) {
            $total++;

            if ($l->self_hash === null) {
                $orphelines++;
                // La tete N'AVANCE PAS : c'est ce que fait `audit_log_raw`, et
                // c'est donc ce que la chaine inscrite en base signifie. Le
                // hachage propose reprend la tete courante — sceller cette ligne
                // la place exactement la ou le prochain INSERT l'aurait placee.
                $aSceller[] = [(int) $l->id, $tete,
                    $this->empreinte($tete, (int) $l->user_id, (string) $l->action, (int) $l->ts)];

                continue;
            }

            $scellees++;

            // ── PAS D'ORACLE : les deux operandes sortent de la BASE ─────────────
            // La regle vise la comparaison d'un secret en temps non constant. Le
            // canal temporel suppose qu'un attaquant FOURNISSE un cote et OBSERVE le
            // temps pour deviner l'autre. Ici il ne fournit ni l'un ni l'autre :
            //   `parcourt()` ne prend AUCUN argument ;
            //   `$tete` vaut `self::GENESE`, la tete d'une ancre de purge, ou le
            //     `self_hash` de la ligne precedente — des valeurs de la BASE ;
            //   `$l->prev_hash` est une colonne du meme SELECT.
            // Aucune requete n'atteint un operande, et le resultat n'est pas une
            // decision d'authentification : c'est un verdict d'integrite de chaine,
            // rendu en bloc a la fin du parcours.
            // LE TEMOIN EST DANS CE FICHIER : `verifieEmpreinte()` et `verifieAncre()`
            // utilisent `hash_equals`, parce qu'elles RECOIVENT une empreinte en
            // parametre. (Les numeros de ligne qu'on citait ici s'etaient perimes :
            // on cite les fonctions, audit n°2 L8-13.)
            // ⚠ CE QUE CETTE EXEMPTION NE DIT PAS : elle ne dit rien de la solidite de
            // la chaine ni de la cle qui la signe. Elle ne couvre que l'absence de
            // canal temporel sur CETTE comparaison.
            // nosemgrep: rw-php-equals-on-hash
            if ($erreur === null && $l->prev_hash !== $tete) {
                $erreur = [
                    'id' => (int) $l->id,
                    'type' => 'CHAINON_ROMPU',
                    'attendu' => $this->abrege($tete),
                    'trouve' => $this->abrege((string) $l->prev_hash),
                ];
            }

            if ($erreur === null && ! $this->verifieEmpreinte(
                (string) $l->self_hash, (string) $l->prev_hash,
                (int) $l->user_id, (string) $l->action, (int) $l->ts, (int) $l->id
            )) {
                $erreur = [
                    'id' => (int) $l->id,
                    'type' => 'EMPREINTE_ALTEREE',
                    'attendu' => $this->abrege($this->empreinte(
                        (string) $l->prev_hash, (int) $l->user_id,
                        (string) $l->action, (int) $l->ts
                    )),
                    'trouve' => $this->abrege((string) $l->self_hash),
                ];
            }

            $tete = (string) $l->self_hash;
        }

        return [
            'total' => $total,
            'scellees' => $scellees,
            'orphelines' => $orphelines,
            'tete' => $scellees > 0 ? $this->abrege($tete) : null,
            'erreur' => $erreur,
            'aSceller' => $aSceller,
            'purgees_jusqua' => $depart,
        ];
    }

    /** La derniere ancre de purge, ou `null` (aucune purge, ou table absente). */
    private function derniereAncre(): ?object
    {
        try {
            return DB::table('user_logs_anchors')
                ->orderByDesc('purged_through_id')->orderByDesc('id')
                ->first(['purged_through_id', 'head_hash', 'anchor_hash']);
        } catch (\Throwable) {
            // Table absente (migration 072 non jouee) : aucune purge ancree.
            return null;
        }
    }

    /**
     * Signature d'une ancre. Le message a TROIS champs (`PURGE|id|tete`), une
     * ligne en a quatre : une signature de ligne ne peut pas servir d'ancre.
     * Meme formule que `audit_chain.signature_ancre` cote Python.
     */
    public function signatureAncre(int $jusqua, string $tete): string
    {
        return hash_hmac('sha256', implode('|', ['PURGE', (string) $jusqua, $tete]), $this->cleVerification());
    }

    private function verifieAncre(object $ancre): bool
    {
        return hash_equals(
            $this->signatureAncre((int) $ancre->purged_through_id, (string) $ancre->head_hash),
            (string) $ancre->anchor_hash
        );
    }

    /**
     * Lignes hors chaine (`self_hash` NUL) : le MEME predicat que `parcourt()`,
     * sans parcourir la table. L'ecran l'affiche ; il etait fige dans le
     * catalogue (« 1484 », mesure du 2026-09-05) et aurait menti au premier
     * ecart.
     */
    public function nombreHorsChaine(): int
    {
        return DB::table('user_logs')->whereNull('self_hash')->count();
    }

    /**
     * Une cle HMAC est-elle configuree ? Sans elle, rien n'est scelle et la
     * page le DIT (audit n°2, L3-15).
     */
    public function cleConfiguree(): bool
    {
        return $this->cle() !== null;
    }

    /** Le verdict d'integrite, sans rien ecrire. */
    public function verifie(): array
    {
        $p = $this->parcourt();

        return [
            'integre' => $p['erreur'] === null,
            'total' => $p['total'],
            'scellees' => $p['scellees'],
            'orphelines' => $p['orphelines'],
            'tete' => $p['tete'],
            'erreur' => $p['erreur'],
            'purgees_jusqua' => $p['purgees_jusqua'],
            // Aucune cle configuree : la verification relit les lignes signees
            // par la constante publique, mais ce verdict ne prouve alors RIEN
            // contre qui ecrit en base. On le DIT au lieu de le taire (L3-15).
            'cle_par_defaut' => $this->cle() === null,
        ];
    }

    /**
     * ⛔ NE SCELLE PLUS RIEN — arbitrage E-415 du 2026-09-05.
     *
     * ══ POURQUOI CETTE METHODE N'ECRIT PLUS ────────────────────────────────
     *
     * Mesure du 2026-09-05 14:39 : 6272 lignes, 4788 scellees, 1484 nues, et
     * **4788 `prev_hash` DISTINCTS** parmi les scellees — la chaine est INTACTE.
     *
     * Les 1484 nues portent un `prev_hash` NUL, toutes. Elles sont hors chaine
     * PAR CONSTRUCTION : la tete se calcule en les sautant, ici comme dans le
     * legacy (`SELECT self_hash … WHERE self_hash IS NOT NULL ORDER BY id DESC`).
     *
     *     id 1  prev=GENESIS    self=d36ccba57
     *     id 2  prev=(null)     self=(NULL)      <- nue
     *     id 3  prev=d36ccba57  self=5a070372c   <- reprend id=1, SAUTE id=2
     *
     * **Les y remettre exige de reecrire le `prev_hash` des 4788 autres**, donc
     * de detruire la seule propriete que la chaine apporte. Les deux sceleurs du
     * depot etaient deux impasses :
     *
     *     le LEGACY   avance sa tete, casse a la 1re scellee qui suit, et STOPPE
     *     ce PORTAGE  posait 1484 `prev_hash` IDENTIQUES, et le `whereNull` qui
     *                 l'accompagnait interdisait la reprise — CASSE **ET** BLOQUE
     *
     * ⚠ Le commentaire qui justifiait le non-avancement de la tete citait un
     * comportement REEL (`audit_log_raw`) a l'appui du MAUVAIS objet : son
     * homologue est `audit_seal.php`, qui scelle en lot, pas l'inserteur qui
     * ecrit une ligne a la fois.
     *
     * ══ LE VRAI REMEDE EST AILLEURS, ET IL EST POSE ───────────────────────
     *
     * `backend/audit_chain.py` (v1.45.0) : 11 sites d'insertion nue repris,
     * compte restant **0**. On a cesse d'en fabriquer. Les 1484 restent, et le
     * DIRE est plus honnete que de leur donner un faux chainage.
     *
     * ══ FORME ─────────────────────────────────────────────────────────────
     *
     * L'ecriture n'est pas mise derriere un drapeau : elle est RETIREE. Une
     * garde par construction ne depend pas de la justesse de l'instrument qui
     * la verifierait, ni de la vigilance de qui relira ce fichier.
     *
     * @return array l'etat de la chaine, et le motif du refus
     */
    public function scelle(bool $simulation): array
    {
        $p = $this->parcourt();

        return [
            'simulation' => $simulation,
            'total' => $p['total'],
            'orphelines' => $p['orphelines'],
            'scellees' => 0,
            'scellement_possible' => false,
            'motif' => 'audit.scellement_impossible',
            'arret_sur_incoherence' => $p['erreur'] !== null,
            'erreur' => $p['erreur'],
            'tete' => $p['tete'],
        ];
    }

    /* ═══ Empreintes — la formule du legacy, au caractere pres ══════════════ */

    /**
     * Ajoute une ligne au journal, EN CHAINANT — l'ecrivain canonique.
     *
     * ══ POURQUOI CETTE METHODE, ET POURQUOI AVEC UN VERROU ────────────────
     *
     * ✅ LES TROIS COPIES SONT MIGREES — mesure du 2026-09-05 15:37,
     * commentaires DEPOUILLES :
     *
     *     ComptesController       lit la tete : non   delegue : OUI
     *     PermissionsController   lit la tete : non   delegue : OUI
     *     ServeursController      lit la tete : non   delegue : OUI
     *     JournalAudit (temoin)   lit la tete : OUI   verrou : OUI
     *
     * ⚠ Ce paragraphe annoncait « trois copies restent a migrer ». Il est reste
     * VRAI plusieurs jours puis FAUX sans qu'aucun commit ne le touche — et une
     * session s'appretait a refaire le travail sur sa foi. **Un avertissement
     * qui survit a sa cause envoie refaire ce qui est fait.**
     *
     * ⚠ CE DOCBLOC PORTAIT SA PROPRE MISE EN GARDE ET S'Y EST FAIT PRENDRE.
     *
     * Trois paragraphes le concluaient encore le 2026-09-07 : « Reste
     * `MotDePasse`, ecriture NUE et ASSUMEE », « LES TROIS COPIES EXISTANTES
     * OMETTENT LE VERROU », et « **Les trois copies restent a migrer** — ce
     * n'est pas fait ici, et c'est declare ». **Les trois etaient faux, et le
     * dernier contredisait le tableau vingt lignes plus haut, dans le meme
     * commentaire.** Remesure du 2026-09-07 21:55 :
     *
     *     ComptesController      INSERT direct dans user_logs : 0   ->ajoute( : :93
     *     PermissionsController  INSERT direct dans user_logs : 0   ->ajoute( : :70
     *     ServeursController     INSERT direct dans user_logs : 0   ->ajoute( : :141
     *     MotDePasse             INSERT direct dans user_logs : 0   ->ajoute( : :591
     *     temoin : 295 fichiers .php suivis sous laravel/ lus
     *     ecrivains du journal : 9   (le compte BRUT de `->ajoute(` est 11 ; deux
     *     sont des HOMONYMES qui ajoutent un SERVEUR — ServeursController:77 et
     *     Serveurs.php:457. J'avais publie « 11 » en listant les neuf bons : le
     *     nombre et la liste se contredisaient dans le meme message.)
     *
     * Leur seule mention de `self_hash` est desormais une PROSE DE DOCBLOC qui
     * decrit ce qu'elles faisaient avant. **Un motif qui cherche `self_hash`
     * pour trouver un ecrivain trouve donc le recit de sa disparition** — c'est
     * un faux positif qui alarme, et il fallait compter les `insert`.
     *
     * ══ ET LE VERROU, LUI, EST BIEN ICI ──────────────────────────────────────
     *
     * `DB::transaction` + `lockForUpdate()` ci-dessous, comme le legacy le fait
     * avec `FOR UPDATE` (`adm/includes/audit_log.php:107-116`). Il n'est pas
     * decoratif : **deux ecritures concurrentes qui lisent la meme tete
     * produisent deux lignes portant le MEME `prev_hash`, donc une chaine
     * FOURCHUE**, que `verifie()` signalera comme rompue sans pouvoir dire
     * laquelle des deux branches est la bonne. Il n'y a plus qu'un ecrivain a
     * proteger, et c'est celui-ci.
     *
     * ══ NE PAS CONFONDRE CETTE METHODE AVEC `scelle()` ───────────────────────
     *
     * `scelle()` rend `scellement_possible => false`, et une session en a
     * conclu le 2026-09-07 que « le portage ne porte pas le scellement ».
     * **Ce sont deux operations differentes :**
     *
     *     ajoute()   sceller A L'INSERTION      PORTE, c'est cette methode
     *     scelle()   sceller RETROACTIVEMENT    impossible PAR CONSTRUCTION
     *
     * Le second n'est pas une lacune : `backend/audit_chain.py` en porte la
     * demonstration — remettre les 1484 lignes nues dans la chaine exigerait de
     * reecrire le `prev_hash` des 4787 scellees, c'est-a-dire de detruire la
     * seule propriete que la chaine apporte. **Une methode qui rend « impossible »
     * peut declarer une impossibilite JUSTE ; sa valeur de retour ne dit pas si
     * la capacite est portee.**
     *
     * ══ UN ECHEC N'A PAS LE MEME SENS SELON LA TRANSACTION ───────────────────
     *
     * Appelee DANS une transaction, elle LEVE : le geste ne doit pas etre valide
     * sans sa trace, et un interblocage a de toute facon deja tout annule. Hors
     * transaction, le geste est deja fait : l'echec est journalise et rendu.
     *
     * @return bool la ligne est-elle ecrite ?
     */
    public function ajoute(int $auteur, string $action): bool
    {
        $action = mb_substr($action, 0, 255);
        $partagee = DB::transactionLevel() > 0;

        /*
         * ══ SANS CLE, ON TRACE SANS SCELLER (audit n°2, L3-15) ═════════════
         *
         * Sans `AUDIT_HMAC_KEY` ni `SECRET_KEY`, la chaine etait signee par la
         * constante PUBLIQUE `rootwarden-audit-default` : une signature que
         * n'importe qui recalcule, donc une integrite affichee et nulle. La
         * ligne est desormais ecrite HORS CHAINE (empreintes nulles) — la trace
         * du geste n'est pas perdue, le compteur « hors chaine » la montre —
         * et l'absence de cle se journalise en CRITIQUE a chaque ecriture.
         */
        if ($this->cle() === null) {
            \Illuminate\Support\Facades\Log::critical(
                'journal d\'audit : aucune cle HMAC (AUDIT_HMAC_KEY, SECRET_KEY) — ligne ecrite SANS scellement'
            );
        }

        try {
            DB::transaction(function () use ($auteur, $action): void {
                $ts = time();
                $ligne = [
                    'user_id' => $auteur,
                    'action' => $action,
                    // `created_at` est pose PAR LA BASE depuis `$ts`, comme le fait
                    // `backend/audit_chain.py` : `parcourt()` relit
                    // `UNIX_TIMESTAMP(created_at)` dans le fuseau de la SESSION
                    // MySQL. Un `date()` PHP l'ecrivait dans le fuseau de PHP : des
                    // que les deux different, l'empreinte ne se reverifie plus.
                    // `FROM_UNIXTIME` rend l'aller-retour exact quel que soit le
                    // fuseau de l'un ou de l'autre. `$ts` est un entier.
                    'created_at' => DB::raw('FROM_UNIXTIME(' . (int) $ts . ')'),
                ];
                if ($this->cle() !== null) {
                    // Le compte D'ABORD : la cle etrangere le verrouillera de
                    // toute facon a l'insertion. Pris apres le verrou du journal,
                    // il croiserait une transaction qui modifie ce compte puis
                    // trace son geste : interblocage a chaque fois.
                    $this->litSiTable(static fn () => DB::table('users')
                        ->where('id', $auteur)->sharedLock()->value('id'));
                    $tete = $this->teteSousVerrou();
                    $ligne['prev_hash'] = $tete;
                    $ligne['self_hash'] = $this->empreinte($tete, $auteur, $action, $ts);
                }
                DB::table('user_logs')->insert($ligne);
            }, self::TENTATIVES);
        } catch (\Throwable $e) {
            \Illuminate\Support\Facades\Log::error('journal d\'audit : ecriture impossible', [
                'auteur' => $auteur,
                'erreur' => $e->getMessage(),
            ]);
            if ($partagee) {
                throw $e;
            }

            return false;
        }

        return true;
    }

    /**
     * `prev_hash` de la prochaine ligne. Prend d'abord le verrou commun, tenu
     * jusqu'a la fin de la transaction.
     *
     * Aucune ligne scellee : la derniere purge a tout emporte, et la chaine
     * reprend a la tete que son ancre a gardee. Lectures `FOR UPDATE` : dans une
     * transaction deja commencee, une lecture simple rendrait une tete perimee.
     */
    private function teteSousVerrou(): string
    {
        $this->litSiTable(static fn () => DB::table('audit_chain_settings')
            ->where('name', self::VERROU)->lockForUpdate()->value('value'));

        return (string) (DB::table('user_logs')->whereNotNull('self_hash')
            ->orderByDesc('id')->lockForUpdate()->value('self_hash')
            ?: $this->litSiTable(static fn () => DB::table('user_logs_anchors')
                ->orderByDesc('purged_through_id')->orderByDesc('id')
                ->lockForUpdate()->value('head_hash'))
            ?: self::GENESE);
    }

    /**
     * Une table ABSENTE (migration pas encore jouee) vaut `null` ; toute autre
     * erreur remonte. Avaler un interblocage ferait ecrire sur une mauvaise tete.
     */
    private function litSiTable(\Closure $lecture): mixed
    {
        try {
            return $lecture();
        } catch (\Illuminate\Database\QueryException $e) {
            if ((string) $e->getCode() === '42S02' || str_contains($e->getMessage(), 'no such table')) {
                return null;
            }
            throw $e;
        }
    }

    public function empreinte(string $precedent, int $utilisateur, string $action, int $ts): string
    {
        return hash_hmac('sha256', implode('|', [$precedent, (string) $utilisateur, $action, (string) $ts]), $this->cleVerification());
    }

    /**
     * Accepte l'empreinte HMAC (format courant) OU, pour les SEULES lignes
     * scellees avant le passage au HMAC, le SHA-256 nu du legacy.
     *
     * ══ LE REPLI ETAIT OUVERT A TOUTE LIGNE (audit n°2, L5-02 / L8-01) ═══
     *
     * Le SHA-256 nu se calcule SANS la cle. Accepte pour n'importe quelle
     * ligne, il permettait a qui ecrit dans `user_logs` de reecrire une ligne
     * puis de reforger toute la suite : `verifie()` rendait « integre ». Il
     * est desormais borne aux lignes d'identifiant <= `borneSha256()`, figee
     * par la migration 071 (l'identifiant le plus haut au moment du
     * deploiement). Une ligne posterieure ne passe plus que par le HMAC.
     *
     * Et une reecriture des lignes anciennes ne passe pas non plus : la
     * premiere ligne HMAC qui suit la borne porte dans son `prev_hash` la tete
     * d'origine, et la reforger demande la cle.
     */
    public function verifieEmpreinte(string $stockee, string $precedent, int $utilisateur, string $action, int $ts, int $id): bool
    {
        if (hash_equals($this->empreinte($precedent, $utilisateur, $action, $ts), $stockee)) {
            return true;
        }

        if ($id > $this->borneSha256()) {
            return false;
        }

        return hash_equals(
            hash('sha256', implode('|', [$precedent, (string) $utilisateur, $action, (string) $ts])),
            $stockee
        );
    }

    /**
     * Le plus grand identifiant qui peut encore porter un SHA-256 nu.
     *
     * `AUDIT_SHA256_MAX_ID` (configuration) l'emporte : c'est la seule forme
     * qu'un attaquant qui n'ecrit QU'EN BASE ne peut pas deplacer. A defaut,
     * la valeur figee par la migration 071 dans `audit_chain_settings`. Table
     * ou ligne absente : 0, aucun repli — l'echec est ferme et bruyant (les
     * lignes legacy seraient signalees), jamais silencieux.
     */
    public function borneSha256(): int
    {
        if ($this->borneSha256 === null) {
            $configuree = config('rootwarden.audit.sha256_max_id');
            if (is_numeric($configuree)) {
                $this->borneSha256 = max(0, (int) $configuree);
            } else {
                try {
                    $valeur = DB::table('audit_chain_settings')
                        ->where('name', 'sha256_legacy_max_id')->value('value');
                    $this->borneSha256 = is_numeric($valeur) ? max(0, (int) $valeur) : 0;
                } catch (\Throwable) {
                    $this->borneSha256 = 0;
                }
            }
        }

        return $this->borneSha256;
    }

    /**
     * `AUDIT_HMAC_KEY` si elle existe, `SECRET_KEY` sinon — l'ordre exact du
     * legacy (`adm/includes/audit_log.php:44-58`), repris par
     * `backend/audit_chain.py`. `null` quand aucune n'est configuree : il n'y
     * a alors AUCUNE cle, et l'ecriture refuse de sceller (voir `ajoute`).
     */
    private function cle(): ?string
    {
        if ($this->cleHmac === null) {
            $dediee = (string) config('rootwarden.audit.cle_hmac', '');
            $this->cleHmac = $dediee !== '' ? $dediee : (string) config('rootwarden.secret_key', '');
        }

        return $this->cleHmac === '' ? null : $this->cleHmac;
    }

    /**
     * La cle de VERIFICATION. Sans cle configuree, la constante historique
     * `rootwarden-audit-default` : les lignes deja signees avec elle restent
     * relisibles (decision retrocompatible), mais `verifie()` le signale par
     * `cle_par_defaut`. Elle ne sert plus jamais a SCELLER.
     */
    private function cleVerification(): string
    {
        return $this->cle() ?? self::CLE_HISTORIQUE;
    }

    private function abrege(string $empreinte): string
    {
        return mb_substr($empreinte, 0, 16) . '…';
    }
}
