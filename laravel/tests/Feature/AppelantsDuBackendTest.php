<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

/**
 * QUI, DANS LE PORTAGE, CONSOMME UN VERDICT — ET L'A-T-ON REGARDÉ ?
 *
 * `InventaireDesGardesTest` relève ce que chaque route DÉCLARE. Celui-ci est son
 * complément exact : il relève ce que chaque APPELANT SUPPOSE.
 *
 * ── POURQUOI CE FICHIER NE JUGE RIEN ─────────────────────────────────────────
 *
 * PHP ne sait pas analyser du JavaScript. Lui faire deviner la syntaxe à
 * l'expression régulière reviendrait à réécrire un analyseur — et ce chantier a
 * déjà payé cette faute deux fois : `Navigation.php` compté 32 pour 33, et les
 * jobs de la CI comptés 14 pour 13 parce qu'une classe de caractères oubliait le
 * tiret bas.
 *
 * Le jugement vient donc de `tests/Outils/analyse-appelants.mjs`, qui lit le
 * JavaScript avec `acorn` — le même analyseur que Node. Ce test-ci ne fait
 * qu'une chose : **détecter qu'un fichier a changé depuis le dernier examen**,
 * et nommer la commande à rejouer.
 *
 *     NODE_PATH=/usr/share/nodejs node laravel/tests/Outils/analyse-appelants.mjs \
 *         laravel/public/js --instantane > laravel/tests/Outils/appelants.instantane.json
 *
 * ── CE QU'IL ATTRAPE, ET POURQUOI C'EST SUFFISANT ────────────────────────────
 *
 * Un appelant neuf est de deux sortes :
 *   - il passe par le helper du fichier  → il HÉRITE de son contrôle. Sûr par
 *     construction, et le fichier change quand même : on regarde ;
 *   - il écrit son propre `fetch`        → c'est le cas dangereux, et le fichier
 *     change forcément.
 * Dans les deux cas l'empreinte bouge. **Il n'existe pas de troisième cas.**
 *
 * ── ET IL EST BRUYANT, C'EST ASSUMÉ ──────────────────────────────────────────
 *
 * Toute modification d'un fichier JS le fait rougir, y compris un commentaire.
 * C'est le prix d'une mesure SOLIDE : la seule façon de réduire le bruit serait
 * de ne hacher que « les lignes qui comptent », c'est-à-dire de décider en PHP
 * ce qui compte dans du JavaScript — la faute qu'on vient d'écarter.
 *
 * Le rougissement n'accuse personne : il dit « ce fichier n'a pas été relu par
 * l'analyseur depuis qu'il a changé ». Rafraîchir l'instantané est le geste, et
 * le regarder est la raison d'être du geste.
 */
class AppelantsDuBackendTest extends TestCase
{
    private const INSTANTANE = __DIR__ . '/../Outils/appelants.instantane.json';

    private const DOSSIER_JS = __DIR__ . '/../../public/js';

    /** @return array<string,mixed> */
    private function instantane(): array
    {
        $brut = @file_get_contents(self::INSTANTANE);

        $this->assertNotFalse($brut, 'Instantané absent : ' . self::INSTANTANE);

        $donnees = json_decode($brut, true);

        // Un instantané illisible doit ARRÊTER le test, pas le laisser continuer
        // sur un tableau vide — un relevé vide se lit « aucun appelant fautif »,
        // qui est la conclusion la plus dangereuse.
        $this->assertIsArray($donnees, 'Instantané illisible (JSON invalide)');

        return $donnees;
    }

    #[Test]
    public function chaque_fichier_javascript_figure_dans_l_instantane(): void
    {
        $empreintes = $this->instantane()['empreintes'] ?? [];
        $absents    = [];

        foreach ($this->fichiersJs() as $nom => $_chemin) {
            if (! array_key_exists($nom, $empreintes)) {
                $absents[] = $nom;
            }
        }

        $this->assertSame([], $absents,
            "Des fichiers JavaScript n'ont JAMAIS été examinés par l'analyseur.\n"
            . "Un fichier neuf peut porter un appelant qui ne lit aucun verdict.\n"
            . 'Rejouer : ' . $this->commande() . "\n"
            . 'Absents : ' . implode(', ', $absents));
    }

    #[Test]
    public function l_instantane_ne_nomme_aucun_fichier_disparu(): void
    {
        $connus    = $this->fichiersJs();
        $fantomes  = [];

        foreach (array_keys($this->instantane()['empreintes'] ?? []) as $nom) {
            if (! isset($connus[$nom])) {
                $fantomes[] = $nom;
            }
        }

        // Une attente qui ne porte sur rien passe toujours.
        $this->assertSame([], $fantomes,
            'L\'instantané nomme des fichiers qui n\'existent plus : ' . implode(', ', $fantomes));
    }

    #[Test]
    public function aucun_fichier_n_a_change_depuis_le_dernier_examen(): void
    {
        $empreintes = $this->instantane()['empreintes'] ?? [];
        $modifies   = [];

        foreach ($this->fichiersJs() as $nom => $chemin) {
            if (! isset($empreintes[$nom])) {
                continue; // déjà dit par le premier test
            }

            $reelle = substr(hash('sha256', (string) file_get_contents($chemin)), 0, 16);

            if ($reelle !== $empreintes[$nom]) {
                $modifies[$nom] = "attendu {$empreintes[$nom]}, trouvé {$reelle}";
            }
        }

        $this->assertSame([], $modifies,
            "CE ROUGE N'ACCUSE PERSONNE : il dit « ce fichier n'a pas été relu par\n"
            . "l'analyseur depuis qu'il a changé ».\n\n"
            . "C'est le moment de regarder si un appelant neuf consomme un verdict sans le\n"
            . "lire. Rejouer l'analyseur, LIRE sa sortie, puis rafraîchir l'instantané dans\n"
            . "le même commit que la modification :\n"
            . '  ' . $this->commande() . "\n"
            . json_encode($modifies, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    #[Test]
    public function les_appelants_a_examiner_sont_ceux_qui_ont_ete_qualifies(): void
    {
        /*
         * Les cinq sites que l'analyseur ne peut pas dédouaner tout seul, et qui
         * ont été lus un par un. Le détail de chaque verdict est dans
         * `docs/migration/QA-APPELANTS.md` ; ici on tient seulement le FAIT qu'ils
         * sont cinq et lesquels — pour qu'un sixième ne puisse pas apparaître
         * sans que quelqu'un le nomme.
         */
        $attendus = [
            // `cles-ssh.js:189` A DISPARU DE CETTE LISTE LE 2026-08-27, et c'est
            // le mécanisme entier qui a fonctionné : le fichier a changé, le
            // déclencheur a rougi, on a REGARDÉ, et le changement était la
            // fermeture d'E-189 — le préflight de déploiement de clés teste
            // désormais `d.success !== true` au lieu du seul statut HTTP.
            //
            // Une liste qui se raccourcit se relit aussi attentivement qu'une
            // liste qui s'allonge : un site qui sort peut être corrigé, ou
            // simplement devenu invisible à l'analyseur.
            /*
             * K4, ajoute le 2026-09-07. `[ignore]` est le verdict JUSTE et non un
             * defaut : `declenche()` ne vise PAS la passerelle mais
             * `POST /cles-ssh/deployer`, une route DU PORTAGE qui exige le
             * preflight cote serveur avant de relayer.
             *
             * *Viser `/api/gateway/deploy` d'ici rendrait ce garde contournable
             * d'un clic — c'est exactement ce que fait le legacy.* L'analyseur
             * cherche des chemins de passerelle ; il a raison de ne pas en trouver.
             */
            // 491 -> 495 le 2026-11-02 : liste « sans cle » ajoutee au preflight,
            // plus haut. Site RELU : `declenche()` inchange.
            // 495 -> 493 le 2026-11-15 : lien vers les comptes distants rendu
            // interne, plus haut. Site RELU : `declenche()` inchange.
            // 493 -> 511 le 2026-12-17 (JS-4) : la selection du panneau est
            // figee a l'ouverture, plus haut. Site RELU : `declenche()` vise
            // toujours la route du portage, il envoie la selection FIGEE.
            /*
             * `cles-ssh.js:511` EST SORTI de cette liste (audit n°2, L6-21), et
             * c'est une CORRECTION : `declenche()` lit desormais
             * `rep.ok && d.success === true`. `CompteEnVigueur` redirige un
             * compte suspendu vers la page de connexion en 200 : `rep.ok` seul
             * y lisait un deploiement reussi.
             */
            // 73 -> 72 (audit n°2, L6-05) : les substitutions passent par
            // RW.remplit, plus haut. Site RELU : `appelle()` inchange.
            'journal-audit.js:72',
            /*
             * `liste-blanche-cve.js:59` et `planification-cve.js:204` SONT SORTIS
             * de cette liste le 2026-12-17 (audit 2026-11-24, JS-6), et c'est
             * une CORRECTION, pas un site devenu invisible : `envoie()` exige
             * desormais `success === true`. Le raisonnement qui les y gardait —
             * « `r.ok` suffit, le controleur porte un vrai statut sur chaque
             * refus » — oubliait le refus qui ne vient PAS du controleur : une
             * session expiree servait la page de connexion en 200, et `r.ok`
             * annoncait une entree posee, une planification creee.
             */
            // 78 -> 84 (audit n°2, L6-22) : `charge()` porte desormais un
            // numero de chargement, plus haut. Site RELU : meme route Laravel,
            // meme lecture de `rep.ok`.
            'planification-cve.js:83',    // route Laravel
            /*
             * 2026-11-24 — le detail CVE n'est plus dans la page (85 133 findings
             * y epuisaient les 128 Mo de PHP) : il arrive par page.
             * `scan-cve.js:90` est ce NOUVEAU site, `charge()`, vers
             * `GET /scan-cve/{machine}/findings`. Lu et qualifie : route Laravel,
             * dont chaque refus porte un statut (404 hors perimetre, 422 filtre
             * hors liste) ; le script lit `rep.ok` et dit l'echec dans le tableau.
             * Il envoie `Accept: application/json` : une session expiree lui rend
             * 401 (JS-6), pas la page de connexion en 200.
             *
             * La comparaison, inchangee : 722 -> 775 sous l'ajout de #16, puis
             * 775 -> 778 (deux commentaires de JS-6 plus haut). Site RELU.
             * 805 -> 842 : l'annonce de fin de scan et les correctifs Debian sont
             * ajoutes plus haut. Site RELU : la comparaison est inchangee.
             */
            'scan-cve.js:90',             // route Laravel
            'scan-cve.js:842',            // route Laravel
        ];

        $reels = array_map(
            fn (array $a) => $a['fichier'] . ':' . $a['ligne'],
            $this->instantane()['a_examiner'] ?? [],
        );

        sort($attendus);
        sort($reels);

        $this->assertSame($attendus, $reels,
            "La liste des appelants à examiner a changé.\n"
            . "Un site qui APPARAÎT n'a jamais été qualifié ; un site qui DISPARAÎT l'a été\n"
            . "par un changement de code qu'il faut relire. Voir docs/migration/QA-APPELANTS.md.");
    }

    #[Test]
    public function le_compte_des_verdicts_se_reconstitue(): void
    {
        /*
         * UN TOTAL QU'ON NE SAIT PAS RECONSTITUER N'EST PAS UN TOTAL.
         *
         * L'analyseur classe chaque appel dans exactement un verdict. Si la somme
         * des verdicts n'égale plus le nombre d'appels, c'est qu'une famille
         * d'appels sort du classement **sans être comptée nulle part** — et un
         * appel non classé est un appel exonéré.
         *
         * Ce n'est pas une hypothèse : c'était le cas d'un fichier JavaScript
         * devenu illisible. Son entrée partait sans verdict, donc elle
         * n'apparaissait ni dans la liste à examiner ni dans aucun total, et ses
         * appels disparaissaient en silence. Mesuré le 2026-08-28 sur une copie :
         * **59 appels devenaient 54**, et rien ne le disait.
         */
        $totaux = $this->instantane()['totaux'] ?? [];

        $this->assertNotSame([], $totaux, "l'instantané ne porte aucun total");

        $somme = 0;
        foreach ($totaux as $cle => $valeur) {
            if ($cle !== 'fichiers' && $cle !== 'appels') {
                $somme += (int) $valeur;
            }
        }

        $this->assertSame((int) $totaux['appels'], $somme,
            "La somme des verdicts ne reconstitue pas le nombre d'appels : "
            . "{$somme} contre {$totaux['appels']}.\n"
            . "Une famille d'appels sort du classement sans être comptée — "
            . "et un appel non classé est un appel EXONÉRÉ.\n"
            . json_encode($totaux));
    }

    #[Test]
    public function aucun_fichier_javascript_n_est_devenu_illisible(): void
    {
        /*
         * Le cas le plus urgent à regarder, pas le plus discret. Un fichier que
         * l'analyseur ne sait plus lire n'a plus AUCUN appelant dans le relevé :
         * tous sont exonérés d'un coup, et le relevé reste plausible.
         *
         * Cette assertion double celle de la liste figée — qui rougirait aussi,
         * l'entrée `illisible` y entrant désormais. Deux assertions pour une
         * propriété, parce que celle-ci NOMME la cause au lieu de la faire
         * deviner.
         */
        $illisibles = array_values(array_filter(
            $this->instantane()['a_examiner'] ?? [],
            fn (array $a) => ($a['verdict'] ?? '') === 'illisible',
        ));

        $this->assertSame([], $illisibles,
            "Des fichiers JavaScript ne sont plus analysables — leurs appelants "
            . "ont DISPARU du relevé, ils n'y sont pas 'sans défaut' :\n"
            . json_encode($illisibles, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    /** @return array<string,string> nom => chemin */
    private function fichiersJs(): array
    {
        $table = [];

        foreach (glob(self::DOSSIER_JS . '/*.js') ?: [] as $chemin) {
            $table[basename($chemin)] = $chemin;
        }

        ksort($table);

        return $table;
    }

    private function commande(): string
    {
        return 'NODE_PATH=/usr/share/nodejs node laravel/tests/Outils/analyse-appelants.mjs '
            . 'laravel/public/js --instantane > laravel/tests/Outils/appelants.instantane.json';
    }
}
