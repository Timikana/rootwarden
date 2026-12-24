<?php

namespace Tests\Feature;

use Illuminate\Routing\Route;
use Illuminate\Support\Facades\Route as Routeur;
use PHPUnit\Framework\Attributes\Test;
use Tests\Support\TableDesGardes;
use Tests\TestCase;

/**
 * L'INVENTAIRE DES GARDES : ce que chaque route DECLARE, compare au releve figé.
 *
 * Ce fichier ne fait tourner aucune requete. Il compare deux listes : celle que
 * le routeur porte, et celle que `TableDesGardes` a figée. Sa raison d'etre est
 * la classe de defaut la plus couteuse du chantier — « la garde est sur la
 * PAGE, pas sur la REQUETE » — releve trois fois dans trois modules
 * differents : une route ajoutee hors du groupe authentifie, une garde retiree,
 * un commentaire qui annonce un acces plus strict que le code.
 *
 * Aucune de ces trois n'aurait ete vue par un test qui se contente de verifier
 * que les pages connues refusent bien. Ce qu'il faut mesurer, c'est
 * l'ENSEMBLE : toute route du portage est soit dans le releve authentifie, soit
 * dans la liste publique motivee. Il n'y a pas de troisieme cas.
 */
class InventaireDesGardesTest extends TestCase
{
    /** Les gardes du portage, par opposition a celles du cadre. */
    private const NOTRES = ['session.authentifiee', 'role', 'perm'];

    /**
     * La pile du groupe authentifie, DANS CET ORDRE (audit n°2, M135 et M136).
     * `NOTRES` ne connait que `session.authentifiee`, `role` et `perm` : retirer
     * `session.revoquee` ou `mot.de.passe.a.changer` du groupe laissait la
     * suite verte.
     */
    private const PILE_AUTHENTIFIEE = ['memorisation', 'session.authentifiee', 'compte.en.vigueur',
        'session.revoquee', 'mot.de.passe.a.changer'];

    #[Test]
    public function chaque_route_authentifiee_porte_toute_la_pile_dans_l_ordre(): void
    {
        $vues = 0;
        /** @var Route $route */
        foreach (Routeur::getRoutes() as $route) {
            $pile = array_values(array_filter($route->gatherMiddleware(), 'is_string'));
            if (! in_array('session.authentifiee', $pile, true)) {
                continue;
            }
            $vues++;
            $nom = implode('|', $route->methods()) . ' ' . $route->uri();
            $presentes = array_values(array_intersect($pile, self::PILE_AUTHENTIFIEE));

            $this->assertSame(self::PILE_AUTHENTIFIEE, $presentes, "pile incomplete ou desordonnee sur $nom");
        }

        // Temoin : le releve authentifie n'est pas vide, la boucle a mesure.
        $this->assertSame(count(TableDesGardes::authentifiees()), $vues);
    }

    #[Test]
    public function aucune_route_n_echappe_au_releve(): void
    {
        $manquantes = [];

        foreach ($this->routesDuPortage() as $cle => $gardes) {
            if (! isset($this->releveAuthentifie()[$cle]) && ! isset(TableDesGardes::publiques()[$cle])) {
                $manquantes[$cle] = $gardes === [] ? '(AUCUNE GARDE)' : implode(',', $gardes);
            }
        }

        $this->assertSame([], $manquantes,
            "Des routes ne figurent dans AUCUNE des deux listes de TableDesGardes.\n"
            . "Une route neuve doit y etre inscrite dans le meme commit que sa declaration.\n"
            . 'Trouve : ' . json_encode($manquantes, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    #[Test]
    public function le_releve_ne_nomme_aucune_route_disparue(): void
    {
        $connues  = $this->routesDuPortage();
        $fantomes = [];

        foreach (array_keys($this->releveAuthentifie()) as $cle) {
            if (! isset($connues[$cle])) {
                $fantomes[] = $cle;
            }
        }

        foreach (array_keys(TableDesGardes::publiques()) as $cle) {
            if (! isset($connues[$cle])) {
                $fantomes[] = $cle;
            }
        }

        $this->assertSame([], $fantomes,
            "Le releve nomme des routes qui n'existent plus. Une attente qui ne "
            . "porte sur rien passe toujours : elle doit etre retiree ou corrigee.\n"
            . 'Trouve : ' . implode(', ', $fantomes));
    }

    #[Test]
    public function chaque_route_authentifiee_declare_exactement_les_gardes_relevees(): void
    {
        $connues   = $this->routesDuPortage();
        $divergent = [];

        foreach ($this->releveAuthentifie() as $cle => $attendues) {
            $reelles = $connues[$cle] ?? null;

            if ($reelles === null) {
                continue; // deja dit par le test des routes disparues
            }

            $attenduComplet = array_merge(['session.authentifiee'], $attendues);

            if ($reelles !== $attenduComplet) {
                $divergent[$cle] = [
                    'attendu' => implode(',', $attenduComplet),
                    'declare' => implode(',', $reelles) ?: '(AUCUNE)',
                ];
            }
        }

        $this->assertSame([], $divergent,
            "Des gardes declarees different du releve figé.\n"
            . "Si le changement est VOULU, corriger TableDesGardes dans le meme commit "
            . "et dire pourquoi dans son message. Sinon, c'est une regression d'acces.\n"
            . json_encode($divergent, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
    }

    #[Test]
    public function chaque_route_publique_est_motivee_et_ne_porte_aucune_garde(): void
    {
        $connues = $this->routesDuPortage();
        $fautifs = [];

        foreach (TableDesGardes::publiques() as $cle => $motif) {
            $this->assertNotSame('', trim($motif), "La route publique $cle n'a pas de motif ecrit.");

            if (($connues[$cle] ?? []) !== []) {
                $fautifs[$cle] = implode(',', $connues[$cle]);
            }
        }

        // Une route publique qui porterait une garde n'est pas un danger — c'est
        // le releve qui serait faux, et un releve faux endort la relecture.
        $this->assertSame([], $fautifs,
            'Des routes relevees comme publiques portent en realite une garde : ' . json_encode($fautifs));
    }

    #[Test]
    public function le_compte_des_deux_listes_se_reconstitue(): void
    {
        // « Un total qu'on ne sait pas reconstituer n'est pas un total. » Sans
        // cette assertion, les deux listes pourraient deriver ensemble sans que
        // rien ne le dise.
        $this->assertCount(
            count($this->routesDuPortage()),
            $this->releveAuthentifie() + TableDesGardes::publiques(),
            'authentifiees + publiques doit rendre exactement le nombre de routes declarees',
        );
    }

    #[Test]
    public function les_routes_authentifiees_sans_role_sont_CELLES_QUI_SONT_GELEES(): void
    {
        /*
         * ── LE NOM DE CE TEST ETAIT FAUX, ET C'EST MOI QUI L'AVAIS ECRIT ────
         *
         * Il s'appelait « la passerelle est la SEULE route authentifiee sans
         * role ». L'assertion, elle, gelait DEJA huit noms : le titre promettait
         * une unicite que le code ne verifiait pas, et il l'a promise jusqu'a ce
         * qu'une route legitime le contredise. C'est exactement le defaut que ce
         * chantier poursuit ailleurs — un texte qui affirme plus que son code —
         * trouve ici dans MON PROPRE test, par un rouge que je ne pouvais pas
         * voir tant que `php artisan test` mourait avant de lancer.
         *
         * Ce que ce test fait reellement : il GELE la famille des routes
         * ouvertes a tout compte connecte. Chaque entree doit avoir une raison
         * ecrite, et une entree NEUVE fait rougir — ce qui oblige a la motiver
         * plutot qu'a la glisser.
         *
         * La passerelle reste le cas particulier de la famille : elle relaie 200
         * routes du backend derriere UNE declaration, donc ses gardes vivent dans
         * le controleur (liste blanche, reserve administrateur,
         * re-authentification) et `PasserelleTest` les mesure.
         *
         * Les autres n'ont pas d'objet a proteger au-dela de l'authentification :
         *   accueil, cgu (GET+POST), profil        l'ecran de tout compte
         *   profil/mot-de-passe, profil/step-up*   ses propres identifiants
 *   profil/courriel, profil/cles-ssh(/{cle}/retirer|portee)  SES propres coordonnees
 *       et SES propres cles (plusieurs depuis la migration 067 ; le retrait
 *       ne trouve pas la cle d'un autre compte) — `feaaaa2`, DOSSIER-30. La cible EST le demandeur,
 *       l'identifiant vient de la SESSION. Le pendant administratif
 *       (`POST permissions/{id}/cles`) reste `role:3` : deux arites, deux
 *       gardes. Exiger un role ici interdirait a un role 1 de poser la cle
 *       qui sert son propre acces.
 *   profil/effacement                      SON propre compte — et c'est la
 *       seule entree IRREVERSIBLE de cette liste, donc celle a relire.
 *       Le geste est une ANONYMISATION : `user_logs` est une chaine de
 *       hachage, retirer une ligne romprait la verification des suivantes.
 *       Trois protections REELLES dans le controleur — identifiant de
 *       session, RESSAISIE du nom du compte, refus au dernier
 *       superadministrateur.
 *       ⚠ RE-AUTHENTIFICATION EXIGEE depuis le 2026-09-06 (E-449, `f94c947`)
 *       — et cette route reste dans CETTE liste, parce que la garde vit dans
 *       le CONTROLEUR et non sur la route. `TableDesGardes` gele les gardes de
 *       ROUTE ; l'y inscrire dirait qu'un intergiciel la porte, c'est-a-dire
 *       une chose fausse dans le fichier meme qui existe pour dire le vrai.
 *       *La garde est attestee par `EffacementLibreServiceTest` (C1/C2), pas
 *       par ce releve.*
 *       LES DEUX CONTROLES NE PROTEGENT PAS DE LA MEME CHOSE : le nom a
 *       retaper est AFFICHE sur la page, donc il protege du geste ACCIDENTEL ;
 *       le code TOTP protege d'une session VOLEE. `eff_code_aide` le dit a
 *       l'ecran. *Deux controles ne font pas deux protections quand leurs
 *       objets different.*
 *       CAPACITE NEUVE, non portee : `legacy/profile.php` n'offre que
 *       l'export, alors que `legacy/lang/fr/terms.php:78` promet le droit
 *       a l'effacement. Le legacy annoncait ce droit sans l'implementer.
         *   profil/sessions/fermer                 ses propres sessions
     *   accueil/assistant/masquer              SA propre preference
     *   profil/donnees-personnelles            SES propres donnees — export
     *       RGPD art. 20, FIDELE au legacy qui l'ouvre a tout compte connecte
     *       des le role 1. L'identifiant vient de la SESSION, aucun parametre
     *       n'est offert : il n'y a pas d'objet a garder au-dela de
     *       l'authentification.
         *   documentation                          FIDELE au legacy, qui pose
         *       `checkAuth([1,2,3])` sans aucun `checkPermission` : son seul
         *       cloisonnement est un SEUIL DANS LA PAGE (`role >= 2` sur cinq
         *       sections). Poser `role:2` sur la route fermerait a un role 1 les
         *       43 sections que le legacy lui ouvre. La console d'API, elle,
         *       n'est PAS reprise — decision rendue, verifiee dans la vue.
         */
        $sansRole = [];

        foreach ($this->releveAuthentifie() as $cle => $gardes) {
            if ($gardes === []) {
                $sansRole[] = $cle;
            }
        }

        sort($sansRole);

        $this->assertSame([
            'GET accueil',
            'GET api/gateway/{chemin?}',
            'GET cgu',
            'GET documentation',
            'GET profil',
            'GET profil/donnees-personnelles',
            'POST accueil/assistant/masquer',
            'POST cgu',
            'POST profil/cles-ssh',
            'POST profil/cles-ssh/{cle}/portee',
            'POST profil/cles-ssh/{cle}/retirer',
            'POST profil/courriel',
            'POST profil/effacement',
            'POST profil/mot-de-passe',
            'POST profil/sessions/fermer',
            'POST profil/step-up',
            'POST profil/step-up/revoquer',
        ], $sansRole, "Une route est ouverte a TOUT COMPTE CONNECTE sans qu'elle "
            . "figure dans ce gel, ou l'une a disparu.\n"
            . "CE ROUGE N'ACCUSE PERSONNE : il demande une RAISON ECRITE. Une "
            . "route du compte lui-meme (ses identifiants, ses sessions, son "
            . "ecran) en a une ; une route qui touche le PARC n'en a pas, et "
            . 'doit porter un `role:`.');
    }

    /** @return array<string,list<string>> "METHODE uri" => gardes du portage */
    private function routesDuPortage(): array
    {
        $table = [];

        /** @var Route $route */
        foreach (Routeur::getRoutes() as $route) {
            $methodes = array_values(array_diff($route->methods(), ['HEAD']));

            if ($methodes === []) {
                continue;
            }

            $gardes = array_values(array_filter(
                $route->gatherMiddleware(),
                fn ($m) => is_string($m) && in_array(explode(':', $m)[0], self::NOTRES, true),
            ));

            $table[$methodes[0] . ' ' . ($route->uri() === '/' ? '/' : $route->uri())] = $gardes;
        }

        return $table;
    }

    /** @return array<string,list<string>> */
    private function releveAuthentifie(): array
    {
        $table = [];

        foreach (TableDesGardes::authentifiees() as [$methode, $uri, $gardes]) {
            $table[$methode . ' ' . $uri] = $gardes;
        }

        return $table;
    }

    /**
     * ⚠ L'ANGLE MORT DE `TableDesGardes`, GELE PLUTOT QUE DECLARE.
     *
     * Ce releve ne peut pas exprimer une garde qui vit dans un CONTROLEUR. Son
     * en-tete le dit maintenant — et une limitation qui n'est QUE dite se perime
     * en silence, ce qui est le defaut que ce depot demonte le plus souvent.
     *
     * Ce test gele donc les sites. Un SIXIEME fait rougir, et c'est le but :
     * une garde de controleur neuve doit etre inscrite dans l'en-tete, sans quoi
     * un lecteur du releve conclura qu'un geste n'est garde que par sa route.
     *
     * Le decompte porte sur le SITE QUI DECIDE, pas sur les mentions : la
     * definition de l'aide `ComptesController::exigeStepUp()` n'en est pas un, et
     * la compter donnerait un total qui ne correspond a aucun geste.
     */
    #[Test]
    public function les_gardes_de_CONTROLEUR_sont_recensees(): void
    {
        $sites = [];

        foreach (glob(base_path('app/Http/Controllers/*.php')) ?: [] as $chemin) {
            $lignes = file($chemin, FILE_IGNORE_NEW_LINES) ?: [];
            $dansBloc = false;

            foreach ($lignes as $numero => $ligne) {
                $nu = trim($ligne);

                // Depouiller par etat, et non par motif : ce fichier et ceux
                // qu'il lit PORTENT leurs demonstrations en commentaire.
                if (str_starts_with($nu, '/*')) {
                    $dansBloc = true;
                }
                if ($dansBloc) {
                    if (str_contains($nu, '*/')) {
                        $dansBloc = false;
                    }
                    continue;
                }
                if (str_starts_with($nu, '*') || str_starts_with($nu, '//')) {
                    continue;
                }

                if (preg_match('/!\s*\$this->stepUp->valide|\(\$refus = \$this->exigeStepUp|\$refus = \$this->defi\(/', $ligne) === 1) {
                    $sites[] = basename($chemin) . ':' . ($numero + 1);
                }
            }
        }

        sort($sites);

        // TEMOIN : l'enumeration a bien parcouru des fichiers. Une liste vide
        // satisferait toute attente d'absence, et rendrait ce gel vacant.
        $this->assertGreaterThan(30, count(glob(base_path('app/Http/Controllers/*.php')) ?: []),
            'le balayage ne trouve presque aucun controleur : la mesure ci-dessous '
            . "n'a pas eu lieu");

        $this->assertSame([
            // ⚠ 514 -> 554 et 539 -> 579 le 2026-09-09 : la methode `activite()`
            //    a ete inseree PLUS HAUT dans ce controleur (report du geste de
            //    suspension, perdu a l'extinction du legacy). Les deux sites ont
            //    ete RELUS a leur nouvelle place, comme ce gel l'exige — le
            //    step-up y est inchange.
            // ⚠ 554 -> 598 et 579 -> 623 le 2026-09-09 : la methode `role()` a
            //    ete inseree plus haut (report du changement de role, second
            //    geste perdu a l'extinction). RELUS a leur nouvelle place, comme
            //    ce gel l'exige : le step-up y est inchange.
            // ⚠ 598 -> 629 et 623 -> 654 le 2026-09-09 : `sudoGlobal()` inseree
            //    plus haut (troisieme et dernier geste perdu). RELUS.
            // ⚠ 88 -> 89 le 2026-10-27 : un `use App\Support\RelaisFlux;` ajoute
            //    en tete de la passerelle (relais des flux au fil de l'eau). Site
            //    RELU a sa nouvelle place : le step-up y est inchange.
            // ⚠ 629 -> 633 et 654 -> 658 le 2026-11-02 : injection de
            //    `ClesPubliques` et commentaire de `cleSsh`, plus haut. RELUS.
            // ⚠ 633 -> 679 et 658 -> 704 le 2026-11-19 : `lienAcces()` inseree
            //    plus haut (lien d'acces par courriel). RELUS : le step-up y est
            //    inchange.
            // ⚠ 679 -> 655 et 704 -> 680 le 2026-11-19 : `cleSsh()` RETIREE plus
            //    haut (l'ecriture qui remplacait toutes les cles, sans ecran).
            //    RELUS : le step-up y est inchange.
            // ⚠ 655 -> 675 et 680 -> 700 le 2026-12-17 : audit du 2026-11-24
            //    (AUTH-2 rang strict, AUTH-11 valeur d'expiration, INJ-1 lien sur
            //    APP_URL), plus haut. RELUS : le step-up y est inchange.
            // ⚠ 675 -> 676 et 700 -> 701 le 2026-12-22 : `use App\Support\Saisie;`
            //    ajoute en tete (BUG-PHP-11, sites laisses aux autres lots). RELUS.
            // ⚠ 676 -> 692 et 701 -> 717 le 2026-12-22 : courriel unique a la
            //    creation (BUG-PHP-4), plus haut. RELUS.
            // ⚠ AUDIT N°2 (L4-04) : cinq sites AJOUTES dans ce controleur, et
            //    692 -> 720, 717 -> 745 par leur insertion plus haut. RELUS.
            // AUDIT N°3 (P1-03) : trois sites AJOUTES, les gestes portes par un
            //    formulaire (`DefiDeFormulaire`). Les autres se decalent, RELUS.
            'ClesApiController.php:45',        // cle_api_creer
            'ComptesController.php:166',        // compte_importer (role >= 2 ou sudo=1)
            'ComptesController.php:193',        // compte_creer    (role >= 2)
            'ComptesController.php:374',      // compte_mot_de_passe   (audit n°2)
            'ComptesController.php:429',      // compte_lien_acces     (audit n°2)
            // AJOUTE apres l'audit n°3 : la reactivation. Les cinq suivants
            //    se decalent de 4 lignes, RELUS.
            'ComptesController.php:505',      // compte_reactiver      (a la reactivation seulement)
            'ComptesController.php:551',      // compte_role           (audit n°2)
            'ComptesController.php:587',      // compte_sudo_global    (audit n°2, a l'octroi)
            'ComptesController.php:750',      // compte_supprimer
            'ComptesController.php:777',      // compte_anonymiser
            'ComptesController.php:808',      // compte_second_facteur (audit n°2)
            // ⚠ 89 -> 107 le 2026-12-17 : liste blanche de caracteres du chemin
            //    (audit 2026-11-24, FRT-3), plus haut. Site RELU a sa nouvelle
            //    place : le step-up y est inchange, et il voit desormais un
            //    chemin dont `?` et `#` ont ete refuses avant lui.
            // ⚠ 107 -> 114 (audit n°2, L4-01) : chemin canonique exige, plus
            //    haut. RELU : le step-up y est inchange et ne voit plus que des
            //    chemins sans segment vide, `.` ni `..`.
            'PasserelleController.php:115',   // generique, action DERIVEE du chemin
            // ⚠ 174 -> 181 le 2026-11-19 : injection de `ClesPubliques` et cles
            //    passees a la vue, plus haut (portee des cles). RELU.
            // ⚠ 181 -> 182 et 317 -> 318 le 2026-12-17 : `use App\Support\Saisie;`
            //    ajoute en tete (BUG-PHP-11). RELUS : le step-up y est inchange.
            // ⚠ 182 -> 179 le 2026-12-22 : lecture groupee des comptes
            //    (BUG-PHP-17), plus haut. RELU.
            'PermissionsController.php:184',  // permission_definir
            // AJOUTE le 2026-11-19 : poser une cle dans le compte d'autrui.
            // ⚠ 318 -> 330 le 2026-12-17 : garde de rang ajoutee a `cle()`
            //    (audit AUTH-9), puis 330 -> 327 (BUG-PHP-17). RELU.
            // ⚠ AUDIT N°2 (L4-04) : deux sites AJOUTES, et 327 -> 357. RELU.
            'PermissionsController.php:245',  // acces_sudo        (audit n°2, prereglage != none)
            'PermissionsController.php:317',  // cle_ssh_basculer  (audit n°2, a la pose)
            'PermissionsController.php:362',  // cle_ssh_poser
            // ⚠ 196 -> 208 le 2026-11-02 : `ajouterCleSsh` / `retirerCleSsh`
            //    remplacent `definirCleSsh` plus haut (plusieurs cles, migration
            //    067). Site RELU : le step-up de l'effacement y est inchange.
            // ⚠ 208 -> 234 le 2026-11-19 : `changerPorteeCleSsh` inseree plus
            //    haut. RELU.
            // ⚠ 234 -> 235 le 2026-12-17 : `use App\Support\Saisie;` ajoute en
            //    tete (BUG-PHP-11), puis 235 -> 253 : mot de passe exige pour
            //    changer d'adresse (audit AUTH-4), et 253 -> 257 : saisies validees
            //    avant la lecture du mot de passe, plus haut. RELU.
            // ⚠ AUDIT N°2 (L4-05) : un site AJOUTE (la cle SSH du profil), et
            //    257 -> 312 par son insertion plus haut. RELU.
            'PortailController.php:191',      // profil_cle_ssh (audit n°2 : ajout, ou portee ELARGIE)
            'PortailController.php:314',      // profil_effacement (E-449)
        ], $sites,
            "Les gardes de step-up vivant dans un CONTROLEUR ont change.\n"
            . "`TableDesGardes` ne peut pas les exprimer : son en-tete les recense, "
            . "et il doit etre mis a jour DANS CE COMMIT.\n"
            . "Un simple decalage de lignes compte aussi — c'est le prix d'un gel "
            . "qui pointe l'endroit exact, et il oblige a relire le site.");
    }
}
