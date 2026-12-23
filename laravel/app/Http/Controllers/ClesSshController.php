<?php

namespace App\Http\Controllers;

use App\Services\ParcSsh;
use Illuminate\Http\Request;
use Illuminate\View\View;

/**
 * Deploiement des cles SSH — sous-lot K1 : la page nue.
 *
 * La garde vit DANS LA ROUTE et nulle part ailleurs : `role:1` +
 * `perm:can_deploy_keys`, REPRISE TELLE QUELLE du legacy (`ssh/index.php:34-35`).
 *
 * ⚠ CE PARAGRAPHE AFFIRMAIT UN TROU QUI N'EXISTE PLUS — REMESURE LE 2026-09-07.
 *
 * Il disait : « un role 1 habilite pourrait declencher le deploiement (`POST
 * /deploy` n'a ni role ni permission) et ne pourrait pas en lire le resultat ».
 * Mesure sur `backend/routes/ssh.py:393` :
 *
 *     POST /deploy   @require_api_key, @require_role(2), @require_machine_access
 *     GET  /logs     @require_api_key, @require_role(2)
 *
 * `/deploy` est garde `role:2` depuis E-191. **L'asymetrie decrite n'existe
 * plus** : un role 1 ne declenche rien, et il ne lit rien non plus. Les deux
 * gestes sont au meme niveau.
 *
 * *Un docbloc qui annonce une faille COMBLEE est plus couteux qu'un docbloc
 * perime ordinaire : il envoie refaire le travail, ou — pire — ecrire une garde
 * de rattrapage qui double celle qui existe deja.*
 *
 * CE QUI RESTE VRAI, et n'est toujours pas tranche : l'en-tete du fichier legacy
 * annonce « Acces refuse pour les utilisateurs standards (role_id = 1) », ce que
 * son `checkAuth` n'applique pas. La PAGE reste donc ouverte au role 1 des deux
 * cotes. Restreindre serait un CHANGEMENT DE DROITS, decision de l'exploitant.
 *
 * ⛔ ET UN DEFAUT MESURE EN CHEMIN, NON CORRIGE ICI : la ligne ci-dessous lit
 * `user_id`, une cle que **rien ne pose en session** — `SecondFacteurController:289`
 * pose `utilisateur_id`, et c'est la cle que lisent 27 autres endroits du portage.
 * `$idCompte` vaut donc TOUJOURS 0, et `machinesVisibles(0, 1)` ne rend aucune
 * machine a un role 1. Deux autres controleurs sont dans le meme cas
 * (`MisesAJourController:33`, `SupervisionController:285`). Le corriger change ce
 * qu'un role 1 VOIT : c'est un geste a part, avec sa propre mesure.
 *
 * ⚠ CE COMMENTAIRE PORTAIT LA MEME ERREUR QUE LE LIBELLE, EN PLUS LARGE.
 *
 * Il disait « K1 n'appelle AUCUNE route du backend » et « la lecture de son
 * flux (K3) reste sur l'ancien portail ». Mesure du 2026-09-03 :
 *
 *     /preflight_check   appelee   (`url_preflight`, `cles-ssh.js` `verifie()`)
 *     /logs              appelee   (`url_journal`,   `cles-ssh.js` `ouvreJournal()`)
 *     /deploy            NON appelee
 *
 * K3 EST porte. Seul K4 — le declenchement — reste sur l'ancien portail, et
 * c'est cela que la page dit desormais.
 *
 * *Un commentaire pose a cote du geste porte l'autorite du geste : celui-ci
 * affirmait une propriete que le fichier n'avait plus, et il etait plus large
 * que le libelle qu'il accompagnait.*
 */
class ClesSshController extends Controller
{
    public function __construct(private ParcSsh $parc)
    {
    }

    public function __invoke(Request $requete): View
    {
        // Le role vient de la SESSION, comme dans tout le portage — c'est le
        // middleware qui l'a valide. Les PERMISSIONS, elles, sont relues en base
        // par `App\Services\Droits` : le legacy porte lui-meme l'avertissement de
        // ne jamais decider d'un droit sur `$_SESSION['permissions']`.
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $role     = (int) $requete->session()->get('role_id', 0);

        $machines = $this->parc->machinesVisibles($idCompte, $role);
        $tagsParMachine = $this->parc->tagsParMachine(array_map(
            static fn ($m) => (int) $m->id, $machines
        ));
        $vocabulaire = $this->parc->vocabulaire($machines, $tagsParMachine);

        return view('cles-ssh', [
            'machines' => $machines,
            'tagsParMachine' => $tagsParMachine,
            'tags' => $vocabulaire['tags'],
            'environnements' => $vocabulaire['environnements'],
            'libelles' => $this->libelles(),
        ]);
    }

    /**
     * Les libelles consommes par le script, POSES EN DONNEES.
     *
     * Une chaine ecrite en dur dans du JS echappe a la parite FR/EN.
     *
     * @return array<string,string>
     */
    private function libelles(): array
    {
        return [
            'aucune_selection' => __('ssh.aucune_selection'),
            'selection' => __('ssh.selection', ['nombre' => '{nombre}']),
            // ── Le constat avant deploiement (sous-lot K2) ────────────────
            'verif_en_cours' => __('ssh.verif_en_cours'),
            'verif_echec' => __('ssh.verif_echec', ['statut' => '{statut}']),
            // Lu par `cles-ssh.js` quand la reponse n'arrive pas : sans lui, la
            // zone de message restait vide sur une erreur reseau.
            'err_reseau' => __('ssh.err_reseau'),
            'verif_non_concluante' => __('ssh.verif_non_concluante'),
            'verif_pret' => __('ssh.verif_pret'),
            'verif_bloque' => __('ssh.verif_bloque', ['nombre' => '{nombre}']),
            'cles_aucune' => __('ssh.cles_aucune'),
            'cles_nombre' => __('ssh.cles_nombre', ['nombre' => '{nombre}']),
            'revoques_synthese' => __('ssh.revoques_synthese', ['nombre' => '{nombre}', 'noms' => '{noms}']),
            'inventaire_non_lu' => __('ssh.inventaire_non_lu'),
            'machines_sans_resultat' => __('ssh.machines_sans_resultat', ['nombre' => '{nombre}']),
            'badge_ok' => __('ssh.badge_ok'),
            'badge_echec' => __('ssh.badge_echec'),
            'badge_partiel' => __('ssh.badge_partiel'),
            'a_creer' => __('ssh.a_creer'),
            'a_revoquer' => __('ssh.a_revoquer'),
            'noms_refuses' => __('ssh.noms_refuses'),
            'sans_cle' => __('ssh.sans_cle'),
            'politiques_conservees' => __('ssh.politiques_conservees'),
            'inventaire' => __('ssh.inventaire', ['nombre' => '{nombre}']),
            'url_preflight' => url('/api/gateway/preflight_check'),
            /*
             * K4 — LE DECLENCHEUR. Chemin en LITTERAL et non derive : `geste-porte.py`
             * ne suit qu'UN saut de helper, et un chemin construit a deux sauts se
             * relit comme ABSENT sur du code qui marche.
             *
             * ⚠ IL NE VISE PAS `/api/gateway/deploy`. Le portage passe par SA PROPRE
             * route, qui exige le preflight avant de relayer — voir `DeploiementCles`.
             * Viser la passerelle ici rendrait le garde contournable d'un clic.
             */
            'url_deployer' => url('/cles-ssh/deployer'),
            // ── Le journal du deploiement (sous-lot K3) ───────────────────
            'journal_ouverture' => __('ssh.journal_ouverture'),
            'journal_vide' => __('ssh.journal_vide'),
            'journal_fin' => __('ssh.journal_fin'),
            'journal_refus' => __('ssh.journal_refus', ['statut' => '{statut}']),
            'journal_interrompu' => __('ssh.journal_interrompu'),
            // Le verdict du deploiement, lu a la fin du journal.
            'verdict_ok' => __('ssh.verdict_ok'),
            'verdict_partiel' => __('ssh.verdict_partiel'),
            'verdict_echec' => __('ssh.verdict_echec'),
            'verdict_inconnu' => __('ssh.verdict_inconnu'),
            'verdict_machines_echec' => __('ssh.verdict_machines_echec', ['noms' => '{noms}']),
            'verdict_machines_incompletes' => __('ssh.verdict_machines_incompletes', ['noms' => '{noms}']),
            'url_journal' => url('/api/gateway/logs'),
            /*
             * LE MARQUEUR DE FIN DU FLUX N'EST PAS UN LIBELLE : c'est un JETON DE
             * PROTOCOLE, emis en dur par `backend/routes/ssh.py` et compare
             * litteralement. Il est pose ici en CONSTANTE, hors des fichiers de
             * langue, precisement pour qu'aucune relecture de traduction ne le
             * change : le traduire ferait que le flux ne se termine plus jamais.
             */
            'marqueur_fin' => '[Fin du flux de logs]',
            // Le prerequis « scan requis » se corrige sur la page des comptes
            // distants, servie par ce portail : lien interne.
            'url_comptes_distants' => route('comptes-distants'),
            'lien_comptes_distants' => __('ssh.lien_comptes_distants'),
        ];
    }
}
