<?php

namespace App\Http\Controllers;

use App\Services\Iptables;
use App\Services\JournalAudit;
use App\Support\Saisie;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\View\View;

/**
 * Pare-feu iptables — sous-lot I1.
 *
 * **Ce controleur n'ouvre aucune session SSH.** Ouvrir la page ne joint aucune
 * machine : elle rend la liste des cibles et attend un geste explicite. Le
 * releve des regles actives part du navigateur, par la passerelle, machine par
 * machine.
 *
 * Garde : `role:1` + `perm:can_manage_iptables`, reprise telle quelle du legacy
 * — dont l'en-tete annonce pourtant « superadmin uniquement ». Voir
 * `App\Services\Iptables`.
 *
 * ══ CE QUE I1 NE FAIT PAS, ET POURQUOI C'EST ECRIT ═══════════════════════
 *
 * `POST /iptables` porte DEUX gestes sous une seule route : `action: "get"` lit
 * les regles, `action: "apply"` **les applique**. La passerelle ne peut donc
 * pas les distinguer — elle filtre sur le CHEMIN, jamais sur le corps.
 *
 * I1 n'emet que `action: "get"`, et l'ecran n'offre aucun moyen d'emettre
 * autre chose : il n'y a ni champ d'edition, ni bouton d'application. C'est une
 * fermeture **par l'absence**, la seule qu'une requete forgee ne contourne pas
 * — « ne pas offrir d'entree libre plutot que la valider ».
 */
class PareFeuController extends Controller
{
    public function __construct(private Iptables $iptables, private JournalAudit $journal)
    {
    }

    public function __invoke(Request $requete): View
    {
        $idCompte = (int) $requete->session()->get('utilisateur_id', 0);
        $roleId = (int) $requete->session()->get('role_id', 0);

        $machines = $this->iptables->machines($idCompte, $roleId);

        $lignes = [];
        foreach ($machines as $m) {
            $lignes[] = [
                'machine'  => $m,
                'sensible' => $this->iptables->estSensible($m),
            ];
        }

        /*
         * `@json` avec un litteral inline casse le PHP compile par Blade : les
         * libelles se calculent ici (defaut paye en `bashrc/` B1 — page en 500).
         *
         * Et une chaine ecrite en dur dans le JS echapperait a la parite FR/EN :
         * tout ce que le script affiche passe par cette table.
         */
        $textes = [];
        foreach ([
            'choisir', 'chargement', 'echec', 'echec_reseau',
            'releve_le', 'sensible_avert',
            'bloc_actives_v4', 'bloc_actives_v6', 'bloc_fichier_v4', 'bloc_fichier_v6',
            'bloc_illisible_titre', 'bloc_illisible', 'fichier_absent_titre', 'fichier_absent',
            'ipv6_absent_titre', 'ipv6_absent', 'copie_sans_regles_titre', 'copie_sans_regles',
            'releve_ok', 'aucune_machine_choisie',
            'port_ssh_annonce',
            // I2
            'copie_absente', 'copie_le', 'copie_rien_a_enregistrer',
            'copie_lignes_multiples', 'copie_bloc_v4', 'copie_bloc_v6',
            // I3
            'histo_chargement', 'histo_vide_titre', 'histo_vide',
            'histo_echec_titre', 'histo_echec', 'histo_tout', 'histo_tronque',
            'histo_auteur_inconnu', 'histo_auteur_supprime', 'histo_sans_motif',
            // I4
            'valid_sans_copie', 'valid_v4_vide', 'valid_en_cours', 'valid_ok',
            'valid_invalide_titre', 'valid_invalide', 'valid_invalide_court',
            'valid_echec_titre', 'valid_echec', 'valid_sortie',
            /*
             * ⚠ LE TROISIEME ENDROIT. Ces cles existent dans les deux catalogues ;
             * sans cette liste elles ne VOYAGENT pas jusqu'au JS, et `t()` rend
             * alors le NOM DE LA CLE. Pour les huit titres de Q3 ce serait pire
             * qu'un vide : le module rend un titre PAR CONSTRUCTION, donc l'ecran
             * afficherait `ipt_retour_succes` a la place d'une phrase — en ayant
             * l'air de fonctionner.
             */
            'ipt_retour_succes', 'ipt_retour_regles_invalides', 'ipt_retour_refus',
            'ipt_retour_erreur_serveur', 'ipt_retour_corps_illisible',
            'ipt_retour_inabouti', 'ipt_retour_doute_marqueur',
            'ipt_retour_contrat_inconnu', 'ipt_retour_refus_ferme', 'ipt_retour_refus_doute',
            'ipt_avert_archive_vide', 'ipt_avert_archive_echec', 'ipt_avert_retour_refuse',
            // La reponse a « pourra-t-on revenir ? », dite avant les deux gestes.
            'conf_lecture', 'conf_retour_possible', 'conf_retour_vide', 'conf_retour_ferme',
            'conf_retour_doute', 'conf_retour_inconnu',
            'appl_titre', 'appl_intro', 'appl_gabarit', 'appl_gabarit_aide',
            'appl_apercu', 'appl_ssh_ouvert', 'appl_ssh_ferme', 'appl_ssh_doute',
            'appl_bouton', 'appl_en_cours', 'appl_conf_titre', 'appl_conf_texte',
            'appl_conf_ok', 'appl_conf_non', 'appl_annule',
            /*
             * I6. `rb_version_absente` et `rb_version_introuvable` sont ABSENTES
             * de cette liste a dessein : le serveur les rend deja comme `message`
             * dans sa reponse JSON. Les transmettre AUSSI ferait deux sources pour
             * la meme phrase, et c'est la copie qui divergerait.
             */
            'rb_titre', 'rb_bouton', 'rb_lecture', 'rb_lecture_echec', 'rb_apercu',
            'rb_archive_le', 'rb_ssh_ouvert', 'rb_ssh_ferme', 'rb_ssh_doute',
            'rb_ssh_verifie',
            'rb_conf_titre', 'rb_conf_texte', 'rb_conf_ok', 'rb_conf_non',
            'rb_en_cours', 'rb_annule',
            'rb_valid_en_cours', 'rb_valid_invalide', 'rb_valid_indecidable',
        ] as $cle) {
            $textes[$cle] = __('pare-feu.' . $cle);
        }

        return view('pare-feu', [
            'lignes'    => $lignes,
            'sensibles' => $this->iptables->compteSensibles($machines),
            'total'     => count($machines),
            /*
             * Le port SSH par machine voyage avec la page. I1 s'en sert pour
             * l'annoncer au moment du choix ; I4 et I5 s'en serviront pour
             * composer un gabarit qui ne suppose pas 22. Voir le service.
             */
            'portsSsh'  => $this->iptables->portsSsh($machines),
            'textes'    => $textes,
        ]);
    }

    // ══════════════════════════════════════════════════════════════════════
    //  SOUS-LOT I2 — LA COPIE EN BASE
    // ══════════════════════════════════════════════════════════════════════
    //
    // Ces deux gestes ne passent PAS par la passerelle : ce sont des lectures
    // et des ecritures de la base du portail, exactement comme les handlers PDO
    // locaux du legacy (`index.php:86-118`). Rien ne joint de machine.
    //
    // La falsification de requete est deja geree par le cadre : `PreventRequestForgery`
    // est dans le groupe `web`. On n'ajoute rien par-dessus.

    /** Lit la copie en base pour une machine. */
    public function charger(Request $requete): JsonResponse
    {
        $machine = $this->machineDeLaRequete($requete);
        if ($machine === null) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.machine_refusee'),
            ], 403);
        }

        $regles = $this->iptables->reglesEnBase((int) $machine->id);
        if ($regles === null) {
            return response()->json([
                'success' => false,
                'aucune_copie' => true,
                'message' => __('pare-feu.copie_absente'),
            ]);
        }

        /*
         * COMBIEN DE LIGNES, ET NON « IL Y EN A UNE ».
         *
         * `iptables_rules` n'a aucune contrainte d'unicite sur `server_id`
         * (mesure du schema). On lit deterministiquement la plus recente, ET on
         * DIT s'il y en a plusieurs : un ecran qui affiche une copie sans dire
         * qu'il en existe d'autres laisse croire qu'il n'y en a qu'une.
         */
        $lignes = $this->iptables->compteLignesEnBase((int) $machine->id);

        return response()->json([
            'success'   => true,
            'rules_v4'  => (string) ($regles->rules_v4 ?? ''),
            'rules_v6'  => (string) ($regles->rules_v6 ?? ''),
            'enregistre_le' => (string) ($regles->updated_at ?? ''),
            'lignes'    => $lignes,
        ]);
    }

    /** Remplace la copie en base pour une machine. */
    public function enregistrer(Request $requete): JsonResponse
    {
        $machine = $this->machineDeLaRequete($requete);
        if ($machine === null) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.machine_refusee'),
            ], 403);
        }

        /*
         * ══ `has()` POUR L'EXISTENCE, `input()` POUR LA VALEUR ═══════════
         *
         * `ConvertEmptyStringsToNull` est dans le groupe `web` : `input('rules_v6')`
         * rend `null` pour une chaine vide, **indiscernable d'un champ non
         * soumis**. Or ici « vide » a un SENS — une machine sans regle IPv6 est
         * un cas normal, et l'enregistrer vide est une decision, pas un oubli.
         *
         * Defaut deja paye sur `supervision/` V10a : le code testait `=== null`
         * et ne supprimait jamais rien.
         */
        if (! $requete->has('rules_v4') || ! $requete->has('rules_v6')) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.champs_manquants'),
            ], 400);
        }

        $v4 = Saisie::texte($requete->input('rules_v4') ?? '');
        $v6 = Saisie::texte($requete->input('rules_v6') ?? '');

        /*
         * UNE COPIE VIDE N'EST PAS UNE COPIE — et la regle vient d'ailleurs.
         *
         * `iptables-rollback` refuse deja d'appliquer une version dont `rules_v4`
         * est vide : « Version vide, restauration refusee » (`iptables.py`). On
         * REMONTE cette regle au lieu d'en inventer une : enregistrer ce que la
         * restauration refusera de toute facon fabriquerait une copie inutile,
         * et l'ecran annoncerait un enregistrement reussi.
         *
         * `rules_v6` peut etre vide : toutes les machines n'ont pas d'IPv6.
         */
        if (trim($v4) === '') {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.copie_v4_vide'),
            ], 400);
        }

        /*
         * LA BORNE EST CONTROLEE AVANT L'ECRITURE, PAS DECOUVERTE APRES.
         *
         * Les deux colonnes sont des `TEXT` — 65 535 octets. En mode permissif
         * MySQL TRONQUE en silence : l'ecran annoncerait « enregistre » sur une
         * copie amputee, et la troncature ne se verrait qu'au moment d'appliquer.
         * On mesure en OCTETS (`strlen`), pas en caracteres : c'est la borne de
         * la colonne.
         */
        $max = \App\Services\Iptables::OCTETS_MAX;
        if (strlen($v4) > $max || strlen($v6) > $max) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.copie_trop_grande', ['max' => $max]),
            ], 400);
        }

        $this->iptables->enregistreRegles((int) $machine->id, $v4, $v6);
        // Audit n°2, L5-04 : la copie est ce que la restauration appliquera.
        // La remplacer se signe ; le contenu, lui, reste dans `iptables_rules`.
        $this->journal->ajoute((int) $requete->session()->get('utilisateur_id', 0),
            sprintf("Pare-feu: copie des regles enregistree pour '%s' (#%d, v4 %d octets, v6 %d octets)",
                $machine->name, (int) $machine->id, strlen($v4), strlen($v6)));

        return response()->json([
            'success' => true,
            'message' => __('pare-feu.copie_enregistree', ['machine' => $machine->name]),
        ]);
    }


    /**
     * L'historique des versions archivees — sous-lot I3.
     *
     * ══ TROIS ISSUES, PAS UNE ════════════════════════════════════════════
     *
     * Le legacy replie tout sur un seul message : `if (!d.success || !d.history
     * || d.history.length === 0)` rend « aucun historique » aussi bien quand la
     * lecture a ECHOUE que quand il n'y a RIEN. Les deux appellent des gestes
     * opposes — reessayer, ou ne rien attendre.
     *
     * Ici : un refus rend 403, une absence rend `success: true` avec
     * `aucun_historique`, et une liste rend la liste ET son total.
     */
    public function historique(Request $requete): JsonResponse
    {
        $machine = $this->machineDeLaRequete($requete);
        if ($machine === null) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.machine_refusee'),
            ], 403);
        }

        $lignes = $this->iptables->historique((int) $machine->id);
        $total = $this->iptables->compteHistorique((int) $machine->id);

        $versions = [];
        foreach ($lignes as $l) {
            $versions[] = [
                'id'       => (int) $l->id,
                'date'     => (string) ($l->created_at ?? ''),
                'auteur'   => $this->iptables->auteurLisible($l->changed_by ?? null),
                'motif'    => (string) ($l->change_reason ?? ''),
            ];
        }

        return response()->json([
            'success' => true,
            'aucun_historique' => $total === 0,
            'versions' => $versions,
            /*
             * LE TOTAL VOYAGE AVEC LA PAGE. La route du backend rend 20 lignes
             * au plus SANS annoncer de total : un ecran ne peut alors pas
             * distinguer « il y en a 20 » de « il y en a 200 et vous en voyez
             * 20 ». C'est E-154, refermee sur `fail2ban` par F2 ; on ne la
             * reproduit pas ici.
             */
            'total' => $total,
            'affichees' => count($versions),
        ]);
    }

    /**
     * La machine visee, RESOLUE et controlee — ou `null`.
     *
     * Un seul point de resolution pour les deux gestes : deux copies de ce
     * controle finiraient par diverger, et c'est un controle d'acces.
     */
    // ══════════════════════════════════════════════════════════════════════
    //  SOUS-LOT I6 — LE RETOUR ARRIERE : LIRE LA VERSION AVANT DE LA CONSENTIR
    // ══════════════════════════════════════════════════════════════════════

    /**
     * Rend le texte d'une version archivee, pour que l'ecran puisse le MONTRER et
     * repondre a Q2 avant tout geste.
     *
     * Lecture seule, rien n'est joint. La garde de la route est celle de la page
     * (`role:1` + `perm:can_manage_iptables`) et l'acces machine est verifie sur
     * l'objet RESOLU par `machineDeLaRequete()`.
     */
    public function versionArchivee(Request $requete): JsonResponse
    {
        $machine = $this->machineDeLaRequete($requete);
        if ($machine === null) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.machine_refusee'),
            ], 403);
        }

        /*
         * ⚠ `ConvertEmptyStringsToNull` rend « vide » indiscernable d'« absent ».
         * On exige donc un entier STRICTEMENT positif plutot que de tester le
         * `null` : un `version_id` vide ne doit pas ressembler a un identifiant.
         */
        $version = (int) $requete->input('version_id', 0);
        if ($version <= 0) {
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.rb_version_absente'),
            ], 400);
        }

        $ligne = $this->iptables->reglesArchivees((int) $machine->id, $version);
        if ($ligne === null) {
            // Version inconnue OU appartenant a une autre machine : une seule
            // reponse pour les deux, sinon l'ecart des messages enumere le parc.
            return response()->json([
                'success' => false,
                'message' => __('pare-feu.rb_version_introuvable'),
            ], 404);
        }

        return response()->json([
            'success'    => true,
            'version_id' => (int) $ligne->id,
            'rules_v4'   => (string) ($ligne->rules_v4 ?? ''),
            'rules_v6'   => (string) ($ligne->rules_v6 ?? ''),
            'created_at' => (string) ($ligne->created_at ?? ''),
            // Le port ACTUEL de la machine, jamais celui de l'archive : la table
            // n'en porte pas, et c'est le port d'aujourd'hui qui decide si la
            // restauration ferme l'acces.
            'port_ssh'   => (int) ($machine->port ?? 22),
        ]);
    }

    private function machineDeLaRequete(Request $requete): ?object
    {
        $id = (int) $requete->input('machine_id', 0);
        if ($id <= 0) {
            return null;
        }

        return $this->iptables->machineAccessible(
            (int) $requete->session()->get('utilisateur_id', 0),
            (int) $requete->session()->get('role_id', 0),
            $id
        );
    }
}
