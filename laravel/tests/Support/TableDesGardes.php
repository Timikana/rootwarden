<?php

namespace Tests\Support;

/**
 * LES GARDES ATTENDUES, ROUTE PAR ROUTE. Relevé figé le 2026-08-27.
 *
 * ── POURQUOI CETTE TABLE EST ECRITE A LA MAIN ET NON DERIVEE ─────────────────
 *
 * Il serait plus court de lire les gardes dans le routeur et de les comparer a
 * elles-memes. Ce serait un test qui ne peut pas echouer : retirer `role:2`
 * d'une route changerait AUSSI l'attente, et le vert survivrait au defaut.
 *
 * Une attente n'a de valeur que si elle vient d'ailleurs que de la chose
 * mesuree. Celle-ci est donc un RELEVE FIGE, a confronter au legacy module par
 * module. Sa valeur n'est pas de dire quelle garde est juste — c'est le travail
 * de la parite — mais de rendre visible tout CHANGEMENT qui n'aurait pas ete
 * declare : une garde retiree, une garde affaiblie, une route neuve sans garde.
 *
 * Quand une garde change VOLONTAIREMENT, on modifie cette table dans le meme
 * commit que la route, et le message du commit dit pourquoi.
 *
 * ── ⚠ CE QUE CE RELEVE NE PEUT PAS EXPRIMER, PAR CONSTRUCTION ───────────────
 *
 * Il gele les gardes de ROUTE : intergiciels, role, permission. **Une garde qui
 * vit dans un CONTROLEUR lui est invisible**, et y forcer une ligne dirait qu'un
 * intergiciel la porte — une chose fausse, dans le fichier qui existe pour dire
 * le vrai.
 *
 * C'est le cas de TOUS les step-up du depot. Releve du 2026-09-06, numeros
 * de ligne remis a jour le 2026-12-17 :
 *
 *     ClesApiController:45        cle_api_creer          (audit n°3, P1-03)
 *     ComptesController:166        compte_importer        (audit n°3, role >= 2 ou sudo=1)
 *     ComptesController:193        compte_creer           (audit n°3, role >= 2)
 *     ComptesController:374      compte_mot_de_passe     (audit n°2, L4-04)
 *     ComptesController:429      compte_lien_acces       (audit n°2, L4-04)
 *     ComptesController:505      compte_reactiver        (apres l'audit n°3)
 *     ComptesController:551      compte_role             (audit n°2, L4-04)
 *     ComptesController:587      compte_sudo_global      (audit n°2, a l'octroi)
 *     ComptesController:750      compte_supprimer
 *     ComptesController:777      compte_anonymiser
 *     ComptesController:808      compte_second_facteur   (audit n°2, L4-04)
 *     PermissionsController:184  permission_definir
 *     PermissionsController:245  acces_sudo              (audit n°2, prereglage != none)
 *     PermissionsController:317  cle_ssh_basculer        (audit n°2, a la pose)
 *     PermissionsController:362  cle_ssh_poser
 *     PortailController:191      profil_cle_ssh          (audit n°2, L4-05)
 *     PortailController:314      profil_effacement      (E-449)
 *     PasserelleController:115   generique, action DERIVEE du chemin
 *
 * Dix-huit sites (six avant l'audit n°2), dix-sept actions nommees du portage et
 * une garde generique de passerelle. Depuis l'audit n°2, ces gardes sont aussi
 * mesurees par COMPORTEMENT (`StepUpGestesAdministrationTest`), et plus
 * seulement par ce recensement. **Une route de cette table peut donc etre plus gardee qu'elle n'y
 * parait** — jamais moins : un site de controleur AJOUTE une exigence, il n'en
 * retire aucune. Lire un tableau vide comme « rien ne garde ce geste » serait
 * l'erreur symetrique de celle qu'on evite en n'y inscrivant pas le step-up.
 *
 * `InventaireDesGardesTest::les_gardes_de_CONTROLEUR_sont_recensees` gele cette
 * liste : **cette limitation est mesuree, pas seulement declaree** — sans quoi
 * elle serait exactement le genre de propriete affirmee en commentaire que ce
 * depot passe son temps a demonter.
 */
class TableDesGardes
{
    /**
     * Les routes derriere `session.authentifiee`, avec les gardes qui S'AJOUTENT
     * a elle. Un tableau vide veut dire « aucune garde de role ni de
     * permission » — ce qui est une information, pas un oubli de relevé.
     *
     * @return list<array{0:string,1:string,2:list<string>}>
     */
    public static function authentifiees(): array
    {
        return [
            ['GET', 'acces-sftp', ['role:3']],
            ['GET', 'accueil', []],
            ['GET', 'api/gateway/{chemin?}', []],
            ['GET', 'approbations', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'bashrc', ['role:2', 'perm:can_manage_bashrc']],
            // `role:3` SEUL, et c'est la garde du CODE legacy et non celle de son
            // commentaire — E-231. Pas de permission : le legacy n'en exige aucune,
            // et en inventer une resserrerait sans mandat.
            ['GET', 'autorisations-passerelle', ['role:3']],
            ['GET', 'cgu', []],
            ['POST', 'cgu', []],
            ['GET', 'chatops', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'cle-plateforme', ['role:1', 'perm:can_manage_platform_key']],
            ['GET', 'cles-api', ['role:3', 'perm:can_manage_api_keys']],
            ['POST', 'cles-api', ['role:3', 'perm:can_manage_api_keys']],
            ['POST', 'cles-api/{id}/revoquer', ['role:3', 'perm:can_manage_api_keys']],
            ['GET', 'cles-ssh', ['role:1', 'perm:can_deploy_keys']],
            /*
             * K4 — LE DECLENCHEMENT (2026-09-07). `role:2` ET NON `role:1` comme
             * la page : le backend pose `@require_role(2)` sur `/deploy` depuis
             * E-191. Offrir le declencheur au role 1 produirait un 403 systematique.
             */
            ['POST', 'cles-ssh/deployer', ['role:2', 'perm:can_deploy_keys']],
            ['GET', 'comptes', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'comptes', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'comptes-distants', ['role:2', 'perm:can_manage_remote_users']],
            ['POST', 'comptes-distants/{machine}/classer', ['role:2', 'perm:can_manage_remote_users']],
            ['POST', 'comptes-distants/{machine}/classer-en-attente', ['role:2', 'perm:can_manage_remote_users']],
            ['GET', 'comptes-distants/{machine}/cles/{username}', ['role:2', 'perm:can_manage_remote_users']],
            ['DELETE', 'comptes/{id}', ['role:3', 'perm:can_admin_portal']],
            /*
             * `feaaaa2`. La colonne `password_expires_at` existait deja et le
             * portage la LIT en deux endroits ; son seul ecrivain vivant etait le
             * fichier qu'on eteint. Garde sur la ROUTE, pas dans le controleur.
             */
            ['POST', 'comptes/{id}/expiration', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/activite', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/anonymiser', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/deverrouiller', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'comptes/{id}/etat-suppression', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/mot-de-passe', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/lien-acces', ['role:2', 'perm:can_admin_portal']],
            // ⚠ `role:2` ET NON `role:3` : `manage_roles.php:31` pose
            //   `checkAuth([ROLE_ADMIN, ROLE_SUPERADMIN])`, donc le legacy
            //   l'ouvrait au role 2. Ce qui borne un role 2 sont DEUX gardes du
            //   service — il ne touche pas un role 3, et il n'assigne qu'un role
            //   STRICTEMENT inferieur au sien. Mettre `role:3` ici serait un
            //   DURCISSEMENT silencieux.
            ['POST', 'comptes/{id}/role', ['role:2', 'perm:can_admin_portal']],
            // ⚠ Le sudo GLOBAL, un REPLI : `configure_servers.py:1086-1094` ne
            //   le consulte que si le compte n'a AUCUNE politique pour la
            //   machine — mais quand il decide, il accorde `NOPASSWD ALL`.
            //   `role:3` reprend `toggle_sudo.php:26`.
            ['POST', 'comptes/{id}/sudo', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'comptes/{id}/second-facteur', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'derive-config', ['role:2', 'perm:can_view_compliance']],
            ['GET', 'docker', ['role:2']],
            ['GET', 'export-cve', ['role:1', 'perm:can_scan_cve']],
            ['GET', 'fail2ban', ['role:1', 'perm:can_manage_fail2ban']],
            ['GET', 'fail2ban/portee', ['role:1', 'perm:can_manage_fail2ban']],
            ['GET', 'graylog', ['role:2', 'perm:can_manage_graylog']],
            ['GET', 'journal-audit', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'journal-audit/export', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'journal-audit/sceller', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'journal-audit/verifier', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'journal-commandes', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'maintenance', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'mises-a-jour', ['role:1', 'perm:can_update_linux']],
            ['GET', 'notifications', ['role:1']],
            ['GET', 'notifications/compte', ['role:1']],
            ['GET', 'pare-feu', ['role:1', 'perm:can_manage_iptables']],
            ['POST', 'pare-feu/copie', ['role:1', 'perm:can_manage_iptables']],
            ['POST', 'pare-feu/copie/enregistrer', ['role:1', 'perm:can_manage_iptables']],
            // Meme garde que la page et que ses deux voisines. `POST` malgre la
            // lecture : l'identifiant voyage dans le CORPS, pas dans l'URL ni dans
            // les journaux d'acces. Le controle porte sur l'objet RESOLU.
            ['POST', 'pare-feu/historique', ['role:1', 'perm:can_manage_iptables']],
            // I6 — le retour arriere, declare par 63caeb24. Meme garde que la page et
            // que ses voisines. `POST` malgre la lecture : `version_id` voyage dans le
            // CORPS. L'acces est verifie sur l'objet RESOLU, et le `WHERE` porte les
            // DEUX identifiants — une version d'une autre machine rend `null`.
            ['POST', 'pare-feu/version', ['role:1', 'perm:can_manage_iptables']],
            // Fermer une session ACTIVE : l'objet est une session de l'utilisateur
            // lui-meme, resolue depuis la sienne. Aucun role ni permission a
            // exiger — un compte quelconque doit pouvoir fermer les siennes.
            ['POST', 'profil/sessions/fermer', []],
            ['GET', 'groupes', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'audit-ssh', ['role:1', 'perm:can_audit_ssh']],
            // La documentation ne porte aucun secret : elle decrit le produit.
            ['GET', 'documentation', []],
            ['GET', 'wazuh', ['role:2', 'perm:can_manage_wazuh']],
            ['POST', 'serveurs/importer', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'comptes/importer', ['role:2', 'perm:can_admin_portal']],
            // Export RGPD art. 20. AUCUNE garde de role, et c'est FIDELE :
            // `legacy/profile/export.php:27` fait
            // `checkAuth([ROLE_USER, ROLE_ADMIN, ROLE_SUPERADMIN])` — tout compte
            // connecte, des le role 1. L'identifiant vient de la SESSION et aucun
            // parametre n'est offert : il n'y a pas d'objet a garder au-dela de
            // l'authentification.
            ['GET', 'profil/donnees-personnelles', []],
            // Masquer l'assistant d'accueil : le geste ne touche que la
            // preference d'affichage DU COMPTE LUI-MEME, resolue depuis la
            // session. Aucun objet a garder au-dela de l'authentification.
            ['POST', 'accueil/assistant/masquer', []],
            ['GET', 'notifications/preferences', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'notifications/preferences', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'notifications/tout-lire', ['role:1']],
            ['DELETE', 'notifications/{id}', ['role:1']],
            ['POST', 'notifications/{id}/lire', ['role:1']],
            ['GET', 'permissions', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/temporaires/{id}/revoquer', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/{id}', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/{id}/acces', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/{id}/cles/{cle}', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/{id}/cles', ['role:3', 'perm:can_admin_portal']],
            ['POST', 'permissions/{id}/cles/{cle}/retirer', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'politiques', ['role:3']],
            ['GET', 'profil', []],
            ['POST', 'profil/mot-de-passe', []],
            /*
             * LES TROIS GESTES DE LIBRE-SERVICE — `feaaaa2`, DOSSIER-30.
             *
             * Aucune garde de role ni de permission, et ce n'est PAS un oubli :
             * la cible EST le demandeur, l'identifiant venant de la SESSION et
             * jamais de la requete. Exiger un role ici interdirait a un role 1 de
             * poser la cle qui sert son propre acces. Le pendant administratif
             * (`POST permissions/{id}/cles`) reste `role:3` — deux routes, deux
             * arites, et c'est la difference d'arite qui fonde la difference de
             * garde.
             */
            ['POST', 'profil/courriel', []],
            /*
             * Migration 067 : plusieurs cles par compte. Memes raisons que
             * l'ancienne `profil/cle-ssh` qu'elles remplacent : la cible EST le
             * demandeur (session). Le retrait porte un identifiant de cle dans
             * l'URL — `ClesPubliques::retire` exige que la cle appartienne au
             * compte de la session, sinon elle n'est pas trouvee.
             */
            ['POST', 'profil/cles-ssh', []],
            ['POST', 'profil/cles-ssh/{cle}/retirer', []],
            ['POST', 'profil/cles-ssh/{cle}/portee', []],
            /*
             * ⚠ IRREVERSIBLE, ET SANS RE-AUTHENTIFICATION — a lire ensemble.
             *
             * Le geste est une ANONYMISATION (`user_logs` est une chaine de
             * hachage ; retirer une ligne romprait la verification de toutes les
             * suivantes). Le controleur porte trois protections reelles :
             * l'identifiant vient de la session, la confirmation exige la
             * RESSAISIE du nom du compte, et le dernier superadministrateur ne
             * peut pas se retirer.
             *
             * **Ce que la ressaisie couvre, et ce qu'elle ne couvre pas.** Le nom
             * a retaper est AFFICHE sur la page de profil elle-meme : la friction
             * protege contre le geste accidentel, pas contre une session
             * compromise. `POST profil/step-up` existe et n'est PAS exige ici.
             * *Ce n'est pas un defaut — c'est la portee du controle, et elle
             * merite d'etre ecrite plutot que supposee plus large.*
             *
             * NON PORTE DEPUIS LE LEGACY — c'est une capacite NEUVE. Mesure :
             * `legacy/profile.php` n'offre que l'EXPORT (16 formulaires, aucun
             * d'effacement ; ses `DELETE` visent `active_sessions` et
             * `remember_tokens`). Et pourtant `legacy/lang/fr/terms.php:78`
             * promet « Droit a l'effacement : demander la suppression de votre
             * compte et de vos donnees ». **Le legacy annoncait ce droit dans ses
             * CGU sans l'implementer ; le portage comble l'ecart.**
             */
            ['POST', 'profil/effacement', []],
            ['POST', 'profil/step-up', []],
            ['POST', 'profil/step-up/revoquer', []],
            ['GET', 'rapport-conformite', ['role:2', 'perm:can_view_compliance']],
            ['GET', 'rapport-conformite/csv', ['role:2', 'perm:can_view_compliance']],
            ['GET', 'rapport-conformite/pdf', ['role:2', 'perm:can_view_compliance']],
            ['GET', 'recherche', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'sauvegardes', ['role:2', 'perm:can_admin_portal']],
            ['GET', 'scan-cve', ['role:1', 'perm:can_scan_cve']],
            ['GET', 'scan-cve/apercu-cron', ['role:2', 'perm:can_scan_cve']],
            /*
             * LISTE BLANCHE DES CVE — portage a ISO-PERIMETRE (2026-09-07).
             *
             * `legacy/security/index.php` a ete archive en acceptant la perte de
             * cette capacite ; l'exploitant a tranche pour un portage a
             * iso-perimetre. Les trois routes backend etaient restees VIVANTES et
             * passaient deja la passerelle : la capacite n'etait pas perdue, elle
             * etait SANS INTERFACE.
             *
             * `role:2` reprend la garde du backend (`cve.py:641`,
             * `@require_role(2)` sur les trois) ; `perm:can_scan_cve` s'y ajoute
             * comme sur le reste du module — le legacy ne gardait que le role.
             */
            ['GET', 'scan-cve/liste-blanche', ['role:2', 'perm:can_scan_cve']],
            ['POST', 'scan-cve/liste-blanche', ['role:2', 'perm:can_scan_cve']],
            ['DELETE', 'scan-cve/liste-blanche/{id}', ['role:2', 'perm:can_scan_cve']],
            ['GET', 'scan-cve/comparaison', ['role:1', 'perm:can_scan_cve']],
            // Le detail d'une machine, par page : la garde de la page, le
            // perimetre machine controle dans le controleur.
            ['GET', 'scan-cve/{machine}/findings', ['role:1', 'perm:can_scan_cve']],
            ['GET', 'scan-cve/planifications', ['role:2', 'perm:can_scan_cve']],
            ['POST', 'scan-cve/planifications', ['role:2', 'perm:can_scan_cve']],
            ['PUT', 'scan-cve/planifications/{id}', ['role:2', 'perm:can_scan_cve']],
            ['DELETE', 'scan-cve/planifications/{id}', ['role:2', 'perm:can_scan_cve']],
            ['GET', 'scan-cve/suivi', ['role:1', 'perm:can_scan_cve']],
            ['POST', 'scan-cve/suivi', ['role:1', 'perm:can_scan_cve']],
            ['GET', 'serveurs', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/ajouter', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/cycle', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/etiquettes', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/etiquettes/retirer', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/modifier', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/notes', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/notes/{note}/supprimer', ['role:2', 'perm:can_admin_portal']],
            ['POST', 'serveurs/{id}/supprimer', ['role:2', 'perm:can_admin_portal']],
            // Audit 2026-10-13, H-3 : oublier la cle d'hote = accepter la suivante. Role 3.
            ['POST', 'serveurs/{id}/cle-hote/oublier', ['role:3', 'perm:can_admin_portal']],
            ['GET', 'services', ['role:1', 'perm:can_manage_services']],
            ['GET', 'supervision', ['role:2', 'perm:can_manage_supervision']],
            ['POST', 'supervision/configuration', ['role:2', 'perm:can_manage_supervision']],
            ['POST', 'supervision/profils', ['role:2', 'perm:can_manage_supervision']],
            ['POST', 'supervision/profils/supprimer', ['role:2', 'perm:can_manage_supervision']],
            ['POST', 'supervision/reglages', ['role:2', 'perm:can_manage_supervision']],
            ['GET', 'taches', ['role:2']],
            ['GET', 'tickets', ['role:2', 'perm:can_admin_portal']],
        ];
    }

    /**
     * Les routes SANS `session.authentifiee`, et la raison de chacune.
     *
     * C'est la liste qui compte le plus : elle est la seule chose qui empeche
     * une route neuve d'etre ajoutee HORS du groupe authentifie sans que
     * personne ne le remarque. « La garde est sur la PAGE, pas sur la REQUETE »
     * a deja coute trois trous a ce chantier.
     *
     * @return array<string,string>  "METHODE uri" => raison
     */
    public static function publiques(): array
    {
        return [
            // Ecrans d'authentification : ils EXISTENT pour qu'il n'y ait pas
            // encore de session.
            'GET connexion'                  => 'ecran de connexion',
            'POST connexion'                 => 'soumission du mot de passe',
            'GET second-facteur'             => 'ecran du second facteur',
            'POST second-facteur'            => 'soumission du code',
            'GET second-facteur/enrolement'  => 'enrolement initial du second facteur',
            'POST second-facteur/enrolement' => 'activation du second facteur',
            'POST deconnexion'               => 'fermer une session ne demande pas de session valide',

            // Redirections. Elles ne rendent aucun contenu : elles renvoient
            // vers une route qui, elle, est gardee.
            'GET /'                   => 'redirige vers /accueil',
            'GET auth/login.php'      => 'redirection depuis le legacy',
            'GET auth/verify_2fa.php' => 'redirection depuis le legacy',
            'GET index.php'           => 'redirection depuis le legacy',
            'GET profile.php'         => 'redirection depuis le legacy',
            'GET groups'              => 'redirection depuis le legacy',
            'GET ssh-audit'           => 'redirection depuis le legacy',
            'GET documentation.php'   => 'redirection depuis le legacy',

            // ── LA REINITIALISATION DE MOT DE PASSE ─────────────────────
            // Publiques PAR NECESSITE : on ne peut pas exiger une session de
            // quelqu'un qui a perdu le moyen d'en ouvrir une. Ce qui les borne
            // n'est donc pas une garde de session mais une LIMITE DE DEBIT qui
            // echoue FERME et compte les demandes RECUES — un compteur qui ne
            // compte que les demandes REUSSIES ne limite pas l'enumeration, il
            // la finance — plus un jeton de 32 octets, hache, a usage unique et
            // valable une heure.
            'GET mot-de-passe-oublie'  => 'demander un lien : aucune session a exiger',
            'POST mot-de-passe-oublie' => 'soumettre l adresse : borne par la limite de debit',
            'GET reinitialiser'        => 'le lien recu par courriel porte le jeton',
            'POST reinitialiser'       => 'poser le nouveau mot de passe, jeton a usage unique',
            'GET terms.php'           => 'redirection depuis le legacy',
            'GET adm/admin_page.php'  => 'redirection depuis le legacy',
            'GET commandlog'          => 'redirection d\'une partie archivee',
            'GET approvals'           => 'redirection d\'une partie archivee',
            'GET drift'               => 'redirection d\'une partie archivee',
            'GET backups'             => 'redirection d\'une partie archivee',
            'GET tasks'               => 'redirection d\'une partie archivee',
            'GET search'              => 'redirection d\'une partie archivee',

            // LE SEUL CHEMIN PUBLIC QUI ECRIT. Appele par Slack, qui ne peut
            // presenter ni session ni jeton. L'authentification est faite par le
            // backend, sur la signature Slack. Voir bootstrap/app.php.
            'POST chatops/webhook' => 'appele par Slack — authentifie par le backend',

            // Routes du cadre, pas du portage.
            'GET up'             => 'sonde de sante du cadre',
            // `GET` et `PUT storage/{path}` ont ete RETIREES (audit 2026-10-13,
            // M-2 : `filesystems.disks.local.serve = false`). Tant qu'elles
            // existaient, l'affirmation ci-dessus — « le seul chemin public qui
            // ecrit » — etait FAUSSE : `PUT storage/{path}` ecrivait aussi, garde
            // par la seule signature APP_KEY.
        ];
    }

    /**
     * Valeurs a substituer aux parametres d'URI.
     *
     * Elles sont NUMERIQUES la ou la route porte `whereNumber` : une valeur qui
     * ne correspond pas a la contrainte rendrait 404, et un test de garde qui
     * mesure un 404 ne mesure rien.
     */
    public static function chemin(string $uri): string
    {
        return str_replace(
            ['{id}', '{machine}', '{note}', '{username}', '{chemin?}', '{path}', '{cle}'],
            ['1', '2', '1', 'compte-inexistant', 'test', 'x.txt', '1'],
            $uri,
        );
    }
}
