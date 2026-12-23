<?php

/**
 * Comptes du portail — module `adm/`, sous-lot D3. Français.
 *
 * Parité stricte avec lang/en/comptes.php.
 *
 * ATTENTION EN RELISANT : ces chaînes contiennent des apostrophes, et c'est
 * SANS DANGER ici — elles sont posées par `textContent` et par Blade, jamais
 * dans un littéral JavaScript. C'est précisément le défaut E-114 du legacy, où
 * `L'utilisateur` placé dans un `confirm('…')` désarmait deux confirmations
 * d'action destructrice.
 */
return [

    'title' => 'Comptes du portail',
    'desc' => "Les comptes qui se connectent à ce portail : création, mot de passe, rôle, suspension.",

    'col_nom' => 'Nom',
    'col_courriel' => 'Courriel',
    'col_societe' => 'Société',
    'col_role' => 'Rôle',
    'col_etat' => 'État',
    'col_mdp' => 'Mot de passe',
    'col_actions' => 'Actions',
    'actions_pour' => 'Actions pour :compte',

    'role_1' => 'Utilisateur',
    'role_2' => 'Administrateur',
    'role_3' => 'Super-administrateur',

    'actif' => 'Actif',
    'inactif' => 'Inactif',
    'verrouille' => 'Verrouillé',
    'sans_2fa' => 'Sans second facteur',
    'sans_2fa_aide' => "Ce compte n'a pas encore enrôlé d'authentificateur.",

    'creer_titre' => 'Créer un compte',
    'creer' => 'Créer',
    'cree' => "Compte « :nom » créé (identifiant :id). Il devra changer ce mot de passe à sa première connexion.",

    'mdp_placeholder' => ':minimum car. min.',
    'mdp_pour' => 'Nouveau mot de passe de :nom',
    'mdp_poser' => 'Enregistrer',
    'mdp_generer' => 'Générer',
    'mdp_change' => 'Mot de passe enregistré. Le compte devra le changer à la prochaine connexion.',

    'secret_titre' => 'Mot de passe généré — il ne sera plus affiché.',
    'secret_aide' => "Transmettez-le par un canal sûr.",
    'compris' => "J'ai noté",

    'deverrouiller' => 'Déverrouiller',
    'deverrouille' => 'Compte déverrouillé.',
    'sudo_accorde' => 'Sudo global accordé.',
    'sudo_retire' => 'Sudo global retiré.',
    'sudo_titre' => 'Sudo global',
    'sudo_donner' => 'Donner sudo',
    'sudo_retirer' => 'Retirer sudo',
    'err_auto_sudo' => "Vous ne pouvez pas modifier votre propre sudo global.",
    'err_sudo_requis' => "L'état voulu (sudo) doit être indiqué.",
    'role_change' => 'Rôle modifié.',
    'role_titre' => 'Rôle',
    'err_auto_role' => "Vous ne pouvez pas changer votre propre rôle.",
    'err_role_inconnu' => "Ce rôle n'existe pas.",
    'err_role_superadmin_intouchable' => "Un administrateur ne peut pas modifier le rôle d'un superadministrateur.",
    'err_role_trop_haut' => "Vous ne pouvez attribuer qu'un rôle strictement inférieur au vôtre.",
    'err_role_requis' => "Le rôle voulu doit être indiqué.",
    'suspendre' => 'Suspendre',
    'activer' => 'Activer',
    'active' => 'Compte activé.',
    'suspendu' => 'Compte suspendu. Il ne peut plus se connecter, et son accès aux machines sera retiré au prochain déploiement.',
    'err_auto_activite' => "Vous ne pouvez pas suspendre votre propre compte.",
    'err_dernier_superadmin' => "Impossible de suspendre le dernier superadministrateur actif : personne ne pourrait rouvrir le portail.",
    'err_actif_requis' => "L'état voulu (actif) doit être indiqué.",

    'totp_reinitialiser' => 'Réinitialiser la 2FA',
    'totp_question' => "Réinitialiser le second facteur de « :nom » ? L'utilisateur devra enrôler un nouvel authentificateur avant de pouvoir se connecter.",
    'totp_confirmer' => 'Réinitialiser',
    'totp_reinitialise' => 'Second facteur réinitialisé.',
    'annuler' => 'Annuler',

    'imp_titre' => 'Importer des comptes depuis un fichier CSV',
    'imp_aide' => 'Le fichier doit porter une ligne d\'en-tête. Les colonnes :colonnes sont obligatoires ; :facultatives sont facultatives.',
    'imp_champ' => 'fichier CSV',
    'imp_fichier' => 'Fichier CSV (:ko kio au plus)',
    /*
     * ══ L'EXEMPTION D'EXPIRATION DE MOT DE PASSE ═════════════════════════
     *
     * TROIS valeurs, et « vide » n'est pas « zéro » : `null` suit la règle
     * globale, `0` exempte, `N` fixe une durée propre au compte. Les libellés
     * le disent, parce qu'un menu qui offrirait « aucune » deux fois ne
     * laisserait pas choisir.
     */
    'exp_titre'   => "Expiration du mot de passe",
    'exp_globale' => "Suivre la règle globale",
    'exp_exempte' => "Exempter ce compte",
    'exp_pose'    => "Expiration enregistrée. L'échéance est recalculée depuis la date du dernier changement de mot de passe.",
    'exp_pose_echue' => "Expiration enregistrée. L'échéance est déjà dépassée : ce compte devra changer son mot de passe dès sa prochaine page.",
    'exp_pose_echeance' => "Expiration enregistrée. Le mot de passe actuel expire après le :date : le compte devra alors en changer avant toute autre action.",
    'exp_valeur'  => "Valeur d'expiration invalide : attendu une durée positive, zéro pour exempter, ou rien pour suivre la règle globale.",
    /*
     * ⚠ CE REFUS EST UN GESTE PORTE, PAS UNE REPRISE. Le legacy annonce
     * l'anti-auto-édition dans un commentaire (`update_user.php:42`) et ne la
     * fait pas — zéro comparaison avec l'identifiant de session dans tout le
     * fichier. Le message dit la raison, pas seulement le refus.
     */
    'exp_pas_soi' => "Vous ne pouvez pas modifier l'expiration de votre propre mot de passe : demandez-le à un autre superadministrateur.",

    'imp_valider' => 'Importer les comptes',
    'imp_roles_aide' => "La colonne « role » accepte : :roles. Toute autre valeur donne le rôle « Utilisateur ».",
    'imp_courriel_exige' => "L'adresse de courriel est obligatoire : sans elle, le compte ne peut pas récupérer son accès.",
    'imp_mdp_avert' => "Chaque mot de passe n'est affiché qu'une fois, ici : recopiez-le avant de quitter la page. La personne devra le changer à sa première connexion.",
    'imp_bilan_titre' => 'Bilan de l\'import',
    'imp_lues' => ':n ligne(s) lue(s).',
    'imp_crees' => ':n compte(s) créé(s).',
    'imp_tronque' => "Le fichier dépasse :max lignes : les suivantes n'ont pas été traitées.",
    'imp_manquantes' => 'Colonnes obligatoires absentes de l\'en-tête : :colonnes. Rien n\'a été importé.',
    'imp_erreurs_titre' => ':n ligne(s) à signaler',
    'imp_ligne' => 'Ligne :n',
    'imp_secrets_titre' => 'Mots de passe des comptes créés — affichés une seule fois',
    'imp_doublon' => 'Un compte porte déjà ce nom : ligne ignorée.',
    'imp_err_illisible' => 'Le fichier n\'a pas pu être ouvert.',
    'imp_err_vide' => 'Le fichier est vide ou sans ligne d\'en-tête.',
    'imp_err_courriel' => 'Adresse de courriel absente ou invalide : ligne ignorée.',
    'imp_courriel_pris' => 'Cette adresse sert déjà à un autre compte : ligne ignorée.',
    'imp_err_ecriture' => 'La création a échoué en base : ligne ignorée.',
    'imp_err_role' => 'La valeur « :valeur » de la colonne « role » n\'est pas un rôle : le compte a été créé avec le rôle « Utilisateur ». Valeurs acceptées : :roles.',
    'imp_rang_ramene' => 'Compte créé, mais avec le rôle « Utilisateur » : vous ne pouvez créer qu\'un rôle inférieur au vôtre.',
    'imp_sudo_refuse' => "Compte créé sans sudo : accorder sudo demande le rôle « Super-administrateur ».",
    'err_nom' => "Le nom est obligatoire et ne peut dépasser 255 caractères.",
    'err_nom_pris' => 'Ce nom est déjà utilisé par un autre compte.',
    'err_courriel_forme' => 'Cette adresse de courriel n\'a pas une forme valide : le compte n\'a pas été créé.',
    'err_courriel_pris' => 'Cette adresse de courriel sert déjà à un autre compte : le compte n\'a pas été créé.',
    'err_inconnu' => "Ce compte n'existe pas.",
    'err_hierarchie' => "Un administrateur n'agit que sur un compte de rôle inférieur au sien.",
    'err_mdp_vide' => 'Saisissez un mot de passe, ou utilisez « Générer ».',
    'err_mdp_longueur' => 'Le mot de passe doit faire au moins :minimum caractères.',
    'err_mdp_classes' => 'Le mot de passe doit mêler minuscules, majuscules, chiffres et symboles.',
    'err_mdp_reutilise' => "Ce mot de passe a déjà été utilisé par ce compte : choisissez-en un autre.",
    'err_cle_forme' => "Une clé SSH publique s'écrit « algorithme corps [commentaire] ».",
    'err_cle_algo' => "Cet algorithme de clé n'est pas accepté.",
    'err_cle_base64' => "Le corps de la clé n'est pas du base64 valide.",
    'err_cle_contenu' => "Le corps de la clé ne correspond pas à l'algorithme annoncé.",
    'err_cle_lignes' => 'Une clé publique tient sur une seule ligne.',
    'err_reseau' => "Le portail n'a pas répondu (statut :statut). Rien n'a été modifié.",

    // Suppression et anonymisation — sous-lot D4
    'supprimer' => 'Supprimer',
    'anonymiser' => 'Anonymiser',
    'anonymiser_plutot' => 'Anonymiser à la place',
    'suppr_question' => 'Supprimer le compte « :nom » ?',
    'suppr_sans_journal' => "Ce compte ne porte aucune ligne de journal : sa suppression n'emporte rien d'autre.",
    'suppr_avec_journal' => "Ce compte porte :nombre ligne(s) de journal d'audit : le supprimer romprait la chaîne de scellement. Anonymisez-le : ses données personnelles sont effacées, le journal est conservé.",
    'suppr_cles_api' => "Ses :nombre clé(s) d'API seront révoquées : les scripts qui les utilisent cesseront de fonctionner.",
    'anon_cles_api' => "Ses clés d'API seront révoquées : les scripts qui les utilisent cesseront de fonctionner.",
    'suppr_consigne' => 'Pour confirmer, saisissez exactement : :nom',
    'anon_question' => "Anonymiser le compte « :nom » ? Les données personnelles seront effacées ; le journal d'audit sera conservé.",
    'supprime' => 'Compte « :nom » supprimé.',
    'anonymise' => "Compte « :nom » anonymisé. :nombre ligne(s) de journal conservée(s).",
    'err_soi_meme' => "Vous ne pouvez pas agir sur votre propre compte.",
    'cree_valeur_role' => 'La valeur de rôle soumise n\'est pas un rôle : le rôle « Utilisateur » a été posé.',
    'cree_rang_ramene' => 'Compte « :nom » créé (identifiant :id) — mais avec le rôle « Utilisateur » : vous ne pouvez créer qu\'un rôle inférieur au vôtre.',
    'err_rang' => "Impossible d'agir sur un compte de rôle égal ou supérieur au vôtre.",
    'err_dernier_sa' => "C'est le dernier super-administrateur actif : il ne peut pas être retiré.",
    'err_journal_present' => "Ce compte porte :nombre ligne(s) de journal d'audit : la suppression les emporterait et romprait la chaîne. Anonymisez-le.",
    'err_step_up' => "Cette action demande une confirmation par votre second facteur.",
    'lien_cles_api' => "Gérer les clés d'API",
    'imp_cle_refusee' => 'Clé SSH refusée, compte créé sans clé : :raison',
    /*
     * Le lien d'acces envoye par un administrateur (`LienAcces`). Le meme jeton
     * et le meme formulaire que « mot de passe oublie », valable 24 heures.
     */
    'lien_envoyer' => 'Envoyer un lien',
    'lien_pour' => "Envoyer à :nom un lien pour choisir son mot de passe",
    'lien_aide' => "Envoie à :courriel un lien valable 24 heures pour choisir un mot de passe. Le mot de passe actuel reste valable jusque-là.",
    'lien_envoye' => "Lien envoyé. Il est valable :heures heures et ne sert qu'une fois ; le mot de passe actuel reste valable jusqu'à son utilisation.",
    'lien_prepare_local' => "Lien préparé, mais l'envoi de courriels n'est pas configuré sur ce portail : personne ne le recevra.",
    'lien_inactif' => "Ce compte est suspendu : un lien ne lui servirait à rien.",
    'lien_sans_courriel' => "Ce compte n'a pas d'adresse de courriel valide.",
    'lien_trop_tot' => "Un lien vient d'être envoyé à ce compte. Réessayez dans une minute.",
    'lien_echec' => "L'envoi du courriel a échoué ; aucun lien n'est valable. Vérifiez la configuration SMTP.",
    'lien_sans_url' => "L'adresse publique du portail (APP_URL) n'est pas renseignée : aucun lien n'a été envoyé.",
    'lien_courriel_sujet' => 'RootWarden — choisissez votre mot de passe',
    'lien_courriel_corps' => <<<'TXT'
Bonjour :nom,

Un administrateur vous a envoyé un lien pour choisir votre mot de passe RootWarden.

Ouvrez ce lien :

:lien

Ce lien est valable :heures heures et ne peut servir qu'une fois. Après avoir choisi
votre mot de passe, connectez-vous normalement : le second facteur reste exigé.

Si vous n'attendiez pas ce message, ignorez-le : sans ce lien, rien ne change.
TXT,
];
