<?php

/*
 * ChatOps : correspondances « identifiant chat -> compte RootWarden ».
 *
 * Cles PLATES : le fichier est charge d'un bloc par `@json(__('chatops'))`. Le
 * jeu doit rester identique a `lang/en/chatops.php`.
 * Regles de redaction : docs/REDACTION-INTERFACE.md.
 */
return [
    'title' => 'ChatOps',
    'desc'  => 'Les commandes envoyées depuis Slack ou Teams s\'exécutent au nom du compte RootWarden associé.',

    'setup_title'      => 'Configurer la messagerie',
    'setup_url'        => 'Adresse du webhook entrant :',
    'setup_slack'      => 'Slack : créez une commande slash vers cette adresse et renseignez CHATOPS_SLACK_SIGNING_SECRET sur le serveur.',
    'setup_token'      => 'Teams ou générique : renseignez CHATOPS_TOKEN sur le serveur et envoyez-le dans l\'en-tête X-ChatOps-Token. Ce jeton n\'identifie pas l\'auteur : approve et reject y sont refusés, décidez depuis le portail ou depuis Slack.',
    'setup_activer'    => 'Puis activez CHATOPS_ENABLED=true.',
    'setup_commands'   => 'Commandes reconnues',

    'mappings_title' => 'Correspondances',
    'f_platform'     => 'Plateforme',
    'f_chat_id'      => 'Identifiant chat',
    'f_user'         => 'Votre compte',
    'f_label'        => 'Libellé',
    'btn_add'        => 'Ajouter',
    'tip_add'        => 'Associe cet identifiant de chat à votre compte.',

    'mappings_aide' => 'Chacun associe son propre compte. Saisissez uniquement un identifiant qui vous appartient : la personne qui le détient approuvera des demandes en votre nom. Un superadministrateur peut retirer toutes les associations, mais n\'en pose que pour lui.',
    'col_etat' => 'État',
    'confirmee' => 'Active',
    'a_confirmer' => 'Sans effet : confirmez si cet identifiant est le vôtre, supprimez-la sinon.',
    'a_confirmer_titulaire' => 'Sans effet : à confirmer par le titulaire du compte.',
    'btn_confirmer' => 'Confirmer',

    'col_platform' => 'Plateforme',
    'col_chat_id'  => 'Identifiant chat',
    'col_user'     => 'Compte',
    'col_label'    => 'Libellé',

    'loading'  => 'Chargement…',
    'empty'    => 'Aucune correspondance. Associez votre identifiant de chat à votre compte.',
    'enabled'  => 'ChatOps actif',
    'disabled' => 'ChatOps désactivé',
    'delete'   => 'Supprimer',

    'confirm_titre'     => 'Supprimer cette correspondance ?',
    'confirm_aide'      => 'L\'identifiant :chat (:plateforme) ne sera plus reconnu : les commandes venues de ce compte de messagerie seront refusées.',
    'confirm_supprimer' => 'Supprimer',
    'confirm_annuler'   => 'Annuler',

    'saved'      => 'Correspondance enregistrée.',
    'deleted'    => 'Correspondance supprimée.',
    'err_chatid' => 'Renseignez un identifiant chat.',
    'err_load'   => 'Impossible de charger les correspondances.',
    'err_save'   => 'L\'enregistrement a échoué.',
    'err_reseau' => 'Le serveur n\'a pas répondu. Réessayez dans un instant.',
    // Rendu au client PUBLIC du webhook : volontairement muet sur la cause.
    'backend_injoignable' => 'Service momentanément indisponible.',
];
