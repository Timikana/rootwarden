<?php

// lang/fr/maj.php - Mises a jour Linux. Regles de redaction : docs/REDACTION-INTERFACE.md.

return [
    'title' => 'Mises à jour Linux',
    'desc'  => 'Version installée, disponibilité, planification des mises à jour et dernier redémarrage du parc Linux.',

    // Filtres
    'f_environment'   => 'Environnement',
    'f_criticality'   => 'Criticité',
    'f_network'       => 'Type de réseau',
    'f_tag' => 'Étiquette',
    'tip_tag' => 'Filtre sur les étiquettes des machines.',
    'tip_tag_vide' => "Aucune étiquette n'est posée sur le parc.",
    'tag_aucune' => 'Aucune étiquette au parc',
    'tous'            => 'Tous',
    'btn_filter'      => 'Filtrer',
    'btn_refresh'     => 'Rafraîchir la liste',
    'tip_refresh'     => "Relit le parc sans contacter les machines.",

    // Colonnes
    'th_selection'     => 'Sélection',
    'th_name'          => 'Serveur',
    'th_linux'         => 'Version Linux',
    'th_last_check'    => 'Dernier contrôle',
    'th_status'        => 'Disponibilité',
    'th_planification' => 'Planification',
    'planif_execution' => 'Dernière exécution :',
    'heure_machine'    => '(heure de la machine)',
    'execution_non_relevee' => 'non relevée',
    'redemarrage_requis'      => 'redémarrage requis',
    'redemarrage_requis_aide' => ':machine attend un redémarrage pour finir une mise à jour.',
    'issue_inconnue'          => "Issue inconnue : le serveur n'a pas répondu à temps et travaille peut-être encore. Vérifiez son état avant de relancer.",
    'th_last_reboot'   => 'Dernier redémarrage',
    'th_actions'       => 'Actions',

    // Releves par machine
    'btn_actions'  => 'Actions',
    'actions_pour' => 'Actions pour :machine',
    'selectionner' => 'Retenir :machine',
    'btn_version' => 'Version',
    'tip_version' => 'Lit la version Linux de la machine, sans la modifier.',
    'btn_statut'  => 'Disponibilité',
    'tip_statut'  => 'Teste si le port SSH répond, sans modifier la machine.',
    'btn_reboot'  => 'Dernier redémarrage',
    'tip_reboot'  => 'Lit la date du dernier démarrage, sans modifier la machine.',

    // Journal d'execution
    'journal_titre' => "Journal d'exécution",
    'journal_desc' => "Ce qui a été fait sur les serveurs pendant cette visite. Rien n'est conservé : l'historique durable est dans le journal des commandes.",
    'journal_general' => 'Journal général',
    'journal_vide' => "Aucune activité pour l'instant.",
    'btn_vider' => 'Vider le journal',
    'tip_vider' => "Efface l'affichage, pas l'historique enregistré.",
    'suivre' => 'Suivre',
    'suivre_aide' => 'Descend sur les nouvelles lignes. Se décoche si vous remontez lire.',

    // Etats
    'non_verifie' => 'Non vérifié',
    'inconnu'     => 'Inconnu',
    'en_ligne'    => 'En ligne',
    'hors_ligne'  => 'Hors ligne',
    'aucune'      => 'N/A',
    'en_cours'    => 'Relevé en cours...',

    'vide'      => 'Aucune machine à afficher',
    'vide_aide' => "Le parc est vide, ou aucune machine ne vous est attribuée.",
    'vide_filtre'      => 'Aucune machine ne correspond à ce filtre',
    'vide_filtre_aide' => 'Remettez « Tous » sur les listes pour retrouver le parc complet.',

    'maj_ok'      => 'Parc relu à :heure — :nombre machine(s).',
    'filtre_ok'   => ':nombre machine(s) après filtrage.',
    'err_load'    => 'Impossible de relire le parc.',
    'err_releve'  => 'Le relevé a échoué.',
    'releve_ok'   => 'Relevé terminé.',

    // Paquets en attente
    'btn_paquets' => 'Paquets en attente',
    'tip_paquets' => "Liste les paquets à mettre à jour sur chaque machine cochée. N'installe rien.",
    'selection'      => ':nombre machine(s) retenue(s).',
    'selection_vide' => 'Aucune machine retenue — cochez au moins une ligne.',
    'aucune_selection' => "Aucune machine retenue : cochez au moins une ligne.",
    'paquets_en_cours' => 'Constat des paquets en attente...',
    'paquets_err'      => 'Le constat des paquets a échoué.',
    'paquets_aucun'    => 'Aucun paquet en attente.',
    'paquets_aucun_reserve' => 'Tous les dépôts ont répondu : la liste est à jour.',
    'paquets_aucun_perime' => "Aucun paquet en attente dans une liste qui peut être périmée : ce n'est pas la preuve que la machine est à jour.",
    'paquets_fin_perimee'  => ":nombre machine(s) ont un dépôt qui ne répond pas : leur liste peut être périmée. Le détail est dans le journal.",
    'paquets_nombre'   => ':nombre paquet(s) à mettre à jour :',
    'paquets_fin'      => 'Constat terminé sur :nombre machine(s).',
    'paquets_fin_partielle' => "Constat terminé, mais :nombre machine(s) n'ont pas répondu.",

    // Planification
    'btn_planifier_secu' => 'Planifier',
    'tip_planifier_secu' => "Écrit un cron sur la machine et affiche la date dans la colonne « Mise à jour planifiée ».",

    'f_date'   => 'Date',
    'f_time'   => 'Heure',
    'f_repeat' => 'Récurrence',

    'repeat_none'    => 'Ne pas répéter',
    'repeat_daily'   => 'Tous les jours',
    'repeat_weekly'  => 'Toutes les semaines',
    'repeat_monthly' => 'Tous les mois',

    'btn_cancel'     => 'Annuler',
    'btn_save_sched' => 'Enregistrer la planification',
    'tip_save_sched' => "Écrit le fichier cron sur la machine, en root, et redémarre cron.",

    'titre_secu'    => "Planifier les mises à jour de sécurité",
    'desc_secu'     => "Sur :machine — apt-get update puis installation des seules mises à jour venues d'un dépôt de sécurité, journalisé dans /var/log/auto_security_update.log. La date apparaît dans la colonne « Planification ».",

    'apercu_incomplet' => 'Choisissez une date et une heure pour voir ce qui sera écrit sur la machine.',
    'apercu_daily'     => 'Tous les jours à :heure',
    'apercu_weekly'    => 'Tous les :jour à :heure',
    'apercu_monthly'   => 'Le :jour de chaque mois à :heure',
    'apercu_none'      => 'Le :jour/:mois à :heure',

    'j_lundi'    => 'lundis',
    'j_mardi'    => 'mardis',
    'j_mercredi' => 'mercredis',
    'j_jeudi'    => 'jeudis',
    'j_vendredi' => 'vendredis',
    'j_samedi'   => 'samedis',
    'j_dimanche' => 'dimanches',

    'sched_incomplet' => "Indiquez une date et une heure avant d'enregistrer.",
    'sched_en_cours'  => 'Écriture du cron sur la machine...',
    'sched_pose'      => 'Cron posé : :cron',
    'sched_ok'        => 'Planification enregistrée sur :machine.',
    'sched_err'       => "L'écriture du cron a échoué.",

    // Planifications lues sur la machine
    'existantes_titre'   => 'Déjà posé sur la machine',
    'existantes_lecture' => 'Lecture des fichiers cron de la machine...',
    'existantes_aucune'  => 'Aucune planification de mise à jour sur cette machine.',
    'existantes_err'     => 'Lecture impossible : :message',
    // Ce que la machine dit de sa dernière mise à jour de sécurité
    'execution_ok'         => 'Dernière exécution le :date : réussie.',
    'execution_echec'      => 'Dernière exécution le :date : en échec (code :code). Lisez /var/log/auto_security_update.log sur le serveur.',
    'execution_aucune'     => 'Pas encore exécutée.',
    'execution_non_suivie' => 'Exécutions non suivies : cette planification date d’une version antérieure. Enregistrez-la de nouveau pour les suivre.',
    'fichier_auto_security_update_advanced' => 'Planification actuelle',
    'fichier_auto_update_advanced'          => 'Ancien bouton « Planifier » (lundi en hebdomadaire, 1er du mois en mensuel)',
    'fichier_auto_update'                   => 'Ancienne planification par intervalle',
    'btn_retirer'           => 'Retirer',
    'btn_confirmer_retrait' => 'Confirmer le retrait',
    'retrait_en_cours'      => 'Retrait en cours...',
    'retrait_ok'            => ':fichier retiré de :machine.',
    'retrait_err'           => 'Le retrait a échoué.',

    // Redemarrage
    'btn_reboot_action' => 'Redémarrer',
    'tip_reboot_action' => "Coupe les sessions et interrompt les services des machines retenues.",

    'reboot_titre'        => 'Redémarrer les machines retenues',
    'reboot_machines'     => ':nombre machine(s) : :machines',
    'reboot_consequences' => 'Les sessions SSH ouvertes seront coupées et les services interrompus le temps du redémarrage.',
    'reboot_quatre_yeux'  => "Avec l'approbation activée, un redémarrage attend l'accord d'un second administrateur, sauf pour un superadministrateur.",

    'reboot_delai'    => 'Quand',
    'reboot_delai_0'  => 'Immédiatement',
    'reboot_delai_5'  => 'Dans 5 minutes',
    'reboot_delai_15' => 'Dans 15 minutes',
    'reboot_delai_60' => 'Dans 1 heure',

    'reboot_consigne'         => 'Recopiez le nombre de machines (:nombre) pour activer le bouton',
    'btn_reboot_confirmer'    => 'Redémarrer',
    'reboot_en_cours'         => 'Envoi de la demande de redémarrage...',
    'reboot_demande'          => 'Demande de redémarrage pour :machine',
    'reboot_attente'          => "Demande d'approbation n° :id créée : un second administrateur doit la valider avant tout redémarrage.",
    'reboot_envoye'           => 'Redémarrage envoyé à la machine.',
    'reboot_fenetre'          => 'Redémarrage refusé : hors fenêtre de maintenance autorisée.',
    'reboot_err'              => 'La demande de redémarrage a échoué.',
    'reboot_fin'              => 'Redémarrage envoyé à :nombre machine(s).',
    'reboot_fin_attente'      => ":nombre demande(s) d'approbation en attente. Rien n'a redémarré.",
    'reboot_fin_partielle'    => ':nombre machine(s) ont refusé la demande.',

    // Simulation et mises a jour de securite
    'btn_simulation' => 'Simuler',
    'tip_simulation' => "Montre ce que la mise à jour complète changerait, paquets ajoutés et retirés compris, sans rien installer. Rafraîchit l'index des paquets.",
    'btn_secu_action' => "Mises à jour de sécurité",
    'tip_secu_action' => "Applique les seules mises à jour venues d'un dépôt de sécurité, sans retirer de paquet.",

    'secu_titre'        => "Appliquer les mises à jour de sécurité",
    'secu_machines'     => ':nombre machine(s) : :machines',
    'secu_consequences' => "Seuls les paquets dont la nouvelle version vient d'un dépôt de sécurité (Debian-Security, *-security) sont mis à jour, avec leurs dépendances, sans en retirer aucun ni redémarrer la machine. Un service peut être relancé.",
    'secu_verrous'      => "Si apt ou dpkg tourne déjà, la mise à jour attend jusqu'à 2 minutes que le verrou se libère. S'il reste tenu, elle s'arrête sans rien interrompre : utilisez alors « Réparation dpkg ».",
    'secu_consigne'     => "Recopiez PAQUETS pour activer le bouton",
    'secu_mot'          => "PAQUETS",
    'btn_secu_confirmer' => 'Appliquer',

    'flux_debut'         => 'Connexion à :machine...',
    'flux_fini'          => 'Terminé.',
    'flux_err'           => "L'opération n'a pas abouti. Lisez le journal du serveur ci-dessus.",
    'flux_fin_partielle' => ':nombre machine(s) ont échoué.',

    'simulation_en_cours' => 'Simulation en cours...',
    'simulation_fin'      => "Simulation terminée sur :nombre machine(s). Rien n'a été installé.",

    'secu_en_cours' => "Mises à jour de sécurité en cours...",
    'secu_fin'      => "Mises à jour de sécurité appliquées sur :nombre machine(s).",

    // Mise a jour complete et reparation dpkg
    'btn_autres'   => 'Autres actions',
    'btn_complete' => 'Mise à jour complète',
    'tip_complete' => 'Met à jour tous les paquets (apt full-upgrade), quitte à en installer ou en retirer.',
    'btn_dpkg'     => 'Réparation dpkg',
    'tip_dpkg'     => "Attend 30 s au plus qu'apt et dpkg libèrent leur verrou, arrête de force ceux qui le tiennent encore, puis répare la base des paquets.",

    'complete_titre'        => 'Mettre à jour tous les paquets',
    'complete_consequences' => "apt full-upgrade met à jour tous les paquets et peut en installer ou en retirer d'autres. Des services peuvent être relancés.",
    'complete_reserve'      => "Si apt ou dpkg tourne déjà, la mise à jour attend jusqu'à 2 minutes que le verrou se libère. S'il reste tenu, elle s'arrête sans rien interrompre : utilisez alors « Réparation dpkg ».",
    'complete_mot'          => 'MISE A JOUR',
    'complete_consigne'     => 'Recopiez MISE A JOUR pour activer le bouton',
    'complete_bouton'       => 'Mettre à jour',
    'complete_en_cours'     => 'Mise à jour complète en cours...',
    'complete_fin'          => 'Mise à jour complète terminée sur :nombre machine(s).',

    'dpkg_titre'        => 'Réparer la base des paquets',
    'dpkg_consequences' => "Si apt, apt-get ou dpkg tient encore le verrou après 30 s d'attente, ces processus sont tués (killall -9) et nommés dans le journal, leurs verrous supprimés, puis dpkg --configure -a termine les installations interrompues.",
    'dpkg_reserve'      => "À n'utiliser que si la machine refuse toute mise à jour à cause d'un verrou : une installation en cours sera perdue et devra être relancée.",
    'dpkg_mot'          => 'REPARER',
    'dpkg_consigne'     => 'Recopiez REPARER pour activer le bouton',
    'dpkg_bouton'       => 'Réparer',
    'dpkg_en_cours'     => 'Réparation dpkg en cours...',
    'dpkg_fin'          => 'Réparation terminée sur :nombre machine(s).',
    'dpkg_err'          => 'La réparation a échoué.',

    'err_reseau'      => "La passerelle est injoignable. Rien n'a été envoyé à la machine.",
    'action_machines' => ':nombre machine(s) : :machines',
];
