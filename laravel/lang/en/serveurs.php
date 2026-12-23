<?php

/**
 * The machine estate — `adm/` module, sub-lot D6a.
 *
 * STRICT PARITY with `lang/fr/serveurs.php`: same keys, same order.
 */
return [
    'title' => 'Servers',
    'desc' => "The machines RootWarden administers and the SSH account used to reach them.",
    'compte' => ':n machine(s) in the estate',

    // Search
    'filtre_label' => 'Filter the estate',
    'filtre_placeholder' => 'name, address, user…',
    'filtre_resultat' => ':n machine(s) shown',

    // Add
    'ajouter_titre' => 'Add a machine',
    'champ_nom' => 'Name',
    'champ_ip' => 'IP address',
    'champ_port' => 'SSH port',
    'champ_utilisateur' => 'SSH account',
    'champ_mdp' => 'Password',
    'champ_mdp_root' => 'Root password',
    'champ_environnement' => 'Environment',
    'champ_criticite' => 'Criticality',
    'champ_reseau' => 'Network',
    'env_autre' => 'Other',
    'crit_critique' => 'Critical',
    'crit_non_critique' => 'Not critical',
    'res_interne' => 'Internal',
    'res_externe' => 'External',
    'aide_nom' => 'Letters, digits, spaces, dots, hyphens, underscores, plus signs and parentheses.',
    'aide_ip' => "Private addresses are accepted. Loopback, link-local, multicast and reserved ranges are refused.",
    'btn_ajouter' => 'Add the machine',
    'champs_requis' => 'Fields marked with a star are required.',

    // Edit
    'inchange' => 'Leave empty to keep unchanged',
    'btn_enregistrer' => 'Save',
    'btn_supprimer' => 'Remove from estate',

    // Deletion
    'suppr_titre' => 'Remove :nom from the estate?',
    'suppr_texte' => "The machine leaves vulnerability scans, monitoring and key deployments. Nothing changes on the machine itself: the accounts and keys installed there stay in place.",
    'suppr_confirmer' => 'Remove from estate',
    'suppr_annuler' => 'Cancel',

    // States
    'en_ligne' => 'online',
    'hors_ligne' => 'offline',
    'statut_inconnu' => 'unknown state',
    'auth_cle' => 'Key authentication',
    'auth_mdp' => 'Password authentication',
    'cycle_retrait' => 'Being retired',
    'cycle_archive' => 'Archived',
    'cycle_date' => 'retirement planned for :date',

    // Empty state
    'vide' => 'No machine in the estate.',
    'vide_aide' => "Add one with « Add a machine », or import a CSV file.",


    // Outcomes
    'ajoutee' => 'Machine :nom has been added to the estate.',
    'cle_a_redeployer' => "The address or the SSH account changed: redeploy the key from the Platform SSH Key page.",
    'cle_a_tester' => "The address or the SSH account changed: test the key from the Platform SSH Key page. If it does not work, save the SSH and root passwords here, then redeploy it.",
    'modifiee' => 'Machine :nom has been updated.',
    'supprimee' => 'Machine :nom has been removed from the estate.',

    // Errors
    'err_champs' => 'Refused fields: :champs.',
    'err_doublon' => 'A machine already carries this name or this address.',
    'err_ajout' => 'The machine could not be added.',
    'err_modification' => 'The machine could not be updated.',
    'err_suppression' => 'The machine could not be removed.',
    'err_introuvable' => 'This machine does not exist.',
    'err_cycle_inconnu' => 'This lifecycle state does not exist: nothing changed.',
    'err_secret' => 'Both passwords are required on creation, and the encryption service must be available.',
    'err_cle_secrete' => 'The server encryption key (SECRET_KEY) is missing or malformed: nothing was saved. It must be 64 hexadecimal characters.',

    // Tags and notes — sub-lot D6b
    'etiquettes_titre' => 'Tags',
    'etiquettes_vide' => 'No tag.',
    'etiquette_champ' => 'New tag',
    'etiquette_placeholder' => 'production, web…',
    'etiquette_aide' => 'Lowercase letters, digits, hyphen and underscore. Anything else is removed.',
    'etiquette_ajouter' => 'Add',
    'etiquette_retirer' => 'Remove tag :tag',
    'etiquette_posee' => 'The tag has been added.',
    'etiquette_retiree' => 'The tag has been removed.',
    'notes_titre' => 'Notes',
    'notes_vide' => 'No note on this machine.',
    'notes_borne' => 'Only the last :n notes are shown.',
    'note_champ' => 'New note',
    'note_placeholder' => 'what the next person needs to know…',
    'note_ajouter' => 'Add',
    'note_supprimer' => 'Delete this note',
    'note_posee' => 'The note has been added.',
    'note_supprimee' => 'The note has been deleted.',
    'err_etiquette_vide' => 'A tag must contain at least one lowercase letter, digit, hyphen or underscore.',
    'err_etiquette_longue' => 'A tag cannot exceed 50 characters.',
    'err_note_vide' => 'A note cannot be empty.',
    'err_note_longue' => 'The note exceeds 500 characters.',
    'err_note_introuvable' => 'This note does not exist on this machine.',

    // Lifecycle and connection — sub-lot D6d
    'exploitation_titre' => 'Lifecycle and connection',
    'cycle_active' => 'Reactivate',
    'cycle_retiring' => 'Retire',
    'cycle_archived' => 'Archive',
    'cycle_active_fait' => 'The machine has been reactivated.',
    'cycle_retiring_fait' => 'The machine has been retired.',
    'cycle_archived_fait' => 'The machine has been archived.',
    'cycle_inchange' => 'The machine was already in that state: nothing changed.',
    'btn_tester' => 'Test connection',
    'test_en_cours' => 'Testing…',
    'test_en_ligne' => 'The machine answers on :ip.',
    'test_hors_ligne' => 'The machine does not answer on :ip.',
    'test_echec' => 'The test could not be run.',

    /* ═══ CSV import — D6e ═══════════════════════════════════════════════ */
    'imp_titre' => 'Import servers from a CSV file',
    'imp_aide' => "A header row is required. Required columns: name, ip, user, password, root_password. Optional: port, environment, criticality, network_type, tags (separated by « ; »).",
    'imp_champ' => 'CSV file',
    'imp_fichier' => 'CSV file',
    'imp_fichier_aide' => 'At most :ko KiB and :lignes data rows.',
    'imp_doublons' => 'Skip servers that already exist instead of reporting them as errors',
    'imp_valider' => 'Import',

    // See the note in `lang/fr/serveurs.php`: `password` and `root_password` are
    // PLAINTEXT secrets inside the file.
    'imp_secrets' => "This file holds plaintext passwords, root ones included, and it is not encrypted. Delete it after the import.",

    'imp_bilan_titre' => 'Import result',
    'imp_crees' => ':n server(s) created.',
    'imp_aucun' => 'No server created.',
    'imp_lues' => ':n data row(s) read.',
    'imp_erreurs_titre' => ':n row(s) rejected',
    'imp_ligne' => 'Row :n',
    'imp_doublon' => 'already present (name or address), skipped',

    'imp_tronque' => "The file exceeds :lignes data rows: the following ones were not processed. Split it and import the rest.",
    'imp_manquantes' => 'Required columns missing from the header row: :noms. No row was processed.',
    'imp_err_illisible' => 'The file could not be opened. No row was processed.',
    'imp_err_vide' => 'The file is empty or has no header row. No row was processed.',
    'imp_refus' => "A row is refused if a password is empty, or if environment (PROD, DEV, TEST, OTHER), criticality (CRITIQUE, NON CRITIQUE) or network_type (INTERNE, EXTERNE) has another value.",

    // Audit 2026-10-13, H-3 : cle d'hote SSH memorisee (TOFU).
    "cle_hote_titre" => "SSH host key",
    "cle_hote_inconnue" => "No key stored: it will be recorded at the next connection.",
    "cle_hote_memorisee" => "Stored since :depuis — :type, SHA-256 fingerprint :empreinte",
    "cle_hote_aide" => "RootWarden refuses to connect if the machine presents another key. If it was reinstalled, forget its key: the next one will be accepted.",
    "cle_hote_confirme" => "I confirm this machine was reinstalled (otherwise, impersonation is possible)",
    "cle_hote_oublier" => "Forget host key",
    "cle_hote_oubliee" => "Host key forgotten for :nom: the next connection will record it again.",
    "cle_hote_confirmation_requise" => "Confirm the machine was reinstalled before forgetting its key.",
];
