<?php

/**
 * Portal accounts — `adm/` module, sub-lot D3. English.
 *
 * Strict parity with lang/fr/comptes.php.
 *
 * NOTE WHEN REVIEWING: these strings contain apostrophes, and that is SAFE here
 * — they are placed via `textContent` and Blade, never inside a JavaScript
 * literal. That is precisely the legacy's E-114 defect, where `L'utilisateur`
 * inside a `confirm('…')` disarmed two destructive-action confirmations.
 */
return [

    'title' => 'Portal accounts',
    'desc' => "The accounts that sign in to this portal: creation, password, role, suspension.",

    'col_nom' => 'Name',
    'col_courriel' => 'Email',
    'col_societe' => 'Company',
    'col_role' => 'Role',
    'col_etat' => 'Status',
    'col_mdp' => 'Password',
    'col_actions' => 'Actions',
    'actions_pour' => 'Actions for :compte',

    'role_1' => 'User',
    'role_2' => 'Administrator',
    'role_3' => 'Super administrator',

    'actif' => 'Active',
    'inactif' => 'Inactive',
    'verrouille' => 'Locked',
    'sans_2fa' => 'No second factor',
    'sans_2fa_aide' => 'This account has not enrolled an authenticator yet.',

    'creer_titre' => 'Create an account',
    'creer' => 'Create',
    'cree' => 'Account ":nom" created (id :id). It will have to change this password at first sign-in.',

    'mdp_pour' => 'New password for :nom',
    'mdp_placeholder' => ':minimum chars min.',
    'mdp_poser' => 'Save',
    'mdp_generer' => 'Generate',
    'mdp_change' => 'Password saved. The account will have to change it on next sign-in.',

    'secret_titre' => 'Generated password — it will not be shown again.',
    'secret_aide' => "Pass it on through a safe channel.",
    'compris' => 'Noted',

    'deverrouiller' => 'Unlock',
    'deverrouille' => 'Account unlocked.',
    'sudo_accorde' => 'Global sudo granted.',
    'sudo_retire' => 'Global sudo revoked.',
    'sudo_titre' => 'Global sudo',
    'sudo_donner' => 'Grant sudo',
    'sudo_retirer' => 'Revoke sudo',
    'err_auto_sudo' => 'You cannot change your own global sudo.',
    'err_sudo_requis' => 'The desired state (sudo) must be given.',
    'role_change' => 'Role changed.',
    'role_titre' => 'Role',
    'err_auto_role' => 'You cannot change your own role.',
    'err_role_inconnu' => 'That role does not exist.',
    'err_role_superadmin_intouchable' => 'An administrator cannot change a superadministrator role.',
    'err_role_trop_haut' => 'You may only assign a role strictly below your own.',
    'err_role_requis' => 'The desired role must be given.',
    'suspendre' => 'Suspend',
    'activer' => 'Enable',
    'active' => 'Account enabled.',
    'suspendu' => 'Account suspended. It can no longer sign in, and its machine access will be removed on the next deployment.',
    'err_auto_activite' => 'You cannot suspend your own account.',
    'err_dernier_superadmin' => 'Cannot suspend the last active superadministrator: nobody would be able to reopen the portal.',
    'err_actif_requis' => "The desired state (actif) must be given.",

    'totp_reinitialiser' => 'Reset 2FA',
    'totp_question' => 'Reset the second factor for ":nom"? The user will have to enrol a new authenticator before signing in.',
    'totp_confirmer' => 'Reset',
    'totp_reinitialise' => 'Second factor reset.',
    'annuler' => 'Cancel',

    'imp_titre' => 'Import accounts from a CSV file',
    'imp_aide' => 'The file must carry a header row. Columns :colonnes are required; :facultatives are optional.',
    'imp_champ' => 'CSV file',
    'imp_fichier' => 'CSV file (:ko KiB at most)',
    /* Password expiry exemption — three values, and "empty" is not "zero".
     * See fr for why the self-edit refusal is a ported gesture and not a copy. */
    'exp_titre'   => 'Password expiry',
    'exp_globale' => 'Follow the global rule',
    'exp_exempte' => 'Exempt this account',
    'exp_pose'    => 'Expiry saved. The due date is recomputed from the last password change.',
    'exp_pose_echue' => "Expiry saved. The deadline has already passed: this account will have to change its password on its next page.",
    'exp_pose_echeance' => "Expiry saved. The current password expires after :date: the account will then have to change it before doing anything else.",
    'exp_valeur'  => 'Invalid expiry value: expected a positive duration, zero to exempt, or nothing to follow the global rule.',
    'exp_pas_soi' => "You cannot change the expiry of your own password: ask another superadministrator.",

    'imp_valider' => 'Import the accounts',
    'imp_roles_aide' => "The \"role\" column accepts: :roles. Any other value yields the \"User\" role.",
    'imp_courriel_exige' => "The email address is required: without it, the account cannot recover its access.",
    'imp_mdp_avert' => "Each password is shown only once, here: copy it before leaving the page. The person must change it at first sign-in.",
    'imp_bilan_titre' => 'Import summary',
    'imp_lues' => ':n row(s) read.',
    'imp_crees' => ':n account(s) created.',
    'imp_tronque' => "The file exceeds :max rows: the following ones were not processed.",
    'imp_manquantes' => 'Required columns missing from the header: :colonnes. Nothing was imported.',
    'imp_erreurs_titre' => ':n row(s) to report',
    'imp_ligne' => 'Row :n',
    'imp_secrets_titre' => 'Passwords of the created accounts — shown once',
    'imp_doublon' => 'An account already carries this name: row skipped.',
    'imp_err_illisible' => 'The file could not be opened.',
    'imp_err_vide' => 'The file is empty or has no header row.',
    'imp_err_courriel' => 'Email address missing or invalid: row skipped.',
    'imp_courriel_pris' => 'This address already belongs to another account: row skipped.',
    'imp_err_ecriture' => 'Creation failed in the database: row skipped.',
    'imp_err_role' => 'The "role" column value ":valeur" is not a role: the account was created with the "User" role. Accepted values: :roles.',
    'imp_rang_ramene' => 'Account created, but with the "User" role: you may only create a role below your own.',
    'imp_sudo_refuse' => "Account created without sudo: granting sudo requires the \"Super administrator\" role.",
    'err_nom' => 'The name is required and cannot exceed 255 characters.',
    'err_nom_pris' => 'That name is already used by another account.',
    'err_courriel_forme' => 'This email address is not a valid form: the account was not created.',
    'err_courriel_pris' => 'This email address already belongs to another account: the account was not created.',
    'err_inconnu' => 'That account does not exist.',
    'err_hierarchie' => 'An administrator can only act on an account whose role is below theirs.',
    'err_mdp_vide' => 'Type a password, or use "Generate".',
    'err_mdp_longueur' => 'The password must be at least :minimum characters long.',
    'err_mdp_classes' => 'The password must mix lower case, upper case, digits and symbols.',
    'err_mdp_reutilise' => 'This account has already used that password: choose another one.',
    'err_cle_forme' => 'An SSH public key reads "algorithm body [comment]".',
    'err_cle_algo' => 'That key algorithm is not accepted.',
    'err_cle_base64' => 'The key body is not valid base64.',
    'err_cle_contenu' => 'The key body does not match the declared algorithm.',
    'err_cle_lignes' => 'A public key fits on a single line.',
    'err_reseau' => 'The portal did not answer (status :statut). Nothing was changed.',

    // Deletion and anonymisation — sub-lot D4
    'supprimer' => 'Delete',
    'anonymiser' => 'Anonymise',
    'anonymiser_plutot' => 'Anonymise instead',
    'suppr_question' => 'Delete account ":nom"?',
    'suppr_sans_journal' => 'This account carries no audit log line: deleting it takes nothing else with it.',
    'suppr_avec_journal' => "This account carries :nombre audit log line(s): deleting it would break the sealing chain. Anonymise it instead: its personal data is erased, the log is kept.",
    'suppr_cles_api' => "Its :nombre API key(s) will be revoked: scripts using them will stop working.",
    'anon_cles_api' => "Its API keys will be revoked: scripts using them will stop working.",
    'suppr_consigne' => 'To confirm, type exactly: :nom',
    'anon_question' => 'Anonymise account ":nom"? Personal data will be erased; the audit log will be kept.',
    'supprime' => 'Account ":nom" deleted.',
    'anonymise' => 'Account ":nom" anonymised. :nombre audit log line(s) kept.',
    'err_soi_meme' => 'You cannot act on your own account.',
    'cree_valeur_role' => 'The submitted role value is not a role: the "User" role was applied.',
    'cree_rang_ramene' => 'Account ":nom" created (id :id) — but with the "User" role: you may only create a role below your own.',
    'err_rang' => 'You cannot act on an account whose role is equal to or above yours.',
    'err_dernier_sa' => 'This is the last active super administrator: it cannot be removed.',
    'err_journal_present' => 'This account carries :nombre audit log line(s): deleting it would take them along and break the chain. Anonymise it instead.',
    'err_step_up' => 'This action requires confirmation with your second factor.',
    'lien_cles_api' => 'Manage API keys',
    'imp_cle_refusee' => 'SSH key refused, account created without a key: :raison',
    /*
     * The access link sent by an administrator (`LienAcces`). Same token and
     * same form as "forgot password", valid for 24 hours.
     */
    'lien_envoyer' => 'Send a link',
    'lien_pour' => 'Send :nom a link to choose their password',
    'lien_aide' => 'Sends :courriel a link, valid for 24 hours, to choose a password. The current password stays valid until then.',
    'lien_envoye' => 'Link sent. It is valid for :heures hours and works once; the current password stays valid until it is used.',
    'lien_prepare_local' => 'Link prepared, but email sending is not configured on this portal: nobody will receive it.',
    'lien_inactif' => 'This account is suspended: a link would be of no use to it.',
    'lien_sans_courriel' => 'This account has no valid email address.',
    'lien_trop_tot' => 'A link was just sent to this account. Try again in a minute.',
    'lien_echec' => 'Sending the email failed; no link is valid. Check the SMTP configuration.',
    'lien_sans_url' => 'The public address of the portal (APP_URL) is not set: no link was sent.',
    'lien_courriel_sujet' => 'RootWarden — choose your password',
    'lien_courriel_corps' => <<<'TXT'
Hello :nom,

An administrator sent you a link to choose your RootWarden password.

Open this link:

:lien

This link is valid for :heures hours and works only once. After choosing your
password, sign in as usual: the second factor is still required.

If you were not expecting this message, ignore it: without this link, nothing changes.
TXT,
];
