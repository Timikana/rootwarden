<?php

/**
 * Sudo rights per remote account.
 *
 * READ THIS BEFORE CHANGING ANY PRESET HELP TEXT. These strings describe a
 * privilege scope. `tests/e2e/go-adm-politiques.mjs` re-reads
 * `backend/sudo_manager.py` inside the container on every run and refuses to
 * let the screen contradict it: help for a preset classed 'root' must say root.
 * Writing rules: docs/REDACTION-INTERFACE.md.
 */

return [
    'titre'          => 'Sudo rights per remote account',
    'intro'          => 'Choose what a remote account may run as root on a machine. Nothing is written before you confirm.',
    'machine'        => 'Machine',
    'compte'         => 'Remote account',
    'aucun_compte'   => 'No managed account on this machine',
    'vide_titre'     => 'No account to grant rights to',
    'vide_texte'     => 'This machine has no "managed" or "to review" account. Run an inventory from the remote accounts page, then classify the accounts.',
    'vide_action'    => 'Open remote accounts',

    'choix'          => 'What the account will be able to do',
    'prereglage'     => 'Preset',
    'regles_libres'  => 'Typed rules',
    'regles_aide'    => 'One rule per line, in sudoers format. Only the syntax is checked, not the scope.',
    'services'       => 'Allowed services',
    'services_aide'  => 'Comma-separated.',
    'nopasswd'       => 'Without asking for a password (NOPASSWD)',
    'nopasswd_aide'  => 'No password will be asked for these commands.',
    'runas'          => 'Run as',

    // ── Scope, as sudo_manager.py documents it ─────────────────────────────
    'portee_root'         => 'Grants root access',
    'portee_root_detail'  => 'This preset can give full control of the machine.',
    'portee_borne'        => 'Bounded scope',
    'portee_borne_detail' => 'Closed list of commands.',
    'portee_inconnu'         => 'Scope not analysed',
    'portee_inconnu_detail'  => 'You write the rule; only its syntax is checked.',

    'aide_all_nopasswd'       => 'Every command as root. Reserve it for service accounts.',
    'aide_apt_only'           => 'Allows apt to install and upgrade software. Equivalent to root access: a crafted package can open a root shell.',
    'aide_restart_services'   => 'Restart, reload and check the status of any systemd service.',
    'aide_read_logs'          => 'Log reading, closed list: cat and tail on the syslog, messages, auth.log, kern.log, daemon.log and dpkg.log files of /var/log only, tail also with -n 200 or -f; journalctl --no-pager, alone or with -n 200, -b or -k. No other file, no other option.',
    'aide_systemctl_specific' => 'Restart, reload and check the status of only the services named below.',
    'aide_custom'             => 'Hand-written rules. Their scope is not analysed: they can grant root with nothing flagging it.',

    'preset_all_nopasswd'       => 'Full root access',
    'preset_restart_services'   => 'Service restarts',
    'preset_apt_only'           => 'APT updates',
    'preset_read_logs'          => 'Log reading',
    'preset_systemctl_specific' => 'Named services',
    'preset_custom'             => 'Free-form rules',

    // ── Actions ────────────────────────────────────────────────────────────
    'deployer'       => 'Deploy…',
    'auditer'        => 'Audit',
    'retirer'        => 'Remove…',
    'aide_deployer'  => 'Writes the configuration to the machine, after validating its syntax.',
    'retrait_seul' => 'Nothing can be deployed for this account: its name is all uppercase, contains a dot or starts with a digit, and the machine would not apply the rule. A policy already in place can be removed.',
    'aide_auditer'   => 'Reads the file present on the machine. Changes nothing.',
    'aide_retirer'   => 'Deletes this configuration from the machine; the account loses these rights.',

    // ── Confirmations ──────────────────────────────────────────────────────
    'confirmer_titre'   => 'Confirm deployment',
    'confirmer_intro'   => 'A sudoers file will be written to the machine.',
    'confirmer_machine' => 'Machine',
    'confirmer_compte'  => 'Account',
    'confirmer_portee'  => 'What this grants',
    'confirmer_root'    => 'This preset grants root access to this account.',
    'confirmer_valider' => 'Deploy to the machine',
    'confirmer_annuler' => 'Cancel',
    'retirer_titre'     => 'Confirm removal',
    'retirer_intro'     => 'This account\'s sudoers file will be deleted from the machine. The account will lose these rights.',
    'retirer_valider'   => 'Remove from the machine',
    'reauth'            => 'You will be asked to re-authenticate before this is sent.',

    // ── History ────────────────────────────────────────────────────────────
    'historique'        => 'History and rollback',
    'hist_date'         => 'Date',
    'hist_auteur'       => 'By',
    'hist_etat'         => 'Status',
    'hist_regle'        => 'Rule written',
    'hist_vide'         => 'No deployment recorded for this account.',
    'etat_applied'      => 'Applied',
    'etat_rolled_back'  => 'Rolled back',
    'etat_failed'       => 'Failed',
    'etat_superseded'   => 'Superseded',
    // The same sudoers file is also written from Permissions.
    'partage_deploiement' => "These rights come from the Permissions screen: a key deployment set them, and the next one will update them. A policy deployed from here replaces them until you remove it.",
    'partage_politique'   => "The Permissions screen asks for “:preset” for this account. The policy set here is the one that applies; if you remove it, the next key deployment will set “:preset”.",
    'partage_a_venir'     => "The Permissions screen asks for “:preset” for this account: the next key deployment will set it. To grant nothing, choose “Access without sudo” in Permissions.",
    'derniere'          => 'Last write',
    'jamais'            => 'never deployed',
    'rollback_titre' => 'Restore an earlier version',
    'rollback_texte' => 'Rewrites on the machine the exact sudoers from before this deployment. Re-authentication required.',
    'resultat'          => 'Result',
    'rollback' => 'Roll back',
    'rollback_confirme' => 'Roll this deployment back and rewrite the previous sudoers on the machine? Re-authentication will be requested.',

    // ── What each action gave ──────────────────────────────────────────────
    'issue_deploy_ok'      => "Sudo policy deployed for :compte on :machine. File written: :chemin.",
    'issue_deploy_echec'   => "The deployment for :compte on :machine did not complete: the policy is not confirmed on the machine.",
    'issue_remove_ok'      => "Sudo policy removed for :compte on :machine. The :chemin file is no longer on the machine.",
    'issue_remove_echec'   => "The removal for :compte on :machine did not complete: the policy may still be in place.",
    'issue_rollback_ok'    => "Previous version restored for :compte on :machine.",
    'issue_rollback_echec' => "Restoring the previous version for :compte on :machine did not complete.",
    'issue_audit_ok'       => "Current content of :chemin on :machine:",
    'issue_audit_absent'   => "No :chemin file on :machine: this portal grants no sudo right to :compte.",
    'issue_audit_vide'     => "The :chemin file exists on :machine, but it is empty.",
    'issue_audit_echec'    => "The file of :compte on :machine could not be read.",
    'issue_audit_inconnue' => "The read did not answer: the content of the file on :machine is not known.",
    'issue_inconnue'       => "Outcome unknown: no reply was received. The rights of :compte on :machine may have changed: run “Audit” before trying again.",
];
