<?php

/*
 * ChatOps: "chat identifier -> RootWarden account" mappings. Flat keys — the
 * file is loaded as one block by `@json(__('chatops'))`. The key set must stay
 * identical to `lang/fr/chatops.php`. Writing rules: docs/REDACTION-INTERFACE.md.
 */
return [
    'title' => 'ChatOps',
    'desc'  => 'Commands sent from Slack or Teams run on behalf of the mapped RootWarden account.',

    'setup_title'      => 'Configure your messaging platform',
    'setup_url'        => 'Inbound webhook address:',
    'setup_slack'      => 'Slack: create a slash command pointing at this address and set CHATOPS_SLACK_SIGNING_SECRET on the server.',
    'setup_token'      => 'Teams or generic: set CHATOPS_TOKEN on the server and send it in the X-ChatOps-Token header. This token does not identify the author: approve and reject are refused there, decide from the portal or from Slack.',
    'setup_activer'    => 'Then set CHATOPS_ENABLED=true.',
    'setup_commands'   => 'Recognised commands',

    'mappings_title' => 'Mappings',
    'f_platform'     => 'Platform',
    'f_chat_id'      => 'Chat identifier',
    'f_user'         => 'Your account',
    'f_label'        => 'Label',
    'btn_add'        => 'Add',
    'tip_add'        => 'Maps this chat identifier to your account.',

    'mappings_aide' => 'Everyone maps their own account. Only enter an identifier that belongs to you: whoever holds it will approve requests on your behalf. A superadministrator can remove any mapping, but only adds their own.',
    'col_etat' => 'Status',
    'confirmee' => 'Active',
    'a_confirmer' => 'No effect: confirm if this identifier is yours, delete it otherwise.',
    'a_confirmer_titulaire' => 'No effect: to be confirmed by the account holder.',
    'btn_confirmer' => 'Confirm',

    'col_platform' => 'Platform',
    'col_chat_id'  => 'Chat identifier',
    'col_user'     => 'Account',
    'col_label'    => 'Label',

    'loading'  => 'Loading…',
    'empty'    => 'No mapping yet. Map your chat identifier to your account.',
    'enabled'  => 'ChatOps active',
    'disabled' => 'ChatOps disabled',
    'delete'   => 'Delete',

    'confirm_titre'     => 'Delete this mapping?',
    'confirm_aide'      => 'The identifier :chat (:plateforme) will no longer be recognised: commands from that messaging account will be refused.',
    'confirm_supprimer' => 'Delete',
    'confirm_annuler'   => 'Cancel',

    'saved'      => 'Mapping saved.',
    'deleted'    => 'Mapping deleted.',
    'err_chatid' => 'Enter a chat identifier.',
    'err_load'   => 'Could not load the mappings.',
    'err_save'   => 'Saving failed.',
    'err_reseau' => 'The server did not respond. Try again in a moment.',
    'backend_injoignable' => 'Service temporarily unavailable.',
];
