<?php

/**
 * Authentication foundation — English.
 *
 * Strict parity with lang/fr/auth.php: same key set, same commit.
 * A missing key raises no error — it prints its own IDENTIFIER on screen,
 * which is easy to miss when proofreading.
 */
return [

    // Sign-in steps — announce the journey rather than let it be discovered
    'etape_identifiants'   => 'Credentials',
    'etape_second_facteur' => 'Second factor',
    'etape_acces'          => 'Access',
    'revenir'              => 'Back',

    // Sign in
    'connexion_titre'        => 'Sign in',
    'connexion_sous_titre'   => 'Sign in to the portal',
    'connexion_identifiant'  => 'Username',
    'connexion_mot_de_passe' => 'Password',
    'memorisation_libelle' => 'Remember me on this device',
    'memorisation_duree' => 'For :jours days this browser will remember who you are — but it will ALWAYS ask for your second factor. It never signs you in on its own.',
    'memorisation_un_appareil' => 'One device at a time: ticking this box in another browser cancels this one. That is a product limit, not a setting.',
    'connexion_valider'      => 'Sign in',
    'connexion_aide'         => 'A single-use code will be requested at the next step.',

    // Second factor
    'second_facteur_titre'       => 'Two-step verification',
    'second_facteur_sous_titre'  => 'TOTP code',
    'second_facteur_instruction' => 'Enter the 6-digit code from your authenticator app.',
    'second_facteur_valider'     => 'Verify',
    'second_facteur_aide'        => 'The code changes every 30 seconds. A code already used is refused: wait for the next one.',

    // Enrolment
    'enrolement_qr_alt' => 'QR code to scan with your authenticator app',
    'enrolement_saisie_manuelle' => 'Cannot scan? Enter this key manually in your app:',
    'enrolement_activer' => 'Activate',
    'enrolement_titre'       => 'Second factor required',
    'enrolement_explication' => 'This account has no second factor yet. Scan this QR code with your authenticator app, then enter the code it shows to activate it.',

    // Terms of use
    'cgu_titre'      => 'Terms of use',
    'cgu_sous_titre' => 'Last step before reaching the portal.',
    'cgu_accepter'   => 'I accept',
    'cgu_refuser'    => 'Decline and sign out',

    // Portal
    'accueil_titre'        => 'Home',
    'profil_titre'         => 'Profile',
    'deconnexion'          => 'Sign out',
    'connecte_en_tant_que' => 'Signed in as',

    // Errors
    'erreur_identifiants'       => 'Incorrect username or password.',
    'erreur_code_invalide'      => 'Invalid TOTP code. Please try again.',
    'erreur_code_deja_utilise'  => 'This code has already been used. Wait for the next one.',
    'erreur_trop_de_tentatives' => 'Too many attempts. Wait one minute.',
    'erreur_trop_d_echecs'      => 'Too many failures from this address. Try again in a few minutes.',
    'erreur_cle_secrete'         => "The server encryption key (SECRET_KEY) is missing or malformed: the second factor was not saved. Tell the portal administrator. It must be 64 hexadecimal characters.",
    'erreur_sans_secret'        => 'No second factor is configured on this account.',
    // This banner sent the user away, 48 lines above the form that does the
    // job — see the note in `lang/fr/auth.php`. Fifth occurrence of the
    // signature defect: losing a button SHOWS; sending someone elsewhere while
    // the button is right there DOES NOT.
    'changement_requis'         => 'Your password must be changed. The form is on this page, just below.',
    'changement_expire'          => "Your password has expired. Choose a new one to continue: the form is on this page, just below.",

    // JS-6: refusals returned to a SCRIPT (fetch) instead of a redirect.
    'session_fermee'                => "Your session has expired or was closed. Sign in again.",
    'script_session_absente'        => 'Your session has expired or was closed: nothing was done. Sign in again, then retry.',
    'script_mot_de_passe_a_changer' => 'Your password must be changed before any other action: nothing was done.',

    // Migration
];
