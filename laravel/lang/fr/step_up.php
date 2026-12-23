<?php

/*
 * La re-authentification ponctuelle. Les messages de refus restent volontairement
 * peu bavards : ils disent qu'on refuse, pas ce qui manquerait pour reussir.
 */
return [
    'valide'               => 'Re-authentification validée.',
    'code_invalide'        => 'Code à six chiffres invalide.',
    'code_deja_utilise'    => 'Ce code a déjà été utilisé. Attendez le suivant.',
    'trop_de_tentatives'   => 'Trop de tentatives. Patientez quelques minutes.',
    'action_inconnue'      => 'Cette action n’exige pas de re-authentification.',
    'sans_second_facteur'  => 'Aucun second facteur n’est configuré sur ce compte.',
    'revoque'              => 'Privilèges rendus.',
    'session_absente'      => 'Session expirée. Reconnectez-vous.',

    // ══ LES LIBELLES DU PANNEAU, ICI ET PAS DANS CHAQUE MODULE ═══════════
    //
    // Rendus par `composants/step-up.blade.php` : des copies d'un meme libelle
    // divergent, et celui-ci decrit une garde.
    'panneau_titre'   => 'Confirmez avec votre second facteur',
    'panneau_aide'    => "Cette action écrit sur une machine réelle. Saisissez votre code à six chiffres : il vaut quinze minutes, pour cette action seulement.",
    'panneau_aide_geste' => "Saisissez le code à six chiffres de votre authentificateur : il vaut quinze minutes, pour cette action seulement.",
    'panneau_aide_acces' => "Cette action ouvre un accès. Saisissez votre code à six chiffres : il vaut quinze minutes, pour cette action seulement.",
    'panneau_code'    => 'Code à six chiffres',
    'panneau_valider' => "Valider le code",
    'panneau_annuler' => 'Annuler',
    'requis' => "Cette action demande une confirmation par votre second facteur.",
    'requis_formulaire' => "Rien n'a été enregistré : cette action demande un code de votre second facteur. Recommencez, et saisissez le code quand il est demandé.",
    'sans_reponse' => "Le serveur n'a pas répondu. Rien n'a été envoyé : réessayez.",
    'panneau_echec'   => "La re-authentification n'a pas abouti.",
];
