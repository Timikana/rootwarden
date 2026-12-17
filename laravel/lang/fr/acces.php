<?php

/**
 * Refus d'acces — francais. Parite stricte avec lang/en/acces.php.
 *
 * Ces messages disent qu'un acces est refuse, jamais POURQUOI dans le detail :
 * enumerer les permissions manquantes renseigne autant l'utilisateur legitime
 * que celui qui sonde.
 */
return [

    'role_insuffisant'    => "Cette page est réservée aux comptes d'administration.",
    'permission_manquante' => "Votre compte n'a pas la permission d'accéder à cette page. Demandez-la à un administrateur du portail.",

    // Requete malformee : une liste la ou un texte est attendu (App\Support\Saisie).
    'saisie_invalide'      => 'Requête mal formée : un champ attendu comme texte a reçu une liste.',
];
