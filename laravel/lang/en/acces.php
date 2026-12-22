<?php

/**
 * Access refusals — English. Strict parity with lang/fr/acces.php.
 *
 * These messages state that access is refused, never the detail of why:
 * listing the missing permissions informs a prober as much as a legitimate
 * user.
 */
return [

    'role_insuffisant'     => 'This page is reserved for administration accounts.',
    'permission_manquante' => 'Your account does not have permission to reach this page. Ask a portal administrator for it.',

    // Malformed request: a list where text is expected (App\Support\Saisie).
    'saisie_invalide'      => 'Malformed request: a field expected as text received a list.',
];
