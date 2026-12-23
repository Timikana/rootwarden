{{--
    LE THEME, APPLIQUE AVANT LE PREMIER RENDU.

    ⚠ CE SCRIPT DOIT RESTER DANS LE `<head>`, ET SANS `defer` NI `async`.

    Pose apres le rendu, il produirait un SCINTILLEMENT : la page s'affiche
    dans le theme du systeme, puis saute dans celui qu'on a choisi. Le defaut
    est bref et il est laid, et aucune assertion DOM ne le voit — seule une
    capture le montre.

    Il n'ecrit rien : il LIT le choix et le pose sur la racine. Si rien n'est
    choisi, il ne pose AUCUN attribut, et `prefers-color-scheme` decide — c'est
    le troisieme etat, celui qu'on oublie en n'en prevoyant que deux.

    `try/catch` parce qu'un navigateur en navigation privee, ou regle pour
    refuser le stockage, fait LEVER l'acces a `localStorage` — pas rendre nul.
    Sans la garde, le gabarit entier cesserait de s'afficher pour un theme.

    PLUS EN LIGNE depuis l'audit du 2026-11-24 (INJ-5) : la CSP appliquee porte
    `script-src 'self'`. Un `<script src>` sans `defer` est BLOQUANT — il
    s'execute avant l'analyse du `<body>`, donc toujours avant le premier
    rendu. Le meme fichier porte les comportements delegues de toutes les
    pages (bascule de theme, selecteurs qui soumettent, impression) : voir son
    en-tete.
--}}
{{-- Le fuseau d'affichage, lu par `RW.date` (socle.js). --}}
<meta name="rw-fuseau" content="{{ \App\Support\Horodatage::nomFuseau() }}">
<script src="/js/socle.js?v={{ @filemtime(public_path('js/socle.js')) ?: '0' }}"></script>
