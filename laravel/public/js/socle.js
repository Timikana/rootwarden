/*
 * Ce que TOUTES les pages du portail executent — charge EN TETE par les deux
 * gabarits (`composants/theme-tete.blade.php`), sans `defer` ni `async`.
 *
 * ══ POURQUOI UN FICHIER, ET PLUS DU SCRIPT EN LIGNE ══════════════════════
 *
 * La politique de securite du contenu appliquee par Apache porte
 * `script-src 'self'` (audit 2026-11-24, INJ-5) : un script ou un gestionnaire
 * `on…=` ecrit DANS la page ne s'execute plus. C'est ce qui fait qu'une balise
 * injectee par une donnee mal echappee reste inerte. Les deux scripts de theme
 * et les huit gestionnaires en ligne du portail vivent donc ici.
 *
 * ══ POURQUOI LE THEME NE SCINTILLE PAS ═══════════════════════════════════
 *
 * Un `<script src>` SANS `defer` dans le `<head>` est BLOQUANT : le navigateur
 * le charge et l'execute avant d'analyser le `<body>`. Le theme est donc pose
 * avant le premier rendu, exactement comme le faisait le script en ligne. Ne
 * PAS lui ajouter `defer` : la page s'afficherait dans le theme du systeme,
 * puis sauterait dans celui qu'on a choisi.
 *
 * ══ POURQUOI DE LA DELEGATION ════════════════════════════════════════════
 *
 * Execute en tete, ce fichier ne voit encore aucun element du corps. Les
 * ecouteurs sont donc poses sur le DOCUMENT et reconnaissent leur cible a un
 * attribut. Aucun element n'a besoin d'exister au chargement, et une page qui
 * n'en porte aucun ne paie rien.
 *
 *   data-rw="theme-bascule"     le bouton soleil / lune du gabarit
 *   data-soumet-au-changement   un selecteur qui envoie son formulaire
 *   data-sans-envoi             un formulaire que seul le script de la page traite
 *   data-imprime                un bouton qui ouvre l'impression
 */
(function () {
    'use strict';

    /*
     * 1. LE THEME, AVANT LE PREMIER RENDU. Il n'ecrit rien : il LIT le choix et
     * le pose sur la racine. Si rien n'est choisi, il ne pose AUCUN attribut,
     * et `prefers-color-scheme` decide — le troisieme etat.
     *
     * `try/catch` parce qu'un navigateur en navigation privee, ou regle pour
     * refuser le stockage, fait LEVER l'acces a `localStorage`.
     */
    try {
        var choisi = localStorage.getItem('rw-theme');
        if (choisi === 'dark' || choisi === 'light') {
            document.documentElement.setAttribute('data-theme', choisi);
        }
    } catch (e) { /* stockage refuse : le systeme decide, et c'est correct */ }

    document.addEventListener('click', function (e) {
        var cible = e.target instanceof Element ? e.target : null;
        if (!cible) { return; }

        /*
         * 2. LE BASCULE DE THEME.
         *
         * ⚠ ON NE LIT PAS L'ATTRIBUT POUR SAVOIR OU L'ON EST. Quand rien n'est
         * choisi il est ABSENT, et le theme affiche vient du systeme : un
         * `getAttribute() === 'dark' ? …` ferait un premier clic mort pour un
         * utilisateur en systeme sombre. On demande au navigateur ce qui est
         * REELLEMENT applique.
         */
        if (cible.closest('[data-rw="theme-bascule"]')) {
            var racine = document.documentElement;
            var sombre = getComputedStyle(racine).getPropertyValue('--rw-fond').trim() === '#0f1722';
            var voulu = sombre ? 'light' : 'dark';
            racine.setAttribute('data-theme', voulu);
            try { localStorage.setItem('rw-theme', voulu); } catch (err) { /* non persiste */ }
            return;
        }

        // 3. L'IMPRESSION (rapport de conformite).
        if (cible.closest('[data-imprime]')) {
            window.print();
        }
    });

    // 4. UN SELECTEUR QUI ENVOIE SON FORMULAIRE des qu'on change de valeur.
    document.addEventListener('change', function (e) {
        var champ = e.target;
        if (champ instanceof Element && champ.matches('[data-soumet-au-changement]') && champ.form) {
            champ.form.submit();
        }
    });

    /*
     * 5. UN FORMULAIRE QUE SEUL LE SCRIPT DE SA PAGE TRAITE : la touche Entree
     * ne doit pas l'envoyer au serveur. Ecoute en phase de CAPTURE : un
     * `stopPropagation()` pose par la page ne peut pas faire partir l'envoi
     * natif par megarde.
     */
    document.addEventListener('submit', function (e) {
        if (e.target instanceof Element && e.target.matches('form[data-sans-envoi]')) {
            e.preventDefault();
        }
    }, true);
})();
