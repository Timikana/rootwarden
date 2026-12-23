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
 *
 * ══ ET TROIS SERVICES COMMUNS A TOUS LES SCRIPTS DE PAGE ═════════════════
 *
 *   le jeton CSRF       pose sur TOUTE ecriture `fetch` vers le portail
 *   `RW.remplit`        la substitution des parametres `:nom` d'un libelle
 *   `RW.date`           une date venue du serveur, dans le fuseau d'affichage
 *
 * Voir plus bas. Ils sont ici parce que ce fichier est le seul que TOUTES les
 * pages chargent, et qu'il est charge AVANT les scripts de page.
 */
(function () {
    'use strict';

    /*
     * A. LE JETON CSRF, UNE FOIS POUR TOUTES (audit n°2, L6-18).
     *
     * La moitie des scripts n'envoyaient aucun `X-CSRF-TOKEN` et reposaient
     * sur `Sec-Fetch-Site: same-origin`. Or un navigateur n'envoie pas les
     * en-tetes `Sec-Fetch-*` vers une origine non sure : en HTTP, ces
     * ecritures auraient pris 419. Recopier le jeton dans 22 fichiers aurait
     * laisse le 23e l'oublier : `fetch` est enveloppe ICI, et toute requete
     * qui ECRIT (autre que GET, HEAD, OPTIONS) vers la MEME ORIGINE recoit le
     * jeton de la page s'il n'est pas deja pose.
     *
     * ⚠ JAMAIS VERS UNE AUTRE ORIGINE : le jeton de session n'a rien a faire
     * chez un tiers. L'origine est comparee sur l'URL RESOLUE (`//hote/x`
     * n'est pas un chemin local).
     */
    var fetchNatif = window.fetch;
    if (typeof fetchNatif === 'function' && !fetchNatif.rwJeton) {
        var SURES = { GET: true, HEAD: true, OPTIONS: true };
        var jetonDeLaPage = function () {
            var m = document.querySelector('meta[name="csrf-token"]');
            return m ? (m.getAttribute('content') || '') : '';
        };
        var memeOrigine = function (url) {
            try {
                return new URL(String(url), window.location.href).origin === new URL(window.location.href).origin;
            } catch (e) {
                return false;
            }
        };
        var avecJeton = function (entetes, jeton) {
            if (entetes && typeof entetes.has === 'function' && typeof entetes.set === 'function') {
                var copie = new Headers(entetes);
                if (!copie.has('X-CSRF-TOKEN')) { copie.set('X-CSRF-TOKEN', jeton); }
                return copie;
            }
            if (Array.isArray(entetes)) {
                var deja = entetes.some(function (p) { return String(p[0]).toLowerCase() === 'x-csrf-token'; });
                return deja ? entetes.slice() : entetes.concat([['X-CSRF-TOKEN', jeton]]);
            }
            var o = {};
            var present = false;
            Object.keys(entetes || {}).forEach(function (k) {
                o[k] = entetes[k];
                if (k.toLowerCase() === 'x-csrf-token') { present = true; }
            });
            if (!present) { o['X-CSRF-TOKEN'] = jeton; }
            return o;
        };
        var enveloppe = function (entree, init) {
            var url = (typeof entree === 'string' || entree instanceof URL) ? String(entree) : null;
            var methode = String((init && init.method) || 'GET').toUpperCase();
            var jeton = jetonDeLaPage();
            // Un objet `Request` passe tel quel : aucun script du portail n'en
            // construit, et le reecrire changerait son corps.
            if (url === null || SURES[methode] || !jeton || !memeOrigine(url)) {
                return fetchNatif.call(window, entree, init);
            }
            var suite = {};
            Object.keys(init || {}).forEach(function (k) { suite[k] = init[k]; });
            suite.headers = avecJeton(init && init.headers, jeton);
            return fetchNatif.call(window, entree, suite);
        };
        enveloppe.rwJeton = true;
        window.fetch = enveloppe;
    }

    /*
     * B. `RW.remplit(modele, valeurs)` — LES PARAMETRES `:nom` D'UN LIBELLE.
     *
     * Audit n°2, L6-05 : trois copies d'une boucle `split(':' + cle)` dans
     * l'ordre des cles. `:n` est un PREFIXE de `:noms` : remplace d'abord, il
     * rendait « 3 machines visees : 3oms », et les cibles d'un geste root
     * n'etaient jamais nommees. Ici le NOM ENTIER du parametre est lu
     * (`:[a-z_][a-z0-9_]*`, le plus long possible), puis cherche dans
     * `valeurs` : aucun ordre ne compte, et un parametre inconnu reste tel
     * quel. La valeur est inseree par une FONCTION : `$&` ou `$'` dans une
     * donnee ne sont pas interpretes (L6-26).
     */
    var remplit = function (modele, valeurs) {
        var v = valeurs || {};
        return String(modele == null ? '' : modele).replace(/:([A-Za-z_][A-Za-z0-9_]*)/g, function (tout, nom) {
            return Object.prototype.hasOwnProperty.call(v, nom) ? String(v[nom]) : tout;
        });
    };
    window.RW = window.RW || {};
    window.RW.remplit = remplit;

    /*
     * C. LES DATES : UN SEUL LECTEUR, UN SEUL STYLE.
     *
     * Le serveur ecrit en UTC. Une date sans decalage est donc en UTC, jamais a
     * l'heure du navigateur : `new Date('2026-07-01T10:00:00')` la lisait comme
     * locale, en retard d'une ou deux heures a Paris. L'affichage suit
     * `DISPLAY_TIMEZONE` (balise `rw-fuseau`), au format d'`App\Support\Horodatage`,
     * pour qu'une page rendue par le serveur et une page rendue ici disent la
     * meme chose.
     */

    /** L'instant d'une date du serveur, ou `null` si elle ne se lit pas. */
    var instant = function (valeur) {
        if (valeur instanceof Date) { return isNaN(valeur.getTime()) ? null : valeur; }
        var s = String(valeur == null ? '' : valeur).trim();
        var m = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?)\d*(Z|[+-]\d{2}:?\d{2})?$/.exec(s);
        var d = null;
        if (m) {
            var decalage = (m[3] || 'Z').replace(/^([+-]\d{2})(\d{2})$/, '$1:$2');
            d = new Date(m[1] + 'T' + m[2] + decalage);
        } else if (/ GMT$/.test(s)) {
            d = new Date(s);
        }
        return d && ! isNaN(d.getTime()) ? d : null;
    };

    var formats = {};
    var formatDe = function (zone) {
        if (! formats[zone]) {
            formats[zone] = new Intl.DateTimeFormat('en-GB', {
                timeZone: zone, hourCycle: 'h23',
                year: 'numeric', month: '2-digit', day: '2-digit',
                hour: '2-digit', minute: '2-digit', second: '2-digit',
            });
        }
        return formats[zone];
    };
    /** Les morceaux de l'instant dans le fuseau d'affichage. */
    var morceaux = function (d) {
        var meta = document.querySelector('meta[name="rw-fuseau"]');
        var suffixe = '';
        var format;
        try {
            format = formatDe((meta && meta.getAttribute('content')) || '');
        } catch (e) {
            // Fuseau absent ou inconnu du navigateur : UTC, et on le DIT.
            format = formatDe('UTC');
            suffixe = ' UTC';
        }
        var p = {};
        format.formatToParts(d).forEach(function (x) { p[x.type] = x.value; });
        return {
            jour: p.year + '-' + p.month + '-' + p.day,
            heure: p.hour + ':' + p.minute + ':' + p.second,
            suffixe: suffixe,
        };
    };

    window.RW.instant = instant;
    /** `AAAA-MM-JJ HH:MM:SS`. Vide rend '' ; un jour seul ou un texte illisible, tel quel. */
    window.RW.date = function (valeur) {
        if (valeur == null || valeur === '') { return ''; }
        var d = instant(valeur);
        if (! d) { return String(valeur); }
        var m = morceaux(d);
        return m.jour + ' ' + m.heure + m.suffixe;
    };
    /** Le jour seul, dans le fuseau d'affichage. */
    window.RW.jour = function (valeur) {
        if (valeur == null || valeur === '') { return ''; }
        var d = instant(valeur);
        return d ? morceaux(d).jour : String(valeur).slice(0, 10);
    };
    /** L'heure qu'il est, pour « a jour a … ». */
    window.RW.heure = function () {
        var m = morceaux(new Date());
        return m.heure + m.suffixe;
    };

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
         *
         * ⚠ ET ON NE COMPARE PAS UNE COULEUR (audit n°2, L6-15). La version
         * precedente testait `--rw-fond === '#0f1722'` ; la feuille est passee
         * a `#0c1518`, la comparaison n'a plus jamais ete vraie, et depuis le
         * theme sombre le bouton ne revenait plus au clair. La feuille declare
         * desormais le theme qu'elle applique, `--rw-theme: sombre | clair`,
         * dans les MEMES blocs que ses couleurs : retoucher une teinte ne peut
         * plus desaccorder le script.
         */
        if (cible.closest('[data-rw="theme-bascule"]')) {
            var racine = document.documentElement;
            var sombre = getComputedStyle(racine).getPropertyValue('--rw-theme').trim() === 'sombre';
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
