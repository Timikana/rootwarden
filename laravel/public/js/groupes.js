/**
 * groupes.js — groupes de machines.
 *
 * ══ CE QUE CE SCRIPT ECRIT ═══════════════════════════════════════════════
 *
 * Trois gestes ecrivent, chacun derriere un panneau qui nomme sa cible et ce
 * qu'il engage : la creation (`POST /groups`), la suppression
 * (`DELETE /groups/{id}`) et l'action de masse de derive
 * (`POST /groups/{id}/run`). Tout le reste est en `GET`. (L'en-tete disait
 * « lecture seule » : il datait du sous-lot R1, audit n°2, L6-28.)
 *
 * ══ PAS DE `confirm()` ═══════════════════════════════════════════════════
 *
 * Le legacy confirme les deux actions de masse et la suppression par des
 * boites natives. Elles sont proscrites ici : elles recouvrent la ligne sur
 * laquelle on decide, ne se stylent pas, et BLOQUENT Puppeteer.
 *
 * ══ RENDU SANS `innerHTML` SUR DE LA DONNEE ══════════════════════════════
 *
 * Tout ce qui vient du backend passe par `textContent`. Le legacy fait de
 * meme via un `escHtml` maison ; on n'en a pas besoin en construisant les
 * noeuds.
 */
(function () {
    'use strict';

    var PASSERELLE = '/api/gateway';

    var libelles = {};
    try {
        var bloc = document.getElementById('groupes-libelles');
        if (bloc) { libelles = JSON.parse(bloc.textContent || '{}'); }
    } catch (e) { libelles = {}; }

    function t(cle, subst) {
        var s = libelles[cle];
        if (typeof s !== 'string') { return cle; }
        // Utilitaire commun (socle.js) : nom ENTIER du parametre, `:n` ne mange pas `:noms` (audit n°2, L6-05).
        return subst ? window.RW.remplit(s, subst) : s;
    }

    var liste = document.querySelector('[data-rw="groupes-liste"]');
    if (! liste) { return; }

    var panneau = document.querySelector('[data-rw="groupes-panneau"]');
    var panneauTitre = document.querySelector('[data-rw="groupes-panneau-titre"]');
    var panneauTexte = document.querySelector('[data-rw="groupes-panneau-texte"]');
    var panneauEffets = document.querySelector('[data-rw="groupes-panneau-effets"]');
    var panneauFermer = document.querySelector('[data-rw="groupes-panneau-fermer"]');
    var annonce = document.querySelector('[data-rw="groupes-annonce"]');

    /*
     * ══ CE QUE « CONFIRMER » EXECUTE DEPEND DU PANNEAU OUVERT ═══════════
     *
     * Le bouton etait cable EN DUR sur `enregistre`. R3 lui ajoute un second
     * geste — le scan de derive de masse — et un bouton partage qui ne sait pas
     * de quel panneau il vient est la meme faute que le panneau qui ne nommait
     * pas sa cible : il agit sur autre chose que ce que la personne a lu.
     *
     * Remis a `null` par `fermePanneau()`. Sans cela, ouvrir le panneau d'un
     * geste NON porte apres un geste porte laisserait un rappel armé derriere
     * un bouton masqué — et il suffirait de le demasquer pour le declencher.
     */
    var gesteConfirme = null;

    /** L'annonce du geste. Meme idiome que `comptes.js:34`. */
    function annonceGeste(texte, type) {
        if (! annonce) { return; }
        annonce.className = 'rw-annonce' + (type ? ' rw-annonce--' + type : '');
        annonce.textContent = texte;
    }

    // ── LE PANNEAU ───────────────────────────────────────────────────────
    /*
     * JS-7 : le numero de l'ouverture COURANTE. Trois panneaux se rouvrent
     * quand leur lecture des membres rend (suppression, derive, CVE) : une
     * lecture lente qui rendait apres l'ouverture d'un AUTRE panneau, ou apres
     * la fermeture, rouvrait le sien par-dessus — et l'armait.
     */
    var generationPanneau = 0;

    function fermePanneau() {
        if (! panneau) { return; }
        generationPanneau += 1;
        panneau.hidden = true;
        panneauEffets.hidden = true;
        panneauEffets.textContent = '';
        desarme();
    }

    /** Le bouton partage revient a son repos, et aucun geste n'y reste attache. */
    function desarme() {
        // Sans cela, le bouton reste visible sur le panneau SUIVANT — celui
        // d'un geste non porte, qui n'a rien a confirmer.
        var c = document.querySelector('[data-rw="groupes-panneau-confirmer"]');
        if (c) { c.hidden = true; }
        // ...et le lien legacy REVIENT : les gestes non portes en ont besoin.
        if (panneauLegacy) { panneauLegacy.hidden = false; }
        // DESARMER. Un rappel qui survit a la fermeture est un geste qui attend.
        gesteConfirme = null;
        if (c) {
            c.disabled = false;
            c.textContent = t('btn_enregistrer');
            // ...ET SON TON. R4 le passe en `--danger` ; le laisser rouge sur
            // le panneau d'enregistrement suivant ferait craindre un geste
            // destructeur la ou il n'y en a pas.
            c.className = 'rw-bouton rw-bouton--succes';
        }
    }

    function ouvrePanneau(titre, texte, effets) {
        if (! panneau) { return; }
        // JS-7 : chaque ouverture repart DESARMEE. Ouvrir le panneau CVE apres
        // celui de la derive laissait « Lancer » visible, arme sur la derive
        // de l'AUTRE groupe. Les gestes portes arment APRES cet appel.
        generationPanneau += 1;
        desarme();
        panneauTitre.textContent = titre;
        panneauTexte.textContent = texte;

        panneauEffets.textContent = '';
        var lignes = (effets || []).filter(function (l) { return l; });
        // Une liste vide reste MASQUEE. Le defaut qu'on reproche au legacy est
        // precisement d'afficher une ligne blanche a la place d'une absence.
        panneauEffets.hidden = lignes.length === 0;
        lignes.forEach(function (l) {
            var li = document.createElement('li');
            li.textContent = l;
            panneauEffets.appendChild(li);
        });

        panneau.hidden = false;
        panneau.scrollIntoView({ block: 'nearest' });
    }

    if (panneauFermer) { panneauFermer.addEventListener('click', fermePanneau); }

    var enCours = null;
    var panneauConfirmer = document.querySelector('[data-rw="groupes-panneau-confirmer"]');
    var panneauLegacy = document.querySelector('[data-rw="groupes-panneau-legacy"]');
    if (panneauConfirmer) {
        panneauConfirmer.addEventListener('click', function () {
            if (typeof gesteConfirme === 'function') { gesteConfirme(); }
        });
    }

    // ── LA PASSERELLE, EN LECTURE SEULE ──────────────────────────────────
    function lis(chemin) {
        return fetch(PASSERELLE + chemin, { headers: { 'Accept': 'application/json' } })
            .then(function (r) {
                return r.json().then(
                    function (j) { return { ok: r.ok, corps: j }; },
                    function () { return { ok: false, corps: null }; }
                );
            })
            .catch(function () { return { ok: false, corps: null }; });
    }

    /*
     * ══ R2 — L'ECRITURE EN POST ══════════════════════════════════════════
     *
     * `POST /groups` ecrit `machine_groups` et `machine_group_members` ; il ne
     * joint AUCUNE machine. Le jeton CSRF est pose par `socle.js` sur toute
     * ecriture (audit n°2, L6-18) : la seule origine ne suffit pas en HTTP, ou
     * le navigateur n'envoie pas `Sec-Fetch-Site`.
     */
    function ecris(chemin, corps) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify(corps),
        }).then(function (r) {
            return r.json().then(
                function (j) { return { ok: r.ok, corps: j }; },
                function () { return { ok: false, corps: null }; }
            );
        }).catch(function () { return { ok: false, corps: null }; });
    }

    /*
     * ══ R4 — LE HELPER DE SUPPRESSION ════════════════════════════════════
     *
     * Il ne prend PAS de methode en parametre : il ne sait faire qu'un
     * `DELETE`, sur le chemin qu'on lui donne. Un `envoie(methode, chemin)`
     * generique ouvrirait `PUT` et `PATCH` sans qu'aucun code les demande —
     * meme raison qu'en A2 pour `ecris()`.
     */
    function supprime(chemin) {
        return fetch(PASSERELLE + chemin, {
            method: 'DELETE',
            credentials: 'same-origin',
            headers: { 'Accept': 'application/json' },
        }).then(function (r) {
            return r.json().then(
                function (j) { return { ok: r.ok, corps: j }; },
                function () { return { ok: false, corps: null }; }
            );
        }).catch(function () { return { ok: false, corps: null }; });
    }

    /** Delai depasse : le geste a peut-etre eu lieu, « a echoue » serait faux. */
    function incertain(r) {
        return r.corps && r.corps.incertain === true ? t('issue_inconnue') : '';
    }

    // ── LE RESUME DES FILTRES ────────────────────────────────────────────
    var COLONNES = ['environment', 'criticality', 'network_type', 'lifecycle_status', 'tags'];

    function resumeFiltres(groupe) {
        if (groupe.group_type === 'static') { return ''; }

        var f = groupe.filters;
        if (! f || typeof f !== 'object') { f = {}; }

        var morceaux = [];
        COLONNES.forEach(function (c) {
            if (Array.isArray(f[c]) && f[c].length) { morceaux.push(f[c].join(', ')); }
        });

        /*
         * ══ E-274 : LE CAS QUE LE LEGACY REND EN LIGNE BLANCHE ═══════════
         *
         * `filtersSummary({})` rend `''`. Or `_resolve_dynamic`
         * (`backend/routes/groups.py:77`) termine par :
         *
         *     where = (' AND '.join(clauses)) if clauses else '1=1'
         *
         * Zero critere coche => `WHERE 1=1` => LE PARC ENTIER, production
         * comprise. L'ancien portail presente donc le groupe le plus large
         * possible comme une ligne vide, et le seul indice est un compteur
         * qui ne se distingue en rien de celui d'un groupe voulu.
         */
        return morceaux.length ? morceaux.join(' · ') : t('sans_filtre');
    }

    // ── LES PANNEAUX DES GESTES NON PORTES ───────────────────────────────
    /*
     * ══ R2 — LE FORMULAIRE, ET LA PORTEE ANNONCEE AVANT D'ECRIRE ═════════
     *
     * « Enregistrer » n'enregistre pas : il ouvre le panneau de decision, qui
     * dit ce que le groupe contiendra. C'est ce qui ferme E-274 — un groupe
     * dynamique SANS critere vise le parc entier, et le legacy le creait en
     * deux gestes sans jamais l'ecrire.
     */
    var form = document.querySelector('[data-rw="groupes-formulaire"]');
    var champNom = document.querySelector('[data-rw="groupes-nom"]');
    var champDesc = document.querySelector('[data-rw="groupes-desc"]');
    var blocFiltres = document.querySelector('[data-rw="groupes-filtres"]');
    var blocMembres = document.querySelector('[data-rw="groupes-membres"]');
    var msgForm = document.querySelector('[data-rw="groupes-form-message"]');

    function typeChoisi() {
        var r = document.querySelector('input[name="g-type"]:checked');
        return r ? r.value : 'dynamic';
    }

    function basculeType() {
        var dyn = typeChoisi() === 'dynamic';
        if (blocFiltres) { blocFiltres.hidden = ! dyn; }
        if (blocMembres) { blocMembres.hidden = dyn; }
    }

    function filtresCoches() {
        var f = {};
        document.querySelectorAll('.gf:checked').forEach(function (cb) {
            var c = cb.getAttribute('data-col');
            (f[c] = f[c] || []).push(cb.value);
        });
        return f;
    }

    function membresCoches() {
        return Array.prototype.map.call(
            document.querySelectorAll('.gm:checked'),
            function (cb) { return parseInt(cb.value, 10); }
        ).filter(function (n) { return ! isNaN(n); });
    }

    function ouvreFormulaire() {
        if (! form) { return; }
        form.hidden = false;
        basculeType();
        if (champNom) { champNom.focus(); }
    }

    function fermeFormulaire() {
        if (! form) { return; }
        form.hidden = true;
        if (champNom) { champNom.value = ''; }
        if (champDesc) { champDesc.value = ''; }
        document.querySelectorAll('.gf:checked, .gm:checked').forEach(function (cb) { cb.checked = false; });
        if (msgForm) { msgForm.textContent = ''; }
        basculeType();
    }

    /** Ce que le groupe contiendra, dit AVANT d'ecrire. */
    function porteeAnnoncee() {
        if (typeChoisi() === 'static') {
            var n = membresCoches().length;
            return [n ? t('portee_statique').split(':n').join(String(n)) : t('portee_statique_vide')];
        }
        var f = filtresCoches();
        var cles = Object.keys(f);
        if (! cles.length) {
            /*
             * ⚠ LE CAS QUE LE LEGACY CREE EN SILENCE. `'1=1'` => tout le parc.
             *
             * Et la reserve sur les archivees n'est pas decorative :
             * `_resolve_dynamic` (`backend/routes/groups.py:61-77`) ne filtre
             * pas `lifecycle_status`. Mais c'est DELIBERE, et non une
             * incoherence : `archived` est une valeur COCHABLE ici comme au
             * legacy (`groups/index.php:96`) et figure dans la liste blanche
             * des colonnes filtrables du backend (`groups.py:36`). Un groupe
             * DOIT pouvoir viser les archivees.
             *
             * Ce qui se signale a l'ecran n'est donc pas une contradiction,
             * c'est qu'un groupe SANS critere en contient sans qu'on l'ait
             * demande. Il y a une definition du parc et une definition de ce
             * qu'on accepte de JOINDRE -- les exclusions vues ailleurs sont
             * dans les chemins qui AGISSENT.
             */
            return [t('portee_aucun_filtre'), t('portee_archivees')];
        }
        var liste = cles.map(function (c) { return f[c].join(', '); }).join(' · ');
        return [t('portee_filtres').split(':liste').join(liste)];
    }

    function demandeEnregistrement() {
        var nom = (champNom && champNom.value || '').trim();
        if (! nom) {
            if (msgForm) { msgForm.textContent = t('err_nom'); }
            if (champNom) { champNom.focus(); }
            return;
        }
        /*
         * ══ CE QUI PART EST CE QUE LE PANNEAU A ANNONCE (audit n°2, L6-10) ══
         *
         * `enregistre()` relisait le formulaire AU CLIC : un nom, un type, des
         * filtres modifies panneau ouvert partaient sans avoir ete annonces —
         * dont un groupe SANS critere, c'est-a-dire le parc entier, le cas
         * meme que ce panneau existe pour annoncer. Le corps est desormais
         * FIGE ici, avec l'annonce, et c'est lui qui part.
         */
        enCours = {
            nom: nom,
            corps: {
                name: nom,
                description: (champDesc && champDesc.value || ''),
                group_type: typeChoisi(),
                filters: typeChoisi() === 'dynamic' ? filtresCoches() : {},
                member_ids: typeChoisi() === 'static' ? membresCoches() : [],
            },
        };
        ouvrePanneau(t('form_titre'), nom, porteeAnnoncee());
        gesteConfirme = enregistre;
        if (panneauConfirmer) {
            panneauConfirmer.hidden = false;
            panneauConfirmer.textContent = t('btn_enregistrer');
        }
        /*
         * Le lien vers l'ancien portail n'a AUCUN objet ici : ce geste est
         * porte. L'offrir a cote d'un « Enregistrer » qui fonctionne inviterait
         * a aller le faire ailleurs — c'est ce qui entretient le legacy qu'on
         * veut eteindre.
         */
        if (panneauLegacy) { panneauLegacy.hidden = true; }
    }

    var enregistrementEnVol = false;
    function enregistre() {
        // UN SEUL ENVOI (L6-19) : un double clic envoyait deux POST, le second
        // echouait sur l'index UNIQUE du nom et affichait une erreur apres la
        // reussite.
        if (! enCours || ! enCours.corps || enregistrementEnVol) { return; }
        var corps = enCours.corps;
        enregistrementEnVol = true;
        if (panneauConfirmer) { panneauConfirmer.disabled = true; }
        ecris('/groups', corps).then(function (r) {
            enregistrementEnVol = false;
            fermePanneau();
            if (! r.ok || ! r.corps || r.corps.success !== true) {
                if (msgForm) { msgForm.textContent = incertain(r) || (r.corps && r.corps.message) || t('err_creation'); }
                return;
            }
            fermeFormulaire();
            charge();
        });
    }

    /*
     * ══ UN PANNEAU PARTAGE NOMME SA CIBLE ════════════════════════════════
     *
     * Il vit au niveau de la PAGE — lecon de F5, un element partage par
     * plusieurs cartes ne vit dans aucune d'elles — et sert donc quatre
     * boutons appartenant a des cartes differentes. Sans cette ligne il
     * decrit un geste sans dire sur quoi il porte, ce qui est pire qu'une
     * boite native : celle-la, au moins, s'ouvre a l'endroit du clic.
     *
     * Vu a l'image, pas a l'assertion.
     */
    function surGroupe(groupe) {
        return t('np_sur_groupe', { nom: groupe.name == null ? '' : String(groupe.name) });
    }

    /*
     * ══ R4 — SUPPRIMER UN GROUPE ═════════════════════════════════════════
     *
     * GESTE DESTRUCTEUR ET IRREVERSIBLE. Il ne touche AUCUNE machine : les
     * deux cles etrangeres de `055_machine_groups.sql:30-31` portent
     * `ON DELETE CASCADE`, donc les APPARTENANCES partent avec le groupe et le
     * parc reste intact. Verifie au schema, pas deduit de la docstring.
     *
     * ⚠ LE PANNEAU DOIT RASSURER AUTANT QU'AVERTIR.
     *
     * La peur qu'aura la personne devant l'ecran est « est-ce que je detruis
     * mes machines ». La reponse est NON, et `np_supprimer_detail` la donne.
     * Un panneau qui n'annonce que le risque fait hesiter sur le mauvais
     * objet — meme lecon que F8, ou taire que les adresses privees ne partent
     * pas aurait fait renoncer a un geste sur.
     *
     * On RESOUT le nombre de membres avant d'afficher, comme pour le scan de
     * derive : « ce groupe rassemble 3 serveurs » et « ce groupe rassemble
     * tout le parc » ne se decident pas de la meme facon.
     */
    function panneauSupprimer(groupe) {
        ouvrePanneau(t('supprimer_titre'), t('np_supprimer_detail'), [surGroupe(groupe)]);
        if (panneauLegacy) { panneauLegacy.hidden = true; }

        var mienne = generationPanneau;
        lis('/groups/' + encodeURIComponent(groupe.id) + '/members').then(function (r) {
            // Un autre panneau a ete ouvert, ou celui-ci ferme : on ne rouvre rien.
            if (mienne !== generationPanneau) { return; }
            var membres = (r.ok && r.corps && r.corps.success === true && Array.isArray(r.corps.members))
                ? r.corps.members
                : null;

            var effets = [surGroupe(groupe)];
            // UNE PORTEE ILLISIBLE NE BLOQUE PAS CE GESTE, et c'est la
            // difference avec le scan de derive : la ou l'un AGIT sur N
            // machines et exige donc de savoir combien, celui-ci n'en touche
            // aucune. Le nombre informe, il ne conditionne pas.
            if (membres !== null) { effets.push(t('supprimer_membres', { n: membres.length })); }
            else { effets.push(t('membres_err')); }
            effets.push(t('supprimer_definitif'));

            ouvrePanneau(t('supprimer_titre'), t('np_supprimer_detail'), effets);
            gesteConfirme = function () { lanceSuppression(groupe); };
            if (panneauLegacy) { panneauLegacy.hidden = true; }
            if (panneauConfirmer) {
                panneauConfirmer.hidden = false;
                panneauConfirmer.disabled = false;
                panneauConfirmer.textContent = t('supprimer_valider');
                // LE TON SUIT LE GESTE. Le vert de l'enregistrement sur une
                // suppression irreversible serait un mensonge de style.
                panneauConfirmer.className = 'rw-bouton rw-bouton--danger';
            }
        });
    }

    /*
     * ⚠ LE VERDICT EST `deleted`, PAS `success`.
     *
     * `groups.py:225` rend `{'success': True, 'deleted': rowcount > 0}` : la
     * route repond « success » meme quand elle n'a rien supprime. Lire
     * `success` annoncerait une suppression sur un groupe deja disparu.
     * *Le marqueur n'est pas le verdict.*
     */
    // Un geste en vol ne repart pas (audit n°2, L6-19) : le seul `disabled`
    // du bouton est un etat du DOM, pas une garde.
    var suppressionEnVol = false;
    function lanceSuppression(groupe) {
        if (suppressionEnVol) { return; }
        suppressionEnVol = true;
        if (panneauConfirmer) { panneauConfirmer.disabled = true; }
        var nom = groupe.name == null ? '' : String(groupe.name);

        supprime('/groups/' + encodeURIComponent(groupe.id)).then(function (r) {
            suppressionEnVol = false;
            fermePanneau();
            if (! r.ok || ! r.corps || r.corps.success !== true) {
                annonceGeste(incertain(r) || t('supprimer_echec', {
                    message: (r.corps && r.corps.message) || '',
                }), 'echec');

                return;
            }
            annonceGeste(r.corps.deleted === true
                ? t('supprimer_fait', { nom: nom })
                : t('supprimer_introuvable', { nom: nom }),
                r.corps.deleted === true ? 'ok' : 'attention');
            charge();
        });
    }

    /*
     * ══ R3 — LE SCAN DE DERIVE DE MASSE ═════════════════════════════════
     *
     * LE SEUL GESTE DE MASSE DE CE CHANTIER QUI N'OUVRE AUCUNE SESSION SSH :
     * `_run_bulk('drift_scan', …)` relit des donnees deja en base. Son voisin
     * `cve_scan` ouvre une session PAR MACHINE et envoie un courriel par
     * machine a resultats — il reste hors de cette interface, et son panneau
     * ne bouge pas.
     *
     * ⚠ LE NOMBRE ANNONCE EST LE NOMBRE RESOLU, JAMAIS LE NOMBRE ATTENDU.
     *
     * Un groupe dont TOUS les filtres ont ete rejetes par `_sanitize_filters`
     * se stocke en `{}` — le meme objet qu'un groupe sans critere, donc `1=1`,
     * donc LE PARC ENTIER. Un resume de filtres afficherait « aucun critere »
     * et laisserait croire a une selection. Seule la resolution distingue
     * « je scanne mes trois serveurs de test » de « je scanne tout ».
     *
     * On RESOUT donc avant d'afficher — c'est une lecture — et le panneau
     * s'ouvre DEUX FOIS : une premiere sans le nombre pour que le clic ait un
     * retour immediat, une seconde quand la resolution rend.
     *
     * FAIL-CLOSED : si la portee n'est pas lisible, ou si elle est vide, le
     * bouton de lancement N'EST PAS OFFERT et la raison est dite. Un panneau
     * qui ne sait pas sur combien de machines il porte ne peut pas faire
     * consentir.
     */
    function panneauDerive(groupe) {
        ouvrePanneau(t('der_titre'), t('der_texte'), [surGroupe(groupe)]);
        if (panneauLegacy) { panneauLegacy.hidden = true; }

        var mienne = generationPanneau;
        lis('/groups/' + encodeURIComponent(groupe.id) + '/members').then(function (r) {
            // Un autre panneau a ete ouvert, ou celui-ci ferme : on ne rouvre rien.
            if (mienne !== generationPanneau) { return; }
            var membres = (r.ok && r.corps && r.corps.success === true && Array.isArray(r.corps.members))
                ? r.corps.members
                : null;

            if (membres === null) {
                ouvrePanneau(t('der_titre'), t('der_texte'), [
                    surGroupe(groupe), t('membres_err'), t('der_illisible'),
                ]);
                return;                     // aucun bouton : rien a confirmer
            }
            if (! membres.length) {
                ouvrePanneau(t('der_titre'), t('der_texte'), [
                    surGroupe(groupe), t('der_vide'),
                ]);
                return;
            }

            var prod = membres.filter(function (m) { return m && m.environment === 'PROD'; })
                .map(function (m) { return String(m.name == null ? m.id : m.name); });

            var effets = [surGroupe(groupe), t('resolu_nombre', { n: membres.length })];
            if (prod.length) { effets.push(t('resolu_prod', { noms: prod.join(', ') })); }
            effets.push(t('resolu_reresolu'));

            ouvrePanneau(t('der_titre'), t('der_texte'), effets);
            gesteConfirme = function () { lanceDerive(groupe); };
            if (panneauLegacy) { panneauLegacy.hidden = true; }
            if (panneauConfirmer) {
                panneauConfirmer.hidden = false;
                panneauConfirmer.textContent = t('der_lancer');
            }
        });
    }

    /*
     * Le lancement. `queued` est le nombre que le BACKEND a resolu au moment
     * du geste — on l'annonce lui, pas celui qu'on avait affiche : entre les
     * deux, le parc a pu bouger, et c'est precisement ce que
     * `resolu_reresolu` previent.
     */
    function lanceDerive(groupe) {
        if (panneauConfirmer) { panneauConfirmer.disabled = true; }
        ecris('/groups/' + encodeURIComponent(groupe.id) + '/run', { action: 'drift_scan' })
            .then(function (r) {
                var ok = r.ok && r.corps && r.corps.success === true;
                fermePanneau();
                if (! ok) {
                    annonceGeste(incertain(r) || t('der_echoue', {
                        message: (r.corps && r.corps.message) || '',
                    }), 'echec');
                    return;
                }
                annonceGeste(t('der_lance', { n: Number(r.corps.queued || 0) }), 'ok');
            });
    }

    /*
     * ══════════════════════════════════════════════════════════════════════
     *  A LIRE PAR QUI REMPLACERA CE PANNEAU PAR LE VRAI BOUTON
     * ══════════════════════════════════════════════════════════════════════
     *
     * L'action groupee `cve_scan` ENVOIE DE VRAIS COURRIELS — un par machine
     * a resultats. Ce n'est pas une prudence de principe : c'est une chaine
     * d'appels lue, et recoupee par deux sessions.
     *
     *     backend/routes/groups.py:269   from routes.cve import _stream_cve_scan
     *     backend/routes/groups.py:278   for _line in _stream_cve_scan([mid], min_cvss)
     *     backend/routes/cve.py:77       send_cve_report(...)
     *     srv-docker.env:206             MAIL_ENABLED=true      <- EN SERVICE
     *
     * **Ce geste reste sous interdiction de declenchement**, comme les autres
     * actions de masse : un seul clic produit N sessions SSH et N envois.
     *
     * ── POURQUOI CETTE NOTE EST ICI ET PAS SEULEMENT A L'ECRAN ───────────
     *
     * Le panneau ci-dessous DIT deja ce fait a l'utilisateur. Mais ce texte
     * disparaitra avec le panneau — c'est-a-dire au moment exact ou quelqu'un
     * le remplacera par le bouton reel, donc **au moment ou le fait compte le
     * plus**.
     *
     * **Une reserve qui vit dans l'objet qu'elle protege meurt quand cet objet
     * est remplace.** Le commentaire, lui, survit a la substitution.
     *
     * ══ LE PANNEAU LE PLUS IMPORTANT DU MODULE ═══════════════════════════
     *
     * Un clic, N machines, et pour CHACUNE : une session SSH reelle et un
     * rapport envoye par courriel. Le `confirm()` du legacy ne nomme ni le
     * nombre, ni les machines, ni la production.
     *
     * On RESOUT donc les membres avant d'afficher — c'est une lecture, et
     * c'est la lecture que le legacy ne fait pas avant de demander un
     * consentement. Puis on nomme la production separement.
     */
    function panneauCve(groupe) {
        ouvrePanneau(t('np_titre'), t('np_cve'), [surGroupe(groupe), t('np_cve_detail')]);

        var mienne = generationPanneau;
        lis('/groups/' + encodeURIComponent(groupe.id) + '/members').then(function (r) {
            // Un autre panneau a ete ouvert, ou celui-ci ferme : on ne rouvre rien.
            if (mienne !== generationPanneau) { return; }
            var membres = (r.ok && r.corps && r.corps.success === true && Array.isArray(r.corps.members))
                ? r.corps.members : null;

            if (membres === null) {
                // On n'invente pas un nombre. Le panneau garde son avertissement
                // de nature, sans chiffre — un compte faux serait pire que pas
                // de compte du tout sur ce geste-la.
                ouvrePanneau(t('np_titre'), t('np_cve'), [
                    surGroupe(groupe),
                    t('np_cve_detail'),
                    t('membres_err'),
                    t('np_cve_derive'),
                ]);
                return;
            }

            var prod = membres.filter(function (m) { return m && m.environment === 'PROD'; })
                              .map(function (m) { return m.name; });

            var effets = [
                surGroupe(groupe),
                t('np_cve_detail'),
                t('np_cve_membres', { n: membres.length }),
            ];
            if (prod.length) { effets.push(t('np_cve_prod', { noms: prod.join(', ') })); }
            effets.push(t('np_cve_derive'));

            ouvrePanneau(t('np_titre'), t('np_cve'), effets);
        });
    }

    // ── LE DEPLIAGE DES MEMBRES — la seule lecture de la carte ───────────
    /*
     * Audit n°2 (L6-22) : chaque depliage porte SON numero de lecture. Replier
     * puis redeplier relance une lecture ; la premiere, lente, rendait APRES la
     * seconde et remplacait la liste a jour par la sienne — ou remplissait une
     * boite repliee.
     */
    var numeroLectureMembres = 0;
    function basculeMembres(groupe, boite, bouton) {
        if (! boite.hidden) {
            boite.hidden = true;
            boite.dataset.lecture = '';
            bouton.textContent = t('act_membres');
            return;
        }

        boite.hidden = false;
        bouton.textContent = t('act_masquer');
        boite.textContent = t('chargement');
        numeroLectureMembres += 1;
        var mienne = String(numeroLectureMembres);
        boite.dataset.lecture = mienne;

        lis('/groups/' + encodeURIComponent(groupe.id) + '/members').then(function (r) {
            if (boite.dataset.lecture !== mienne) { return; }
            if (! r.ok || ! r.corps || r.corps.success !== true) {
                boite.textContent = t('membres_err');
                return;
            }
            var membres = r.corps.members || [];
            if (! membres.length) {
                boite.textContent = t('membres_aucun');
                return;
            }
            boite.textContent = '';
            membres.forEach(function (m) {
                var ligne = document.createElement('div');
                ligne.className = 'rw-liste-etats__ligne';

                var nom = document.createElement('span');
                nom.className = 'rw-liste-etats__nom';
                nom.textContent = m.name == null ? '' : String(m.name);

                var detail = document.createElement('span');
                detail.textContent = [m.environment, m.criticality].filter(Boolean).join(' / ');

                ligne.appendChild(nom);
                ligne.appendChild(detail);
                boite.appendChild(ligne);
            });
        });
    }

    // ── LE RENDU DES CARTES ──────────────────────────────────────────────
    function bouton(libelle, classe, ancre, action, titre) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'rw-bouton rw-bouton--minuscule ' + classe;
        b.textContent = libelle;
        b.setAttribute('data-rw', ancre);
        if (titre) { b.title = titre; }
        b.addEventListener('click', action);
        return b;
    }

    function carte(groupe) {
        var c = document.createElement('div');
        c.className = 'rw-carte';
        c.setAttribute('data-rw', 'groupes-carte');
        c.setAttribute('data-groupe', String(groupe.id));

        var nom = document.createElement('h2');
        nom.className = 'rw-sous-titre-fort';
        nom.textContent = groupe.name == null ? '' : String(groupe.name);
        c.appendChild(nom);

        var type = document.createElement('span');
        type.className = 'rw-badge rw-badge--neutre';
        type.textContent = groupe.group_type === 'static' ? t('type_statique') : t('type_dynamique');
        c.appendChild(type);

        if (groupe.description) {
            var d = document.createElement('p');
            d.className = 'rw-prose';
            d.textContent = String(groupe.description);
            c.appendChild(d);
        }

        var membres = document.createElement('p');
        membres.className = 'rw-vide__texte';
        membres.setAttribute('data-rw', 'groupes-carte-membres');
        membres.textContent = t('membres') + ' : ' + Number(groupe.member_count || 0);
        c.appendChild(membres);

        var resume = resumeFiltres(groupe);
        if (resume) {
            var rp = document.createElement('p');
            rp.className = 'rw-vide__texte';
            rp.setAttribute('data-rw', 'groupes-carte-filtres');
            rp.textContent = resume;
            c.appendChild(rp);
        }

        /*
         * ── DEUX VALEURS QUE LE LEGACY CALCULE ET N'AFFICHE PAS ──────────
         * `list_groups` rend `creator` et normalise `created_at` en ISO
         * (`groups.py:107-119`), et `renderGroups` n'affiche ni l'un ni
         * l'autre : la donnee voyage jusqu'au navigateur et y meurt.
         */
        var provenance = [];
        if (groupe.creator) { provenance.push(t('cree_par') + ' : ' + String(groupe.creator)); }
        if (groupe.created_at) { provenance.push(t('cree_le') + ' : ' + String(groupe.created_at).slice(0, 10)); }
        if (provenance.length) {
            var pp = document.createElement('p');
            pp.className = 'rw-vide__texte';
            pp.setAttribute('data-rw', 'groupes-carte-provenance');
            pp.textContent = provenance.join(' · ');
            c.appendChild(pp);
        }

        var boite = document.createElement('div');
        boite.className = 'rw-liste-etats';
        boite.setAttribute('data-rw', 'groupes-carte-liste-membres');
        boite.hidden = true;

        var actions = document.createElement('div');
        actions.className = 'rw-actions--groupe';

        var bMembres = bouton(t('act_membres'), 'rw-bouton--discret', 'groupes-voir-membres',
            function () { basculeMembres(groupe, boite, bMembres); }, t('aide_membres'));
        actions.appendChild(bMembres);

        actions.appendChild(bouton(t('act_derive'), 'rw-bouton--discret', 'groupes-derive',
            function () { panneauDerive(groupe); }));
        actions.appendChild(bouton(t('act_cve'), 'rw-bouton--avertissement', 'groupes-cve',
            function () { panneauCve(groupe); }));
        actions.appendChild(bouton(t('act_supprimer'), 'rw-bouton--danger', 'groupes-supprimer',
            function () { panneauSupprimer(groupe); }));

        c.appendChild(actions);
        c.appendChild(boite);
        return c;
    }

    function rendVide() {
        liste.textContent = '';
        var v = document.createElement('div');
        v.className = 'rw-vide';
        v.setAttribute('data-rw', 'groupes-vide');

        var titre = document.createElement('p');
        titre.className = 'rw-vide__titre';
        titre.textContent = t('vide_titre');

        var texte = document.createElement('p');
        texte.className = 'rw-vide__texte';
        texte.textContent = t('vide_texte');

        v.appendChild(titre);
        v.appendChild(texte);
        liste.appendChild(v);
    }

    function rendErreur() {
        liste.textContent = '';
        var v = document.createElement('div');
        v.className = 'rw-vide rw-vide--erreur';
        v.setAttribute('data-rw', 'groupes-erreur');
        var p = document.createElement('p');
        p.className = 'rw-vide__texte';
        // UNE LECTURE RATEE N'EST PAS « AUCUN GROUPE ». Rendre l'etat vide ici
        // affirmerait un fait que la reponse ne porte pas.
        p.textContent = t('err_charge');
        v.appendChild(p);
        liste.appendChild(v);
    }

    function charge() {
        lis('/groups').then(function (r) {
            if (! r.ok || ! r.corps || r.corps.success !== true) { rendErreur(); return; }

            var groupes = Array.isArray(r.corps.groups) ? r.corps.groups : [];
            if (! groupes.length) { rendVide(); return; }

            liste.textContent = '';
            var grille = document.createElement('div');
            grille.className = 'rw-grille';
            groupes.forEach(function (g) { grille.appendChild(carte(g)); });
            liste.appendChild(grille);
        });
    }

    var bNouveau = document.querySelector('[data-rw="groupes-nouveau"]');
    if (bNouveau) { bNouveau.addEventListener('click', ouvreFormulaire); }

    var bAnnuler = document.querySelector('[data-rw="groupes-annuler"]');
    if (bAnnuler) { bAnnuler.addEventListener('click', fermeFormulaire); }
    var bEnregistrer = document.querySelector('[data-rw="groupes-enregistrer"]');
    if (bEnregistrer) { bEnregistrer.addEventListener('click', demandeEnregistrement); }
    document.querySelectorAll('input[name="g-type"]').forEach(function (r) {
        r.addEventListener('change', basculeType);
    });

    charge();
})();
