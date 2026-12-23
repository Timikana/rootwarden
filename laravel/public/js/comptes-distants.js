/*
 * Les comptes distants — module `adm/`, sous-lot D8.
 *
 * QUATRE GESTES JOIGNENT LA MACHINE, ET AUCUN NE PART SEUL. Le scan est
 * declenche par un clic, jamais au chargement. Les trois autres MODIFIENT la
 * machine distante et passent par un panneau qui nomme la consequence avant de
 * partir — dont `/delete_remote_user`, qui fait un `userdel` IRREVERSIBLE.
 *
 * Le legacy pose ces trois gestes en boutons minuscules au bout de chaque
 * ligne du tableau : trois gestes distants, dont un sans retour, a la portee
 * d'un clic mal vise. Ici il faut designer le compte, puis confirmer.
 */
(function () {
    'use strict';

    var PASSERELLE = '/api/gateway';

    var libelles = {};
    try {
        var bloc = document.getElementById('distants-libelles');
        if (bloc) { libelles = JSON.parse(bloc.textContent || '{}'); }
    } catch (e) { libelles = {}; }

    function dit(selecteur, texte) {
        var e = document.querySelector(selecteur);
        if (e) { e.textContent = texte || ''; }
    }

    /**
     * Appelle la passerelle et rend un verdict FAIL-CLOSED.
     *
     * Sans `success === true`, on annonce un echec — jamais une reussite par
     * defaut. Un `undefined` affiche comme « fait » serait un mensonge, et
     * c'est ici un mensonge sur une machine qu'on vient de modifier.
     */
    /*
     * Audit n°2 (L6-23, C5 et C8) : TROIS ISSUES, PAS DEUX. Le verdict etait un
     * booleen : un refus motive (403 de role, 422, message du backend) et une
     * reponse PERDUE (reseau, delai depasse apres execution, corps illisible)
     * aboutissaient tous a « Le geste n'a pas abouti. » — un etat certain pour
     * la seconde, alors que le geste a pu avoir lieu sur la machine.
     *
     * Rend `{ issue: 'fait' | 'refus' | 'incertain', message }`. Seul
     * `success === true` est une reussite, seul `success === false` un refus.
     */
    function appelle(chemin, corps) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify(corps),
        }).then(function (r) {
            return r.json().catch(function () { return null; });
        }).then(function (d) {
            // `incertain` : la passerelle a coupe sur DELAI, la machine travaille
            // peut-etre encore. Teste AVANT `success`, qui vaut false.
            if (d && d.incertain === true) { return { issue: 'incertain', message: '' }; }
            if (d && d.success === true) { return { issue: 'fait', message: '' }; }
            if (d && d.success === false) {
                return { issue: 'refus', message: typeof d.message === 'string' ? d.message : '' };
            }
            return { issue: 'incertain', message: '' };
        }).catch(function () {
            return { issue: 'incertain', message: '' };
        });
    }

    /** La phrase d'un verdict, prefixee du compte VISE : elle peut arriver sous un autre panneau. */
    function phraseDuVerdict(compte, v) {
        var texte = v.issue === 'fait' ? libelles.geste_fait
            : (v.issue === 'refus'
                ? [libelles.geste_echec, v.message].filter(function (x) { return x; }).join(' ')
                // DEPENDANCE lot B (cle `distants.geste_incertain`) : tant
                // qu'elle manque, le repli est l'ancienne phrase.
                : (libelles.geste_incertain || libelles.geste_echec));

        return compte + ' — ' + (texte || '');
    }

    /**
     * Comme `appelle()`, mais rend le CORPS et non un verdict.
     *
     * `appelle()` reste le fail-closed des trois gestes destructeurs : eux n'ont
     * besoin que de « c'est parti ou non ». Le scan, lui, a besoin de ce que le
     * serveur DIT — et depuis E-187 le serveur dit beaucoup plus qu'un booleen.
     */
    function lit(chemin, corps) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(corps),
        }).then(function (r) {
            return r.json().catch(function () { return null; });
        }).catch(function () { return null; });
    }

    /*
     * ══ E-187 : TROIS ISSUES, ET LE VERDICT NE SE JETTE PLUS ══════════════
     *
     * `POST /scan_server_users` rendait toujours `success: true`. Il rend
     * desormais `false` avec `lectures` — un drapeau PAR SOURCE — quand une
     * lecture a manque, et il n'ecrase plus l'inventaire dans ce cas.
     *
     * L'ecran testait bien `success` : il n'a jamais annonce un faux succes. Ce
     * qu'il faisait, c'est jeter le CORPS — donc `lectures`, donc la seule
     * information qui distingue « je n'ai pas lu les comptes » de « j'ai lu les
     * comptes mais pas les cles ». Les deux ne se corrigent pas pareil, et
     * « Le scan n'a pas abouti » etait trop absolu pour le second : les comptes
     * affiches sont frais, seuls les compteurs de cles sont perimes.
     *
     * LES SOURCES SONT NOMMEES EN MOTS, PAS EN CHAMPS. Le `message` du backend
     * enumere `cles_root, cles_utilisateur` — des identifiants. Les afficher tels
     * quels serait la meme faute qu'une cle i18n rendue a l'ecran : on traduit
     * les drapeaux ici, et la parite FR/EN les couvre.
     */
    function sourcesManquantes(lectures) {
        var noms = {
            comptes: libelles.scan_source_comptes,
            cles_root: libelles.scan_source_cles_root,
            cles_utilisateur: libelles.scan_source_cles_utilisateur,
        };

        return Object.keys(noms)
            .filter(function (c) { return lectures[c] === false; })
            .map(function (c) { return noms[c] || c; });
    }

    /*
     * ══ E-199 : UNE LIGNE QU'AUCUN GESTE NE PEUT VISER LE DIT ═════════════
     *
     * Le scan insere une ligne dont le nom est illisible plutot que de la
     * refuser — un compte nomme `..` dans un `/etc/passwd` est un INDICE de
     * manipulation, et le faire disparaitre de l'ecran serait perdre le signal.
     * Il la MARQUE : `nom_valide` et `motif_invalide`, tous deux TOUJOURS
     * renseignes, plus un `invalides_count` rendu meme a zero.
     *
     * ══ POURQUOI CET ENCART N'APPARAIT QU'APRES UN SCAN ══════════════════
     *
     * Le drapeau est calcule par la ROUTE, sur des lignes lues en base — ce
     * n'est pas une colonne. Cette page, elle, rend son inventaire depuis la
     * base au chargement : elle ne voit donc le drapeau qu'au retour d'un scan.
     *
     * Recopier la regle en PHP serait plus court et ce serait la mauvaise idee :
     * la question « quels gestes sont offerts » est tranchee par le BACKEND, et
     * une regle recopiee finit par diverger de celle qui decide — ce depot en
     * compte deja trois occurrences. On affiche donc ce que le serveur DIT,
     * quand il le dit, et l'affichage durable demande que le verdict soit
     * persiste ou expose sur un chemin de lecture. Dit au Lead, pas devine ici.
     *
     * LE MOTIF EST UN CODE, DONC IL SE TRADUIT. Le backend rend `vide`,
     * `trop_long`, `composant_de_chemin`, `caracteres_interdits` et, depuis
     * l'audit n°2 (lot C), `nom_reserve` (nom tout en majuscules : un alias
     * sudoers comme `ALL`) — sans espace, une cause par code. Un code inconnu
     * se DIT inconnu plutot que de s'afficher tel quel : ce serait un
     * identifiant a l'ecran. La table est lue en propre (`hasOwnProperty`) :
     * un code `constructor` ne rend pas une fonction.
     */
    function libelleMotif(code) {
        var connus = {
            vide: libelles.motif_vide,
            trop_long: libelles.motif_trop_long,
            composant_de_chemin: libelles.motif_composant_de_chemin,
            caracteres_interdits: libelles.motif_caracteres_interdits,
            nom_reserve: libelles.motif_nom_reserve,
        };
        var connu = Object.prototype.hasOwnProperty.call(connus, code) ? connus[code] : '';

        return connu || libelles.motif_inconnu || '';
    }

    /*
     * UN NOM RESERVE N'EST PAS ILLISIBLE (audit n°3, P2-03). `DEV` ne peut
     * recevoir aucun droit, mais tout peut lui etre RETIRE : le backend le dit
     * par `retrait_possible`. L'oter du choix des gestes laissait sa cle et son
     * sudo en place, sans moyen de les reprendre depuis l'ecran.
     */
    var reserves = [];
    function estReserve(u) { return u.nom_valide === false && u.retrait_possible === true; }

    function rendReserves(toutes) {
        reserves = (toutes || []).filter(estReserve).map(function (u) { return u.username || ''; });
        dit('[data-rw="distants-reserves"]', reserves.length === 0 ? '' : (libelles.reserves_texte || '')
            .replace('{liste}', function () { return reserves.join(', '); }));
    }

    /*
     * LA LISTE ET LE COMPTE SONT PASSES, PAS DEVINES.
     *
     * Les deux routes ne nomment PAS leur liste pareil : `/scan_server_users`
     * rend `users`, `/server_users_inventory` rend `comptes`. Un `a || b` aurait
     * marche et aurait cache la difference — donc aurait casse en silence le jour
     * ou l'une des deux change. L'appelant passe ce que SA route rend.
     */
    function rendIllisibles(toutes, compteServeur) {
        rendReserves(toutes);
        var encart = document.querySelector('[data-rw="distants-illisibles"]');
        if (! encart) { return []; }
        var lignes = (toutes || []).filter(function (u) { return u.nom_valide === false && ! estReserve(u); });
        /*
         * `invalides_count` FAIT AUTORITE SUR LE NOMBRE, la liste sur les noms.
         * Les deux viennent du serveur ; si elles se contredisaient, c'est le
         * compte du serveur qui a raison — il porte le total, la liste ne porte
         * que ce qui a voyage.
         */
        var total = Number(compteServeur);
        if (! Number.isFinite(total)) { total = lignes.length; }
        if (total === 0) {
            encart.hidden = true;
            encart.innerHTML = '';

            return [];
        }
        encart.innerHTML = '';
        var titre = document.createElement('p');
        titre.className = 'rw-sous-titre-fort';
        titre.textContent = libelles.illisibles_titre || '';
        encart.appendChild(titre);

        var texte = document.createElement('p');
        texte.className = 'rw-prose';
        // `textContent` : ces noms viennent d'un `/etc/passwd` distant, donc de
        // ce que le root de la machine a bien voulu y ecrire.
        texte.textContent = (libelles.illisibles_texte || '')
            .replace('{nombre}', function () { return String(total); })
            .replace('{liste}', function () { return lignes.map(function (u) {
                return (u.username || '') + ' (' + libelleMotif(u.motif_invalide) + ')';
            }).join(', '); });
        encart.appendChild(texte);

        // LA CONSEQUENCE EST BLOQUANTE, ET C'ETAIT LE MANQUE. Une de ces lignes
        // en « attente d'examen » bloque le deploiement de cles : le compteur du
        // preflight les compte, deliberement — en exclure une aurait desserre un
        // garde. L'ecran qui envoie les classer doit le DIRE.
        var bloque = document.createElement('p');
        bloque.className = 'rw-annonce rw-annonce--attention';
        bloque.textContent = libelles.illisibles_bloquant || '';
        encart.appendChild(bloque);

        // CE QUI RESTE POSSIBLE SE DIT AUSSI. Un ecran qui n'annonce que des
        // interdits laisse croire qu'il n'y a rien a faire.
        var quoi = document.createElement('p');
        quoi.className = 'rw-prose';
        quoi.textContent = (libelles.illisible_classable || '') + ' '
            + (libelles.illisible_hors_gestes || '');
        encart.appendChild(quoi);

        encart.hidden = false;

        return lignes;
    }

    /** Pose `texte` a cote du statut du compte ; rend faux si sa ligne n'est pas dans le tableau. */
    function marque(nom, texte) {
        var ligne = document.querySelector(
            '[data-rw="distant-ligne"][data-username="' + CSS.escape(nom) + '"]');
        if (! ligne) { return false; }
        var etat = ligne.querySelector('[data-rw="distant-statut"]');
        if (etat && ! ligne.querySelector('[data-rw="distant-illisible"]')) {
            var m = document.createElement('span');
            m.className = 'rw-non-resolu';
            m.setAttribute('data-rw', 'distant-illisible');
            m.textContent = ' ' + texte;
            etat.parentNode.appendChild(m);
        }

        return true;
    }

    /*
     * ══ E-200 : L'INVENTAIRE, SES DRAPEAUX, AU CHARGEMENT ═════════════════
     *
     * `GET /server_users_inventory` applique la regle A LA LECTURE et ne joint
     * aucune machine : la page peut donc l'appeler en s'ouvrant. Avant elle, le
     * drapeau n'existait qu'au retour d'un scan, et un compte nomme `..` restait
     * invisible tant que personne n'en relancait un — precisement l'etat ou l'on
     * en a le plus besoin.
     *
     * ══ CE QUI EST RETIRE, ET CE QUI NE L'EST PAS ════════════════════════
     *
     * « Aucun geste offert » vise les gestes DISTANTS — retrait de cles, sshd,
     * suppression — que le backend refuse sur un nom illisible. Le compte sort
     * donc du selecteur de ces trois gestes.
     *
     * **Le CLASSEMENT de la ligne, lui, est conserve, et c'est important.** Ce
     * n'est pas un geste distant : c'est un changement de statut en base, il
     * aboutit sur un nom illisible — et c'est **le seul geste qui debloque** le
     * deploiement de cles, puisque le compteur du preflight compte ces lignes
     * deliberement. Le retirer aurait strande l'operateur : le preflight lui dit
     * « classez-les », et la page ne lui aurait offert aucun moyen de le faire.
     *
     * La consigne « aucun geste offert » ne s'applique donc pas a un geste qui
     * DEBLOQUE. Meme famille que « un nombre qui interdit un travail ne se
     * filtre pas » : avant de retirer une commande, demander ce qu'elle PERMET.
     */
    function annoteInventaire() {
        var bouton = document.querySelector('[data-rw="distants-scanner"]');
        if (! bouton || ! libelles.url_inventaire) { return; }
        var machine = parseInt(bouton.dataset.machine, 10);
        if (! machine) { return; }

        fetch(libelles.url_inventaire + '?machine_id=' + machine,
            { headers: { Accept: 'application/json' } })
            .then(function (r) { return r.json().catch(function () { return null; }); })
            .then(function (d) {
                if (! d || d.success !== true) { return; }
                var illisibles = rendIllisibles(d.comptes || [], d.invalides_count);
                var orphelines = 0;

                reserves.forEach(function (nom) { marque(nom, libelles.reserve_ligne || ''); });

                illisibles.forEach(function (u) {
                    var nom = u.username || '';
                    if (! marque(nom, (libelles.illisible_ligne || '')
                        .replace('{motif}', function () { return libelleMotif(u.motif_invalide); }))) {
                        /*
                         * DEUX LECTURES, DEUX SOURCES. Le tableau est rendu par
                         * le serveur depuis la base ; ces drapeaux viennent d'une
                         * requete posterieure. Une ligne presente ici et absente
                         * la veut dire que la base a bouge entre les deux — on le
                         * DIT plutot que de l'ignorer, c'est le defaut « deux
                         * sources pour la meme table » rendu visible.
                         */
                        orphelines += 1;

                        return;
                    }
                    // Hors du choix des gestes DISTANTS, jamais du classement.
                    var option = document.querySelector(
                        '[data-rw="distants-geste-compte"] option[value="' + CSS.escape(nom) + '"]');
                    if (option) { option.remove(); }
                });

                if (orphelines > 0) {
                    var p = document.createElement('p');
                    p.className = 'rw-annonce rw-annonce--attention';
                    p.setAttribute('data-rw', 'distants-divergence');
                    p.textContent = (libelles.illisible_divergence || '')
                        .replace('{nombre}', function () { return String(orphelines); });
                    var encart = document.querySelector('[data-rw="distants-illisibles"]');
                    if (encart) { encart.appendChild(p); }
                }
            })
            .catch(function () { /* l'encart reste cache : on n'affirme rien */ });
    }

    annoteInventaire();

    /* ═══ Le scan ═════════════════════════════════════════════════════════ */

    var boutonScan = document.querySelector('[data-rw="distants-scanner"]');
    if (boutonScan) {
        boutonScan.addEventListener('click', function () {
            var machine = parseInt(boutonScan.dataset.machine, 10);
            // LE BOUTON SE DESACTIVE : le scan ouvre une session SSH et dure.
            // Sans cela on clique trois fois en croyant que rien ne se passe,
            // et trois sessions partent.
            boutonScan.disabled = true;
            dit('[data-rw="distants-scan-etat"]', libelles.scan_en_cours);

            lit('/scan_server_users', { machine_id: machine }).then(function (d) {
                var zone = document.querySelector('[data-rw="distants-scan-etat"]');
                if (! d || d.incertain === true) {
                    // Reponse perdue, ou delai de la passerelle depasse : le scan
                    // se poursuit peut-etre, il n'a pas « echoue ».
                    dit('[data-rw="distants-scan-etat"]', libelles.scan_incertain);
                    if (zone) { zone.className = 'rw-annonce rw-annonce--attention'; }
                } else if (d.success !== true && ! d.lectures) {
                    // PAS DE RELEVE DU TOUT — machine injoignable, cle refusee,
                    // refus du backend. Le dire « non concluant » avec une liste
                    // de lectures VIDE envoyait chercher un releve partiel qui
                    // n'a jamais commence (constat du 2026-10-27, pile isolee).
                    // Le message du backend porte la cause : on l'affiche.
                    dit('[data-rw="distants-scan-etat"]',
                        (libelles.scan_echec || '') + (d.message ? ' ' + d.message : ''));
                    if (zone) { zone.className = 'rw-annonce rw-annonce--echec'; }
                } else if (d.success !== true) {
                    var lectures = d.lectures || {};
                    var manquantes = sourcesManquantes(lectures);
                    var phrase = (libelles.scan_non_concluant || '')
                        .replace('{sources}', function () { return manquantes.join(', '); });
                    // La seconde phrase n'apparait QUE dans le cas ou elle est
                    // vraie : les comptes lus, les cles non. Une reserve
                    // permanente devient un decor qu'on ne lit plus.
                    if (lectures.comptes === true) {
                        phrase += ' ' + (libelles.scan_comptes_lus || '');
                    }
                    dit('[data-rw="distants-scan-etat"]', phrase);
                    if (zone) { zone.className = 'rw-annonce rw-annonce--attention'; }
                } else {
                    dit('[data-rw="distants-scan-etat"]', libelles.scan_fait);
                    if (zone) { zone.className = 'rw-annonce rw-annonce--ok'; }
                }
                // Concluant ou non : `invalides_count` est calcule AVANT le
                // verdict, donc l'information existe dans les deux cas.
                if (d) { rendIllisibles(d.users || [], d.invalides_count); }
                boutonScan.disabled = false;
            });
        });
    }

    /* ═══ Les trois gestes qui MODIFIENT ══════════════════════════════════ */

    var panneau = document.querySelector('[data-rw="distant-panneau"]');
    var choix = document.querySelector('[data-rw="distants-geste-compte"]');
    var enCours = null;

    /*
     * Chaque geste porte SA phrase, et elle dit ce qu'il engage — pas ce qu'il
     * s'appelle. « Supprimer le compte » ne dit pas que le repertoire personnel
     * part avec lui ; la requete, elle, porte `remove_home: true`.
     */
    var GESTES = {
        cles: { chemin: '/remove_user_keys', titre: 'panneau_cles_titre', texte: 'panneau_cles_texte' },
        sshd: { chemin: '/sshd_allow_user', titre: 'panneau_sshd_titre', texte: 'panneau_sshd_texte' },
        suppression: { chemin: '/delete_remote_user', titre: 'panneau_suppr_titre', texte: 'panneau_suppr_texte' },
    };

    function ouvre(nomGeste, libelleAction) {
        if (! panneau || ! choix) { return; }
        var compte = choix.value;
        if (! compte) {
            dit('[data-rw="distant-geste-etat"]', libelles.geste_sans_compte);

            return;
        }
        // Autoriser dans sshd POSE un acces : le backend le refuse a un nom reserve.
        if (nomGeste === 'sshd' && reserves.indexOf(compte) !== -1) {
            panneau.hidden = true;
            enCours = null;
            dit('[data-rw="distant-geste-etat"]', libelles.geste_reserve);

            return;
        }
        enCours = { geste: GESTES[nomGeste], compte: compte };
        var g = enCours.geste;
        var machine = panneau.dataset.nomMachine || '';
        // `textContent`, jamais `innerHTML` : le nom vient de la base.
        dit('[data-rw="distant-panneau-titre"]',
            (libelles[g.titre] || '').replace('__NOM__', function () { return compte; }).replace('__MACHINE__', function () { return machine; }));
        dit('[data-rw="distant-panneau-texte"]',
            (libelles[g.texte] || '').replace('__NOM__', function () { return compte; }).replace('__MACHINE__', function () { return machine; }));
        dit('[data-rw="distant-geste-etat"]', '');
        // Le bouton dit l'EFFET (« Supprimer le compte »), pas « Confirmer ».
        var bc = document.querySelector('[data-rw="distant-confirmer"]');
        if (bc) {
            if (bc.dataset.defaut === undefined) { bc.dataset.defaut = bc.textContent; }
            bc.textContent = libelleAction || bc.dataset.defaut;
        }
        panneau.hidden = false;
        panneau.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }

    [['distant-retirer-cles', 'cles'], ['distant-sshd', 'sshd'], ['distant-supprimer', 'suppression']]
        .forEach(function (paire) {
            var b = document.querySelector('[data-rw="' + paire[0] + '"]');
            if (b) { b.addEventListener('click', function () { ouvre(paire[1], b.textContent.trim()); }); }
        });

    var annuler = document.querySelector('[data-rw="distant-annuler"]');
    if (annuler && panneau) {
        annuler.addEventListener('click', function () { panneau.hidden = true; enCours = null; });
    }

    var gesteEnVol = false;
    var confirmer = document.querySelector('[data-rw="distant-confirmer"]');
    if (confirmer && panneau) {
        confirmer.addEventListener('click', function () {
            if (! enCours) { return; }
            var machine = parseInt(panneau.dataset.machine, 10);
            var corps = { machine_id: machine, username: enCours.compte };
            // `remove_home` est ANNONCE dans le panneau : la requete ne porte
            // rien que la phrase de confirmation n'ait dit.
            if (enCours.geste.chemin === '/delete_remote_user') { corps.remove_home = true; }

            // Un geste a la fois : le bouton n'en est que le reflet.
            if (gesteEnVol) { return; }
            gesteEnVol = true;
            confirmer.disabled = true;
            dit('[data-rw="distant-geste-etat"]', libelles.geste_en_cours);

            /*
             * Audit n°2 (L6-22, C3) : LE GESTE EST RETENU AU DEPART. La reponse
             * d'un geste sur alice refermait le panneau de bob ouvert entre-temps
             * et annoncait « Action terminee » sans nommer personne. Elle ne
             * referme que SON panneau, et son verdict nomme son compte.
             */
            var mien = enCours;
            appelle(mien.geste.chemin, corps).then(function (v) {
                gesteEnVol = false;
                dit('[data-rw="distant-geste-etat"]', phraseDuVerdict(mien.compte, v));
                confirmer.disabled = false;
                if (enCours === mien) {
                    panneau.hidden = true;
                    enCours = null;
                }
            });
        });
    }
}());
