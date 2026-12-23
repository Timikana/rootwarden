/*
 * supervision.js - Module `supervision/`, sous-lot V1 : les onglets, le choix de
 * plateforme, et le garde de l'editeur.
 *
 * AU CHARGEMENT, CE SCRIPT NE PARLE A PERSONNE : ce qu'il montre d'abord est
 * deja dans la page, rendu cote serveur (decision S3/S4). C'est la difference
 * mesuree avec le legacy, qui emet deux requetes backend au chargement et les
 * rejoue a CHAQUE bascule d'onglet. Les GESTES des sous-lots suivants, eux,
 * appellent le serveur (lecture et ecriture de configuration, sauvegardes,
 * deploiements, version) — l'en-tete d'origine disait « pas un `fetch` », ce
 * qui n'est plus vrai depuis (audit n°2, L6-28).
 *
 * Les libelles viennent du MEME catalogue que la page, poses en donnees. Cote
 * legacy le JS lit un second catalogue ou onze cles du module manquent, et
 * `head.php` rend alors la cle elle-meme a l'ecran.
 */
(function () {
    'use strict';

    /*
     * Lit un flux AU FIL DE L'EAU et le verse dans `journal` a mesure, puis rend
     * le texte COMPLET — sur lequel le verdict se calcule, exactement comme avant.
     *
     * `reponse.text()` attendait la fin du flux : un deploiement d'agent, relaye
     * morceau par morceau par la passerelle (jusqu'a 900 s), n'affichait rien
     * avant d'etre termine (constat du 2026-10-27).
     */
    function litEnDirect(reponse, journal) {
        if (! reponse.body || ! reponse.body.getReader) { return reponse.text(); }
        var lecteur = reponse.body.getReader();
        var decodeur = new TextDecoder();
        var texte = '';
        if (journal) { journal.textContent = ''; journal.hidden = false; }
        function suite() {
            return lecteur.read().then(function (morceau) {
                if (morceau.done) {
                    texte += decodeur.decode();
                    if (journal) { journal.textContent = texte; }
                    return texte;
                }
                texte += decodeur.decode(morceau.value, { stream: true });
                if (journal) {
                    journal.textContent = texte;
                    journal.scrollTop = journal.scrollHeight;
                }
                return suite();
            });
        }
        return suite();
    }

    var libelles = {};
    try {
        libelles = JSON.parse(document.getElementById('superv-libelles').textContent);
    } catch (e) {
        // Sans libelles, mieux vaut une page sans script qu'une page qui affiche
        // des identifiants techniques.
        return;
    }

    /**
     * UNE REPONSE QUI N'EST PAS ARRIVEE N'EST PAS UN ECHEC. La demande est
     * partie : le serveur y travaille peut-etre encore. La passerelle le dit par
     * `incertain` (504) ; un reseau coupe laisse le meme doute. On demande de
     * verifier, jamais de relancer.
     */
    function ditInconnue(zone, texte, nom) {
        if (! zone) { return; }
        zone.className = 'rw-annonce rw-annonce--attention';
        zone.textContent = String(texte || '').replace('{nom}', function () { return nom || ''; });
    }

    /** Rend `null` apres avoir annonce un refus, ou une issue inconnue. */
    function ditRefus(reponse, zone, nom, texteRefus, texteInconnue) {
        return reponse.json().catch(function () { return null; }).then(function (corps) {
            if (corps && corps.incertain === true) {
                ditInconnue(zone, texteInconnue || libelles.issue_inconnue, nom);

                return null;
            }
            zone.className = 'rw-annonce rw-annonce--echec';
            zone.textContent = texteRefus.replace('{statut}', function () { return String(reponse.status); });

            return null;
        });
    }

    /* ── Les onglets ────────────────────────────────────────────────────────
     * On derive la liste des DEUX cotes du meme attribut : jamais un index, ni
     * « le premier bouton ». Deplacer un bouton ne doit rien casser.
     */
    var onglets = [].slice.call(document.querySelectorAll('[data-rw^="onglet-"]'));

    function montreOnglet(nom) {
        onglets.forEach(function (bouton) {
            var sien = bouton.dataset.rw.replace('onglet-', '');
            var actif = sien === nom;
            bouton.classList.toggle('rw-onglet--actif', actif);
            bouton.setAttribute('aria-selected', actif ? 'true' : 'false');
            var panneau = document.querySelector('[data-rw="panneau-' + sien + '"]');
            if (panneau) { panneau.hidden = !actif; }
        });
    }

    onglets.forEach(function (bouton) {
        bouton.addEventListener('click', function () {
            montreOnglet(bouton.dataset.rw.replace('onglet-', ''));
        });
    });

    /* ── Le choix de plateforme ─────────────────────────────────────────────
     * La valeur vient d'un `<option>` que le serveur a ecrit depuis une liste
     * FERMEE : elle sert d'identifiant a `getElementById`, et il ne faut pas
     * qu'une valeur venue d'ailleurs y arrive un jour. On ne parcourt donc que
     * les blocs presents, sans jamais construire de selecteur libre.
     */
    /*
     * ══ V13 — LE RATTACHEMENT D'UN SERVEUR A UN PROFIL ═══════════════════
     *
     * Le catalogue de profils etait porte et fonctionnel ; son SEUL debouche ne
     * l'etait pas. Un exploitant pouvait creer un profil qu'aucune machine ne
     * pourrait jamais porter — et le libelle qui renvoyait vers l'onglet
     * « Deploiement » ABOUTISSAIT, ce qui rendait le manque plus difficile a
     * voir qu'un chemin mort : on suivait le lien, la page s'ouvrait, et la
     * colonne n'existait pas.
     *
     * CE GESTE NE JOINT AUCUNE MACHINE. Il ecrit un lien en base
     * (`machine_supervision_profile`), et c'est le deploiement — pas lui — qui
     * ouvre une session SSH.
     *
     * UNE MACHINE PORTE UN PROFIL *PAR PLATEFORME* : la cle primaire est
     * `(machine_id, platform)`. Le selecteur se re-remplit donc au changement
     * de plateforme, et la valeur affichee suit celle de la plateforme
     * COURANTE. L'oublier montrerait le profil Zabbix sous l'onglet Centreon.
     */
    var profilsParPlateforme = {};
    var assignations = {};
    try {
        var blocP = document.getElementById('superv-profils-donnees');
        var blocA = document.getElementById('superv-assignations-donnees');
        if (blocP) { profilsParPlateforme = JSON.parse(blocP.textContent || '{}'); }
        if (blocA) { assignations = JSON.parse(blocA.textContent || '{}'); }
    } catch (e) { profilsParPlateforme = {}; assignations = {}; }

    /*
     * ⚠ « superv-affectation- » ET NON « superv-profil- ».
     *
     * Le prefixe evident entrait en collision avec SEPT ancres existantes —
     * `superv-profil-champ-id`, `-confirmer`, `-enregistrer`, `-erreur`,
     * `-form`, `-nouveau`, `-succes` — et ce code aurait pose des `<option>`
     * sur un formulaire, un bouton et un paragraphe d'erreur.
     *
     * Ce fichier PORTE DEJA l'avertissement, quarante lignes plus bas : « une
     * liste explicite plutot qu'un selecteur par prefixe — un prefixe
     * attraperait ce qu'un sous-lot suivant ajoutera ». Je l'ai lu en ecrivant
     * ce sous-lot, et je l'ai commis quand meme. C'est la sonde qui l'a
     * rattrape, sur un `s0.options is not iterable` : l'element attrape en
     * premier etait un `<input>` cache.
     */
    var selectsProfil = [].slice.call(document.querySelectorAll('[data-rw^="superv-affectation-"]'));
    var messageDepl = document.querySelector('[data-rw="superv-depl-message"]');

    function annonceProfil(texte, echec) {
        if (! messageDepl) { return; }
        messageDepl.className = 'rw-annonce' + (echec ? ' rw-annonce--echec' : ' rw-annonce--ok');
        messageDepl.textContent = texte;
    }

    /*
     * Remplit les selecteurs pour UNE plateforme. « Aucun profil » est une
     * valeur OFFERTE et non un vide : la retirer se fait par `DELETE`, et
     * c'est un geste que l'exploitant doit pouvoir poser sans supprimer le
     * profil lui-meme.
     *
     * Un catalogue VIDE se dit. Un selecteur a une seule ligne blanche se lit
     * comme une panne, alors que c'est un etat legitime : cette plateforme n'a
     * pas encore de profil.
     */
    function remplitProfils(plateforme) {
        selectsProfil.forEach(function (sel) { poseProfils(sel, plateforme); });
    }

    var plateformesAProfil = [];
    try { plateformesAProfil = JSON.parse(libelles.profils_lus_par || '[]'); } catch (e) { plateformesAProfil = []; }

    function option(valeur, texte) {
        var o = document.createElement('option');
        o.value = valeur;
        o.textContent = texte;

        return o;
    }

    /** Un selecteur, rendu a ce qui est ENREGISTRE pour cette plateforme. */
    function poseProfils(sel, plateforme) {
        var catalogue = profilsParPlateforme[plateforme] || [];
        var lu = plateformesAProfil.indexOf(plateforme) !== -1;
        sel.innerHTML = '';
        // Un rattachement que le deploiement ne lit pas n'est pas offert : il se
        // confirmait a l'ecran sans jamais rien changer sur le serveur.
        sel.disabled = ! lu || ! catalogue.length;
        if (sel.disabled) {
            sel.appendChild(option('', lu ? libelles.profil_aucun_catalogue : libelles.profil_non_lu));

            return;
        }
        sel.appendChild(option('', libelles.profil_aucun));
        catalogue.forEach(function (pr) { sel.appendChild(option(String(pr.id), String(pr.name))); });
        var courant = (assignations[plateforme] || {})[sel.getAttribute('data-machine')];
        sel.value = (courant === undefined || courant === null) ? '' : String(courant);
    }

    function ecritProfil(sel) {
        var mid = sel.getAttribute('data-machine');
        var plateforme = choixPlateforme ? choixPlateforme.value : 'zabbix';
        var valeur = sel.value;
        var url = (libelles.url_profil || '').replace('{mid}', function () { return encodeURIComponent(mid); })
            + '?platform=' + encodeURIComponent(plateforme);
        var jeton = document.querySelector('meta[name="csrf-token"]');
        var ligne = document.querySelector('[data-rw="superv-machine-' + mid + '"]');
        var nom = ligne ? (ligne.querySelector('td strong') || {}).textContent || mid : mid;
        var opt = sel.options[sel.selectedIndex];
        var nomProfil = opt ? opt.textContent : '';

        sel.disabled = true;
        fetch(url, {
            method: valeur === '' ? 'DELETE' : 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Accept': 'application/json',
                'X-CSRF-TOKEN': jeton ? jeton.content : '',
            },
            body: valeur === '' ? undefined : JSON.stringify({ profile_id: Number(valeur) }),
        }).then(function (r) {
            return r.json().then(function (j) { return { ok: r.ok, corps: j }; },
                function () { return { ok: false, corps: null }; });
        }).catch(function () { return { ok: false, corps: null, coupe: true }; })
        .then(function (r) {
            // Le selecteur revient a ce qui est enregistre, pour la plateforme
            // AFFICHEE maintenant : un refus y laissait la valeur refusee.
            function rend() { poseProfils(sel, choixPlateforme ? choixPlateforme.value : plateforme); }
            if (r.coupe || (r.corps && r.corps.incertain === true)) {
                rend();
                ditInconnue(messageDepl, libelles.profil_inconnu, nom);

                return;
            }
            if (! r.ok || ! r.corps || r.corps.success !== true) {
                rend();
                annonceProfil((libelles.profil_echec || '')
                    .replace('{message}', function () { return (r.corps && r.corps.message) || ''; }), true);
                return;
            }
            // L'ETAT LOCAL SUIT L'ECRITURE : sans cela, changer de plateforme
            // et revenir reafficherait la valeur d'AVANT le geste.
            if (! assignations[plateforme]) { assignations[plateforme] = {}; }
            if (valeur === '') {
                delete assignations[plateforme][mid];
                annonceProfil((libelles.profil_detache || '')
                    .replace('{nom}', function () { return nom; }).replace('{plateforme}', function () { return plateforme; }), false);
            } else {
                assignations[plateforme][mid] = Number(valeur);
                annonceProfil((libelles.profil_rattache || '')
                    .replace('{nom}', function () { return nom; })
                    .replace('{profil}', function () { return nomProfil; })
                    .replace('{plateforme}', function () { return plateforme; }), false);
            }
            rend();
        });
    }

    selectsProfil.forEach(function (sel) {
        sel.addEventListener('change', function () { ecritProfil(sel); });
    });
    if (selectsProfil.length) {
        remplitProfils(choixPlateformeInitiale());
    }

    function choixPlateformeInitiale() {
        var c = document.querySelector('[data-rw="superv-plateforme"]');
        return c ? c.value : 'zabbix';
    }

    var choixPlateforme = document.querySelector('[data-rw="superv-plateforme"]');
    if (choixPlateforme) {
        /*
         * Les blocs a basculer sont NOMMES ici, un par famille : la
         * configuration (V1) et le catalogue de profils (V2). Une liste
         * explicite plutot qu'un selecteur par prefixe — un prefixe attraperait
         * ce qu'un sous-lot suivant ajoutera, et le ferait disparaitre sans
         * qu'aucun test ne l'ait demande.
         */
        var familles = ['config-', 'profils-', 'depl-', 'depl-etapes-', 'reconf-', 'reconf-psk-', 'reconf-extra-'];
        var blocs = [];
        [].slice.call(choixPlateforme.options).forEach(function (o) {
            familles.forEach(function (prefixe) {
                var bloc = document.getElementById(prefixe + o.value);
                if (bloc) { blocs.push({ nom: o.value, bloc: bloc }); }
            });
        });
        choixPlateforme.addEventListener('change', function () {
            blocs.forEach(function (b) {
                b.bloc.hidden = b.nom !== choixPlateforme.value;
            });
            // V13 : le profil affiche suit la plateforme. Ajoute DANS le
            // gestionnaire existant plutot que par un second ecouteur : deux
            // ecouteurs sur le meme evenement s'executent dans un ordre que
            // personne ne relit.
            remplitProfils(choixPlateforme.value);
            suitLaPlateforme(choixPlateforme.value);
            /*
             * LE CHEMIN DE L'EDITEUR SUIT LA PLATEFORME. Les quatre valeurs
             * viennent du SERVEUR, donc de la meme source que celle que le
             * backend lira — la ou le legacy les tient en dur cote client
             * (`main.js:27-32`) et finit par nommer un fichier qu'il ne lit pas.
             */
            var cible = document.querySelector('[data-rw="superv-editeur-chemin"]');
            if (! cible) { return; }
            try {
                var chemins = JSON.parse(libelles.chemins_config || '{}');
                if (chemins[choixPlateforme.value]) {
                    cible.textContent = chemins[choixPlateforme.value];
                }
            } catch (e) { /* un chemin inchange vaut mieux qu'un chemin invente */ }
            majBoutonsBloques();
        });
        /*
         * ══ JS-1 (audit 2026-11-24) — CHANGER DE PLATEFORME PERIME LA CIBLE ══
         *
         * Second ecouteur, et a dessein : celui-ci n'a pas d'ordre a respecter
         * avec le premier — il ne lit rien de ce que l'autre ecrit. Il ne peut
         * pas vivre plus haut que les variables de l'editeur et des panneaux,
         * qui sont declarees plus bas : il passe donc par une fonction NOMMEE.
         *
         * Sans lui, la configuration Zabbix lue restait dans l'editeur pendant
         * que la sauvegarde visait la route de la plateforme COURANTE : elle
         * etait ecrite dans le fichier de l'agent Centreon, puis l'agent etait
         * redemarre. Et le panneau unique d'un geste restait ouvert sur le
         * texte de la plateforme precedente.
         */
        choixPlateforme.addEventListener('change', function () { surChangementDePlateforme(); });
    }

    /**
     * « Reglages » recharge la page : l'adresse et le formulaire portent la
     * plateforme choisie, pour ne pas revenir sur Zabbix.
     */
    function suitLaPlateforme(plateforme) {
        [].slice.call(document.querySelectorAll('[data-rw^="superv-reglages-lien-"]')).forEach(function (lien) {
            lien.setAttribute('href', (lien.getAttribute('href') || '')
                .replace(/([?&]plateforme=)[^&#]*/, function (_, cle) { return cle + encodeURIComponent(plateforme); }));
        });
        var champ = document.querySelector('[data-rw="superv-reglages-plateforme"]');
        if (champ) { champ.value = plateforme; }
    }

    /**
     * L'ETAT DESACTIVE D'UN BOUTON SUIT LA PLATEFORME — sous-lot V12.
     *
     * Le serveur rend l'etat de la plateforme initiale ; a chaque bascule, on le
     * relit dans la table qu'il a fournie. Sans cela un bouton reste grise (ou
     * cliquable) pour la mauvaise plateforme : c'est le defaut E-79 deplace du
     * chemin vers l'ETAT, et c'etait le cas de mon bouton « Reconfigurer » (V10),
     * fige sur la configuration de Zabbix quel que soit le selecteur.
     */
    function majBoutonsBloques() {
        var plateforme = choixPlateforme ? choixPlateforme.value : 'zabbix';
        var bloques = {};
        [
            { data: 'depl_bloque', selecteur: 'superv-deployer', titre: 'depl_sans_config' },
            { data: 'reconf_bloque', selecteur: 'superv-reconfigurer', titre: 'reconf_sans_config' },
        ].forEach(function (geste) {
            var table;
            try {
                table = JSON.parse(libelles[geste.data] || '{}');
            } catch (e) {
                // FAIL-CLOSED : une table illisible ne doit pas ouvrir un geste.
                table = {};
                table[plateforme] = true;
            }
            var bloque = table[plateforme] === true;
            bloques[geste.data] = bloque;
            [].slice.call(document.querySelectorAll('[data-rw="' + geste.selecteur + '"]'))
                .forEach(function (bouton) {
                    bouton.disabled = bloque;
                    if (bloque) {
                        bouton.title = libelles[geste.titre] || '';
                    } else {
                        bouton.removeAttribute('title');
                    }
                });
        });
        // L'avis visible dit la meme chose que les infobulles, sans survol.
        var avis = document.querySelector('[data-rw="superv-boutons-bloques"]');
        if (avis) {
            avis.hidden = ! bloques.depl_bloque && ! bloques.reconf_bloque;
            avis.textContent = bloques.depl_bloque ? (libelles.bloque_les_deux || '') : (libelles.bloque_reconf || '');
        }
    }

    /* ── Les panneaux de decision, ouverts sous leur ligne ──────────────────
     * Une suppression de profil est destructrice : elle emporte les assignations
     * (`ON DELETE CASCADE`). La decision se prend DONC dans la page, sous la ligne
     * concernee — une boite native recouvre precisement la ligne sur laquelle on
     * decide, ne se style pas, et bloque le test qui doit mener le geste au bout.
     *
     * Le bouton NOMME sa cible par `data-cible` : pas de selecteur derive du
     * `data-rw`, qui attraperait ce qu'un sous-lot suivant ajoutera.
     */
    [].slice.call(document.querySelectorAll('[data-cible]')).forEach(function (bouton) {
        bouton.addEventListener('click', function () {
            var panneau = document.getElementById(bouton.dataset.cible);
            if (! panneau) { return; }
            panneau.hidden = ! panneau.hidden;
        });
    });

    /* ── La detection de version — sous-lot V6 ──────────────────────────────
     * LE SEUL GESTE DE CETTE PAGE QUI JOINT UNE MACHINE. Il passe par la
     * passerelle parce que c'est le backend qui ouvre la session SSH (exception
     * declaree, comme K2/K3/K4).
     *
     * UN CLIENT QUI NE LIT PAS `resp.status` AVALE TOUS LES REFUS : un 403 ou un
     * 500 y ressemble a une reponse vide, et l'ecran conclut « aucun agent »
     * alors que personne n'a rien mesure. On lit donc le statut D'ABORD.
     *
     * Et le verdict RESTE a l'ecran : le legacy le passe a un `toast()` de 4 s
     * alors qu'une session SSH en demande le double — le message disparaissait
     * avant que son effet soit constatable.
     */
    var messageVersion = document.querySelector('[data-rw="superv-version-message"]');

    /*
     * Audit n°2 (L6-24) : la detection appelait TOUJOURS la route Zabbix
     * (`url_version` vaut `.../supervision/zabbix/version`), quelle que soit la
     * plateforme choisie. Le backend sert `/supervision/<plateforme>/version` ;
     * la plateforme n'est substituee que si elle est l'une de celles que le
     * serveur a declarees (`routes_machine`), jamais une saisie libre.
     */
    function urlVersion() {
        var base = String(libelles.url_version || '');
        var plateforme = choixPlateforme ? choixPlateforme.value : 'zabbix';
        var connues = {};
        try { connues = JSON.parse(libelles.routes_machine || '{}') || {}; } catch (e) { connues = {}; }
        if (! /^[a-z0-9_-]+$/.test(plateforme)
            || ! Object.prototype.hasOwnProperty.call(connues, plateforme)) { return base; }

        return base.replace(/\/zabbix\/version$/, function () { return '/' + plateforme + '/version'; });
    }
    [].slice.call(document.querySelectorAll('[data-rw="superv-detecter-version"]'))
        .forEach(function (bouton) {
            bouton.addEventListener('click', function () {
                if (! messageVersion) { return; }
                var nom = bouton.dataset.nom || '';
                messageVersion.className = 'rw-annonce';
                messageVersion.textContent = libelles.version_en_cours.replace('{nom}', function () { return nom; });
                bouton.disabled = true;

                var jeton = document.querySelector('meta[name="csrf-token"]');
                fetch(urlVersion(), {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRF-TOKEN': jeton ? jeton.content : '',
                    },
                    body: JSON.stringify({ machine_id: Number(bouton.dataset.machine) }),
                }).then(function (reponse) {
                    if (! reponse.ok) {
                        // Le statut d'abord : un refus ne se confond pas avec
                        // « aucun agent installe ».
                        messageVersion.className = 'rw-annonce rw-annonce--echec';
                        messageVersion.textContent = libelles.version_refus
                            .replace('{statut}', function () { return String(reponse.status); });
                        return null;
                    }
                    return reponse.json();
                }).then(function (donnees) {
                    if (! donnees) { return; }
                    /*
                     * ══ TROIS ISSUES, PAS DEUX — E-184 ═══════════════════
                     *
                     * Ce bloc n'en distinguait que deux : une version, ou
                     * « aucun agent installe ». Or `version` est absente dans
                     * DEUX situations opposees — l'agent n'est pas la, ce qui
                     * est un verdict, ou la sonde n'a rien pu lire, ce qui
                     * n'en est pas un.
                     *
                     * Le backend le dit desormais (`success: false`,
                     * `concluante: false`) et **n'efface plus l'inventaire**
                     * dans ce cas : le message « aucun agent installe, le
                     * releve precedent a ete efface » y devenait donc faux sur
                     * ses DEUX affirmations, et il l'affirmait avec un statut
                     * 200. Contrat signale par la session 4 le 2026-08-27.
                     *
                     * Les deux verifications d'apres-geste (V9, V12) testaient
                     * deja `success` : elles etaient justes avant l'heure. Ce
                     * bouton-ci ne le faisait pas.
                     *
                     * `--attention` et non `--echec` : ne pas savoir n'est pas
                     * un echec du geste, c'est une absence de verdict.
                     */
                    if (donnees.success !== true || donnees.concluante === false) {
                        messageVersion.className = 'rw-annonce rw-annonce--attention';
                        messageVersion.textContent = libelles.version_non_concluante
                            .replace('{nom}', function () { return nom; });

                        return;
                    }
                    if (donnees.version) {
                        messageVersion.className = 'rw-annonce rw-annonce--ok';
                        messageVersion.textContent = libelles.version_trouvee
                            .replace('{version}', function () { return donnees.version; })
                            .replace('{nom}', function () { return nom; });
                    } else {
                        messageVersion.className = 'rw-annonce';
                        messageVersion.textContent = libelles.version_absente
                            .replace('{nom}', function () { return nom; });
                    }
                }).catch(function () {
                    messageVersion.className = 'rw-annonce rw-annonce--echec';
                    messageVersion.textContent = libelles.version_echec;
                }).finally(function () {
                    bouton.disabled = false;
                });
            });
        });

    /* ── Le garde de l'editeur ──────────────────────────────────────────────
     * LE SEUL GESTE DE V1. Sans serveur choisi, il refuse — DANS la page, avec
     * une phrase traduite, et sans joindre quoi que ce soit. Cote legacy, ce
     * refus ouvre une boite native qui affiche la cle `editor_select_server`.
     *
     * La lecture reelle du fichier distant (V7) n'est pas portee : le bouton ne
     * fait donc rien de plus que ce refus, et la page annonce ou la faire.
     */
    var bouton = document.querySelector('[data-rw="superv-lire-config"]');
    var message = document.querySelector('[data-rw="superv-editeur-message"]');
    var serveur = document.querySelector('[data-rw="superv-serveur"]');

    /*
     * Audit n°2 (L6-20) : les panneaux d'ecriture et de restauration disaient
     * « sur le serveur choisi » sans le NOMMER. Ce nom est celui de l'option
     * choisie, lu au moment ou le panneau s'ouvre — comme la machine retenue
     * dans le geste.
     */
    function nomServeurChoisi() {
        var o = serveur && serveur.options ? serveur.options[serveur.selectedIndex] : null;

        return o && o.value ? (o.textContent || '').trim() : '';
    }
    function nomme(texte) {
        var nom = nomServeurChoisi();

        return nom ? nom + ' — ' + texte : texte;
    }
    var contenu = document.querySelector('[data-rw="superv-editeur-contenu"]');
    var cheminAffiche = document.querySelector('[data-rw="superv-editeur-chemin"]');
    var sauvegardes = document.querySelector('[data-rw="superv-sauvegardes"]');
    /*
     * DECLAREES ICI, PAS PLUS BAS. La liste des sauvegardes est rendue plus haut
     * dans ce fichier que le panneau de restauration, et ses boutons s'en
     * servent : les declarer apres ne tenait que par le hoisting de `var`, ce qui
     * marche et se lit comme un defaut.
     */
    var panneauRestaurer = document.querySelector('[data-rw="superv-panneau-restaurer"]');
    var messageRestaurer = document.querySelector('[data-rw="superv-restaurer-message"]');
    var annulerRestaurer = document.querySelector('[data-rw="superv-restaurer-annuler"]');
    var confirmerRestaurer = document.querySelector('[data-rw="superv-restaurer-confirmer"]');
    var coutRestaurer = document.querySelector('[data-rw="superv-restaurer-cout"]');

    /*
     * ══ JS-1 — LA CIBLE A UNE GENERATION ══════════════════════════════════
     *
     * Elle change a chaque bascule de serveur OU de plateforme. Une lecture
     * retient la sienne au depart et n'ecrit rien si elle a change entre-temps :
     * sans cela, la reponse de A arrivait APRES le vidage du passage a B, la
     * configuration de A remplissait l'editeur, et « Sauvegarder » l'ecrivait
     * sur B. Meme modele que le `jetonLecture` du pare-feu.
     */
    var generationCible = 0;
    var etiquetteChemin = document.querySelector('[data-rw="superv-editeur-chemin-etiquette"]');
    var etiquetteCheminInitiale = etiquetteChemin ? etiquetteChemin.textContent : '';

    /** Ce que le panneau de sauvegarde a AFFICHE : c'est cela, et rien d'autre, qui part. */
    var gesteSauver = null;
    /** La sauvegarde a restaurer, avec la machine et la route de la liste qui l'a montree. */
    var gesteRestaurer = null;

    /**
     * Le serveur ou la plateforme a change : tout ce qui appartenait a la cible
     * precedente part avec elle — contenu, liste des sauvegardes, panneaux.
     * `annonce` est le libelle qui le dit, si quelque chose a ete efface.
     */
    function perimeLaCible(annonceSiEfface) {
        generationCible += 1;
        var avait = contenu && contenu.value.trim() !== '';
        if (contenu) { contenu.value = ''; contenu.readOnly = false; }
        if (etiquetteChemin) { etiquetteChemin.textContent = etiquetteCheminInitiale; }
        if (message) {
            message.className = 'rw-annonce';
            message.textContent = avait ? (annonceSiEfface || '') : '';
        }
        if (sauvegardes) { sauvegardes.textContent = ''; }
        fermeSauver();
        fermeRestauration();
    }

    function surChangementDePlateforme() {
        perimeLaCible(libelles.editeur_change_plateforme);
        fermeDesinst();
        fermeReconf();
        fermeDepl();
    }

    /** Le nom du serveur choisi, pour que les messages nomment leur cible. */
    function nomDuServeur() {
        if (! serveur) { return ''; }
        var opt = serveur.options[serveur.selectedIndex];
        return opt ? opt.textContent.trim() : '';
    }

    function appelleLaMachine(url, sur, alors) {
        /*
         * UN REPLI QUI NE REFUSE PAS N'EST PAS UN REPLI. `fetch('')` ne « ne part
         * pas » : il POSTe sur la page courante. Une route inconnue doit donc
         * arreter le geste ici, franchement.
         */
        if (! url) { return Promise.reject(new Error('route inconnue')); }
        var jeton = document.querySelector('meta[name="csrf-token"]');
        return fetch(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': jeton ? jeton.content : '',
            },
            body: JSON.stringify({ machine_id: Number(sur) }),
        }).then(function (reponse) {
            /*
             * LE STATUT D'ABORD, ET LES TROIS CAS SEPARES. Un 404 veut dire
             * « le fichier n'existe pas » — ce qui est une reponse, pas une
             * panne ; un autre refus veut dire « on ne vous a pas laisse
             * regarder ». Les confondre fait conclure a tort.
             */
            if (reponse.status === 404) { return { absent: true }; }
            if (! reponse.ok) { return { refus: reponse.status }; }
            return reponse.json();
        }).then(alors);
    }

    if (bouton && message && serveur) {
        bouton.addEventListener('click', function () {
            if (serveur.value === '') {
                // Le garde du legacy, seule des onze cles cassees atteignable
                // sans joindre une machine (ferme depuis V1).
                message.className = 'rw-annonce';
                message.textContent = libelles.editeur_sans_serveur;

                return;
            }
            var nom = nomDuServeur();
            message.className = 'rw-annonce';
            message.textContent = libelles.editeur_lecture_en_cours.replace('{nom}', function () { return nom; });
            bouton.disabled = true;
            var mien = generationCible;

            appelleLaMachine(routeCourante('lecture'), serveur.value, function (donnees) {
                // ⛔ PREMIERE INSTRUCTION : une reponse d'une cible perimee
                // n'ecrit RIEN — ni contenu, ni chemin, ni message.
                if (mien !== generationCible) { return; }
                if (donnees.absent) {
                    message.className = 'rw-annonce';
                    message.textContent = libelles.editeur_absent
                        .replace('{chemin}', function () { return cheminAffiche ? cheminAffiche.textContent : ''; })
                        .replace('{nom}', function () { return nom; });
                    if (contenu) { contenu.value = ''; }

                    return;
                }
                if (donnees.refus) {
                    message.className = 'rw-annonce rw-annonce--echec';
                    message.textContent = libelles.editeur_refus
                        .replace('{statut}', function () { return String(donnees.refus); });

                    return;
                }
                // LE CHEMIN AFFICHE DEVIENT CELUI QUI A ETE LU. Le legacy garde
                // le sien, ecrit en dur, meme quand le backend en lit un autre.
                if (cheminAffiche && donnees.path) {
                    cheminAffiche.textContent = donnees.path;
                    // « Fichier a lire » devient « Fichier lu » : la page ne
                    // pretend une lecture qu'une fois qu'elle a eu lieu.
                    var etiquette = document.querySelector('[data-rw="superv-editeur-chemin-etiquette"]');
                    if (etiquette) { etiquette.textContent = libelles.editeur_chemin_lu; }
                }
                if (contenu) { contenu.value = donnees.config || ''; }
                message.className = 'rw-annonce rw-annonce--ok';
                message.textContent = libelles.editeur_lu
                    .replace('{chemin}', function () { return donnees.path || ''; })
                    .replace('{nom}', function () { return nom; });
            }).catch(function () {
                if (mien !== generationCible) { return; }
                message.className = 'rw-annonce rw-annonce--echec';
                message.textContent = libelles.editeur_echec;
            }).finally(function () {
                bouton.disabled = false;
            });
        });
        serveur.addEventListener('change', function () {
            /*
             * CHANGER DE SERVEUR VIDE LA ZONE — ET LE DIT, DEPUIS V9. La
             * configuration d'un serveur n'a aucun sens pour un autre : la vider
             * est correct. Mais V7 laissait ce champ en LECTURE SEULE, donc la
             * vider ne perdait rien ; depuis que V9 le rend modifiable, le meme
             * geste peut effacer ce que quelqu'un vient de taper. Un effacement
             * silencieux devient une perte de travail : on l'annonce.
             *
             * JS-1 : le geste est le MEME que celui du changement de plateforme,
             * et il emporte aussi la liste des sauvegardes et les panneaux
             * d'ecriture — ils nommaient la machine precedente.
             */
            perimeLaCible(libelles.editeur_change_serveur);
        });
    }

    /* ── La liste des sauvegardes — sous-lot V7, lecture seule ──────────────
     * RESTAURER une sauvegarde MODIFIE la machine : c'est V9. Ici on ne fait que
     * compter ce qui existe, et le dire.
     */
    var boutonSauvegardes = document.querySelector('[data-rw="superv-lire-sauvegardes"]');
    if (boutonSauvegardes && sauvegardes && serveur) {
        boutonSauvegardes.addEventListener('click', function () {
            if (serveur.value === '') {
                sauvegardes.textContent = libelles.editeur_sans_serveur;

                return;
            }
            boutonSauvegardes.disabled = true;
            var mien = generationCible;
            // La cible de la LISTE : une ligne restaure sur la machine et par la
            // route qui l'ont montree, pas sur celles du moment du clic.
            var cibleListe = { machine: serveur.value, nom: nomServeurChoisi(), route: routeCourante('restauration') };
            appelleLaMachine(routeCourante('sauvegardes'), serveur.value, function (donnees) {
                if (mien !== generationCible) { return; }
                if (donnees.absent || donnees.refus) {
                    sauvegardes.textContent = libelles.editeur_refus
                        .replace('{statut}', function () { return String(donnees.refus || 404); });

                    return;
                }
                /*
                 * V9 : la liste porte un bouton par ligne. Elle est rendue par
                 * `textContent`, jamais par interpolation — un nom de fichier
                 * vient d'une machine distante, donc d'une source qu'on ne
                 * controle pas.
                 */
                var liste = donnees.backups || [];
                sauvegardes.textContent = '';
                if (liste.length === 0) {
                    var vide = document.createElement('p');
                    vide.className = 'rw-aide';
                    vide.textContent = libelles.sauvegardes_aucune;
                    sauvegardes.appendChild(vide);

                    return;
                }
                var titre = document.createElement('p');
                titre.className = 'rw-aide';
                titre.textContent = libelles.sauvegardes_nombre
                    .replace('{nombre}', function () { return String(liste.length); });
                sauvegardes.appendChild(titre);

                liste.forEach(function (b) {
                    var ligne = document.createElement('div');
                    ligne.className = 'rw-actions';
                    ligne.setAttribute('data-rw', 'superv-sauvegarde');

                    var nom = document.createElement('code');
                    nom.className = 'rw-actions__gauche';
                    nom.textContent = b.filename;
                    ligne.appendChild(nom);

                    var bouton = document.createElement('button');
                    bouton.type = 'button';
                    bouton.className = 'rw-bouton rw-bouton--discret';
                    bouton.setAttribute('data-rw', 'superv-restaurer');
                    bouton.setAttribute('data-cible', b.filename);
                    bouton.textContent = libelles.restaurer_bouton;
                    /*
                     * LE BOUTON OUVRE, IL N'ENVOIE PAS. Cote legacy le meme clic
                     * ecrase la configuration et redemarre l'agent, sans la
                     * moindre confirmation.
                     */
                    bouton.addEventListener('click', function () {
                        if (! panneauRestaurer || ! coutRestaurer) { return; }
                        gesteRestaurer = { nom: b.filename, machine: cibleListe.machine, nomServeur: cibleListe.nom,
                            route: cibleListe.route };
                        panneauRestaurer.setAttribute('data-cible', b.filename);
                        coutRestaurer.textContent = nomme(libelles.restaurer_cout
                            .replace('{nom}', function () { return b.filename; })
                            .replace('{chemin}', function () { return cheminCourant(); }));
                        panneauRestaurer.hidden = false;
                        if (messageRestaurer) {
                            messageRestaurer.className = 'rw-annonce';
                            messageRestaurer.textContent = '';
                        }
                        annulerRestaurer.focus();
                    });
                    ligne.appendChild(bouton);
                    sauvegardes.appendChild(ligne);
                });
            }).catch(function () {
                if (mien !== generationCible) { return; }
                sauvegardes.textContent = libelles.editeur_echec;
            }).finally(function () {
                boutonSauvegardes.disabled = false;
            });
        });
    }

    /* ── La desinstallation ──────────────────────────────────── sous-lot V11
     *
     * LE SOUS-LOT QUI DETRUIT, et le seul ou le portage VERIFIE APRES COUP.
     *
     * Le backend ne peut plus mentir depuis v1.37.44 : la commande ne purge que
     * ce que `dpkg-query` trouve installe, son code de sortie remonte, et
     * l'inventaire n'est vide que si ce code vaut 0. Mais il ne peut pas TOUT
     * garantir, et surtout « il n'y avait rien a purger » n'est pas
     * « desinstalle » — le flux emet `RIEN_A_PURGER` dans ce cas, et c'est une
     * issue a part entiere.
     *
     * Le portage rejoue donc la detection de version (V6) une fois le geste fini,
     * et DIT ce qu'elle trouve. Une reussite MESUREE vaut mieux qu'une reussite
     * annoncee — c'est la valeur propre de ce portage, le legacy se contentant du
     * marqueur.
     */
    var panneauDesinst = document.querySelector('[data-rw="superv-panneau-desinst"]');
    var messageDesinst = document.querySelector('[data-rw="superv-desinst-message"]');
    var verifDesinst = document.querySelector('[data-rw="superv-desinst-verif"]');
    var annulerDesinst = document.querySelector('[data-rw="superv-desinst-annuler"]');
    var confirmerDesinst = document.querySelector('[data-rw="superv-desinst-confirmer"]');
    var coutDesinst = document.querySelector('[data-rw="superv-desinst-cout"]');
    var journalDesinst = document.querySelector('[data-rw="superv-desinst-journal"]');

    /**
     * Les CINQ issues d'un flux de desinstallation, tirees de son CONTENU.
     *
     * `rien` est celle que ni le legacy ni le marqueur ne distinguent : la
     * commande a reussi parce qu'il n'y avait rien a faire.
     */
    function verdictDesinstallation(texte) {
        var lignes = texte.split('\n');
        var echec = lignes.some(function (l) { return l.indexOf('ERROR_MACHINE::') === 0; });
        var succes = lignes.some(function (l) { return l.indexOf('SUCCESS_MACHINE::') === 0; });
        var rien = lignes.some(function (l) { return l.indexOf('RIEN_A_PURGER') !== -1; });
        var purges = '';
        lignes.forEach(function (l) {
            var m = l.match(/PAQUETS_A_PURGER:\s*(.+)$/);
            if (m) { purges = m[1].trim(); }
        });
        var codes = [];
        lignes.forEach(function (l) {
            // `(code N)` est la partie PROTOCOLE, pas la phrase francaise.
            var m = l.match(/\(code (\d+)\)/);
            if (m) { codes.push(Number(m[1])); }
        });
        var enEchec = codes.filter(function (c) { return c !== 0; });

        if (echec || enEchec.length > 0) {
            return { issue: 'echec', codes: enEchec, purges: purges };
        }
        if (! succes) { return { issue: 'inacheve', codes: enEchec, purges: purges }; }
        if (rien) { return { issue: 'rien', codes: enEchec, purges: purges }; }

        return { issue: 'purge', codes: enEchec, purges: purges };
    }

    /*
     * JS-1 : la plateforme, la machine et la ROUTE sont retenues a l'OUVERTURE
     * du panneau. Les relire a la confirmation envoyait le geste sur la
     * plateforme choisie ENTRE-TEMPS, alors que le panneau nommait l'autre.
     */
    var gesteDesinst = null;

    function fermeDesinst() {
        gesteDesinst = null;
        if (! panneauDesinst) { return; }
        panneauDesinst.hidden = true;
        panneauDesinst.removeAttribute('data-cible');
        panneauDesinst.removeAttribute('data-nom');
    }

    /**
     * VERIFIE APRES COUP, en rejouant la detection de version.
     *
     * Elle ne remplace pas le verdict de la commande : elle le CONFRONTE. Les
     * deux vivent dans deux porte-messages distincts, parce que « la commande a
     * rendu un succes » et « plus aucun agent n'est detecte » ne sont pas la
     * meme affirmation.
     */
    function verifieApresCoup(machine, nom, route) {
        if (! verifDesinst) { return Promise.resolve(); }
        if (! route) {
            verifDesinst.className = 'rw-annonce rw-annonce--attention';
            verifDesinst.textContent = libelles.desinst_verif_impossible;

            return Promise.resolve();
        }
        verifDesinst.className = 'rw-annonce';
        verifDesinst.textContent = libelles.desinst_verif_en_cours;

        var jeton = document.querySelector('meta[name="csrf-token"]');

        return fetch(route, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': jeton ? jeton.content : '',
            },
            body: JSON.stringify({ machine_id: Number(machine) }),
        }).then(function (reponse) {
            if (! reponse.ok) { return null; }

            return reponse.json();
        }).then(function (donnees) {
            if (! donnees || donnees.success !== true) {
                // NE PAS SAVOIR N'EST PAS CONSTATER. On le dit plutot que de
                // laisser le verdict de la commande passer pour une preuve.
                verifDesinst.className = 'rw-annonce rw-annonce--attention';
                verifDesinst.textContent = libelles.desinst_verif_impossible;

                return;
            }
            if (donnees.version) {
                verifDesinst.className = 'rw-annonce rw-annonce--echec';
                verifDesinst.textContent = libelles.desinst_verif_present
                    .replace('{version}', function () { return String(donnees.version); });

                return;
            }
            verifDesinst.className = 'rw-annonce rw-annonce--ok';
            verifDesinst.textContent = libelles.desinst_verif_absent;
        }).catch(function () {
            verifDesinst.className = 'rw-annonce rw-annonce--attention';
            verifDesinst.textContent = libelles.desinst_verif_impossible;
        });
    }

    if (panneauDesinst && messageDesinst && annulerDesinst && confirmerDesinst && coutDesinst) {
        [].slice.call(document.querySelectorAll('[data-rw="superv-desinstaller"]'))
            .forEach(function (bouton) {
                bouton.addEventListener('click', function () {
                    // OUVRIR N'ENVOIE RIEN.
                    gesteDesinst = {
                        machine: bouton.dataset.machine || '',
                        nom: bouton.dataset.nom || '',
                        route: routeCourante('desinstallation'),
                        routeVersion: routeCourante('version'),
                    };
                    panneauDesinst.setAttribute('data-cible', bouton.dataset.machine || '');
                    panneauDesinst.setAttribute('data-nom', bouton.dataset.nom || '');
                    coutDesinst.textContent = libelles.desinst_cout
                        .replace('{nom}', function () { return bouton.dataset.nom || ''; })
                        .replace('{chemin}', function () { return cheminCourant(); });
                    /*
                     * NOMMER LA PRODUCTION. Un exploitant a le droit de
                     * desinstaller un agent d'un serveur de production — ce n'est
                     * pas au portail de le lui interdire. Mais le lui DIRE au
                     * moment ou il decide, oui : c'est le geste qui detruit, et
                     * « Test-Server-Debian » et « srv-prod » se lisent
                     * exactement pareil dans une phrase.
                     */
                    var prod = document.querySelector('[data-rw="superv-desinst-prod"]');
                    if (prod) {
                        var env = bouton.dataset.environnement || '';
                        prod.hidden = env !== 'PROD';
                        prod.textContent = env === 'PROD'
                            ? libelles.desinst_production.replace('{nom}', function () { return bouton.dataset.nom || ''; })
                            : '';
                    }
                    panneauDesinst.hidden = false;
                    messageDesinst.className = 'rw-annonce';
                    messageDesinst.textContent = '';
                    if (verifDesinst) { verifDesinst.className = 'rw-annonce'; verifDesinst.textContent = ''; }
                    if (journalDesinst) { journalDesinst.hidden = true; journalDesinst.textContent = ''; }
                    annulerDesinst.focus();
                });
            });

        annulerDesinst.addEventListener('click', function () { fermeDesinst(); });

        confirmerDesinst.addEventListener('click', function () {
            var geste = gesteDesinst;
            if (! geste || geste.machine === '') { return; }
            var machine = geste.machine;
            var nom = geste.nom;
            confirmerDesinst.disabled = true;
            annulerDesinst.disabled = true;
            messageDesinst.className = 'rw-annonce';
            messageDesinst.textContent = libelles.desinst_en_cours.replace('{nom}', function () { return nom; });

            var route = geste.route;
            if (! route) {
                messageDesinst.className = 'rw-annonce rw-annonce--echec';
                messageDesinst.textContent = libelles.desinst_echec;
                confirmerDesinst.disabled = false;
                annulerDesinst.disabled = false;
                fermeDesinst();

                return;
            }

            var jeton = document.querySelector('meta[name="csrf-token"]');
            fetch(route, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                // `machine_id` au SINGULIER : la route de desinstallation est
                // deja par machine cote backend, contrairement a la reconfiguration.
                body: JSON.stringify({ machine_id: Number(machine) }),
            }).then(function (reponse) {
                if (! reponse.ok) {
                    return ditRefus(reponse, messageDesinst, nom, libelles.desinst_refus);
                }

                return litEnDirect(reponse, journalDesinst);
            }).then(function (texte) {
                if (texte === null || texte === undefined) { return null; }
                if (journalDesinst) {
                    journalDesinst.textContent = texte;
                    journalDesinst.hidden = false;
                }
                var verdict = verdictDesinstallation(texte);

                if (verdict.issue === 'purge') {
                    messageDesinst.className = 'rw-annonce rw-annonce--ok';
                    messageDesinst.textContent = libelles.desinst_purge
                        .replace('{nom}', function () { return nom; })
                        .replace('{paquets}', function () { return verdict.purges || '?'; });
                } else if (verdict.issue === 'rien') {
                    // « Il n'y avait rien a purger » n'est pas « desinstalle ».
                    messageDesinst.className = 'rw-annonce rw-annonce--attention';
                    messageDesinst.textContent = libelles.desinst_rien.replace('{nom}', function () { return nom; });
                } else if (verdict.issue === 'echec') {
                    messageDesinst.className = 'rw-annonce rw-annonce--echec';
                    messageDesinst.textContent = libelles.desinst_echouee
                        .replace('{nom}', function () { return nom; })
                        .replace('{codes}', function () { return verdict.codes.join(', ') || '?'; });
                } else {
                    messageDesinst.className = 'rw-annonce rw-annonce--echec';
                    messageDesinst.textContent = libelles.desinst_inachevee.replace('{nom}', function () { return nom; });
                }

                // ON VERIFIE MEME APRES UN ECHEC : savoir ce qui reste sur la
                // machine compte davantage encore quand la commande a rate.
                return verifieApresCoup(machine, nom, geste.routeVersion);
            }).catch(function () {
                ditInconnue(messageDesinst, libelles.issue_inconnue, nom);
            }).finally(function () {
                fermeDesinst();
                confirmerDesinst.disabled = false;
                annulerDesinst.disabled = false;
            });
        });
    }

    /* ── La reconfiguration ──────────────────────────────────── sous-lot V10
     *
     * LE VERDICT VIENT DE CE QUE LE FLUX A MONTRE, PAS DE SON DERNIER MARQUEUR.
     * Mesure (PARITE E-85) sur la machine de test, sans `systemctl` :
     *
     *     Exécution terminée (code 127).
     *     SUCCESS_MACHINE::2::Reconfiguration reussie pour Test-Server-Debian.
     *
     * Le redemarrage a echoue et le marqueur conclut a la reussite. L'information
     * est dans le flux DEUX LIGNES plus haut. Un portage qui lirait le marqueur
     * heriterait du mensonge : on lit donc le flux ENTIER, et on en tire QUATRE
     * issues distinctes.
     *
     * ON PARSE LE NOMBRE, PAS LA PHRASE. « Exécution terminée (code 127). » est
     * une phrase francaise, susceptible de changer ; `(code N)` est la partie
     * protocole. Meme raison qu'un jeton de protocole n'est pas un libelle.
     *
     * LA PASSERELLE BUFFERISE, ET C'EST ASSUME : `/supervision/` n'est pas dans
     * `EN_FLUX`. Mesure : une reconfiguration d'UNE machine dure **1,4 s**. Tenir
     * la connexion pour la rendre « vivante » n'apporterait rien a ce prix-la —
     * le geste est par ligne, pas sur le parc.
     */
    var panneauReconf = document.querySelector('[data-rw="superv-panneau-reconf"]');
    var messageReconf = document.querySelector('[data-rw="superv-reconf-message"]');
    var annulerReconf = document.querySelector('[data-rw="superv-reconf-annuler"]');
    var confirmerReconf = document.querySelector('[data-rw="superv-reconf-confirmer"]');
    var coutReconf = document.querySelector('[data-rw="superv-reconf-cout"]');
    var journalReconf = document.querySelector('[data-rw="superv-reconf-journal"]');

    /**
     * Les QUATRE issues d'un flux de reconfiguration, tirees de son CONTENU.
     *
     * `partielle` est celle que le legacy perd : la configuration EST ecrite, une
     * commande distante a echoue, et le marqueur terminal dit quand meme reussi.
     */
    function verdictDuFlux(texte) {
        var lignes = texte.split('\n');
        var echecMachine = lignes.some(function (l) { return l.indexOf('ERROR_MACHINE::') === 0; });
        var succesMachine = lignes.some(function (l) { return l.indexOf('SUCCESS_MACHINE::') === 0; });
        var erreurEcriture = lignes.some(function (l) { return l.indexOf('ERROR:') === 0; });
        // `(code N)` : la partie PROTOCOLE de « Exécution terminée (code N). »
        var codes = [];
        lignes.forEach(function (l) {
            var m = l.match(/\(code (\d+)\)/);
            if (m) { codes.push(Number(m[1])); }
        });
        var commandeEchouee = codes.some(function (c) { return c !== 0; });
        var avertissements = lignes.filter(function (l) { return l.indexOf('WARN:') === 0; });

        if (echecMachine) { return { issue: 'echec', codes: codes, avertissements: avertissements }; }
        if (! succesMachine) { return { issue: 'inacheve', codes: codes, avertissements: avertissements }; }
        if (commandeEchouee || erreurEcriture) {
            return { issue: 'partielle', codes: codes, avertissements: avertissements };
        }

        return { issue: 'reussite', codes: codes, avertissements: avertissements };
    }

    /** JS-1 : retenu a l'ouverture, comme la desinstallation. */
    var gesteReconf = null;

    function fermeReconf() {
        gesteReconf = null;
        if (! panneauReconf) { return; }
        panneauReconf.hidden = true;
        panneauReconf.removeAttribute('data-cible');
        panneauReconf.removeAttribute('data-nom');
    }

    if (panneauReconf && messageReconf && annulerReconf && confirmerReconf && coutReconf) {
        [].slice.call(document.querySelectorAll('[data-rw="superv-reconfigurer"]'))
            .forEach(function (bouton) {
                bouton.addEventListener('click', function () {
                    // OUVRIR N'ENVOIE RIEN. Le legacy, lui, part au premier clic.
                    gesteReconf = {
                        machine: bouton.dataset.machine || '',
                        nom: bouton.dataset.nom || '',
                        route: routeCourante('reconfiguration'),
                    };
                    panneauReconf.setAttribute('data-cible', bouton.dataset.machine || '');
                    panneauReconf.setAttribute('data-nom', bouton.dataset.nom || '');
                    var fusionne = ! choixPlateforme || choixPlateforme.value === 'zabbix';
                    coutReconf.textContent = (fusionne ? libelles.reconf_cout : libelles.reconf_cout_remplace)
                        .replace('{nom}', function () { return bouton.dataset.nom || ''; })
                        .replace('{chemin}', function () { return cheminCourant(); });
                    var ligneFusion = document.querySelector('[data-rw="superv-reconf-effet-fusion"]');
                    if (ligneFusion) {
                        ligneFusion.textContent = (fusionne ? libelles.reconf_effet_fusion : libelles.reconf_effet_remplace)
                            .replace('{chemin}', function () { return cheminCourant(); });
                    }
                    panneauReconf.hidden = false;
                    messageReconf.className = 'rw-annonce';
                    messageReconf.textContent = '';
                    if (journalReconf) { journalReconf.hidden = true; journalReconf.textContent = ''; }
                    annulerReconf.focus();
                });
            });

        annulerReconf.addEventListener('click', function () { fermeReconf(); });

        confirmerReconf.addEventListener('click', function () {
            var geste = gesteReconf;
            if (! geste || geste.machine === '') { return; }
            var machine = geste.machine;
            var nom = geste.nom;
            confirmerReconf.disabled = true;
            annulerReconf.disabled = true;
            messageReconf.className = 'rw-annonce';
            messageReconf.textContent = libelles.reconf_en_cours.replace('{nom}', function () { return nom; });

            var route = geste.route;
            if (! route) {
                messageReconf.className = 'rw-annonce rw-annonce--echec';
                messageReconf.textContent = libelles.reconf_echec;
                confirmerReconf.disabled = false;
                annulerReconf.disabled = false;
                fermeReconf();

                return;
            }

            var jeton = document.querySelector('meta[name="csrf-token"]');
            fetch(route, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                /*
                 * UNE SEULE MACHINE, DANS LA LISTE QUE LA ROUTE ATTEND. Le
                 * backend lit `machine_ids` en premier ; le portage n'y met
                 * jamais qu'un element, parce qu'il n'a aucune case a cocher.
                 */
                body: JSON.stringify({ machine_ids: [Number(machine)] }),
            }).then(function (reponse) {
                // LE STATUT D'ABORD. Un 400 « Aucune configuration globale » n'est
                // pas un flux : c'est un refus, et il ne se lit pas comme un log.
                if (! reponse.ok) {
                    return ditRefus(reponse, messageReconf, nom, libelles.reconf_refus);
                }

                return litEnDirect(reponse, journalReconf);
            }).then(function (texte) {
                if (texte === null || texte === undefined) { return; }
                if (journalReconf) {
                    journalReconf.textContent = texte;
                    journalReconf.hidden = false;
                }
                var verdict = verdictDuFlux(texte);
                var codes = verdict.codes.filter(function (c) { return c !== 0; }).join(', ');

                if (verdict.issue === 'reussite') {
                    messageReconf.className = 'rw-annonce rw-annonce--ok';
                    messageReconf.textContent = libelles.reconf_reussie.replace('{nom}', function () { return nom; });
                } else if (verdict.issue === 'partielle') {
                    // CE CAS EST TOUT LE SUJET DE V10.
                    messageReconf.className = 'rw-annonce rw-annonce--attention';
                    messageReconf.textContent = libelles.reconf_partielle
                        .replace('{nom}', function () { return nom; })
                        .replace('{codes}', function () { return codes || '?'; });
                } else if (verdict.issue === 'echec') {
                    messageReconf.className = 'rw-annonce rw-annonce--echec';
                    messageReconf.textContent = libelles.reconf_echouee.replace('{nom}', function () { return nom; });
                } else {
                    messageReconf.className = 'rw-annonce rw-annonce--echec';
                    messageReconf.textContent = libelles.reconf_inachevee.replace('{nom}', function () { return nom; });
                }

                if (verdict.avertissements.length > 0) {
                    messageReconf.textContent += ' ' + libelles.reconf_avertissements
                        .replace('{nombre}', function () { return String(verdict.avertissements.length); });
                }
            }).catch(function () {
                ditInconnue(messageReconf, libelles.issue_inconnue, nom);
            }).finally(function () {
                fermeReconf();
                confirmerReconf.disabled = false;
                annulerReconf.disabled = false;
            });
        });
    }

    /* ── L'ecriture du fichier distant ───────────────────────── sous-lot V9
     *
     * TROIS ISSUES, LUES SUR UN BOOLEEN. Le backend distingue « ecrit et
     * redemarre », « ecrit mais le service n'a pas redemarre » et « pas ecrit » ;
     * il l'exprime par `restarted`, ajoute exprès pour que le client n'ait pas a
     * analyser une phrase francaise. Le legacy, lui, perd le cas du milieu : son
     * `toast(__('config_remote_saved') || res.message, 'success')` n'atteint
     * jamais `res.message`, puisqu'une cle absente est RENDUE TELLE QUELLE donc
     * non vide. L'avertissement que le backend prend la peine de construire
     * n'arrive donc jamais a l'ecran — et l'ecran affiche `config_remote_saved`
     * en vert.
     *
     * LE MESSAGE DU BACKEND N'EST PAS REPRIS TEL QUEL : il est en francais
     * uniquement et porte la sortie d'erreur brute de la commande distante
     * (« sh: 1: systemctl: not found »). Le portage dit l'ISSUE, traduite, et
     * garde la trace technique hors de l'ecran.
     */
    var boutonSauver = document.querySelector('[data-rw="superv-sauver"]');
    var panneauSauver = document.querySelector('[data-rw="superv-panneau-sauver"]');
    var messageSauver = document.querySelector('[data-rw="superv-sauver-message"]');
    var annulerSauver = document.querySelector('[data-rw="superv-sauver-annuler"]');
    var confirmerSauver = document.querySelector('[data-rw="superv-sauver-confirmer"]');
    var coutSauver = document.querySelector('[data-rw="superv-sauver-cout"]');

    /**
     * LA ROUTE SUIT LA PLATEFORME, comme le chemin — correctif de V7.
     *
     * Les quatre URL etaient FIGEES sur `/supervision/zabbix/...` pendant que le
     * chemin affiche suivait le selecteur : choisir Telegraf annoncait
     * `/etc/telegraf/telegraf.conf` et lisait `/etc/zabbix/zabbix_agent2.conf`.
     * C'est le defaut E-79 que V7 reprochait au legacy, revenu par la ROUTE au
     * lieu du CHEMIN. Les deux viennent maintenant du serveur, indexes par la
     * meme cle.
     *
     * Repli fail-closed : sans route connue on rend une chaine vide, et
     * l'appelant ne part pas. Mieux vaut un geste qui ne se fait pas qu'un geste
     * qui vise le mauvais fichier.
     */
    function routeCourante(geste) {
        var plateforme = choixPlateforme ? choixPlateforme.value : 'zabbix';
        try {
            var table = JSON.parse(libelles.routes_machine || '{}');

            return (table[plateforme] && table[plateforme][geste]) || '';
        } catch (e) {
            return '';
        }
    }

    /**
     * LE CHEMIN ANNONCE EST CELUI QUE LA PAGE AFFICHE, qui vient du SERVEUR.
     * Le relire ici plutot que de recalculer depuis une table locale evite
     * exactement le defaut du legacy (E-79) : deux chemins a l'ecran, dont un
     * faux. Une seule source, donc un seul chemin possible.
     */
    function cheminCourant() {
        return cheminAffiche ? cheminAffiche.textContent.trim() : '';
    }

    /** Referme le panneau d'ecriture et oublie ce qu'il avait retenu. */
    function fermeSauver() {
        gesteSauver = null;
        if (contenu) { contenu.readOnly = false; }
        if (panneauSauver) { panneauSauver.hidden = true; }
        if (boutonSauver) { boutonSauver.hidden = false; }
    }

    if (boutonSauver && panneauSauver && messageSauver && annulerSauver
        && confirmerSauver && contenu && serveur) {
        boutonSauver.addEventListener('click', function () {
            messageSauver.className = 'rw-annonce';
            // Les deux gardes AVANT d'ouvrir : ouvrir un panneau de decision pour
            // un geste qui sera refuse fait decider dans le vide.
            if (serveur.value === '') {
                messageSauver.textContent = libelles.editeur_sans_serveur;

                return;
            }
            if (contenu.value.trim() === '') {
                messageSauver.textContent = libelles.editeur_sauver_vide;

                return;
            }
            // Le chemin annonce suit la plateforme choisie, comme la lecture.
            if (coutSauver && cheminCourant()) {
                coutSauver.textContent = nomme(libelles.editeur_sauver_cout
                    .replace('{chemin}', function () { return cheminCourant(); }));
            }
            /*
             * JS-1 : CE QUI PART EST CE QUI A ETE AFFICHE. Route, machine et
             * contenu sont retenus ICI ; la zone passe en lecture seule tant que
             * le panneau est ouvert, pour que le texte qu'on a sous les yeux en
             * confirmant soit exactement celui qu'on envoie.
             */
            gesteSauver = {
                route: routeCourante('ecriture'),
                machine: serveur.value,
                nom: nomServeurChoisi(),
                config: contenu.value,
            };
            contenu.readOnly = true;
            panneauSauver.hidden = false;
            boutonSauver.hidden = true;
            annulerSauver.focus();
        });

        annulerSauver.addEventListener('click', function () {
            fermeSauver();
            boutonSauver.focus();
        });

        confirmerSauver.addEventListener('click', function () {
            var geste = gesteSauver;
            if (! geste || geste.machine === '') { return; }
            confirmerSauver.disabled = true;
            annulerSauver.disabled = true;
            messageSauver.className = 'rw-annonce';
            messageSauver.textContent = libelles.editeur_sauver_en_cours;

            var jeton = document.querySelector('meta[name="csrf-token"]');
            var routeEcriture = geste.route;
            if (! routeEcriture) {
                messageSauver.className = 'rw-annonce rw-annonce--echec';
                messageSauver.textContent = libelles.editeur_sauver_echec;
                confirmerSauver.disabled = false; annulerSauver.disabled = false;

                return;
            }
            fetch(routeEcriture, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                body: JSON.stringify({
                    machine_id: Number(geste.machine),
                    config: geste.config,
                }),
            }).then(function (reponse) {
                // LE STATUT D'ABORD : un refus n'est pas un echec d'ecriture.
                if (! reponse.ok) {
                    return ditRefus(reponse, messageSauver, geste.nom, libelles.editeur_sauver_refus);
                }

                return reponse.json();
            }).then(function (donnees) {
                if (! donnees) { return; }
                if (donnees.success !== true) {
                    messageSauver.className = 'rw-annonce rw-annonce--echec';
                    messageSauver.textContent = libelles.editeur_sauver_echec;

                    return;
                }
                if (donnees.restarted === false) {
                    // LE TROISIEME CAS : le fichier EST ecrit, le service ne
                    // tourne pas. Ni une reussite ni un echec.
                    messageSauver.className = 'rw-annonce rw-annonce--attention';
                    messageSauver.textContent = libelles.editeur_sauve_sans_redemarrage;

                    return;
                }
                messageSauver.className = 'rw-annonce rw-annonce--ok';
                messageSauver.textContent = libelles.editeur_sauve_et_redemarre;
            }).catch(function () {
                ditInconnue(messageSauver, libelles.issue_inconnue, geste.nom);
            }).finally(function () {
                fermeSauver();
                confirmerSauver.disabled = false;
                annulerSauver.disabled = false;
            });
        });
    }

    /* ── La restauration d'une sauvegarde ────────────────────── sous-lot V9
     *
     * LE LEGACY N'A AUCUNE CONFIRMATION : sa liste s'ouvre dans une fenetre
     * modale et chaque ligne porte un bouton qui, d'un SEUL clic, ecrase la
     * configuration courante et redemarre l'agent. Ici la restauration passe par
     * le panneau de decision partage, qui NOMME la sauvegarde visee.
     */

    function fermeRestauration() {
        gesteRestaurer = null;
        if (! panneauRestaurer) { return; }
        panneauRestaurer.hidden = true;
        panneauRestaurer.removeAttribute('data-cible');
    }

    if (panneauRestaurer && messageRestaurer && annulerRestaurer && confirmerRestaurer) {
        annulerRestaurer.addEventListener('click', function () {
            fermeRestauration();
        });

        confirmerRestaurer.addEventListener('click', function () {
            // JS-1 : la machine et la route sont celles de la LISTE qui a montre
            // cette sauvegarde — pas celles que le selecteur porte maintenant.
            var geste = gesteRestaurer;
            if (! geste || geste.nom === '' || geste.machine === '') { return; }
            var nom = geste.nom;
            confirmerRestaurer.disabled = true;
            annulerRestaurer.disabled = true;
            messageRestaurer.className = 'rw-annonce';
            messageRestaurer.textContent = libelles.restaurer_en_cours.replace('{nom}', function () { return nom; });

            var jeton = document.querySelector('meta[name="csrf-token"]');
            var routeRestauration = geste.route;
            if (! routeRestauration) {
                messageRestaurer.className = 'rw-annonce rw-annonce--echec';
                messageRestaurer.textContent = libelles.restaurer_echec;
                confirmerRestaurer.disabled = false; annulerRestaurer.disabled = false;

                return;
            }
            fetch(routeRestauration, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                body: JSON.stringify({
                    machine_id: Number(geste.machine),
                    backup_name: nom,
                }),
            }).then(function (reponse) {
                if (! reponse.ok) {
                    return ditRefus(reponse, messageRestaurer, geste.nomServeur, libelles.restaurer_refus);
                }

                return reponse.json();
            }).then(function (donnees) {
                if (! donnees) { return; }
                if (donnees.success !== true) {
                    messageRestaurer.className = 'rw-annonce rw-annonce--echec';
                    messageRestaurer.textContent = libelles.restaurer_echec;

                    return;
                }
                if (donnees.restarted === false) {
                    messageRestaurer.className = 'rw-annonce rw-annonce--attention';
                    messageRestaurer.textContent = libelles.restaure_sans_redemarrage
                        .replace('{nom}', function () { return nom; });

                    return;
                }
                messageRestaurer.className = 'rw-annonce rw-annonce--ok';
                messageRestaurer.textContent = libelles.restaure_et_redemarre
                    .replace('{nom}', function () { return nom; });
            }).catch(function () {
                ditInconnue(messageRestaurer, libelles.issue_inconnue, geste.nomServeur);
            }).finally(function () {
                fermeRestauration();
                confirmerRestaurer.disabled = false;
                annulerRestaurer.disabled = false;
            });
        });
    }

    /* ── Le releve du parc, en tache de fond ─────────────────── sous-lot V8
     *
     * DEUX TEMPS, ET LE PREMIER N'ENVOIE RIEN. Le bouton ouvre un panneau de
     * decision qui chiffre le cout et NOMME les machines de production ; seule
     * la confirmation part. Le legacy, lui, lance la rafale au clic, sans rien
     * annoncer : `ids x 4 plateformes` requetes en parallele, filtre de table
     * ignore, production comprise.
     *
     * LE VERDICT RESTE A L'ECRAN. Une reponse de mise en file arrive en moins
     * d'une seconde, mais le balayage lui-meme dure des minutes : le resultat se
     * lit dans le centre de taches, et l'annonce y renvoie par un lien plutot
     * que de faire croire que tout est fini.
     */
    var boutonReleve = document.querySelector('[data-rw="superv-relever-parc"]');
    var panneauReleve = document.querySelector('[data-rw="superv-panneau-releve"]');
    var messageReleve = document.querySelector('[data-rw="superv-releve-message"]');
    var annulerReleve = document.querySelector('[data-rw="superv-releve-annuler"]');
    var confirmerReleve = document.querySelector('[data-rw="superv-releve-confirmer"]');

    if (boutonReleve && panneauReleve && messageReleve && annulerReleve && confirmerReleve) {
        boutonReleve.addEventListener('click', function () {
            // OUVRIR N'EST PAS ENVOYER : aucune requete ne part d'ici.
            panneauReleve.hidden = false;
            boutonReleve.hidden = true;
            messageReleve.className = 'rw-annonce';
            messageReleve.textContent = '';
            annulerReleve.focus();
        });

        annulerReleve.addEventListener('click', function () {
            panneauReleve.hidden = true;
            boutonReleve.hidden = false;
            boutonReleve.focus();
        });

        confirmerReleve.addEventListener('click', function () {
            confirmerReleve.disabled = true;
            annulerReleve.disabled = true;
            messageReleve.className = 'rw-annonce';
            messageReleve.textContent = libelles.releve_en_cours;

            var jeton = document.querySelector('meta[name="csrf-token"]');
            fetch(libelles.url_releve_parc, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                /*
                 * Corps VIDE : la portee est le parc, et c'est le SERVEUR qui
                 * l'etablit. Envoyer une liste d'identifiants lue dans le
                 * tableau reviendrait a laisser le navigateur decider quelles
                 * machines sont jointes — le defaut meme du legacy, dont la
                 * liste ne correspond plus a ce qui est affiche des qu'on
                 * filtre.
                 */
                body: '{}',
            }).then(function (reponse) {
                // LE STATUT D'ABORD. Un refus ne se confond ni avec un parc
                // vide ni avec une panne : ce sont trois cas.
                if (! reponse.ok) {
                    return ditRefus(reponse, messageReleve, '', libelles.releve_refus, libelles.releve_inconnu);
                }

                return reponse.json();
            }).then(function (donnees) {
                if (! donnees) { return; }
                if (donnees.success !== true) {
                    messageReleve.className = 'rw-annonce rw-annonce--echec';
                    messageReleve.textContent = libelles.releve_echec;

                    return;
                }
                if (! donnees.queued) {
                    messageReleve.className = 'rw-annonce rw-annonce--attention';
                    messageReleve.textContent = libelles.releve_aucune;

                    return;
                }
                messageReleve.className = 'rw-annonce rw-annonce--ok';
                messageReleve.textContent = libelles.releve_lance
                    .replace('{machines}', function () { return String(donnees.queued); })
                    .replace('{tache}', function () { return String(donnees.task_id || '?'); });
                // Le suivi vit dans le centre de taches, deja porte.
                var lien = document.createElement('a');
                lien.className = 'rw-lien';
                lien.href = libelles.url_taches;
                lien.textContent = ' ' + libelles.releve_voir_taches;
                messageReleve.appendChild(lien);
            }).catch(function () {
                ditInconnue(messageReleve, libelles.releve_inconnu, '');
            }).finally(function () {
                panneauReleve.hidden = true;
                boutonReleve.hidden = false;
                confirmerReleve.disabled = false;
                annulerReleve.disabled = false;
            });
        });
    }

    /* == Le deploiement ============================================ sous-lot V12
     *
     * LE GESTE QUI INSTALLE, ET LE PLUS MENTEUR DU MODULE. Releve sur le banc
     * d'essai, flux complet d'un `POST /supervision/zabbix/deploy` :
     *
     *     sh: 1: wget: not found
     *     Execution terminee (code 127).
     *     E: Unable to locate package zabbix-agent2
     *     Execution terminee (code 100).
     *     ... Fichier /etc/zabbix/zabbix_agent2.conf mis a jour avec succes.
     *     sh: 1: systemctl: not found
     *     Execution terminee (code 127).
     *     SUCCESS_MACHINE::2::Deploiement reussi pour Test-Server-Debian.
     *
     * Trois etapes en echec, et le marqueur conclut a la reussite. Le backend ne
     * regarde AUCUN code : `yield from execute_as_root_stream(...)` ignore la
     * valeur que la fonction rend. Pire, `_upsert_agent` a inscrit l'agent en
     * base : releve apres coup, `supervision_agents` portait
     * `machine 2, zabbix, 7.0, config_deployed = 1` alors que `dpkg-query` ne
     * trouvait aucun paquet et qu'aucun binaire d'agent n'existait.
     *
     * C'ETAIT AVANT E-90 : le backend compose desormais son marqueur final de
     * toutes les etapes decisives, et n'ecrit l'inventaire que s'il reussit. Le
     * verdict se lit donc sur ce marqueur, et la VERIFICATION dit ce qui est la.
     */
    var panneauDepl = document.querySelector('[data-rw="superv-panneau-depl"]');
    var messageDepl = document.querySelector('[data-rw="superv-depl-message"]');
    var verifDepl = document.querySelector('[data-rw="superv-depl-verif"]');
    var annulerDepl = document.querySelector('[data-rw="superv-depl-annuler"]');
    var confirmerDepl = document.querySelector('[data-rw="superv-depl-confirmer"]');
    var coutDepl = document.querySelector('[data-rw="superv-depl-cout"]');
    var journalDepl = document.querySelector('[data-rw="superv-depl-journal"]');

    /**
     * Les TROIS issues d'un flux de deploiement, lues sur son MARQUEUR FINAL.
     *
     * Le backend le compose de toutes les etapes decisives : c'est lui, et lui
     * seul, qui dit si l'inventaire a ete ecrit. Juger sur n'importe quel
     * `(code N)` du flux annoncait un echec pour un depot en echec que le
     * backend tolere (le paquet s'est installe). Les codes ne servent plus qu'a
     * DETAILLER un echec, et une etape toleree se dit par un avertissement.
     */
    function verdictDeploiement(texte) {
        var lignes = texte.split('\n');
        var marqueurs = lignes.filter(function (l) { return /^(ERROR|SUCCESS)_MACHINE::/.test(l); });
        var avertissements = lignes.filter(function (l) { return l.indexOf('WARN:') === 0; }).length;
        if (marqueurs.length === 0) { return { issue: 'inacheve', codes: [], avertissements: avertissements }; }

        var dernier = marqueurs[marqueurs.length - 1];
        var codes = (dernier.match(/\(code [^)]+\)/g) || [])
            .map(function (c) { return c.replace(/^\(code |\)$/g, ''); });

        return {
            issue: dernier.indexOf('SUCCESS_MACHINE::') === 0 ? 'reussi' : 'echec',
            codes: codes, avertissements: avertissements,
        };
    }

    /** JS-1 : retenu a l'ouverture, comme la desinstallation. */
    var gesteDepl = null;

    function fermeDepl() {
        gesteDepl = null;
        if (! panneauDepl) { return; }
        panneauDepl.hidden = true;
        panneauDepl.removeAttribute('data-cible');
        panneauDepl.removeAttribute('data-nom');
    }

    /**
     * VERIFIE CE QUI EST REELLEMENT INSTALLE, en rejouant la detection de version.
     *
     * Plus parlante encore qu'en V11 : la desinstallation faisait constater une
     * absence, le deploiement fait constater une PRESENCE que l'inventaire vient
     * d'affirmer. Quand la detection ne trouve rien, ce n'est pas « on ne sait
     * pas » : c'est que l'inventaire a tort, et on l'ecrit.
     */
    function verifieDeploiement(machine, nom, route, attendue) {
        if (! verifDepl) { return Promise.resolve(); }
        if (! route) {
            verifDepl.className = 'rw-annonce rw-annonce--attention';
            verifDepl.textContent = libelles.depl_verif_impossible;

            return Promise.resolve();
        }
        verifDepl.className = 'rw-annonce';
        verifDepl.textContent = libelles.depl_verif_en_cours;

        var jeton = document.querySelector('meta[name="csrf-token"]');

        return fetch(route, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-TOKEN': jeton ? jeton.content : '',
            },
            body: JSON.stringify({ machine_id: Number(machine) }),
        }).then(function (reponse) {
            if (! reponse.ok) { return null; }

            return reponse.json();
        }).then(function (donnees) {
            if (! donnees || donnees.success !== true) {
                // NE PAS SAVOIR N'EST PAS CONSTATER.
                verifDepl.className = 'rw-annonce rw-annonce--attention';
                verifDepl.textContent = libelles.depl_verif_impossible;

                return;
            }
            if (! donnees.version) {
                verifDepl.className = 'rw-annonce rw-annonce--echec';
                verifDepl.textContent = libelles.depl_verif_absente.replace('{nom}', function () { return nom; });

                return;
            }
            /*
             * LA VERSION DEMANDEE VIENT DU PANNEAU, PAS DU FLUX. Le panneau
             * l'affiche parce que le SERVEUR la lui a donnee ; la lire dans le
             * flux demanderait de decouper une phrase francaise
             * (« Deploiement agent zabbix-agent2 v7.0 sur ... »).
             */
            if (attendue !== '' && String(donnees.version).indexOf(attendue) !== 0) {
                verifDepl.className = 'rw-annonce rw-annonce--attention';
                verifDepl.textContent = libelles.depl_verif_divergente
                    .replace('{trouvee}', function () { return String(donnees.version); })
                    .replace('{attendue}', function () { return attendue; });

                return;
            }
            verifDepl.className = 'rw-annonce rw-annonce--ok';
            verifDepl.textContent = libelles.depl_verif_conforme
                .replace('{version}', function () { return String(donnees.version); });
        }).catch(function () {
            verifDepl.className = 'rw-annonce rw-annonce--attention';
            verifDepl.textContent = libelles.depl_verif_impossible;
        });
    }

    if (panneauDepl && messageDepl && annulerDepl && confirmerDepl && coutDepl) {
        [].slice.call(document.querySelectorAll('[data-rw="superv-deployer"]'))
            .forEach(function (bouton) {
                bouton.addEventListener('click', function () {
                    // OUVRIR N'ENVOIE RIEN.
                    var plateforme = choixPlateforme ? choixPlateforme.value : 'zabbix';
                    panneauDepl.setAttribute('data-cible', bouton.dataset.machine || '');
                    panneauDepl.setAttribute('data-nom', bouton.dataset.nom || '');
                    /*
                     * LA VERSION DEMANDEE EST RETENUE AU MOMENT DE LA DECISION.
                     * La relire apres coup exposerait a une bascule de plateforme
                     * survenue entre-temps : on comparerait alors une version
                     * detectee a une version qui n'a jamais ete demandee.
                     */
                    var versions = {};
                    try { versions = JSON.parse(libelles.depl_versions || '{}'); } catch (e) { versions = {}; }
                    panneauDepl.setAttribute('data-version', versions[plateforme] || '');
                    gesteDepl = {
                        machine: bouton.dataset.machine || '',
                        nom: bouton.dataset.nom || '',
                        version: versions[plateforme] || '',
                        route: routeCourante('deploiement'),
                        routeVersion: routeCourante('version'),
                    };

                    coutDepl.textContent = libelles.depl_cout
                        .replace('{plateforme}', function () { return plateforme; })
                        .replace('{nom}', function () { return bouton.dataset.nom || ''; });
                    /*
                     * NOMMER LA PRODUCTION. Un deploiement n'est pas un geste
                     * additif : il PURGE l'agent en place avant d'installer, donc
                     * il interrompt la supervision d'un serveur qui en avait une.
                     */
                    var prod = document.querySelector('[data-rw="superv-depl-prod"]');
                    if (prod) {
                        var env = bouton.dataset.environnement || '';
                        prod.hidden = env !== 'PROD';
                        prod.textContent = env === 'PROD'
                            ? libelles.depl_production.replace('{nom}', function () { return bouton.dataset.nom || ''; })
                            : '';
                    }
                    panneauDepl.hidden = false;
                    messageDepl.className = 'rw-annonce';
                    messageDepl.textContent = '';
                    if (verifDepl) { verifDepl.className = 'rw-annonce'; verifDepl.textContent = ''; }
                    if (journalDepl) { journalDepl.hidden = true; journalDepl.textContent = ''; }
                    annulerDepl.focus();
                });
            });

        annulerDepl.addEventListener('click', function () { fermeDepl(); });

        confirmerDepl.addEventListener('click', function () {
            var geste = gesteDepl;
            if (! geste || geste.machine === '') { return; }
            var machine = geste.machine;
            var nom = geste.nom;
            confirmerDepl.disabled = true;
            annulerDepl.disabled = true;
            messageDepl.className = 'rw-annonce';
            messageDepl.textContent = libelles.depl_en_cours.replace('{nom}', function () { return nom; });

            var route = geste.route;
            if (! route) {
                messageDepl.className = 'rw-annonce rw-annonce--echec';
                messageDepl.textContent = libelles.depl_echec;
                confirmerDepl.disabled = false;
                annulerDepl.disabled = false;
                fermeDepl();

                return;
            }

            var jeton = document.querySelector('meta[name="csrf-token"]');
            fetch(route, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-CSRF-TOKEN': jeton ? jeton.content : '',
                },
                /*
                 * `machine_id` au SINGULIER, alors que le backend accepte
                 * `machine_ids`. Le pluriel n'est pas un trou de garde — mesure
                 * faite, `require_machine_access` lit les deux formes depuis le
                 * patch A01 — mais le portage n'a aucune case a cocher, donc
                 * aucune action de masse a envoyer.
                 */
                body: JSON.stringify({ machine_id: Number(machine) }),
            }).then(function (reponse) {
                if (! reponse.ok) {
                    return ditRefus(reponse, messageDepl, nom, libelles.depl_refus);
                }

                return litEnDirect(reponse, journalDepl);
            }).then(function (texte) {
                if (texte === null || texte === undefined) { return null; }
                if (journalDepl) {
                    journalDepl.textContent = texte;
                    journalDepl.hidden = false;
                }
                var verdict = verdictDeploiement(texte);

                if (verdict.issue === 'reussi') {
                    messageDepl.className = 'rw-annonce rw-annonce--' + (verdict.avertissements ? 'attention' : 'ok');
                    messageDepl.textContent = libelles.depl_reussi.replace('{nom}', function () { return nom; })
                        + (verdict.avertissements ? ' ' + libelles.reconf_avertissements
                            .replace('{nombre}', function () { return String(verdict.avertissements); }) : '');
                } else if (verdict.issue === 'echec') {
                    messageDepl.className = 'rw-annonce rw-annonce--echec';
                    messageDepl.textContent = libelles.depl_echouee
                        .replace('{nom}', function () { return nom; })
                        .replace('{codes}', function () { return verdict.codes.join(', ') || '?'; });
                } else {
                    messageDepl.className = 'rw-annonce rw-annonce--echec';
                    messageDepl.textContent = libelles.depl_inachevee.replace('{nom}', function () { return nom; });
                }

                // ON VERIFIE MEME APRES UN ECHEC, et surtout apres un echec :
                // savoir ce qui a ete laisse sur la machine compte davantage.
                return verifieDeploiement(machine, nom, geste.routeVersion, geste.version);
            }).catch(function () {
                ditInconnue(messageDepl, libelles.issue_inconnue, nom);
            }).finally(function () {
                fermeDepl();
                confirmerDepl.disabled = false;
                annulerDepl.disabled = false;
            });
        });
    }
}());
