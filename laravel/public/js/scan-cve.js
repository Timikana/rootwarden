/**
 * scan-cve.js - Consultation des resultats CVE (module `security/`, sous-lot S3).
 *
 * UN SEUL GENERATEUR DE LIGNES, et c'est la raison d'etre de ce fichier.
 *
 * Le script du legacy en porte QUATRE — le rendu initial, la pagination, la
 * recherche et le filtre — dont TROIS oublient la sixieme colonne. Mesure sur la
 * machine reellement scannee :
 *
 *     apres chargement     50 lignes, toutes a 6 cellules
 *     apres « Voir plus » 100 lignes : 50 a 6 cellules ET 50 a 5
 *     apres une recherche   9 lignes, toutes a 5
 *     apres un filtre     100 lignes, toutes a 5
 *
 * Le meme tableau melangeait donc les deux formes, l'en-tete ne correspondait
 * plus aux lignes, et la colonne de suivi disparaissait — sans aucune erreur JS.
 * Ici tous les gestes passent par `rendu()`, qui appelle `ligne()` : il n'existe
 * pas d'endroit ou une colonne puisse manquer.
 *
 * L'EN-TETE, LE COMPTEUR ET LE BOUTON SONT RENDUS PAR LE GABARIT. Le script ne
 * remplit que le corps du tableau. Consequence directe : le compteur existe meme
 * en dessous de 50 CVE, alors que le legacy ne le cree que s'il y a une page
 * suivante — et sa recherche s'en servait quand meme, sans effet visible.
 *
 * TOUT EST RENDU PAR `textContent`. Le legacy assemble ses lignes par
 * interpolation dans `innerHTML`, et son `esc()` n'echappe pas l'apostrophe alors
 * que son docblock affirme empecher l'XSS. Rien n'est interpole ici.
 *
 * LES FINDINGS ARRIVENT PAR PAGE, A L'OUVERTURE DE LA CARTE. Ils etaient en
 * donnees dans la page : 85 133 lignes pour 32 machines en production, et le
 * gabarit epuisait les 128 Mo de PHP avant d'etre envoye. Chaque filtre, chaque
 * recherche et chaque « Voir plus » redemande une page au serveur, qui filtre et
 * compte en SQL ; le script n'a plus en memoire que les lignes affichees.
 */
(function () {
    'use strict';

    const L = lisJson('cve-libelles') || {};
    /**
     * Le suivi stocke, par machine puis par identifiant de CVE — sous-lot S5.
     * Rempli page par page : chaque reponse porte le suivi de SES lignes.
     */
    const SUIVI = {};
    const S = lisJson('suivi-libelles') || {};

    /** L'etat d'affichage de chaque machine. Une seule source. */
    const etats = {};

    function lisJson(id) {
        const noeud = document.getElementById(id);
        if (!noeud) return null;
        try { return JSON.parse(noeud.textContent); } catch { return null; }
    }

    function etat(mid) {
        if (!etats[mid]) {
            etats[mid] = {
                severite: 'ALL', annee: 'ALL', recherche: '', page: 1,
                // Les lignes RECUES, dans l'ordre du serveur, et le total que le
                // filtre courant retient — pas celui du scan.
                lignes: [], total: 0, ouvert: false,
                // Chaque demande porte un numero : une reponse arrivee apres un
                // filtre plus recent est ignoree, sinon une frappe lente
                // repeindrait le tableau avec un resultat perime.
                generation: 0,
            };
        }
        return etats[mid];
    }

    /**
     * Demande une page au serveur. `ajout` : « Voir plus », les lignes
     * s'ajoutent ; sinon elles remplacent (ouverture, filtre, recherche).
     */
    async function charge(mid, ajout) {
        const detail = document.getElementById('results-detail-' + mid);
        const base = detail ? detail.dataset.urlFindings : '';
        if (!base) return;
        const e = etat(mid);
        const numero = ++e.generation;
        if (!ajout) message(mid, L.chargement || '');
        const plus = document.getElementById('load-more-' + mid);
        if (plus) plus.disabled = true;

        const params = new URLSearchParams({
            page: String(e.page), severite: e.severite, annee: e.annee, q: e.recherche.trim(),
        });
        let d = null;
        try {
            const rep = await fetch(base + '?' + params.toString(),
                { credentials: 'same-origin', headers: { Accept: 'application/json' } });
            if (!rep.ok) throw new Error(String(rep.status));
            d = await rep.json();
        } catch {
            d = null;
        }
        if (numero !== e.generation) return;
        if (plus) plus.disabled = false;

        if (!d || !Array.isArray(d.lignes)) {
            // ON LE DIT A L'ECRAN, dans le tableau meme. Un « Voir plus » rate
            // garde les lignes deja la et rend son pas, pour etre rejoue.
            if (ajout) { e.page = Math.max(1, e.page - 1); annonce(L.erreur_chargement || '', false); return; }
            e.lignes = []; e.total = 0;
            message(mid, L.erreur_chargement || '');
            return;
        }
        SUIVI[mid] = Object.assign(SUIVI[mid] || {}, d.suivi || {});
        e.lignes = ajout ? e.lignes.concat(d.lignes) : d.lignes;
        e.total = Number(d.total) || 0;
        rendu(mid);
    }

    /** Une ligne de message en travers du tableau : chargement, echec. */
    function message(mid, texte) {
        const corps = document.getElementById('findings-body-' + mid);
        if (!corps) return;
        const tr = document.createElement('tr');
        const td = cellule(texte, 'rw-tableau__message');
        td.colSpan = 6;
        tr.appendChild(td);
        corps.replaceChildren(tr);
        // Le compteur se tait avec le tableau : il decrirait des lignes absentes.
        const compteur = document.getElementById('findings-count-' + mid);
        if (compteur) compteur.textContent = '';
        const plus = document.getElementById('load-more-' + mid);
        if (plus) plus.hidden = true;
    }

    /** La severite abregee, pour les ecrans ou le mot entier ne tient pas. */
    const ABREGE_SEVERITE = {
        CRITICAL: 'CRIT', HIGH: 'HIGH', MEDIUM: 'MED', LOW: 'LOW', NONE: '—',
    };

    const CLASSE_SEVERITE = {
        CRITICAL: 'rw-badge rw-badge--alerte',
        HIGH: 'rw-badge rw-badge--attention',
        MEDIUM: 'rw-badge',
        LOW: 'rw-badge',
        NONE: 'rw-badge',
    };

    function cellule(texte, classe) {
        const td = document.createElement('td');
        if (classe) td.className = classe;
        td.textContent = texte;
        return td;
    }

    /**
     * LA ligne. Six cellules, une seule fois, pour tous les gestes.
     * Rien n'est interpole : le lien recoit son texte et son adresse par
     * propriete, jamais par une chaine de HTML.
     */
    function ligne(f, mid) {
        const tr = document.createElement('tr');
        if (f.b) { tr.className = 'rw-ligne-blanchie'; }

        const tdCve = document.createElement('td');
        tdCve.className = 'rw-cve-id';
        const lien = document.createElement('a');
        lien.className = 'rw-lien';
        lien.href = 'https://www.cve.org/CVERecord?id=' + encodeURIComponent(f.c || '');
        lien.target = '_blank';
        lien.rel = 'noopener noreferrer';  // audit n°2, L6-27 : l'URL du portail ne part pas en Referer
        // Le prefixe « CVE- » s'efface quand la place manque : il est le meme sur
        // toutes les lignes, donc il n'apprend rien, et il coute 35 px par ligne.
        const brut = String(f.c || '');
        const coupe = /^CVE-(.+)$/.exec(brut);
        if (coupe) {
            const prefixe = document.createElement('span');
            prefixe.className = 'rw-cve-prefixe';
            prefixe.textContent = 'CVE-';
            lien.append(prefixe, document.createTextNode(coupe[1]));
        } else {
            lien.textContent = brut;
        }
        tdCve.appendChild(lien);
        tr.appendChild(tdCve);

        tr.appendChild(cellule(f.p || '', 'rw-tableau__fort'));
        tr.appendChild(cellule(f.v || '', 'rw-colonne-secondaire rw-cve-version'));

        // LA SEVERITE EST LA DONNEE QUI DECIDE : elle ne doit jamais etre coupee.
        // A 390 px, « CRITICAL 9.8 » se tronquait en « CR… ». Le mot entier et son
        // abreviation sont donc rendus tous les deux, et les deux classes
        // complementaires n'en montrent qu'un seul a la fois.
        const tdSev = document.createElement('td');
        tdSev.className = 'rw-cve-severite';
        const badge = document.createElement('span');
        const sev = f.s || 'NONE';
        badge.className = CLASSE_SEVERITE[sev] || CLASSE_SEVERITE.NONE;
        const large = document.createElement('span');
        large.className = 'rw-colonne-secondaire';
        large.textContent = sev;
        const etroit = document.createElement('span');
        etroit.className = 'rw-etroit-seul--inline';
        etroit.textContent = ABREGE_SEVERITE[sev] || sev;
        badge.append(large, etroit, document.createTextNode(' ' + Number(f.n || 0).toFixed(1)));
        // Le `priority_label` etait calcule, stocke et jamais montre. Il explique
        // ici le RANG de la ligne, en infobulle : aucune colonne de plus.
        badge.title = f.pl
            ? sev + ' — ' + (L.priorite_aide || '').replace('{libelle}', () => String(f.pl))
            : sev;
        // Les marques vivent dans un conteneur, et non directement dans la
        // cellule : une `td` doit rester `table-cell`, la passer en `flex` la
        // sortirait de la disposition du tableau. Le conteneur, lui, peut etre
        // flexible — c'est lui qui permet de remettre KEV en tete quand la place
        // manque, sans dependre d'un ordre du DOM qui ne reagirait pas au
        // redimensionnement.
        const marques = document.createElement('span');
        marques.className = 'rw-cve-marques';
        marques.append(badge, ...marquesEnrichissement(f));
        tdSev.appendChild(marques);
        tr.appendChild(tdSev);

        // Le resume est une colonne D'APPOINT : il se tronque plutot que
        // d'elargir le tableau et de chasser la colonne de suivi hors du champ.
        // Le texte entier reste lisible en infobulle.
        const tdResume = cellule(f.r || '', 'rw-colonne-secondaire rw-tableau__discret rw-cve-resume');
        tdResume.title = f.r || '';
        tr.appendChild(tdResume);

        // Sixieme colonne — LE SUIVI (sous-lot S5). C'est precisement la colonne
        // que trois generateurs du legacy omettaient, et le seul generateur d'ici
        // la produit donc pour tous les gestes.
        tr.appendChild(celluleSuivi(f, mid));

        return tr;
    }

    /**
     * LA PASTILLE KEV ET LA PROBABILITE EPSS, accrochees a la severite.
     *
     * KEV = la faille est REELLEMENT exploitee (catalogue CISA). C'est le signal
     * le plus important de la page — et cote legacy il est ILLISIBLE : la
     * pastille y est peinte par `bg-rose-600`, une classe Tailwind absente du CSS
     * compile (PurgeCSS ne garde que ce qu'il a vu). Le fond n'est donc pas
     * peint, le texte est blanc, et le contraste mesure au navigateur vaut
     * 1,06:1 — invisible. Aucune assertion sur le DOM ne le voyait : la pastille
     * EST bien dans le HTML. Ici la classe est ecrite a la main, donc peinte.
     *
     * EPSS = probabilite d'exploitation a 30 jours. Elle est rendue en POURCENT
     * plutot qu'en decimales : 0,0008 et 0,9455 se distinguent mal d'un coup
     * d'oeil, « 0 % » et « 95 % » non. Un finding non enrichi le DIT, au lieu de
     * laisser une case vide qui se confond avec « aucun risque ».
     */
    function marquesEnrichissement(f) {
        const marques = [];

        if (f.b) {
            const lb = document.createElement('span');
            lb.className = 'rw-pastille rw-pastille--neutre';
            lb.textContent = L.blanchie || '';
            lb.title = L.blanchie_aide || '';
            marques.push(lb);
        }

        if (f.k) {
            const kev = document.createElement('span');
            kev.className = 'rw-badge rw-badge--kev';
            kev.textContent = 'KEV';
            const depuis = f.kd
                ? ' — ' + (L.kev_depuis || '').replace('{date}', () => String(f.kd))
                : '';
            kev.title = (L.kev_aide || '') + depuis;
            marques.push(kev);
        }

        const epss = document.createElement('span');
        if (f.e === null || f.e === undefined) {
            epss.className = 'rw-cve-epss rw-cve-epss--absent';
            epss.textContent = L.non_enrichi || '';
            epss.title = L.epss_aide || '';
        } else {
            // Au-dela de 50 %, l'exploitation est plus probable qu'improbable :
            // la valeur se signale, au lieu de rester un chiffre parmi d'autres.
            const chaud = Number(f.e) >= 0.5;
            epss.className = 'rw-cve-epss' + (chaud ? ' rw-cve-epss--haut' : '');
            epss.textContent = 'EPSS ' + Math.round(Number(f.e) * 100) + '%';
            epss.title = L.epss_aide || '';
        }
        marques.push(epss);

        return marques;
    }

    /**
     * La cellule de suivi : l'etat STOCKE, et le bouton de ticket.
     *
     * L'ETAT STOCKE EST AFFICHE. Le legacy ne posait aucune option `selected` et
     * ne lisait jamais `cve_remediation` depuis la page : son selecteur montrait
     * un tiret meme quand une remediation existait, et le choix qu'on venait de
     * faire disparaissait au rechargement.
     *
     * `resolved` est AFFICHE mais pas PROPOSE : il est pose par le scanner seul,
     * quand une CVE disparait d'un scan suivant. Proposer a un humain de
     * « resoudre » ce que le scanner constate brouillerait les deux gestes — la
     * ligne concernee montre donc un libelle en clair, avec son explication, au
     * lieu d'un selecteur.
     */
    function celluleSuivi(f, mid) {
        const td = document.createElement('td');
        td.className = 'rw-cve-suivi';
        const cveId = String(f.c || '');
        const actuel = (SUIVI[mid] || {})[cveId] || '';

        if (actuel === 'resolved') {
            const badge = document.createElement('span');
            badge.className = 'rw-badge rw-badge--ok';
            badge.textContent = (S.statuts || {}).resolved || 'resolved';
            badge.title = S.resolved_aide || '';
            td.appendChild(badge);
            return td;
        }

        const select = document.createElement('select');
        select.className = 'rw-saisie rw-saisie--compacte';
        select.dataset.rw = 'cve-suivi-' + cveId;
        const vide = document.createElement('option');
        vide.value = '';
        vide.textContent = S.aucun || '';
        select.appendChild(vide);
        for (const st of (S.choisissables || [])) {
            const o = document.createElement('option');
            o.value = st;
            o.textContent = (S.statuts || {})[st] || st;
            if (st === actuel) o.selected = true;
            select.appendChild(o);
        }
        select.value = actuel;
        select.addEventListener('change', () => poseSuivi(mid, cveId, select));
        td.appendChild(select);

        const bouton = document.createElement('button');
        bouton.type = 'button';
        bouton.className = 'rw-bouton rw-bouton--minuscule';
        bouton.dataset.rw = 'cve-ticket-' + cveId;
        // Libelle COURT dans le bouton, libelle entier en infobulle : la colonne
        // doit tenir a cote du selecteur sans pousser le tableau hors du cadre.
        bouton.textContent = S.ticket_court || S.ticket || '';
        if (S.peut_ticket) {
            bouton.title = S.ticket_aide || '';
            bouton.addEventListener('click', () => creeTicket(mid, cveId, bouton));
        } else {
            // DESACTIVE, ET IL DIT POURQUOI. Le backend refuserait de toute facon :
            // offrir le geste serait mentir sur ce qui est possible.
            bouton.disabled = true;
            bouton.title = S.ticket_refuse || '';
        }
        td.appendChild(bouton);

        return td;
    }

    async function poseSuivi(mid, cveId, select) {
        const voulu = select.value;
        if (!voulu) return;
        let ok = false;
        try {
            const rep = await fetch(S.url_suivi, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ cve_id: cveId, machine_id: Number(mid), status: voulu }),
            });
            const d = await rep.json().catch(() => ({}));
            ok = rep.ok && d.success === true;
            if (ok) {
                // La source de verite locale suit la base : sans cela, un
                // re-rendu (pagination, filtre) reafficherait l'ancien etat.
                SUIVI[mid] = SUIVI[mid] || {};
                SUIVI[mid][cveId] = voulu;
            }
            annonce(ok ? (S.enregistre || '') : (d.message || S.err_reseau || ''), ok);
        } catch {
            annonce(S.err_reseau || '', false);
        }
        if (!ok) select.value = (SUIVI[mid] || {})[cveId] || '';
    }

    async function creeTicket(mid, cveId, bouton) {
        bouton.disabled = true;
        try {
            const rep = await fetch(S.url_ticket, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ source: 'cve', ref: cveId, machine_id: Number(mid) }),
            });
            const d = await rep.json().catch(() => ({}));
            // JS-6 : `success === true` EXIGE, pas « pas false » — la page de
            // connexion servie en 200 apres une redirection n'a pas de `success`.
            if (rep.ok && d.success === true) {
                // `repli` : un fournisseur est actif mais n'a rien recu. Pas un succes.
                if (d.repli) annonce(S.ticket_repli || '', false);
                else if (d.transmis) annonce(S.ticket_transmis || '', true);
                else annonce(d.deduped ? (S.ticket_existant || '') : (S.ticket_cree || ''), true);
            } else if (d.incertain === true) {
                annonce(S.ticket_incertain || '', false);
            } else {
                annonce(d.message || S.ticket_echec || '', false);
            }
        } catch {
            annonce(S.ticket_echec || '', false);
        }
        bouton.disabled = false;
    }

    /**
     * LA RE-PRIORISATION, ET POURQUOI ELLE DEMANDE D'ABORD.
     *
     * `POST /cve_reprioritize` reecrit les SIX colonnes d'enrichissement de TOUS
     * les findings du dernier scan de la machine — 1458 lignes sur le parc mesure
     * — apres dix-neuf appels a FIRST.org et un au catalogue CISA. Il n'y a pas
     * de retour en arriere, et une coupure reseau en cours de route remet `kev` a
     * zero partout. Le legacy declenche cela sur un simple clic.
     *
     * Ici le clic OUVRE une decision, sous le bouton, qui nomme le nombre de
     * lignes concernees et l'absence de retour. Convention du portage : jamais de
     * `confirm()` — la boite native recouvre precisement ce sur quoi on decide,
     * ne se style pas, et bloque Puppeteer, donc empeche de mener l'action au
     * bout dans un test.
     */
    function ouvreDecisionReprio(mid) {
        const panneau = document.getElementById('reprio-panneau-' + mid);
        if (panneau) panneau.hidden = false;
    }

    function fermeDecisionReprio(mid) {
        const panneau = document.getElementById('reprio-panneau-' + mid);
        if (panneau) panneau.hidden = true;
    }

    async function reprioriseCve(mid) {
        const bouton = document.getElementById('reprio-btn-' + mid);
        fermeDecisionReprio(mid);
        if (bouton) bouton.disabled = true;
        annonce(L.reprio_encours || '', true);
        try {
            const rep = await fetch(L.url_reprio, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ machine_id: Number(mid) }),
            });
            const d = await rep.json().catch(() => ({}));
            // JS-6 : meme regle que `creeTicket` — une reussite se lit.
            if (rep.ok && d.success === true) {
                annonce((L.reprio_ok || '')
                    .replace('{kev}', () => String(d.kev ?? 0))
                    .replace('{epss}', () => String(d.epss ?? 0)), true);
                // Les donnees en memoire sont desormais PERIMEES : le tableau
                // afficherait un enrichissement que la base ne porte plus. Le
                // portage recharge la page plutot que de recoudre son etat —
                // l'ordre de tri vient du SQL, il ne se recalcule pas ici.
                window.location.reload();
            } else {
                annonce((d.incertain === true ? L.reprio_incertain : d.message) || L.reprio_echec || '', false);
            }
        } catch {
            annonce(L.reprio_echec || '', false);
        }
        if (bouton) bouton.disabled = false;
    }

    document.querySelectorAll('[id^="reprio-btn-"]').forEach((bouton) => {
        bouton.addEventListener('click', () => ouvreDecisionReprio(bouton.dataset.machine));
    });
    document.querySelectorAll('[data-reprio-annule]').forEach((b) => {
        b.addEventListener('click', () => fermeDecisionReprio(b.dataset.reprioAnnule));
    });
    document.querySelectorAll('[data-reprio-confirme]').forEach((b) => {
        b.addEventListener('click', () => reprioriseCve(b.dataset.reprioConfirme));
    });

    // ════════════════════════════════════════════════════════════════════════
    //  LE SCAN (sous-lot S7a) — ET SURTOUT CE QU'ON FAIT D'UN REFUS
    // ════════════════════════════════════════════════════════════════════════
    //
    // DEUX SILENCES DU LEGACY SONT FERMES ICI.
    //
    //  1. **`runScan` ne regarde JAMAIS `resp.status`.** Sur un refus — 429 du
    //     garde-fou de debit, 403 d'acces machine, 400 de parametre — le corps est
    //     un JSON sur UNE ligne, sans saut final. Son lecteur de flux le met dans
    //     un tampon, `split('\n')` rend un seul element que `pop()` remet dans le
    //     tampon, et le tampon est abandonne a la sortie de la boucle. Rien n'est
    //     jamais parse : le bouton revient au repos et **rien ne distingue
    //     « refuse » de « jamais clique »**. Ici le statut est lu D'ABORD, et le
    //     flux n'est ouvert que si la reponse est bonne.
    //
    //  2. **Un evenement d'erreur SANS `machine_id`** — c'est le cas de « Aucun
    //     serveur trouve » — visait `results-undefined` cote legacy, que
    //     `getElementById` ne trouve pas : le message disparaissait. Ici il tombe
    //     sur l'annonce GLOBALE de la page.
    //
    // Le scan est lance par une DECISION explicite, jamais par le clic seul.

    function panneauScan(mid, ouvert) {
        const p = document.getElementById('scan-panneau-' + mid);
        if (p) p.hidden = !ouvert;
    }

    function avancement(mid, visible) {
        const z = document.getElementById('scan-avancement-' + mid);
        if (z) z.hidden = !visible;
    }

    function etape(mid, texte, pourcent) {
        const t = document.getElementById('scan-etape-' + mid);
        if (t) t.textContent = texte;
        const j = document.getElementById('scan-jauge-' + mid);
        if (j) j.style.width = (pourcent === null ? 0 : Math.max(0, Math.min(100, pourcent))) + '%';
    }

    /** L'annonce de fin de scan, gardee le temps d'un rechargement, dite une fois. */
    const FIN_DE_SCAN = 'rw-cve-fin-de-scan';
    try {
        const fin = JSON.parse(window.sessionStorage.getItem(FIN_DE_SCAN) || 'null');
        window.sessionStorage.removeItem(FIN_DE_SCAN);
        // Sur la fiche du serveur : le navigateur y revient apres le rechargement,
        // et l'annonce en tete de page serait hors de vue.
        const fiche = fin && document.getElementById('server-card-' + fin.mid);
        if (fiche) {
            const p = document.createElement('p');
            p.className = 'rw-annonce rw-annonce--ok';
            p.setAttribute('role', 'status');
            p.textContent = String(fin.texte || '');
            fiche.append(p);
        }
    } catch { /* stockage refuse : rien a redire */ }

    /** « singulier|pluriel » : la forme qui convient au nombre. */
    function forme(modele, n) {
        const f = String(modele || '').split('|');
        return n > 1 && f[1] ? f[1] : f[0];
    }

    /** Ce que les correctifs de Debian ont change au compte ('' : rien a dire). */
    function texteDebian(ev) {
        const n = Number(ev.debian_fixed ?? 0);
        return [
            n > 0 ? forme(L.scan_debian_ecartes, n).replace('{nombre}', () => String(n)) : '',
            ev.debian_status === 'indisponible' ? L.scan_debian_indisponible : '',
            ev.debian_status === 'termine' ? L.scan_debian_termine : '',
        ].filter(Boolean).map((t) => ' ' + t).join('');
    }

    /** Ce qui a manque a un scan incomplet, et quoi faire. */
    function texteIncomplet(ev) {
        const sources = Array.isArray(ev.sources_failed) ? ev.sources_failed.filter(Boolean) : [];
        let cause = L.scan_incomplet_autre || '';
        if (sources.length > 0) {
            const noms = sources.length > 1
                ? sources.slice(0, -1).join(', ') + (L.liaison_et || ', ') + sources[sources.length - 1]
                : sources[0];
            const nombre = Number(ev.source_errors ?? sources.length);
            cause = forme(L.scan_incomplet_sources, sources.length).replace('{sources}', () => noms) + ', '
                + forme(L.scan_incomplet_composants, nombre).replace('{nombre}', () => String(nombre));
        } else if (ev.timed_out) {
            cause = L.scan_incomplet_delai || '';
        }
        return (L.scan_incomplet || '{cause}').replace('{cause}', () => cause);
    }

    /** Un evenement du flux. `mid` est celui du scan demande, pas celui de l'evenement. */
    function evenementScan(ev, mid, compte) {
        const cible = ev.machine_id === undefined || ev.machine_id === null ? mid : ev.machine_id;
        switch (ev.type) {
            case 'start':
                avancement(cible, true);
                etape(cible, L.scan_demarre || '', 0);
                break;
            case 'progress':
                avancement(cible, true);
                if (ev.current && ev.total) {
                    const pct = ev.percent || Math.round((ev.current / ev.total) * 100);
                    etape(cible, (L.scan_paquet || '{paquet} ({courant}/{total})')
                        .replace('{paquet}', () => String(ev.package || ''))
                        .replace('{courant}', () => String(ev.current))
                        .replace('{total}', () => String(ev.total)), pct);
                } else {
                    etape(cible, String(ev.message || L.scan_demarre || ''), null);
                }
                break;
            case 'finding':
                compte.findings += 1;
                break;
            case 'done':
                avancement(cible, false);
                // SEUL `completed` est un scan termine. Un scan incomplet n'a pas
                // tout verifie : « 0 CVE » y veut dire « on ne sait pas ».
                if (ev.status !== 'completed') {
                    compte.incomplet = true;
                    annonce(texteIncomplet(ev), false);
                    break;
                }
                compte.termine = true;
                compte.fin = (L.scan_termine || '')
                    .replace('{paquets}', () => String(ev.packages_scanned ?? 0))
                    .replace('{cve}', () => String(ev.total_findings ?? compte.findings)) + texteDebian(ev);
                annonce(compte.fin, true);
                break;
            case 'error':
                // MEME SANS `machine_id`, le message est dit. C'est tout l'ecart
                // avec le legacy, qui l'envoyait a un element inexistant.
                avancement(cible, false);
                annonce((L.scan_erreur || '{message}')
                    .replace('{message}', () => String(ev.message || '')), false);
                compte.erreur = true;
                break;
            default:
                break;
        }
    }

    async function lanceScan(mid) {
        panneauScan(mid, false);
        const bouton = document.getElementById('btn-' + mid);
        const seuil = document.getElementById('scan-seuil-' + mid);
        const source = document.getElementById('scan-source-' + mid);
        const libelleRepos = bouton ? bouton.textContent : '';
        if (bouton) { bouton.disabled = true; bouton.textContent = L.scan_en_cours || '…'; }
        const compte = { findings: 0, ouvert: false, termine: false, incomplet: false, erreur: false };

        try {
            const rep = await fetch(L.url_scan, {
                method: 'POST', credentials: 'same-origin',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    machine_id: Number(mid),
                    min_cvss: seuil ? Number(seuil.value) : 7,
                    scan_source: source ? source.value : 'hybrid',
                }),
            });

            // LE STATUT D'ABORD. Un refus n'est pas un flux : l'ouvrir comme tel
            // est precisement ce qui le faisait disparaitre.
            if (!rep.ok) {
                const brut = await rep.text();
                let refus = {};
                try { refus = JSON.parse(brut) || {}; } catch { refus = {}; }
                annonce(refus.incertain === true ? (L.scan_interrompu || '') : refus.message || (L.scan_refuse || '')
                    .replace('{statut}', () => String(rep.status)), false);
                return;
            }

            compte.ouvert = true;
            const lecteur = rep.body.getReader();
            const decodeur = new TextDecoder();
            let tampon = '';
            for (;;) {
                const { done, value } = await lecteur.read();
                if (done) break;
                tampon += decodeur.decode(value, { stream: true });
                const lignes = tampon.split('\n');
                tampon = lignes.pop();
                for (const l of lignes) {
                    if (!l.trim()) continue;
                    try { evenementScan(JSON.parse(l), mid, compte); } catch { /* ligne partielle */ }
                }
            }
            // LE RESTE DU TAMPON EST TRAITE, pas jete : un flux dont la derniere
            // ligne n'est pas terminee par un saut perdrait son dernier evenement
            // — c'est exactement le mecanisme du silence du legacy.
            if (tampon.trim()) {
                try { evenementScan(JSON.parse(tampon), mid, compte); } catch { /* incomplet */ }
            }
            // Un flux qui se termine sans `done` ni `error` n'est pas un succes :
            // le dire, plutot que de laisser la page muette.
            if (!compte.termine && !compte.erreur && !compte.incomplet) {
                annonce(L.scan_interrompu || '', false);
            }
            // Un scan incomplet ne recharge PAS : la page remontrerait l'ancien
            // resultat et effacerait la seule explication.
            if (compte.termine && !compte.incomplet) {
                // Les findings arrivent NON enrichis dans le flux (EPSS/KEV sont
                // poses en bloc apres coup, cote backend) et le tri vient du SQL :
                // on recharge plutot que de recoudre un etat qui serait faux.
                // Le rechargement effacait l'annonce avant qu'on puisse la lire.
                try { window.sessionStorage.setItem(FIN_DE_SCAN, JSON.stringify({ mid, texte: compte.fin })); } catch { /* stockage refuse */ }
                window.location.reload();
            }
        } catch (e) {
            // Coupe APRES l'ouverture du flux : le backend scanne peut-etre encore.
            annonce(compte.ouvert ? (L.scan_interrompu || '')
                : (L.scan_erreur || '{message}').replace('{message}',
                    () => String(e && e.message ? e.message : e)), false);
        } finally {
            avancement(mid, false);
            if (bouton) { bouton.disabled = false; bouton.textContent = libelleRepos; }
        }
    }

    document.querySelectorAll('[data-rw^="cve-scanner-"]').forEach((b) => {
        b.addEventListener('click', () => panneauScan(b.dataset.machine, true));
    });
    document.querySelectorAll('[data-scan-annule]').forEach((b) => {
        b.addEventListener('click', () => panneauScan(b.dataset.scanAnnule, false));
    });
    document.querySelectorAll('[data-scan-confirme]').forEach((b) => {
        b.addEventListener('click', () => lanceScan(b.dataset.scanConfirme));
    });

    /** Un message a l'ecran, jamais seulement dans la console. */
    function annonce(texte, ok) {
        let zone = document.getElementById('cve-annonce');
        if (!zone) {
            zone = document.createElement('p');
            zone.id = 'cve-annonce';
            zone.setAttribute('aria-live', 'polite');
            document.querySelector('.rw-entete-page')?.after(zone);
        }
        zone.className = ok ? 'rw-annonce rw-annonce--ok' : 'rw-annonce rw-annonce--echec';
        zone.textContent = texte;
        // La zone est en tete de page ; la fiche d'un serveur peut etre loin dessous.
        if (!ok && texte) zone.scrollIntoView({ block: 'center' });
    }

    /** Le rendu, unique point d'ecriture du tableau. */
    function rendu(mid) {
        const corps = document.getElementById('findings-body-' + mid);
        if (!corps) return;

        const e = etat(mid);
        const liste = e.lignes;

        corps.replaceChildren();
        for (const f of liste) corps.appendChild(ligne(f, mid));

        if (liste.length === 0) {
            const tr = document.createElement('tr');
            const td = cellule(L.aucun_resultat || '', 'rw-tableau__message');
            td.colSpan = 6;
            tr.appendChild(td);
            corps.appendChild(tr);
        }

        const compteur = document.getElementById('findings-count-' + mid);
        if (compteur) {
            compteur.textContent = (L.affiche_sur || '{montre} / {total}')
                .replace('{montre}', () => String(liste.length))
                .replace('{total}', () => String(e.total));
        }

        // Le bouton se CACHE, il ne quitte pas le DOM : un element qui disparait
        // et reapparait fait perdre le focus et deroute un lecteur d'ecran.
        const plus = document.getElementById('load-more-' + mid);
        if (plus) plus.hidden = liste.length >= e.total;
    }

    function activePuce(barre, bouton) {
        barre.querySelectorAll('.rw-onglet').forEach((b) => b.classList.remove('rw-onglet--actif'));
        bouton.classList.add('rw-onglet--actif');
    }

    // Le contrat que la suite de caracterisation vise sur LES DEUX portails :
    // la liste des machines rendues. Elle est DERIVEE DU DOM, pas repassee en
    // donnees — une seconde source finirait par contredire la premiere.
    window._cveConfig = {
        machineIds: Array.from(document.querySelectorAll('[id^="server-card-"]'))
            .map((c) => parseInt(c.id.replace('server-card-', ''), 10))
            .filter((n) => !isNaN(n)),
    };

    // ── Depli : le detail est DEMANDE a la premiere ouverture ────────────────
    document.querySelectorAll('.rw-repliable[data-cible]').forEach((bascule) => {
        bascule.addEventListener('click', () => {
            const detail = document.getElementById(bascule.dataset.cible);
            if (!detail) return;
            const ouvert = detail.hidden;
            detail.hidden = !ouvert;
            bascule.setAttribute('aria-expanded', ouvert ? 'true' : 'false');
            const aide = bascule.querySelector('.rw-repliable__aide');
            if (aide) aide.textContent = ouvert ? (L.replier || '') : (L.voir_details || '');
            // La premiere ouverture seulement : replier puis rouvrir garde les
            // lignes et les filtres tels qu'on les a laisses.
            const mid = bascule.id.replace('results-', '');
            const e = etat(mid);
            if (ouvert && !e.ouvert) {
                e.ouvert = true;
                charge(mid, false);
            }
        });
    });

    // ── Filtres, recherche, pagination : tous passent par `rendu` ────────────
    document.querySelectorAll('.rw-barre-filtres[data-machine]').forEach((barre) => {
        const mid = barre.dataset.machine;
        barre.querySelectorAll('.rw-onglet').forEach((bouton) => {
            bouton.addEventListener('click', () => {
                const e = etat(mid);
                if (bouton.dataset.sev !== undefined) e.severite = bouton.dataset.sev;
                if (bouton.dataset.an !== undefined) e.annee = bouton.dataset.an;
                e.page = 1;
                activePuce(barre, bouton);
                charge(mid, false);
            });
        });
    });

    document.querySelectorAll('input[type="text"][data-machine]').forEach((champ) => {
        const mid = champ.dataset.machine;
        let minuteur = null;
        champ.addEventListener('input', () => {
            // Un debounce : chaque recherche est une requete, on ne la refait pas a
            // chaque frappe. Une reponse depassee par une frappe plus recente est
            // ignoree par `charge` (numero de generation).
            clearTimeout(minuteur);
            minuteur = setTimeout(() => {
                const e = etat(mid);
                e.recherche = champ.value;
                e.page = 1;
                charge(mid, false);
            }, 250);
        });
    });

    document.querySelectorAll('[id^="load-more-"]').forEach((bouton) => {
        bouton.addEventListener('click', () => {
            const mid = bouton.id.replace('load-more-', '');
            etat(mid).page += 1;
            charge(mid, true);
        });
    });

    // ── Aucun rendu au chargement ───────────────────────────────────────────
    // Les lignes etaient peintes d'office dans un bloc masque, pour que le
    // compteur soit juste des le chargement. Le nombre que la carte annonce vient
    // desormais du serveur (`nb_cve`, compte en SQL) ; le tableau, lui, n'existe
    // qu'une fois ouvert.

    // ── Comparaison des deux derniers scans, au clic ─────────────────────────
    document.querySelectorAll('[data-machine][data-rw^="comparer-"]').forEach((bouton) => {
        bouton.addEventListener('click', async () => {
            const mid = bouton.dataset.machine;
            const panneau = document.getElementById('comparaison-' + mid);
            if (!panneau) return;

            panneau.hidden = false;
            panneau.replaceChildren(texte(L.comparaison_titre || '', 'rw-panneau-decision__texte'));

            let r;
            try {
                const rep = await fetch(L.url_comparaison + '?machine_id=' + encodeURIComponent(mid),
                                        { credentials: 'same-origin' });
                if (!rep.ok) throw new Error(String(rep.status));
                r = await rep.json();
            } catch (e) {
                // ON LE DIT A L'ECRAN. Le chargeur du legacy n'ecrit que dans la
                // console : quand le proxy tombait, la carte restait vide sans un
                // mot.
                panneau.replaceChildren(texte(L.erreur_comparaison || '', 'rw-annonce rw-annonce--echec'));
                return;
            }

            panneau.replaceChildren();
            panneau.appendChild(texte(L.comparaison_titre || '', 'rw-panneau-decision__texte'));

            if (!r.assez) {
                panneau.appendChild(texte(L.comparaison_insuffisante || '', 'rw-annonce rw-annonce--attention'));
            } else if (r.ajoutees.length === 0 && r.corrigees.length === 0) {
                panneau.appendChild(texte(L.comparaison_identique || '', 'rw-annonce rw-annonce--ok'));
            } else {
                panneau.appendChild(texte(
                    (L.comparaison_ajoutees || '') + ' : ' + r.ajoutees.length + ' · ' +
                    (L.comparaison_corrigees || '') + ' : ' + r.corrigees.length + ' · ' +
                    (L.comparaison_inchangees || '') + ' : ' + r.inchangees, 'rw-aide'));
                if (r.scan1 && r.scan2) {
                    panneau.appendChild(texte(window.RW.date(r.scan1.date) + ' → ' + window.RW.date(r.scan2.date), 'rw-aide'));
                }
            }

            const actions = document.createElement('div');
            actions.className = 'rw-panneau-decision__actions';
            const fermer = document.createElement('button');
            fermer.type = 'button';
            fermer.className = 'rw-bouton rw-bouton--discret';
            fermer.textContent = L.fermer || '';
            fermer.addEventListener('click', () => { panneau.hidden = true; });
            actions.appendChild(fermer);
            panneau.appendChild(actions);
        });
    });

    function texte(valeur, classe) {
        const p = document.createElement('p');
        if (classe) p.className = classe;
        p.textContent = valeur;
        return p;
    }
})();
