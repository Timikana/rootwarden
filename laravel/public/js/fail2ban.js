/**
 * fail2ban.js - Fail2ban, sous-lot F1 : statut et jails.
 *
 * **Marqueur de chargement.** `window.RW_FAIL2BAN` est pose des la premiere
 * ligne : `go-fail2ban-f1.mjs` s'en sert pour ASSERTER que ce script a bien ete
 * charge ET evalue. Une premiere redaction de sa suite avortait
 * `/fail2ban/js/main.js` sans le voir, et passait au vert en mesurant une page
 * dont le script n'avait jamais tourne — un `<script>` present dans le HTML ne
 * prouve ni l'un ni l'autre.
 *
 * F1 ne fait qu'une chose qui sorte : `/fail2ban/status`, sur la machine
 * CHOISIE, et sur un geste EXPLICITE. Bannir et debannir sont F4, les jails et
 * la liste blanche F5, les deux gestes de parc F6.
 *
 * ══ F6 : DEUX GESTES QUI NE VISENT AUCUNE MACHINE ════════════════════════
 *
 * `ban_all_servers` ne prend aucun `machine_id` : ses cibles sont choisies EN
 * BASE par le backend, et elles sont TOUTES jointes, `srv-prod` comprise.
 * `install_all` recoit les `machine_ids` affichees (audit n°2, lot D) ; un
 * backend qui les ignore choisit seul, comme avant. Rien ici ne calcule ces
 * portees : elles sont LUES sur la meme base, par `/fail2ban/portee`, avec le
 * SQL des deux routes.
 */
window.RW_FAIL2BAN = true;

(function () {
    'use strict';

    var PASSERELLE = '/api/gateway';
    /*
     * ROUTE DU PORTAGE, PAS DE LA PASSERELLE. Elle ne joint aucune machine :
     * elle relit en base ce que les deux gestes de parc toucheraient. Il faut
     * la relire apres un releve — un releve ECRIT le cache, donc la portee
     * change, et un ecran qui garderait l'ancienne porterait deux verites sur
     * le meme objet.
     */
    var PORTEE = '/fail2ban/portee';

    var textes = {};
    try {
        var bloc = document.getElementById('f2b-textes');
        if (bloc) { textes = JSON.parse(bloc.textContent || '{}'); }
    } catch (e) { textes = {}; }

    var noms = {};
    try {
        var blocNoms = document.getElementById('f2b-noms');
        if (blocNoms) { noms = JSON.parse(blocNoms.textContent || '{}'); }
    } catch (e) { noms = {}; }

    var sectionHisto = document.querySelector('[data-rw="f2b-historique"]');
    var compteHisto = document.querySelector('[data-rw="f2b-historique-compte"]');
    var messageHisto = document.querySelector('[data-rw="f2b-historique-message"]');
    var cadreHisto = document.querySelector('[data-rw="f2b-historique-cadre"]');
    var corpsHisto = document.querySelector('[data-rw="f2b-historique-corps"]');
    var sectionFrise = document.querySelector('[data-rw="f2b-frise"]');
    var cadreFrise = document.querySelector('[data-rw="f2b-frise-cadre"]');
    var barresFrise = document.querySelector('[data-rw="f2b-frise-barres"]');
    var axeFrise = document.querySelector('[data-rw="f2b-frise-axe"]');
    var messageFrise = document.querySelector('[data-rw="f2b-frise-message"]');

    var voirConfig = document.querySelector('[data-rw="f2b-voir-config"]');
    var voirLogs = document.querySelector('[data-rw="f2b-voir-logs"]');
    var boutonInstaller = document.querySelector('[data-rw="f2b-installer"]');
    var boutonRedemarrer = document.querySelector('[data-rw="f2b-redemarrer"]');
    var sectionConfig = document.querySelector('[data-rw="f2b-config"]');
    var sourceConfig = document.querySelector('[data-rw="f2b-config-source"]');
    var messageConfig = document.querySelector('[data-rw="f2b-config-message"]');
    var contenuConfig = document.querySelector('[data-rw="f2b-config-contenu"]');
    var sectionLogs = document.querySelector('[data-rw="f2b-logs"]');
    var sourceLogs = document.querySelector('[data-rw="f2b-logs-source"]');
    var messageLogs = document.querySelector('[data-rw="f2b-logs-message"]');
    var contenuLogs = document.querySelector('[data-rw="f2b-logs-contenu"]');
    var sectionServices = document.querySelector('[data-rw="f2b-services-bloc"]');
    var messageServices = document.querySelector('[data-rw="f2b-services-message"]');
    var listeServices = document.querySelector('[data-rw="f2b-services"]');

    var detailJail = document.querySelector('[data-rw="f2b-jail-detail"]');
    var nomJail = document.querySelector('[data-rw="f2b-jail-nom"]');
    var configJail = document.querySelector('[data-rw="f2b-jail-config"]');
    var fermerJail = document.querySelector('[data-rw="f2b-jail-fermer"]');
    var messageBannies = document.querySelector('[data-rw="f2b-bannies-message"]');
    var cadreBannies = document.querySelector('[data-rw="f2b-bannies-cadre"]');
    var corpsBannies = document.querySelector('[data-rw="f2b-bannies-corps"]');
    var champBan = document.querySelector('[data-rw="f2b-ban-ip"]');
    var boutonBannir = document.querySelector('[data-rw="f2b-bannir"]');
    var boutonTout = document.querySelector('[data-rw="f2b-tout-debannir"]');
    var confirmation = document.querySelector('[data-rw="f2b-confirmation"]');
    var confTitre = document.querySelector('[data-rw="f2b-confirmation-titre"]');
    var confTexte = document.querySelector('[data-rw="f2b-confirmation-texte"]');
    var confirmer = document.querySelector('[data-rw="f2b-confirmer"]');
    var annuler = document.querySelector('[data-rw="f2b-annuler"]');
    var journalGestes = document.querySelector('[data-rw="f2b-journal"]');

    var jailCourante = null;
    var geoOfferte = !! (corpsBannies && corpsBannies.dataset.geo === '1');

    var blocBlanche = document.querySelector('[data-rw="f2b-blanche"]');
    var sourceBlanche = document.querySelector('[data-rw="f2b-blanche-source"]');
    var messageBlanche = document.querySelector('[data-rw="f2b-blanche-message"]');
    var listeBlanche = document.querySelector('[data-rw="f2b-blanche-liste"]');
    var champBlanche = document.querySelector('[data-rw="f2b-blanche-ip"]');
    var ajouterBlanche = document.querySelector('[data-rw="f2b-blanche-ajouter"]');
    var reglages = document.querySelector('[data-rw="f2b-jail-reglages"]');
    var reglagesTitre = document.querySelector('[data-rw="f2b-reglages-titre"]');
    var champMaxretry = document.querySelector('[data-rw="f2b-maxretry"]');
    var champBantime = document.querySelector('[data-rw="f2b-bantime"]');
    var champFindtime = document.querySelector('[data-rw="f2b-findtime"]');
    var boutonActiver = document.querySelector('[data-rw="f2b-jail-activer"]');
    var reglagesAnnuler = document.querySelector('[data-rw="f2b-reglages-annuler"]');

    var jailAActiver = null;

    /* ── F6 : les deux gestes de parc et leur portee ─────────────────── */
    var zonePortee = document.querySelector('[data-rw="f2b-portee"]');
    var messagePortee = document.querySelector('[data-rw="f2b-portee-message"]');
    var relirePortee = document.querySelector('[data-rw="f2b-portee-relire"]');
    var boutonInstallerParc = document.querySelector('[data-rw="f2b-installer-parc"]');
    var boutonBannirParc = document.querySelector('[data-rw="f2b-bannir-parc"]');
    var aideParcBan = document.querySelector('[data-rw="f2b-parc-ban-aide"]');
    var blocRecopie = document.querySelector('[data-rw="f2b-recopie-bloc"]');
    var champRecopie = document.querySelector('[data-rw="f2b-recopie"]');
    var messageRecopie = document.querySelector('[data-rw="f2b-recopie-message"]');

    /*
     * ══ UNE PORTEE INCONNUE N'EST PAS UNE PORTEE VIDE ═════════════════════
     *
     * Le repli `{ installer: [], bannir: [] }` se rendrait « ce geste ne
     * toucherait aucune machine » — une phrase FAUSSE et rassurante, alors que
     * la verite est « on ne sait pas ». Meme famille que l'etat vide qui
     * promettait « aucun paquet en attente » quand un depot etait injoignable.
     *
     * `porteeLue` porte donc la difference, et les deux gestes sont REFUSES
     * tant qu'elle est fausse : un geste de parc ne s'envoie pas sans savoir
     * sur combien de machines il porte. Fail-closed.
     */
    var portee = { installer: [], bannir: [], parc: 0 };
    var porteeLue = false;
    try {
        var blocPortee = document.getElementById('f2b-portee-donnees');
        if (blocPortee) {
            var brut = JSON.parse(blocPortee.textContent || 'null');
            // On exige la FORME, pas seulement un objet : un JSON valide mais
            // d'une autre forme donnerait des listes `undefined`.
            if (brut && Array.isArray(brut.installer) && Array.isArray(brut.bannir)) {
                portee = brut;
                porteeLue = true;
            }
        }
    } catch (e) { porteeLue = false; }

    var choix = document.querySelector('[data-rw="f2b-serveur"]');
    var relever = document.querySelector('[data-rw="f2b-relever"]');
    var message = document.querySelector('[data-rw="f2b-etat-message"]');
    var blocStatut = document.querySelector('[data-rw="f2b-statut"]');
    var contenuStatut = document.querySelector('[data-rw="f2b-statut-contenu"]');
    var blocJails = document.querySelector('[data-rw="f2b-jails-bloc"]');
    var compteJails = document.querySelector('[data-rw="f2b-jails-compte"]');
    var grilleJails = document.querySelector('[data-rw="f2b-jails"]');
    if (! choix || ! relever || ! message) { return; }

    function machineChoisie() {
        var o = choix.options[choix.selectedIndex];

        return (o && o.value) ? o : null;
    }

    function majChoix() {
        var o = machineChoisie();
        relever.disabled = (o === null);
        if (o === null) {
            message.textContent = textes.choisir || '';
            message.classList.remove('rw-erreur');

            return;
        }
        // FAIL2BAN PROTEGE LA MACHINE. Sur une machine de production, le dire au
        // moment du CHOIX : les gestes qui suivront la laisseraient exposee, et
        // c'est maintenant qu'on decide sur quoi on travaille.
        var sensible = (o.dataset.sensible === '1');
        message.textContent = sensible ? (textes.sensible_avert || '') : '';
        message.classList.toggle('rw-erreur', sensible);
    }

    /*
     * JS-10 : le numero du releve COURANT. Un releve de A qui rendait apres
     * le passage a B peignait le statut et les jails de A sous le nom de B,
     * et rouvrait les gestes (lire la configuration, redemarrer) sur B.
     */
    var releveCourant = 0;

    /*
     * Audit n°2, L6-13 : le numero de la MACHINE affichee. Il ne change qu'au
     * changement de machine (un releve sur la meme machine ne perime pas
     * l'historique qu'il vient lui-meme de redemander). Chaque lecture retient
     * le sien au depart ; au retour, s'il a change, elle n'ecrit rien : la
     * configuration, le journal, l'historique, la frise, les services, la jail
     * et la liste blanche de A ne s'affichent plus sous le nom de B.
     */
    var machineCourante = 0;
    function perimee(mien) { return mien !== machineCourante; }

    choix.addEventListener('change', function () {
        majChoix();
        // JS-10 : le statut et les jails de A ne restent pas sous le nom de B.
        releveCourant += 1;
        machineCourante += 1;
        if (blocStatut) { blocStatut.hidden = true; }
        if (blocJails) { blocJails.hidden = true; }
        // L'HISTORIQUE SE CHARGE AU CHOIX, PAS AU RELEVE. Il est en base et ne
        // depend d'aucune machine : le rendre tributaire d'une session SSH le
        // masquerait exactement quand on vient le consulter (E-156).
        chargeHistorique();
        chargeFrise();
        /*
         * CHANGER DE MACHINE EFFACE CE QUI APPARTENAIT A LA PRECEDENTE.
         *
         * Sans cela, la configuration de A resterait a l'ecran sous le nom de B
         * — la meme confusion qu'E-162, par un autre chemin. Les deux boutons de
         * lecture se recachent : ils ne se rouvrent qu'apres un releve qui dit
         * que fail2ban est installe SUR CETTE machine.
         */
        if (voirConfig) { voirConfig.hidden = true; }
        if (voirLogs) { voirLogs.hidden = true; }
        if (boutonInstaller) { boutonInstaller.hidden = true; }
        if (boutonRedemarrer) { boutonRedemarrer.hidden = true; }
        if (sectionConfig) { sectionConfig.hidden = true; }
        if (sectionLogs) { sectionLogs.hidden = true; }
        if (sectionServices) { sectionServices.hidden = true; }
        // Le detail d'une jail appartient a UNE machine : il se referme avec elle.
        if (detailJail) { detailJail.hidden = true; }
        jailCourante = null;
        /*
         * CHANGER DE MACHINE ANNULE LA DECISION EN COURS, il ne la CACHE pas.
         *
         * Cette ligne posait `confirmation.hidden = true` — le panneau
         * disparaissait mais `gestEnAttente` restait arme, avec la machine
         * PRECEDENTE dans sa fermeture. C'est la forme exacte du defaut
         * d'`update/` (« un panneau qui s'ouvre repart d'un etat connu »), et F6
         * le rend consequent : un geste en attente peut viser tout le parc.
         * `ferme()` remet aussi la recopie a zero.
         */
        ferme();
        if (blocBlanche) { blocBlanche.hidden = true; }
        if (reglages) { reglages.hidden = true; }
        jailAActiver = null;
    });
    majChoix();

    /** FAIL-CLOSED : sans `success === true`, on rend `null`, jamais un objet vide. */
    function lit(chemin, envoi) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(envoi),
        }).then(function (r) { return r.json().catch(function () { return null; }); })
          .then(function (d) { return (d && d.success === true) ? d : null; })
          .catch(function () { return null; });
    }

    /**
     * L'etat, en TROIS valeurs et non en booleen.
     *
     * « Pas installe », « installe mais arrete » et « actif » appellent des
     * gestes differents : les replier sur « ca marche / ca ne marche pas »
     * ferait perdre celui qui compte — car une machine sans fail2ban et une
     * machine dont le service est tombe ne se reparent pas pareil.
     */
    function etatDe(d) {
        if (! d.installed) { return 'absent'; }

        return d.running ? 'actif' : 'arrete';
    }

    function rendStatut(d) {
        var etat = etatDe(d);
        contenuStatut.innerHTML = '';

        var pastille = document.createElement('span');
        pastille.className = 'rw-pastille rw-pastille--'
            + (etat === 'actif' ? 'ok' : (etat === 'absent' ? 'echec' : 'attente'));
        pastille.setAttribute('data-rw', 'f2b-etat-' + etat);
        pastille.textContent = textes['etat_' + etat] || etat;
        contenuStatut.appendChild(pastille);

        // UN ETAT QUI N'EST PAS « ACTIF » DIT CE QU'IL IMPLIQUE. « Arrete » seul
        // ne dit pas qu'aucune adresse n'est bannie pendant ce temps.
        if (etat !== 'actif' && textes['etat_' + etat + '_aide']) {
            var aide = document.createElement('p');
            aide.className = 'rw-aide';
            aide.textContent = textes['etat_' + etat + '_aide'];
            contenuStatut.appendChild(aide);
        }
        blocStatut.hidden = false;
    }

    /**
     * LE PLURIEL, COMPOSE ET NON PARENTHESE.
     *
     * « 1 bannies » etait rendu a l'ecran. Aucune assertion ne pouvait le voir :
     * la propriete testee etait « le compteur affiche un nombre ». Vu a l'image.
     *
     * Le seuil est `n > 1` et non `n !== 1` : en francais, zero prend le
     * SINGULIER (« 0 bannie »). En anglais la forme est invariable, la regle ne
     * change donc rien — et une regle par langue vivrait dans le catalogue, pas
     * ici.
     */
    function pluriel(cleUne, clePlusieurs, n) {
        var modele = textes[n > 1 ? clePlusieurs : cleUne] || '';

        return modele.replace(':nb', function () { return String(n); });
    }

    function rendJails(jails) {
        grilleJails.innerHTML = '';
        var total = 0;
        (jails || []).forEach(function (j) {
            total += (j.currently_banned || 0);
            var carte = document.createElement('div');
            carte.className = 'rw-carte';
            carte.setAttribute('data-rw', 'f2b-jail-' + (j.name || ''));
            var titre = document.createElement('p');
            titre.className = 'rw-sous-titre-fort';
            titre.textContent = j.name || '';
            var compte = document.createElement('p');
            compte.className = 'rw-aide';
            // `null` : le backend n'a pas pu lire cette jail. Ce n'est pas zero.
            compte.textContent = j.currently_banned == null
                ? (textes.jail_inconnu || '')
                : pluriel('compte_bannies_une', 'compte_bannies_plusieurs', j.currently_banned);
            carte.appendChild(titre);
            carte.appendChild(compte);
            // OUVRIR LE DETAIL EST UNE LECTURE : la carte est un bouton, pas une
            // `div` cliquable — un lecteur d'ecran doit savoir qu'elle agit.
            carte.setAttribute('role', 'button');
            carte.setAttribute('tabindex', '0');
            carte.addEventListener('click', function () { ouvreJail(j.name || ''); });
            carte.addEventListener('keydown', function (e) {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); ouvreJail(j.name || ''); }
            });
            grilleJails.appendChild(carte);
        });

        // UN ZERO S'ENONCE. « 0 jail » se lit comme une donnee ; « fail2ban
        // tourne, mais ne surveille rien » se comprend sans interpreter.
        compteJails.textContent = (jails && jails.length)
            ? pluriel('jails_une', 'jails_plusieurs', jails.length)
                + ' · ' + pluriel('adresses_une', 'adresses_plusieurs', total)
            : (textes.jails_aucune || '');
        blocJails.hidden = false;
    }

    /**
     * UN ECRAN NE PORTE PAS DEUX VERITES SUR LE MEME OBJET.
     *
     * Le tableau « Dernier releve connu » restait a l'ancienne valeur pendant
     * que la zone « Etat » annoncait la nouvelle : la meme machine y figurait
     * « installe, mais arrete » ET « actif », a dix centimetres d'ecart. Vu a
     * l'image du sous-lot F1.
     *
     * Le releve ECRIT le cache cote backend : mettre la ligne a jour ne fait
     * qu'afficher ce qui vient d'y etre range. La date devient « a l'instant »
     * plutot qu'un horodatage forge ici — c'est le serveur qui tient l'heure.
     */
    function majLigneCache(id, d) {
        var tr = document.querySelector('[data-rw="f2b-cache-' + id + '"]');
        if (! tr) { return; }
        var cases = tr.querySelectorAll('td');
        if (cases.length < 4) { return; }

        var etat = etatDe(d);
        cases[1].innerHTML = '';
        var pastille = document.createElement('span');
        pastille.className = 'rw-pastille rw-pastille--'
            + (etat === 'actif' ? 'ok' : (etat === 'absent' ? 'echec' : 'attente'));
        pastille.textContent = textes['etat_' + etat] || etat;
        cases[1].appendChild(pastille);
        if (etat !== 'actif' && textes['etat_' + etat + '_aide']) {
            var aide = document.createElement('div');
            aide.className = 'rw-aide';
            aide.textContent = textes['etat_' + etat + '_aide'];
            cases[1].appendChild(aide);
        }

        var total = 0;
        (d.jails || []).forEach(function (j) { total += (j.currently_banned || 0); });
        // Une machine SANS fail2ban n'a pas « zero adresse bannie » : elle n'a
        // pas de compteur du tout. Le tiret cadratin le dit, le zero mentirait.
        cases[2].textContent = d.installed ? String(total) : '—';
        cases[3].textContent = textes.cache_maintenant || '';
    }

    /**
     * UN ETAT VIDE DIT CE QUI MANQUE, ET POURQUOI.
     *
     * Le legacy sort par `return` des que la reponse est vide, laissant les
     * sections `hidden` : « aucun ban enregistre » et « la lecture a echoue »
     * produisent alors **exactement le meme ecran** — rien (E-153). Les deux
     * fonctions finissent d'ailleurs par un `catch (_) {}`.
     */
    function poseMessage(hote, cleTitre, cleTexte, enErreur) {
        hote.innerHTML = '';
        var bloc = document.createElement('div');
        bloc.className = enErreur ? 'rw-vide rw-vide--erreur' : 'rw-vide';
        bloc.setAttribute('data-rw', enErreur ? 'f2b-echec' : 'f2b-vide');
        var titre = document.createElement('p');
        titre.className = 'rw-sous-titre-fort';
        titre.textContent = textes[cleTitre] || '';
        var texte = document.createElement('p');
        texte.className = 'rw-prose';
        texte.textContent = textes[cleTexte] || '';
        bloc.appendChild(titre);
        bloc.appendChild(texte);
        hote.appendChild(bloc);
    }

    /**
     * LA DATE SUIT LA LANGUE DE L'INTERFACE.
     *
     * Le legacy ecrit `toLocaleString('fr-FR')` en dur (`main.js:298`) : la date
     * reste au format francais meme en anglais (E-158). On lit la langue sur
     * `<html lang>`, que le gabarit du portage remplit par `app()->getLocale()`
     * — a la difference du legacy, qui l'ecrit « fr » en dur.
     */
    function langue() {
        return document.documentElement.getAttribute('lang') || 'fr';
    }
    function dateLisible(brut) {
        if (! brut) { return ''; }
        var d = new Date(brut);
        if (isNaN(d.getTime())) { return String(brut); }

        return d.toLocaleString(langue());
    }

    /**
     * LA COLONNE « PAR » NOMME UNE PERSONNE.
     *
     * `performed_by` porte l'identifiant NUMERIQUE depose par `X-User-ID`, ou la
     * chaine litterale `admin` en repli (E-157). Ce qui ne se resout pas ne se
     * DEVINE pas : on le dit.
     */
    function auteur(valeur) {
        var v = String(valeur == null ? '' : valeur).trim();
        if (v === '') { return { texte: textes.par_repli || '', resolu: false, aide: textes.par_repli_aide || '' }; }
        if (v === 'admin') { return { texte: textes.par_repli || '', resolu: false, aide: textes.par_repli_aide || '' }; }
        if (Object.prototype.hasOwnProperty.call(noms, v)) {
            return { texte: noms[v], resolu: true, aide: '' };
        }
        if (/^\d+$/.test(v)) {
            return { texte: (textes.par_inconnu || '').replace(':id', function () { return v; }), resolu: false, aide: '' };
        }

        return { texte: v, resolu: true, aide: '' };
    }

    function machineDuChoix() {
        var o = machineChoisie();

        return o ? { id: parseInt(o.value, 10), total: parseInt(o.dataset.histo || '0', 10) } : null;
    }

    /** FAIL-CLOSED en LECTURE : `undefined` = echec, `[]` = vide et c'est tout. */
    function litGet(chemin) {
        return fetch(PASSERELLE + chemin, { headers: { Accept: 'application/json' } })
            .then(function (r) { return r.json().catch(function () { return null; }); })
            .then(function (d) { return (d && d.success === true) ? d : null; })
            .catch(function () { return null; });
    }

    function rendHistorique(lignes, total) {
        corpsHisto.innerHTML = '';
        lignes.forEach(function (h) {
            var tr = document.createElement('tr');
            [
                dateLisible(h.created_at),
                h.jail || '',
                h.ip_address || '',
            ].forEach(function (v, i) {
                var td = document.createElement('td');
                if (i === 2) { td.className = 'rw-tableau__mono'; }
                td.textContent = v;
                tr.appendChild(td);
            });

            var tdAction = document.createElement('td');
            var pastille = document.createElement('span');
            var estBan = h.action === 'ban';
            pastille.className = 'rw-pastille rw-pastille--' + (estBan ? 'echec' : 'ok');
            pastille.setAttribute('data-rw', 'f2b-action-' + (h.action || ''));
            pastille.textContent = textes[estBan ? 'action_ban' : 'action_unban'] || (h.action || '');
            tdAction.appendChild(pastille);
            tr.appendChild(tdAction);

            var a = auteur(h.performed_by);
            var tdPar = document.createElement('td');
            tdPar.textContent = a.texte;
            if (! a.resolu) { tdPar.className = 'rw-non-resolu'; }
            if (a.aide) { tdPar.title = a.aide; }
            tr.appendChild(tdPar);

            corpsHisto.appendChild(tr);
        });

        // UN TABLEAU TRONQUE DIT QU'IL L'EST. La route rend 50 lignes au plus et
        // n'annonce aucun total : le legacy affiche donc les cinquante dernieres
        // en ayant l'air exhaustif (E-154). Le total vient de la page.
        var montre = lignes.length;
        compteHisto.textContent = (total > montre)
            ? (textes.histo_tronque || '').replace(':montre', function () { return String(montre); }).replace(':total', function () { return String(total); })
            : (textes.histo_tout || '').replace(':nb', function () { return String(montre); });
        compteHisto.setAttribute('data-rw-tronque', total > montre ? '1' : '0');
    }

    function chargeHistorique() {
        var m = machineDuChoix();
        if (! sectionHisto) { return; }
        if (! m) {
            sectionHisto.hidden = true;

            return;
        }
        sectionHisto.hidden = false;
        cadreHisto.hidden = true;
        compteHisto.textContent = '';
        messageHisto.innerHTML = '';

        var mien = machineCourante;
        litGet('/fail2ban/history?server_id=' + m.id).then(function (d) {
            if (perimee(mien)) { return; }
            if (! d) {
                poseMessage(messageHisto, 'histo_echec_titre', 'histo_echec', true);

                return;
            }
            var lignes = d.history || [];
            if (! lignes.length) {
                poseMessage(messageHisto, 'histo_vide_titre', 'histo_vide', false);

                return;
            }
            cadreHisto.hidden = false;
            rendHistorique(lignes, Math.max(m.total, lignes.length));
        });
    }

    /**
     * LA FRISE : LA HAUTEUR ET L'ECHELLE MESURENT LA MEME GRANDEUR.
     *
     * Le legacy calcule son echelle sur `ban + unban` et la hauteur sur `ban`
     * seul : une barre est systematiquement plus basse que son echelle ne le
     * laisse croire, et un jour de six debans tombe au plancher, en vert, comme
     * un jour vide (E-155).
     *
     * Et la hauteur est posee en PIXELS, calculee sur `clientHeight` : une
     * hauteur en pourcentage se resout contre le parent, et si celui-ci tire sa
     * hauteur d'une classe purgee, toutes les barres valent zero (E-159).
     */
    function rendFrise(stats) {
        var jours = {};
        (stats || []).forEach(function (s) {
            if (! jours[s.day]) { jours[s.day] = { ban: 0, unban: 0 }; }
            jours[s.day][s.action] = (jours[s.day][s.action] || 0) + (s.count || 0);
        });
        var cles = Object.keys(jours).sort();
        barresFrise.innerHTML = '';
        axeFrise.innerHTML = '';
        if (! cles.length) { return 0; }

        var totalMax = 1;
        cles.forEach(function (j) {
            totalMax = Math.max(totalMax, jours[j].ban + jours[j].unban);
        });
        // `clientHeight` du cadre des barres, moins la place du nombre ecrit
        // au-dessus. Mesure en pixels, jamais un pourcentage.
        var haut = Math.max(40, (barresFrise.clientHeight || 148) - 18);

        cles.forEach(function (j) {
            var c = jours[j];
            var total = c.ban + c.unban;
            var barre = document.createElement('div');
            barre.className = 'rw-frise__barre';
            barre.setAttribute('data-rw', 'f2b-barre-' + j);

            var valeur = document.createElement('span');
            valeur.className = 'rw-frise__valeur';
            valeur.textContent = String(total);
            barre.appendChild(valeur);

            var corps = document.createElement('div');
            var domine = c.ban > 0 && c.unban > 0 ? 'mixte' : (c.ban > 0 ? 'ban' : 'unban');
            corps.className = 'rw-frise__corps rw-frise__corps--' + domine;
            if (domine === 'mixte') {
                corps.style.setProperty('--rw-part-unban',
                    Math.round((c.unban / total) * 100) + '%');
            }
            corps.style.height = Math.max(4, Math.round((total / totalMax) * haut)) + 'px';
            barre.appendChild(corps);

            var phrase = (textes.frise_jour || '')
                .replace(':date', function () { return j; }).replace(':bans', function () { return String(c.ban); }).replace(':unbans', function () { return String(c.unban); });
            barre.setAttribute('aria-label', phrase);
            barre.title = phrase;
            barresFrise.appendChild(barre);

            // L'AXE EST VISIBLE. Le legacy ne met les dates que dans `title`.
            var etiquette = document.createElement('span');
            etiquette.className = 'rw-frise__date';
            // La date de l'axe suit la LANGUE, comme celles du tableau : un
            // fragment d'ISO (« 08-24 ») n'est ni francais ni anglais, et se lit
            // a l'envers selon le lecteur.
            var d = new Date(j + 'T00:00:00');
            etiquette.textContent = isNaN(d.getTime())
                ? j
                : d.toLocaleDateString(langue(), { day: '2-digit', month: '2-digit' });
            axeFrise.appendChild(etiquette);
        });

        return cles.length;
    }

    function chargeFrise() {
        var m = machineDuChoix();
        if (! sectionFrise) { return; }
        if (! m) {
            sectionFrise.hidden = true;

            return;
        }
        sectionFrise.hidden = false;
        messageFrise.innerHTML = '';
        cadreFrise.hidden = true;

        var mien = machineCourante;
        litGet('/fail2ban/stats?server_id=' + m.id + '&days=30').then(function (d) {
            if (perimee(mien)) { return; }
            if (! d) {
                poseMessage(messageFrise, 'histo_echec_titre', 'histo_echec', true);

                return;
            }
            var n = rendFrise(d.stats || []);
            if (! n) {
                poseMessage(messageFrise, 'frise_vide_titre', 'frise_vide', false);

                return;
            }
            cadreFrise.hidden = false;
        });
    }

    /*
     * ══ UNE SEULE NOTION DE « LA MACHINE » ════════════════════════════════
     *
     * Le legacy en a deux : `loadConfig` lit `getServer()` — le SELECTEUR — et
     * douze autres gestes lisent `_currentServer`, pose au dernier releve
     * REUSSI. Relever sur A, changer le selecteur pour B, et tout agit sur A
     * pendant que l'ecran montre B (E-162). Les `confirm()` nomment la vraie
     * cible : la confirmation dit vrai, c'est le selecteur qui ment.
     *
     * Ici il n'y a **aucune** variable de machine « courante ». Tout part de
     * `machineChoisie()`, c'est-a-dire de ce que l'ecran affiche. Un geste ne
     * peut donc pas viser une machine que l'operateur ne regarde pas.
     */
    function nomMachineChoisie() {
        var o = machineChoisie();

        return o ? (o.dataset.nom || o.textContent || '').trim() : '';
    }

    /**
     * LIRE UN FICHIER DISTANT — et distinguer TROIS issues, pas deux.
     *
     * Le legacy en distingue une : il pose la reponse dans un `<pre>`. Le
     * marqueur `[FICHIER ABSENT]`, fabrique par un `|| echo` du shell, y devient
     * donc le contenu du fichier (E-161).
     *
     *   la lecture echoue      -> on le dit, et ce n'est PAS « fichier vide » ;
     *   le fichier est absent  -> on le dit, dans la langue de l'interface ;
     *   le fichier existe      -> on l'affiche tel quel.
     */
    var ABSENCE = /^\s*\[(FICHIER|LOG|FILE) ABSENT\]\s*$/i;

    function rendFichier(cadre, cles, texte) {
        cadre.source.textContent = '';
        cadre.message.innerHTML = '';
        cadre.contenu.hidden = true;
        cadre.section.hidden = false;

        if (texte === null) {
            poseMessage(cadre.message, 'lecture_echec_titre', 'lecture_echec', true);

            return 'echec';
        }
        if (ABSENCE.test(texte)) {
            poseMessage(cadre.message, cles.titre, cles.texte, false);

            return 'absent';
        }
        cadre.contenu.textContent = texte;
        cadre.contenu.hidden = false;
        cadre.source.textContent = (textes.lu_a_l_instant || '')
            .replace(':machine', function () { return nomMachineChoisie(); });

        return 'contenu';
    }

    /** FAIL-CLOSED : sans `success === true`, on rend `null`, jamais du vide. */
    function litDistant(chemin, envoi) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(envoi),
        }).then(function (r) { return r.json().catch(function () { return null; }); })
          .then(function (d) { return (d && d.success === true) ? d : null; })
          .catch(function () { return null; });
    }

    /**
     * UN GESTE REND SON VERDICT ET SON MOTIF — au contraire d'une lecture.
     *
     * `litDistant` reduit tout echec a `null` : l'ecran disait « la machine a
     * refuse la lecture » la ou le backend nommait la cause.
     *
     *   fait       le backend confirme ;
     *   echec      il a repondu non, avec sa raison ;
     *   incertain  aucune reponse exploitable : la requete est peut-etre partie,
     *              et le geste a pu avoir lieu. On n'invite pas a recommencer.
     */
    function envoieGeste(chemin, envoi) {
        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(envoi),
        }).then(function (r) { return r.json(); })
          .then(verdictDe)
          .catch(function () { return verdictDe(null); });
    }

    function verdictDe(d) {
        if (! d || typeof d !== 'object' || d.incertain === true) {
            return { issue: 'incertain', message: textes.geste_incertain || '', corps: null };
        }
        if (d.success === true) { return { issue: 'fait', message: d.message || '', corps: d }; }

        return { issue: 'echec', message: d.message || d.error || textes.parc_echec_muet || '', corps: d };
    }

    /**
     * Le verdict au journal. Si l'ecran est passe a une autre machine, il porte
     * le nom de celle du geste : sans lui, on le lirait comme celui de B.
     */
    function annonceVerdict(v, mien, nom) {
        var cle = { fait: 'geste_reussi', echec: 'geste_echoue', incertain: 'geste_reussi' }[v.issue];
        journalise((perimee(mien) ? nom + ' — ' : '') + remplit(cle, { message: v.message }),
            v.issue !== 'fait');
    }

    function litConfig() {
        var o = machineChoisie();
        if (! o) { return; }
        voirConfig.disabled = true;
        var mien = machineCourante;
        litDistant('/fail2ban/config', { machine_id: parseInt(o.value, 10) }).then(function (d) {
            voirConfig.disabled = false;
            if (perimee(mien)) { return; }
            rendFichier({
                section: sectionConfig, source: sourceConfig,
                message: messageConfig, contenu: contenuConfig,
            }, { titre: 'fichier_absent_titre', texte: 'fichier_absent' },
                d === null ? null : String(d.config == null ? '' : d.config));
        });
    }

    function litLogs() {
        var o = machineChoisie();
        if (! o) { return; }
        voirLogs.disabled = true;
        var mien = machineCourante;
        litDistant('/fail2ban/logs', { machine_id: parseInt(o.value, 10), lines: 100 })
            .then(function (d) {
                voirLogs.disabled = false;
                if (perimee(mien)) { return; }
                rendFichier({
                    section: sectionLogs, source: sourceLogs,
                    message: messageLogs, contenu: contenuLogs,
                }, { titre: 'journal_absent_titre', texte: 'journal_absent' },
                    d === null ? null : String(d.logs == null ? '' : d.logs));
            });
    }

    /**
     * LES SERVICES DETECTES — et l'etat s'ecrit en MOT.
     *
     * Le legacy distingue installe et absent par `opacity-50`. Elle n'est pas
     * purgee aujourd'hui, mais une distinction qui ne tient qu'a une classe
     * utilitaire est a un purge pres de disparaitre — trois defauts de ce
     * chantier viennent de la — et elle ne dit rien a un lecteur d'ecran.
     */
    function rendServices(services) {
        listeServices.innerHTML = '';
        messageServices.innerHTML = '';
        sectionServices.hidden = false;
        if (! services || ! services.length) {
            poseMessage(messageServices, 'services_vide_titre', 'services_vide', false);

            return;
        }
        services.forEach(function (s) {
            var ligne = document.createElement('div');
            ligne.className = 'rw-liste-etats__ligne'
                + (s.installed ? '' : ' rw-liste-etats__ligne--absent');
            ligne.setAttribute('data-rw', 'f2b-service-' + (s.service || ''));

            var nom = document.createElement('span');
            nom.className = 'rw-liste-etats__nom';
            nom.textContent = s.service || '';
            ligne.appendChild(nom);

            var etat = document.createElement('span');
            etat.className = 'rw-pastille rw-pastille--' + (s.installed ? 'ok' : 'attente');
            etat.textContent = textes[s.installed ? 'services_installe' : 'services_absent'] || '';
            ligne.appendChild(etat);

            var jails = document.createElement('span');
            jails.className = 'rw-liste-etats__jails';
            (s.jails || []).forEach(function (j) {
                if (s.installed && ! j.enabled) {
                    // ACTIVER UNE JAIL EST UNE ECRITURE : c'est un bouton, pas
                    // une pastille. Et il n'est offert que si le service est la.
                    var b = document.createElement('button');
                    b.type = 'button';
                    b.className = 'rw-bouton rw-bouton--discret rw-bouton--minuscule';
                    b.setAttribute('data-rw', 'f2b-activer-' + (j.name || ''));
                    b.textContent = (j.name || '') + ' +';
                    b.addEventListener('click', function () { ouvreReglages(j.name || ''); });
                    jails.appendChild(b);

                    return;
                }
                var p = document.createElement('span');
                p.className = 'rw-badge ' + (j.enabled ? 'rw-badge--ok' : 'rw-badge--neutre');
                p.textContent = (j.name || '') + (j.enabled
                    ? ' \u00b7 ' + (textes.services_jail_active || '') : '');
                jails.appendChild(p);
            });
            ligne.appendChild(jails);
            listeServices.appendChild(ligne);
        });
    }

    function detecteServices() {
        var o = machineChoisie();
        if (! o) { return; }
        var mien = machineCourante;
        litDistant('/fail2ban/services', { machine_id: parseInt(o.value, 10) })
            .then(function (d) {
                if (perimee(mien)) { return; }
                if (! d) {
                    listeServices.innerHTML = '';
                    messageServices.innerHTML = '';
                    sectionServices.hidden = false;
                    poseMessage(messageServices, 'lecture_echec_titre', 'lecture_echec', true);

                    return;
                }
                rendServices(d.services || []);
            });
    }

    /* ══ F4 : LE DETAIL D'UNE JAIL, ET LES DEUX GESTES QUI ECRIVENT ══════ */

    function journalise(texte, enErreur) {
        if (! journalGestes) { return; }
        var p = document.createElement('p');
        p.textContent = texte;
        if (enErreur) { p.className = 'rw-non-resolu'; }
        journalGestes.appendChild(p);
        journalGestes.scrollTop = journalGestes.scrollHeight;
        // Le cadre annoncait « aucun geste » par son `aria-label` : il ne peut
        // plus le dire des qu'il porte une ligne.
        journalGestes.classList.remove('rw-journal--vide');
        /*
         * LE JOURNAL VIT AU NIVEAU DE LA PAGE, DONC LOIN DU GESTE.
         *
         * Meme raison que pour le panneau de decision : un verdict ecrit hors du
         * champ ne vaut pas mieux qu'un verdict ecrit dans une section cachee.
         * `nearest` ne bouge rien s'il est deja visible.
         */
        journalGestes.scrollIntoView({ block: 'nearest' });
    }

    // L'utilitaire commun (socle.js) : le nom ENTIER du parametre est lu, un
    // `:n` ne mange plus un `:noms` (audit n°2, L6-05).
    function remplit(modele, valeurs) {
        return window.RW.remplit(textes[modele] || '', valeurs);
    }

    function rendConfigJail(cfg) {
        configJail.innerHTML = '';
        [
            ['jail_maxretry', cfg && cfg.maxretry],
            ['jail_bantime', cfg && cfg.bantime],
            ['jail_findtime', cfg && cfg.findtime],
        ].forEach(function (paire) {
            var bloc = document.createElement('div');
            bloc.className = 'rw-faits__bloc';
            var dt = document.createElement('dt');
            dt.textContent = textes[paire[0]] || '';
            var dd = document.createElement('dd');
            // UNE VALEUR NON LUE SE DIT. Un tiret laisserait croire a un zero.
            dd.textContent = (paire[1] === null || paire[1] === undefined || paire[1] === '')
                ? (textes.jail_inconnu || '')
                : (paire[0] === 'jail_maxretry'
                    ? String(paire[1])
                    : remplit('jail_secondes', { nb: paire[1] }));
            bloc.appendChild(dt);
            bloc.appendChild(dd);
            configJail.appendChild(bloc);
        });
    }

    function rendBannies(liste) {
        corpsBannies.innerHTML = '';
        messageBannies.innerHTML = '';
        if (! liste || ! liste.length) {
            cadreBannies.hidden = true;
            poseMessage(messageBannies, 'bannies_vide_titre', 'bannies_vide', false);

            return;
        }
        cadreBannies.hidden = false;
        liste.forEach(function (adresse) {
            var tr = document.createElement('tr');
            tr.setAttribute('data-rw', 'f2b-bannie-' + adresse);
            var tdIp = document.createElement('td');
            tdIp.className = 'rw-tableau__mono';
            tdIp.textContent = adresse;
            tr.appendChild(tdIp);
            var tdAction = document.createElement('td');
            var b = document.createElement('button');
            b.type = 'button';
            b.className = 'rw-bouton rw-bouton--discret rw-bouton--minuscule';
            b.setAttribute('data-rw', 'f2b-debannir-' + adresse);
            b.textContent = textes.debannir || '';
            b.addEventListener('click', function () { demandeDebannir(adresse); });
            tdAction.appendChild(b);

            /*
             * ══ F8 — LA GEOLOCALISATION ══════════════════════════════════
             *
             * ⚠ LE LIBELLE NE PORTE PAS L'ADRESSE, ET LE RESULTAT NON PLUS.
             *
             * `go-fail2ban-f4.mjs:566` mesure qu'une adresse bannie APPARAIT
             * dans cette liste, par `includes()` sur son `innerText`. Un
             * bouton « Geolocaliser <ip> » rendrait cette assertion
             * satisfiable par le BOUTON et non par le BAN : elle ne rougirait
             * pas, elle deviendrait vraie pour une autre raison. **Un faux
             * vert sur une assertion de surete ne se signale jamais.**
             *
             * L'adresse vit dans la cellule voisine et dans le JOURNAL. Elle
             * n'a pas besoin d'etre ici.
             *
             * Le span est declare AVANT le bouton : la fermeture capturerait
             * la variable et non sa valeur, donc l'ordre inverse marcherait —
             * mais il se relit comme un bug, et un lecteur ne devrait pas
             * avoir a raisonner sur le hissage pour valider une ligne.
             */
            var pays = document.createElement('span');
            pays.className = 'rw-badge';
            pays.setAttribute('data-rw', 'f2b-geoip-pays-' + adresse);
            pays.hidden = true;

            // Le backend reserve ce geste a l'administrateur : pas de bouton qui
            // ne peut que repondre non.
            var g = document.createElement('button');
            g.hidden = ! geoOfferte;
            g.type = 'button';
            g.className = 'rw-bouton rw-bouton--discret rw-bouton--minuscule';
            g.setAttribute('data-rw', 'f2b-geoip-' + adresse);
            g.textContent = textes.geo_bouton || '';
            g.addEventListener('click', function () { demandeGeo(adresse, pays); });
            tdAction.appendChild(g);
            tdAction.appendChild(pays);

            tr.appendChild(tdAction);
            corpsBannies.appendChild(tr);
        });
    }

    function ouvreJail(nom) {
        var o = machineChoisie();
        if (! o) { return; }
        jailCourante = nom;
        detailJail.hidden = false;
        confirmation.hidden = true;
        nomJail.textContent = remplit('jail_detail_titre', { jail: nom });
        configJail.innerHTML = '';
        corpsBannies.innerHTML = '';
        messageBannies.innerHTML = '';
        cadreBannies.hidden = true;

        var mien = machineCourante;
        litDistant('/fail2ban/jail', { machine_id: parseInt(o.value, 10), jail: nom })
            .then(function (d) {
                // Perimee aussi si une AUTRE jail a ete ouverte entre-temps.
                if (perimee(mien) || jailCourante !== nom) { return; }
                if (! d) {
                    poseMessage(messageBannies, 'lecture_echec_titre', 'lecture_echec', true);
                    rendConfigJail(null);

                    return;
                }
                rendConfigJail(d.config || null);
                rendBannies(d.banned_ips || d.banned || []);
            });
    }

    /*
     * ══ LE PANNEAU DE DECISION NOMME SA CIBLE ═════════════════════════════
     *
     * Le legacy ouvre `confirm(__('f2b_confirm_ban', {ip, jail, server}))` — et
     * son catalogue ignore les trois parametres : la boite dit « Bannir cette
     * IP ? ». On confirme un geste destructeur sans savoir sur quelle adresse ni
     * sur quelle machine (E-167), alors que la machine peut differer de celle
     * qu'affiche le selecteur (E-162).
     *
     * Ici le panneau dit l'adresse, la jail, LA MACHINE, et ce que le geste
     * ENGAGE — pas seulement ce qu'il fait.
     */
    var gestEnAttente = null;
    /** Le nombre a recopier, ou `null` quand le geste n'en demande pas. */
    var attendueRecopie = null;

    /**
     * Remet le panneau dans l'etat des gestes machine par machine.
     *
     * Appele a CHAQUE ouverture et a chaque fermeture : sans cela, un geste de
     * parc laisserait sa recopie exigee — ou son bouton desactive — au geste
     * suivant, qui n'a rien demande. Un panneau qui s'ouvre repart d'un etat
     * connu, c'est la lecon des quatre panneaux d'`update/`.
     */
    function reinitialiseRecopie() {
        attendueRecopie = null;
        if (champRecopie) { champRecopie.value = ''; }
        if (blocRecopie) { blocRecopie.hidden = true; }
        if (messageRecopie) { messageRecopie.hidden = true; }
        if (confirmer) { confirmer.disabled = false; }
    }

    /**
     * Ouvre le panneau de decision.
     *
     * `options.recopie` — un NOMBRE — exige de le recopier avant que
     * « Confirmer » ne s'active : c'est ce qui distingue une decision d'un
     * acquiescement, et le nombre choisi est celui qu'il faut justement lire
     * (combien de machines le geste touche).
     *
     * `options.bloque` rend la confirmation IMPOSSIBLE, parce que le geste ne
     * peut rien faire : on n'envoie pas une requete dont on sait qu'elle ne
     * touchera aucune machine. Le panneau s'ouvre quand meme — c'est lui qui
     * explique pourquoi il n'y a rien a faire.
     */
    function demande(cleTitre, cleTexte, valeurs, geste, options) {
        var opt = options || {};
        gestEnAttente = geste;
        confTitre.textContent = remplit(cleTitre, valeurs);
        confTexte.textContent = remplit(cleTexte, valeurs);
        reinitialiseRecopie();
        if (opt.bloque) {
            gestEnAttente = null;
            confirmer.disabled = true;
        } else if (typeof opt.recopie === 'number' && blocRecopie && champRecopie) {
            attendueRecopie = String(opt.recopie);
            blocRecopie.hidden = false;
            confirmer.disabled = true;
        }
        confirmation.hidden = false;
        /*
         * `center`, ET NON `nearest` — VU A L'IMAGE, AUX DEUX GRANDES LARGEURS.
         *
         * Le panneau vit au niveau de la PAGE : quand le geste part du bas de
         * page, il est AU-DESSUS de la fenetre, et `nearest` fait le defilement
         * MINIMUM — donc il l'aligne en haut, exactement la ou l'en-tete collant
         * du gabarit le recouvre. Mesure des captures de F6 : a 1400 px on lisait
         * « critiques, et 2 n'ont jamais ete relevees… », a 1920 px seulement
         * « machines a la fois… » — le TITRE et le debut du texte etaient
         * caches. On confirmait une installation sur tout un parc sans voir sur
         * quoi elle portait.
         *
         * Aucune assertion ne pouvait le voir : `innerText` rend le texte
         * recouvert comme le reste. C'est le troisieme defaut de ce chantier a ne
         * se montrer qu'a l'image pour cette raison precise — le plan le note
         * pour `block: 'start'`, et `nearest` retombe dessus des que l'element
         * est au-dessus du champ visible.
         */
        confirmation.scrollIntoView({ block: 'center' });
        if (blocRecopie && ! blocRecopie.hidden) { champRecopie.focus(); }
        else if (! confirmer.disabled) { confirmer.focus(); }
    }

    function ferme() {
        confirmation.hidden = true;
        gestEnAttente = null;
        reinitialiseRecopie();
    }

    if (champRecopie) {
        champRecopie.addEventListener('input', function () {
            if (attendueRecopie === null) { return; }
            var saisi = (champRecopie.value || '').trim();
            var juste = saisi === attendueRecopie;
            confirmer.disabled = ! juste;
            // Un nombre faux se DIT ; un champ encore vide n'est pas une faute.
            if (messageRecopie) { messageRecopie.hidden = juste || saisi === ''; }
        });
    }

    /** Validee AVANT tout envoi : rien ne part sur une saisie qui n'est pas une adresse. */
    function adresseValide(v) {
        return /^(\d{1,3}\.){3}\d{1,3}$/.test(v)
            ? v.split('.').every(function (n) { return Number(n) <= 255; })
            : /^[0-9a-f:]+$/i.test(v) && v.indexOf(':') !== -1;
    }

    function demandeBannir() {
        var o = machineChoisie();
        if (! o || ! jailCourante) { return; }
        var adresse = (champBan.value || '').trim();
        if (! adresseValide(adresse)) {
            journalise(textes.ban_invalide || '', true);

            return;
        }
        demande('conf_titre_ban', 'conf_texte_ban',
            { ip: adresse, jail: jailCourante, machine: nomMachineChoisie() },
            function () {
                agit('/fail2ban/ban',
                    { machine_id: parseInt(o.value, 10), jail: jailCourante, ip: adresse });
            });
    }

    /*
     * ══ F8 — INTERROGER UN TIERS SUR UNE ADRESSE ════════════════════════
     *
     * ⚠ C'EST UN APPEL SORTANT VERS UN SERVICE TIERS.
     *
     *     fail2ban_manager.py (_GEOIP_URL)   https://ipwho.is/<ip>
     *
     * (Audit n°2, L2-36 : le service precedent, ip-api.com, n'offrait que HTTP.)
     * Le panneau NOMME le tiers : « un service tiers » laisse croire a une
     * relation contractuelle, « ipwho.is » dit a qui l'adresse part. HTTPS
     * protege le trajet, pas la destination : l'adresse reste une donnee
     * personnelle qui quitte l'infrastructure. Il porte AUSSI le fait rassurant — les
     * adresses privees, de bouclage et reservees ne partent pas, elles sont
     * resolues localement.
     *
     * *Un panneau qui n'annonce que le risque fait renoncer a un geste sur ;
     * un panneau qui n'annonce que la garantie fait consentir a un geste qui
     * ne l'est pas.*
     *
     * ⛔ LA RESERVE DU BACKEND N'EST PAS RECOPIEE. Elle dit « l'IP est deja
     * publique, donc fuite negligeable ». C'est faux : ce qui n'est pas
     * public, c'est LE FAIT QUE NOTRE INFRASTRUCTURE L'A BANNIE — un
     * observateur du trafic sortant ne lit pas une adresse, il lit la carte de
     * ce que nous bloquons. Une reserve fausse recopiee devient une
     * justification.
     */
    /*
     * ══ ON LIT LE DRAPEAU AVANT D'OUVRIR LE PANNEAU ═══════════════════════════
     *
     * `geo_conf_texte` annonce que l'adresse « sera envoyée à ipwho.is ».
     * Interrupteur eteint, cette phrase est FAUSSE. **Eteint, il n'y a pas
     * de consentement a demander : il y a un etat a annoncer.**
     *
     * ⚠ LA SOURCE EST `/settings/announceable`, PAS `env()`. Le conteneur du
     * portage NE PORTE PAS `GEOIP_ENABLED` (mesure : `printenv` vide), donc un
     * `env('GEOIP_ENABLED', true)` rendrait TOUJOURS `true` et mentirait des que
     * l'exploitant l'eteint. La route rend la valeur EFFECTIVE du process qui
     * execute la garde — donc aussi la bonne reponse quand le backend n'a pas
     * encore ete recree.
     *
     * ⚠ LECTURE AU MOMENT DU CLIC, jamais mise en cache au chargement. Un drapeau
     * lu une fois puis garde pourrait annoncer « desactivee » alors que le reglage
     * a ete rallume entre-temps — donc promettre que rien ne part pendant que des
     * requetes sortent. L'inverse (annoncer la transmission alors qu'elle est
     * eteinte) ne fait qu'avertir de trop.
     *
     * ⚠ ET L'INCONNU SE COMPORTE COMME ALLUME. On ne supprime le consentement que
     * si le drapeau vaut EXPLICITEMENT `false`. `litGet` rend `null` en cas
     * d'echec, et le backend distingue « ce reglage vaut faux » de « je n'ai pas su
     * le lire » (`non_resolus`) : dans le doute, c'est l'avertissement qui est
     * honnete, parce que la requete peut tres bien partir. **Un repli inverse
     * dirait « rien ne part » pendant qu'une adresse sort.**
     */
    function demandeGeo(adresse, hotePays) {
        litGet('/settings/announceable').then(function (d) {
            var reglages = (d && d.settings) || {};
            if (reglages.geoip_enabled === false) {
                demande('geo_off_titre', 'geo_off_texte', {}, null, { bloque: true });

                return;
            }
            demandeGeoConsentement(adresse, hotePays);
        });
    }

    function demandeGeoConsentement(adresse, hotePays) {
        demande('geo_conf_titre', 'geo_conf_texte', { ip: adresse }, function () {
            ferme();
            if (hotePays) {
                hotePays.hidden = false;
                hotePays.textContent = textes.geo_en_cours || '';
            }
            litDistant('/fail2ban/geoip', { ip: adresse }).then(function (d) {
                /*
                 * QUATRE ISSUES, ET ELLES NE SE CONFONDENT PAS :
                 *   pas de reponse      -> le geste a echoue
                 *   countryCode « LO »  -> RIEN N'EST PARTI, l'adresse est locale
                 *   countryCode « ?? »  -> le tiers n'a pas su repondre
                 *   sinon               -> un pays
                 *
                 * Confondre les deux du milieu ferait croire a une
                 * transmission qui n'a pas eu lieu, ou a un silence qui n'en
                 * est pas un.
                 */
                if (! d) {
                    if (hotePays) { hotePays.textContent = ''; hotePays.hidden = true; }
                    journalise(remplit('geo_echec', { message: '' }), true);

                    return;
                }
                var code = String(d.countryCode || '??');
                /*
                 * `OFF` est place a cote de `LO` et non de `??` : ce sont les deux
                 * cas ou RIEN N'EST PARTI. `??` dit l'inverse — une requete a ete
                 * emise et le tiers n'a pas su repondre. Les ranger ensemble ferait
                 * lire un reglage comme une panne.
                 */
                var detail = code === 'LO' ? (textes.geo_locale || '')
                    : code === 'OFF' ? (textes.geo_desactivee || '')
                    : code === '??' ? (textes.geo_inconnu || '')
                    : remplit('geo_resultat', { pays: String(d.country || ''), code: code });
                if (hotePays) { hotePays.textContent = detail; hotePays.hidden = false; }
                journalise(remplit('geo_journal', { ip: adresse, detail: detail }), false);
            });
        });
    }

    function demandeDebannir(adresse) {
        var o = machineChoisie();
        if (! o || ! jailCourante) { return; }
        demande('conf_titre_debannir', 'conf_texte_debannir',
            { ip: adresse, jail: jailCourante, machine: nomMachineChoisie() },
            function () {
                agit('/fail2ban/unban',
                    { machine_id: parseInt(o.value, 10), jail: jailCourante, ip: adresse });
            });
    }

    function demandeToutDebannir() {
        var o = machineChoisie();
        if (! o || ! jailCourante) { return; }
        demande('conf_titre_tout', 'conf_texte_tout',
            { jail: jailCourante, machine: nomMachineChoisie(),
              nb: corpsBannies.querySelectorAll('tr').length },
            function () {
                agit('/fail2ban/unban_all',
                    { machine_id: parseInt(o.value, 10), jail: jailCourante });
            });
    }

    /**
     * UNE REUSSITE SE VERIFIE, ELLE NE S'ANNONCE PAS.
     *
     * Le backend teste desormais le code de retour (E-165 corrige au meme lot).
     * La page ne fait donc que RELAYER ce qu'il dit — et elle recharge le detail
     * de la jail apres, ce qui donne un second temoin : la liste des adresses
     * bannies doit refleter le geste.
     */
    /*
     * ══ LES DEUX GESTES PAR MACHINE — ISO-PERIMETRE ══════════════════════
     *
     * Le legacy les offrait. Ils avaient ete perdus par un arbitrage que
     * l'exploitant a annule : « le portage du legacy a iso-perimetre — apres
     * tu peux ameliorer, mais voila ».
     *
     * ILS PASSENT PAR `envoieGeste` ET NON PAR `agit`. `agit` remet a zero le
     * champ d'adresse et lit `jailCourante` : il appartient au ban. Un geste
     * de SERVICE qui viderait le champ de saisie d'un ban ferait disparaitre
     * une saisie en cours sans rapport avec lui.
     *
     * ⚠ AUCUNE SUITE NE DOIT LES DECLENCHER. `install` passe par le
     * gestionnaire de paquets de la machine et `restart` interrompt le
     * service. Si un banc doit les toucher, c'est la machine d'essai et sur
     * le mot de l'exploitant.
     */
    /*
     * ⚠ LE CHEMIN EST ECRIT DANS CHAQUE GESTE, ET C'EST DELIBERE.
     *
     * Ces deux fonctions passaient par un helper commun qui recevait le chemin
     * en ARGUMENT. Le code marchait — et `scripts/geste-porte.py` rendait
     * `ABSENT` pour les deux : son mecanisme derive UN saut de helper, et il y
     * en avait DEUX (geste -> gesteService -> litDistant).
     *
     * Un geste invisible a l'instrument du projet sera re-signale comme un trou
     * par la prochaine mesure. On ecrit donc le chemin la ou l'outil le voit,
     * meme si ça duplique six lignes : la lisibilite par l'instrument fait
     * partie du travail.
     */
    function suiteGeste(mien, nom) {
        return function (v) {
            annonceVerdict(v, mien, nom);
            // L'etat affiche vient d'un RELEVE, jamais de la reponse du geste. Et
            // seulement de la machine du geste : on ne releve pas B, que personne
            // n'a demande, parce que A vient de repondre.
            if (! perimee(mien) && v.issue !== 'echec') { faitReleve(); }
        };
    }

    function demandeInstaller() {
        var o = machineChoisie();
        if (! o) { return; }
        var suite = suiteGeste(machineCourante, nomMachineChoisie());
        demande('conf_titre_install', 'conf_texte_install',
            { machine: nomMachineChoisie() }, function () {
                ferme();
                envoieGeste('/fail2ban/install',
                    { machine_id: parseInt(o.value, 10) }).then(suite);
            });
    }

    function demandeRedemarrer() {
        var o = machineChoisie();
        if (! o) { return; }
        var suite = suiteGeste(machineCourante, nomMachineChoisie());
        demande('conf_titre_restart', 'conf_texte_restart',
            { machine: nomMachineChoisie() }, function () {
                ferme();
                envoieGeste('/fail2ban/restart',
                    { machine_id: parseInt(o.value, 10) }).then(suite);
            });
    }

    function agit(chemin, envoi) {
        ferme();
        var nom = jailCourante;
        var mien = machineCourante;
        var machine = nomMachineChoisie();
        envoieGeste(chemin, envoi).then(function (v) {
            annonceVerdict(v, mien, machine);
            if (perimee(mien)) { return; }
            if (v.issue === 'fait') { champBan.value = ''; }
            // Second temoin : on relit, quel que soit le verdict annonce.
            if (nom && jailCourante === nom) { ouvreJail(nom); }
        });
    }

    if (boutonBannir) { boutonBannir.addEventListener('click', demandeBannir); }
    if (boutonTout) { boutonTout.addEventListener('click', demandeToutDebannir); }
    if (confirmer) { confirmer.addEventListener('click', function () {
        var g = gestEnAttente;
        // Audit n°2 (L6-24) : la recopie est REVERIFIEE au clic. Le bouton
        // n'en est que le reflet : un `disabled` retire a la main, ou un
        // evenement `input` qui ne part pas, ne doit pas suffire.
        if (attendueRecopie !== null
            && (champRecopie ? (champRecopie.value || '').trim() : '') !== attendueRecopie) {
            if (messageRecopie) { messageRecopie.hidden = false; }
            confirmer.disabled = true;

            return;
        }
        if (g) { g(); }
    }); }
    if (annuler) { annuler.addEventListener('click', ferme); }
    if (fermerJail) { fermerJail.addEventListener('click', function () {
        detailJail.hidden = true;
        jailCourante = null;
        ferme();
    }); }

    /* ══ F5 : LA LISTE BLANCHE, ET LES REGLAGES D'UNE JAIL ═══════════════ */

    /**
     * UNE ENTREE QU'ON NE PEUT PAS RETIRER NE PORTE PAS DE BOUTON.
     *
     * `_validate_ip` appelle `ipaddress.ip_address()` : un CIDR y leve une
     * `ValueError`. Le « × » de `127.0.0.1/8` ne peut donc JAMAIS aboutir — et
     * c'est l'une des deux entrees que le backend suppose par defaut (E-169).
     * Ce n'est pas le refus qui est fautif, c'est de l'OFFRIR.
     *
     * La regle est la meme que celle du backend, pas une approximation : une
     * adresse, jamais un reseau.
     */
    function estUneAdresse(v) {
        var t = String(v || '').trim();
        if (t.indexOf('/') !== -1) { return false; }

        return /^(\d{1,3}\.){3}\d{1,3}$/.test(t)
            ? t.split('.').every(function (n) { return Number(n) <= 255; })
            : /^[0-9a-f:]+$/i.test(t) && t.indexOf(':') !== -1;
    }

    function rendBlanche(ips, lue, source) {
        listeBlanche.innerHTML = '';
        messageBlanche.innerHTML = '';
        blocBlanche.hidden = false;
        var machine = nomMachineChoisie();

        // LUE OU SUPPOSEE : le backend le dit desormais (E-168).
        sourceBlanche.textContent = lue
            ? remplit('blanche_lue', { machine: machine, fichier: source || 'jail.local' })
            : '';
        if (! lue) {
            var bloc = document.createElement('div');
            bloc.className = 'rw-vide';
            bloc.setAttribute('data-rw', 'f2b-blanche-supposee');
            var t = document.createElement('p');
            t.className = 'rw-sous-titre-fort';
            t.textContent = textes.blanche_supposee_titre || '';
            var x = document.createElement('p');
            x.className = 'rw-prose';
            x.textContent = remplit('blanche_supposee', { machine: machine });
            bloc.appendChild(t);
            bloc.appendChild(x);
            messageBlanche.appendChild(bloc);
        }
        if (! ips || ! ips.length) {
            poseMessage(messageBlanche, 'blanche_vide_titre', 'blanche_vide', false);

            return;
        }

        ips.forEach(function (adresse) {
            var ligne = document.createElement('div');
            ligne.className = 'rw-liste-etats__ligne';
            ligne.setAttribute('data-rw', 'f2b-blanche-' + adresse);

            var nom = document.createElement('span');
            nom.className = 'rw-liste-etats__nom rw-tableau__mono';
            nom.textContent = adresse;
            ligne.appendChild(nom);

            var actions = document.createElement('span');
            actions.className = 'rw-liste-etats__jails';
            // Une entree SUPPOSEE n'est pas dans le fichier : il n'y a rien a en
            // retirer. Une entree qui n'est pas une adresse ne peut pas l'etre.
            // Un fichier lu APRES jail.local l'emporte sur lui : le backend refuse
            // de le modifier, on n'offre donc pas de bouton.
            var ailleurs = /^jail\.d\/.*\.local$/.test(source || '');
            if (lue && ! ailleurs && estUneAdresse(adresse)) {
                var b = document.createElement('button');
                b.type = 'button';
                b.className = 'rw-bouton rw-bouton--discret rw-bouton--minuscule';
                b.setAttribute('data-rw', 'f2b-blanche-retirer-' + adresse);
                b.textContent = textes.blanche_retirer || '';
                b.addEventListener('click', function () { demandeRetraitBlanche(adresse); });
                actions.appendChild(b);
            } else {
                var raison = document.createElement('span');
                raison.className = 'rw-non-resolu';
                raison.setAttribute('data-rw', 'f2b-blanche-figee-' + adresse);
                raison.textContent = textes.blanche_non_retirable || '';
                raison.title = ! lue ? (textes.blanche_supposee_titre || '')
                    : ailleurs ? remplit('blanche_ailleurs_aide', { fichier: source })
                    : remplit('blanche_non_retirable_aide', { ip: adresse });
                actions.appendChild(raison);
            }
            ligne.appendChild(actions);
            listeBlanche.appendChild(ligne);
        });
    }

    function chargeBlanche() {
        var o = machineChoisie();
        if (! blocBlanche || ! o) { return; }
        var mien = machineCourante;
        litDistant('/fail2ban/whitelist', { machine_id: parseInt(o.value, 10), action: 'list' })
            .then(function (d) {
                if (perimee(mien)) { return; }
                if (! d) {
                    listeBlanche.innerHTML = '';
                    messageBlanche.innerHTML = '';
                    blocBlanche.hidden = false;
                    poseMessage(messageBlanche, 'lecture_echec_titre', 'lecture_echec', true);

                    return;
                }
                rendBlanche(d.ips || [], d.lue === true, d.source);
            });
    }

    /*
     * LES DEUX GESTES CONFIRMENT, ET LES DEUX ANNONCENT LE REDEMARRAGE.
     *
     * Le legacy ne fait confirmer que le RETRAIT d'une exemption — donc le geste
     * qui renforce la protection. Ajouter une exemption, qui l'affaiblit, passe
     * sans un mot ; et aucun des deux ne dit que `manage_whitelist` finit par
     * `restart_fail2ban`, donc que tous les bans en cours seront perdus (E-170).
     */
    function demandeAjoutBlanche() {
        var o = machineChoisie();
        if (! o) { return; }
        var adresse = (champBlanche.value || '').trim();
        if (! estUneAdresse(adresse)) {
            journalise(textes.ban_invalide || '', true);

            return;
        }
        demande('conf_titre_blanche_ajout', 'conf_texte_blanche_ajout',
            { ip: adresse, machine: nomMachineChoisie() },
            function () {
                agitBlanche({ machine_id: parseInt(o.value, 10), action: 'add', ip: adresse });
            });
    }

    function demandeRetraitBlanche(adresse) {
        var o = machineChoisie();
        if (! o) { return; }
        demande('conf_titre_blanche_retrait', 'conf_texte_blanche_retrait',
            { ip: adresse, machine: nomMachineChoisie() },
            function () {
                agitBlanche({ machine_id: parseInt(o.value, 10), action: 'remove', ip: adresse });
            });
    }

    function agitBlanche(envoi) {
        ferme();
        var mien = machineCourante;
        var nomVise = nomMachineChoisie();
        envoieGeste('/fail2ban/whitelist', envoi).then(function (v) {
            // Le geste a eu lieu sur A : son verdict s'ecrit au journal, NOMME,
            // mais la liste de A ne se peint pas sous B (L6-13).
            annonceVerdict(v, mien, nomVise);
            if (perimee(mien)) { return; }
            if (v.issue !== 'fait') { chargeBlanche(); return; }
            champBlanche.value = '';
            rendBlanche(v.corps.ips || [], v.corps.lue === true, v.corps.source);
        });
    }

    /** Les reglages d'une jail : l'avertissement AVANT les champs. */
    function ouvreReglages(nom) {
        jailAActiver = nom;
        reglagesTitre.textContent = remplit('jail_reglages_titre',
            { jail: nom, machine: nomMachineChoisie() });
        reglages.hidden = false;
        // Meme correction que pour le panneau de decision : `nearest` glisse sous
        // l'en-tete collant des que la section est au-dessus du champ visible.
        reglages.scrollIntoView({ block: 'center' });
    }

    function demandeActivation() {
        var o = machineChoisie();
        if (! o || ! jailAActiver) { return; }
        var maxretry = Math.max(1, Math.min(100, parseInt(champMaxretry.value, 10) || 5));
        var bantime = Math.max(60, parseInt(champBantime.value, 10) || 3600);
        var findtime = Math.max(60, parseInt(champFindtime.value, 10) || 600);
        demande('conf_titre_jail', 'conf_texte_jail',
            { jail: jailAActiver, machine: nomMachineChoisie(),
              maxretry: maxretry, bantime: bantime, findtime: findtime },
            function () {
                var nom = jailAActiver;
                ferme();
                reglages.hidden = true;
                jailAActiver = null;
                var mien = machineCourante;
                var machine = nomMachineChoisie();
                envoieGeste('/fail2ban/enable_jail', {
                    machine_id: parseInt(o.value, 10), jail: nom,
                    maxretry: maxretry, bantime: bantime, findtime: findtime,
                }).then(function (v) {
                    annonceVerdict(v, mien, machine);
                    if (perimee(mien)) { return; }
                    detecteServices();
                    chargeBlanche();
                });
            });
    }

    /*
     * ══ F7 — DESACTIVER LA JAIL OUVERTE ══════════════════════════════════
     *
     * `POST /fail2ban/disable_jail` ouvre une session SSH reelle
     * (`backend/routes/fail2ban.py:418`) et arrete la surveillance. **Ce n'est
     * pas destructeur — « Activer la jail » le retablit — mais c'est une
     * BAISSE DE GARDE** : la machine cesse d'etre protegee contre le force
     * brute.
     *
     * Le panneau nomme donc la CONSEQUENCE et non le mecanisme. Ce qui compte
     * pour qui decide n'est pas qu'un fichier change, c'est que la protection
     * s'arrete — et que les adresses deja bannies, elles, ne sont pas
     * liberees.
     *
     * ⚠ Mesure du 2026-09-02 : ce geste n'a JAMAIS ete exerce — 0 occurrence
     * dans `command_log`, `tasks` et `user_logs`, temoin a 5 920 lignes. Le
     * L'ECRAN le dit — dans la vue, a cote du bouton et donc visible AVANT le
     * clic. Pas dans le panneau : `demande()` ne lit que `bloque` et
     * `recopie`, et lui passer une option de plus l'aurait fait transmettre
     * une cle que personne ne lit.
     */
    function demandeDesactivation() {
        var o = machineChoisie();
        var nom = jailCourante;
        if (! o || ! nom) { return; }
        demande('conf_titre_desact', 'conf_texte_desact',
            { jail: nom, machine: nomMachineChoisie() },
            function () {
                ferme();
                var mien = machineCourante;
                var machine = nomMachineChoisie();
                envoieGeste('/fail2ban/disable_jail', {
                    machine_id: parseInt(o.value, 10), jail: nom,
                }).then(function (v) {
                    annonceVerdict(v, mien, machine);
                    if (perimee(mien)) { return; }
                    // On RELIT l'etat au lieu de le deduire du code de retour :
                    // c'est la regle du module, et elle vaut ici autant
                    // qu'ailleurs.
                    detecteServices();
                });
            });
    }

    var boutonDesactiver = document.querySelector('[data-rw="f2b-jail-desactiver"]');
    if (boutonDesactiver) { boutonDesactiver.addEventListener('click', demandeDesactivation); }

    if (ajouterBlanche) { ajouterBlanche.addEventListener('click', demandeAjoutBlanche); }
    if (boutonActiver) { boutonActiver.addEventListener('click', demandeActivation); }
    if (reglagesAnnuler) { reglagesAnnuler.addEventListener('click', function () {
        reglages.hidden = true;
        jailAActiver = null;
        ferme();
    }); }

    /* ══ F6 : LES DEUX GESTES SUR TOUT LE PARC ═══════════════════════════
     *
     * `POST /fail2ban/ban_all_servers` et `POST /fail2ban/install_all` sont les
     * deux seules routes du module qui ne prennent AUCUNE machine : le backend
     * choisit ses cibles en base et les joint toutes.
     *
     * Le legacy ouvre pour chacune une boite native qui ne nomme rien :
     * « Bannir cette IP sur TOUS les serveurs ? » — alors que le corps envoye
     * porte l'adresse — et « Installer Fail2ban sur tous les serveurs sans
     * Fail2ban ? », dont le corps est VIDE : la portee est decidee entierement
     * cote serveur, et l'operateur ne peut pas la connaitre, meme en principe
     * (E-173). Ici la portee est LUE, NOMMEE, et chiffree avant le geste.
     */

    /** Les noms, tels qu'on les montre. C'est ce qui rend la portee lisible. */
    function nomsDe(liste) {
        return (liste || []).map(function (m) { return m.nom; }).join(', ');
    }

    /**
     * Une cible, avec ce qui decide qu'elle en est une.
     *
     * La date de releve est rendue PAR MACHINE, et son absence porte son propre
     * mot : « jamais relevee » n'est pas « relevee il y a longtemps », c'est
     * l'absence de ligne — et c'est precisement ce qui met la machine dans la
     * portee d'une installation (E-172).
     */
    function ligneCible(m) {
        var ligne = document.createElement('div');
        ligne.className = 'rw-liste-etats__ligne';
        ligne.setAttribute('data-rw', 'f2b-cible-' + m.id);

        var nom = document.createElement('span');
        nom.className = 'rw-liste-etats__nom';
        nom.textContent = m.nom || '';
        ligne.appendChild(nom);

        var marques = document.createElement('span');
        marques.className = 'rw-liste-etats__jails';

        // LA PRODUCTION SE NOMME SUR LA LIGNE QUI LA VISE, pas dans une phrase
        // d'ensemble : c'est cette machine-la qui recevrait le geste.
        if (m.sensible) {
            var prod = document.createElement('span');
            prod.className = 'rw-badge rw-badge--alerte';
            prod.setAttribute('data-rw', 'f2b-cible-prod-' + m.id);
            prod.textContent = textes.sensible || '';
            prod.title = textes.sensible_avert || '';
            marques.appendChild(prod);
        }
        // UNE CIBLE QUE LE SELECTEUR NE MONTRE PAS. Les deux requetes de parc ne
        // filtrent pas `lifecycle_status`, la liste du haut de page si.
        if (m.archivee) {
            var arch = document.createElement('span');
            arch.className = 'rw-badge rw-badge--neutre';
            arch.setAttribute('data-rw', 'f2b-cible-archivee-' + m.id);
            arch.textContent = textes.portee_archivee || '';
            arch.title = textes.portee_archivee_aide || '';
            marques.appendChild(arch);
        }

        var etat = document.createElement('span');
        etat.className = m.jamais ? 'rw-non-resolu' : 'rw-tableau__discret';
        etat.setAttribute('data-rw',
            (m.jamais ? 'f2b-cible-jamais-' : 'f2b-cible-date-') + m.id);
        etat.textContent = m.jamais
            ? (textes.portee_jamais || '')
            : remplit('portee_releve_le', { date: dateLisible(m.releve_le) });
        marques.appendChild(etat);

        ligne.appendChild(marques);

        return ligne;
    }

    function phrase(hote, classe, texte) {
        if (! texte) { return; }
        var p = document.createElement('p');
        p.className = classe;
        p.textContent = texte;
        hote.appendChild(p);
    }

    function rendUnePortee(hote, cibles, cleAvec, cleSans, marqueur) {
        var parc = portee.parc || 0;
        if (! cibles.length) {
            phrase(hote, 'rw-aide', remplit(cleSans, { parc: parc }));

            return;
        }
        phrase(hote, 'rw-aide', remplit(cleAvec, { nb: cibles.length, parc: parc }));
        var liste = document.createElement('div');
        liste.className = 'rw-liste-etats';
        liste.setAttribute('data-rw', marqueur);
        cibles.forEach(function (m) { liste.appendChild(ligneCible(m)); });
        hote.appendChild(liste);
    }

    /**
     * LA PORTEE, RENDUE UNE SEULE FOIS ET AU MEME ENDROIT.
     *
     * Un seul rendu, alimente par la page puis par la relecture : il ne peut
     * donc pas exister deux versions de cette liste — ni entre le premier
     * affichage et les suivants, ni entre cette section et le bloc du detail
     * d'une jail, qui lit la MEME donnee.
     */
    function rendPortee() {
        var installer = portee.installer || [];
        var bannir = portee.bannir || [];

        if (! porteeLue) {
            if (zonePortee) {
                // `poseMessage` vide l'hote lui-meme et pose son propre titre.
                poseMessage(zonePortee, 'portee_inconnue_titre', 'portee_inconnue', true);
                zonePortee.hidden = false;
            }
            if (aideParcBan) {
                aideParcBan.textContent = textes.parc_ban_inconnue || '';
                aideParcBan.classList.add('rw-erreur');
            }

            return;
        }

        if (zonePortee) {
            zonePortee.innerHTML = '';
            phrase(zonePortee, 'rw-sous-titre-fort', textes.portee_titre || '');
            phrase(zonePortee, 'rw-prose', textes.portee_cache || '');
            rendUnePortee(zonePortee, installer,
                'portee_installer', 'portee_installer_aucune', 'f2b-portee-installer');
            rendUnePortee(zonePortee, bannir,
                'portee_bannir', 'portee_bannir_aucune', 'f2b-portee-bannir');

            // L'EXPLICATION S'AFFICHE, elle ne vit pas dans une infobulle : c'est
            // la seule information qui dise POURQUOI une machine est visee.
            if (installer.some(function (m) { return m.jamais; })) {
                phrase(zonePortee, 'rw-prose', textes.portee_jamais_aide || '');
            }
            if (installer.concat(bannir).some(function (m) { return m.archivee; })) {
                phrase(zonePortee, 'rw-prose', textes.portee_archivee_aide || '');
            }
            // DEVOILE SEULEMENT MAINTENANT : voir le commentaire de la vue.
            zonePortee.hidden = false;
        }

        // Le bloc du detail d'une jail dit la MEME portee, en une ligne.
        if (aideParcBan) {
            aideParcBan.textContent = bannir.length
                ? remplit('parc_ban_aide', { nb: bannir.length, machines: nomsDe(bannir) })
                : (textes.parc_ban_aide_aucune || '');
            aideParcBan.classList.toggle('rw-erreur', bannir.length === 0);
        }
    }

    /**
     * RELIRE LA PORTEE, PARCE QU'UN RELEVE L'A PEUT-ETRE CHANGEE.
     *
     * `/fail2ban/status` appelle `_update_status_cache` : relever une machine
     * REECRIT la ligne qui decide de sa presence dans les deux portees. Sans
     * cette relecture, l'ecran garderait celles du chargement — le defaut que F1
     * a corrige sur la ligne du tableau de cache, ici a l'echelle du parc.
     *
     * On ne DEDUIT rien de la reponse du releve : on relit la base. Une
     * deduction serait fausse des que les deux raisonnements divergeraient, et
     * c'est le backend qui decide.
     */
    function rechargePortee() {
        return fetch(PORTEE, { headers: { Accept: 'application/json' } })
            .then(function (r) { return r.json().catch(function () { return null; }); })
            .then(function (d) {
                if (! d || d.success !== true || ! d.portee) {
                    if (messagePortee) {
                        messagePortee.textContent = textes.portee_echec || '';
                        messagePortee.classList.add('rw-erreur');
                    }

                    return;
                }
                portee = d.portee;
                porteeLue = true;
                rendPortee();
                if (messagePortee) {
                    messagePortee.textContent = textes.portee_relue || '';
                    messagePortee.classList.remove('rw-erreur');
                }
            })
            .catch(function () {
                if (messagePortee) {
                    messagePortee.textContent = textes.portee_echec || '';
                    messagePortee.classList.add('rw-erreur');
                }
            });
    }

    /**
     * UN VERDICT DE PARC SE DERIVE DES MACHINES, PAS DU DRAPEAU GLOBAL.
     *
     * `install_all` rendait `success: True` **en dur** quel que soit le
     * resultat : « Fail2ban installe sur 0/2 serveurs » arrivait avec un succes
     * annonce. Cinquieme occurrence d'E-165 sur ce module, et derniere qui
     * restait — `ban_all_servers` avait ete corrige au lot precedent et sa
     * voisine oubliee, une fois de plus. **Corrige depuis, en v1.38.13** : la
     * route compose desormais `ok == len(results) and len(results) > 0`.
     *
     * Ce code garde quand meme sa propre derivation, et c'est delibere. Chaque
     * entree de `results` porte un verdict honnete — le backend y teste `rc` — et
     * un ecran qui compte les machines lui-meme ne depend plus de la justesse
     * d'un drapeau. Meme traitement pour les deux routes : rien ne distingue
     * leurs reponses a l'ecran, donc rien ne doit les distinguer ici.
     *
     * LA REPONSE EST UN FLUX (`{type: debut}`, `{type: resultat}`, `{type: fin}`,
     * une ligne chacun) : rendue d'un bloc, elle depassait le delai de la
     * passerelle, et l'ecran invitait a relancer un `apt` encore en cours. Un flux
     * qui s'arrete sans sa ligne `fin` est un compte rendu INCOMPLET, et se dit.
     * Un refus, lui, arrive en JSON ordinaire.
     */
    function agitParc(chemin, envoi, cibles, apresInstall) {
        ferme();
        journalise(remplit('parc_envoi', { nb: cibles.length }), false);
        var recus = [];
        var conclusion = null;

        function traite(ligne) {
            var d = null;
            try { d = JSON.parse(ligne); } catch (e) { return; }
            if (! d || typeof d !== 'object') { return; }
            if (d.type === 'debut') {
                journalise(remplit('parc_debut', { machine: d.server || '' }), false);
            } else if (d.type === 'resultat') {
                recus.push(d);
                annonceMachine(d);
            } else {
                conclusion = d;   // la ligne `fin`, ou un refus en JSON ordinaire
            }
        }

        fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(envoi),
        }).then(function (r) {
            var lecteur = r.body.getReader();
            var decodeur = new TextDecoder();
            var tampon = '';

            return (function suite() {
                return lecteur.read().then(function (m) {
                    if (m.done) { traite(tampon); return; }
                    tampon += decodeur.decode(m.value, { stream: true });
                    var lignes = tampon.split('\n');
                    tampon = lignes.pop();
                    lignes.forEach(traite);

                    return suite();
                });
            }());
        }).catch(function () { conclusion = null; })
          .then(function () { concluParc(conclusion, recus, cibles, apresInstall); });
    }

    function annonceMachine(r) {
        // Un echec sans detail se dit sans tiret en l'air.
        var detail = r.error || (r.exit_code == null ? '' : String(r.exit_code));
        journalise(remplit('parc_resultat_machine', {
            machine: r.server || '',
            etat: r.success === true
                ? (textes.parc_ok || '')
                : (detail ? remplit('parc_echec', { message: detail }) : (textes.parc_echec_muet || '')),
        }), r.success !== true);
    }

    function concluParc(d, recus, cibles, apresInstall) {
        if (d && d.type !== 'fin' && ! recus.length) {
            // Rien n'est parti (refus, portee vide), ou la passerelle a coupe.
            var v = verdictDe(d);
            journalise(remplit(v.issue === 'echec' ? 'geste_echoue' : 'geste_reussi',
                { message: v.message }), v.issue !== 'fait');
        } else if (! d || d.type !== 'fin') {
            journalise(remplit('parc_interrompu', { nb: recus.length, total: cibles.length }), true);
        } else {
            var reussies = recus.filter(function (r) { return r.success === true; }).length;
            // La phrase du backend porte le compte ; NOTRE decompte decide si elle
            // se lit en reussite.
            journalise(String(d.message || ''), ! (recus.length > 0 && reussies === recus.length));
            // INSTALLER N'EST PAS RELEVER : la portee restera identique jusqu'a ce
            // que chaque machine soit relevee. Sans cette ligne, on conclurait que
            // le geste n'a rien fait.
            if (apresInstall) { journalise(textes.parc_apres_install || '', false); }
        }

        rechargePortee();
        /*
         * SECOND TEMOIN — ET SEULEMENT S'IL EN EST UN : relire la jail affichee ne
         * prouve quelque chose que si la machine affichee etait DANS la portee.
         */
        var vue = machineChoisie();
        var etaitVisee = vue !== null && cibles.some(function (m) {
            return m.id === parseInt(vue.value, 10);
        });
        if (jailCourante && etaitVisee) { ouvreJail(jailCourante); }
    }

    /*
     * ══ CE QUE LA VALIDATION DU NAVIGATEUR N'EST PAS ══════════════════════
     *
     * E-174, trouve dans CE module : `_validate_ip` appelait
     * `ipaddress.ip_address()` pour son effet de bord et rendait la chaine
     * RECUE. L'identifiant de portee IPv6 — ce qui suit un `%` — n'est soumis a
     * aucune contrainte, il traversait donc le validateur, se retrouvait
     * interpole dans la commande distante, et le `sh -c` l'interpretait : une
     * execution de commande en root. **Le pire vecteur etait
     * `POST /fail2ban/ban_all_servers`** — role 2, aucun controle d'acces
     * machine — c'est-a-dire la route que ce geste-ci appelle.
     *
     * **Ferme dans le backend** : refus de tout `%` (`fail2ban_manager.py:56`)
     * ET `shlex.quote` a l'INTERIEUR de la commande (`:221`, `:230`). Deux
     * verrous, parce que le premier ferme le vecteur connu et le second la
     * classe. La normalisation, elle, n'aurait rien ferme : `str(ip_address())`
     * conserve l'identifiant de portee tel quel — la parade « normaliser puis
     * comparer » vaut quand la valeur sert a COMPARER, et ici elle COMPOSE.
     *
     * Ce que fait `adresseValide` ci-dessus, et ce qu'elle ne fait pas. Mesure :
     * elle refuse les quatre charges d'E-174 (`fe80::1%;id;`, `%$(id)`,
     * `` %`id` ``, `%'`) et `203.0.113.7; id`, elle accepte `203.0.113.7`,
     * `fe80::1` et `2001:db8::1`. **Rien d'hostile ne peut donc PARTIR de cette
     * page — et ce n'est pas la garde** : une requete forgee ne passe pas par
     * cet ecran. La garde est celle du backend ; celle-ci evite un aller-retour
     * et un message inutilement tardif, comme pour un ban d'une seule machine.
     */
    function demandeBanParc() {
        if (! jailCourante || ! champBan) { return; }
        if (! porteeLue) {
            demande('conf_titre_parc_inconnue', 'conf_texte_parc_inconnue',
                {}, null, { bloque: true });

            return;
        }
        var adresse = (champBan.value || '').trim();
        // Validee AVANT tout envoi, comme pour un ban d'une seule machine.
        if (! adresseValide(adresse)) {
            journalise(textes.ban_invalide || '', true);

            return;
        }
        var cibles = portee.bannir || [];
        if (! cibles.length) {
            demande('conf_titre_parc_ban_vide', 'conf_texte_parc_ban_vide',
                { ip: adresse }, null, { bloque: true });

            return;
        }
        demande('conf_titre_parc_ban', 'conf_texte_parc_ban',
            { ip: adresse, jail: jailCourante, nb: cibles.length, machines: nomsDe(cibles) },
            function () {
                agitParc('/fail2ban/ban_all_servers',
                    { ip: adresse, jail: jailCourante }, cibles, false);
            },
            { recopie: cibles.length });
    }

    function demandeInstallParc() {
        if (! porteeLue) {
            demande('conf_titre_parc_inconnue', 'conf_texte_parc_inconnue',
                {}, null, { bloque: true });

            return;
        }
        var cibles = portee.installer || [];
        if (! cibles.length) {
            demande('conf_titre_parc_install_vide', 'conf_texte_parc_install_vide',
                { parc: portee.parc || 0 }, null, { bloque: true });

            return;
        }
        demande('conf_titre_parc_install', 'conf_texte_parc_install',
            {
                nb: cibles.length,
                machines: nomsDe(cibles),
                prod: cibles.filter(function (m) { return m.sensible; }).length,
                jamais: cibles.filter(function (m) { return m.jamais; }).length,
            },
            /*
             * Audit n°2 (lot D, L2-16) : le corps porte `machine_ids`, les
             * machines AFFICHEES et recopiees. Le backend borne desormais le
             * geste a cette liste ; sans elle, il choisissait seul son
             * perimetre, qui pouvait avoir change depuis l'affichage. Un
             * backend qui ignore le champ (main) garde son perimetre.
             */
            function () {
                var ids = cibles.map(function (m) { return Number(m.id); })
                    .filter(function (n) { return Number.isInteger(n) && n > 0; });
                agitParc('/fail2ban/install_all', { machine_ids: ids }, cibles, true);
            },
            { recopie: cibles.length });
    }

    if (boutonBannirParc) { boutonBannirParc.addEventListener('click', demandeBanParc); }
    if (boutonInstallerParc) { boutonInstallerParc.addEventListener('click', demandeInstallParc); }
    if (relirePortee) { relirePortee.addEventListener('click', rechargePortee); }

    // La portee s'affiche des le chargement : elle ne depend d'aucun geste, et
    // c'est une information qui vaut par elle-meme.
    rendPortee();

    if (voirConfig) { voirConfig.addEventListener('click', litConfig); }
    if (voirLogs) { voirLogs.addEventListener('click', litLogs); }
    if (boutonInstaller) { boutonInstaller.addEventListener('click', demandeInstaller); }
    if (boutonRedemarrer) { boutonRedemarrer.addEventListener('click', demandeRedemarrer); }

    /*
     * LE RELEVE EST NOMME — il ne l'etait pas, et il fallait le nommer.
     *
     * Deux gestes de service (installer, redemarrer) ont besoin de le
     * declencher : l'etat affiche doit venir d'un RELEVE et jamais de la
     * reponse de celui qui vient d'agir. « Installe » annonce par
     * l'installateur n'est pas une reussite verifiee.
     *
     * Extraite telle quelle : aucun changement de comportement pour le clic.
     */
    function faitReleve() {
        var o = machineChoisie();
        if (! o) { return; }
        relever.disabled = true;
        message.textContent = textes.chargement || '';
        message.classList.remove('rw-erreur');
        blocStatut.hidden = true;
        blocJails.hidden = true;
        // Le releve rafraichit l'historique et la frise QUOI QU'IL ARRIVE a la
        // machine : ce sont des lectures en base (E-156).
        chargeHistorique();
        chargeFrise();

        var mien = ++releveCourant;
        lit('/fail2ban/status', { machine_id: parseInt(o.value, 10) }).then(function (d) {
            if (mien !== releveCourant) {
                // Perime pour l'ECRAN, pas pour le tableau du parc : la ligne de
                // A dit toujours vrai sur A.
                if (d) { majLigneCache(parseInt(o.value, 10), d); }

                return;
            }
            relever.disabled = false;
            if (! d) {
                message.textContent = textes.echec || '';
                message.classList.add('rw-erreur');

                return;
            }
            message.textContent = '';
            rendStatut(d);
            majLigneCache(parseInt(o.value, 10), d);
            // LE RELEVE A REECRIT LE CACHE : la portee des gestes de parc a
            // peut-etre change. On la relit en base plutot que de la deduire de
            // la reponse qu'on vient de lire.
            rechargePortee();
            // LES LECTURES DE F3 NE S'OFFRENT QUE SI LE SERVICE EST LA. Proposer
            // de lire un fichier dont on sait qu'il n'existe pas n'est pas une
            // offre — et la detection des services n'aurait rien a detecter.
            if (voirConfig) { voirConfig.hidden = ! d.installed; }
            if (voirLogs) { voirLogs.hidden = ! d.installed; }
            /*
             * EXCLUSION MUTUELLE, et elle vient du RELEVE et non d'une
             * supposition : on n'offre pas d'installer ce qui est deja la, ni
             * de redemarrer ce qui n'existe pas. Un bouton qui echoue toujours
             * au meme endroit apprend a l'operateur que les echecs sont
             * normaux.
             */
            if (boutonInstaller) { boutonInstaller.hidden = !! d.installed; }
            if (boutonRedemarrer) { boutonRedemarrer.hidden = ! d.installed; }
            if (d.installed) { detecteServices(); chargeBlanche(); }
            // LES JAILS NE SE RENDENT QUE SI LE SERVICE TOURNE. Une grille vide
            // sous un « pas installe » ferait croire a un service sans jails.
            if (etatDe(d) === 'actif') { rendJails(d.jails); }
        });
    }

    relever.addEventListener('click', faitReleve);
}());
