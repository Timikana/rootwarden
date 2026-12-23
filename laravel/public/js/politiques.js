/**
 * politiques.js - Droits sudo par compte distant, sous-lot D9a.
 *
 * DEUX DIFFERENCES AVEC `legacy/adm/js/server_user_policy.js`, et ce sont les
 * deux defauts que le portage corrige.
 *
 * 1. **DEPLOYER SE CONFIRME.** Le legacy ouvrait `removePolicy()` et `rollback()`
 *    par `if (!confirm(...)) return;` et laissait `deployPolicy()` partir au
 *    premier clic. Mesure de la suite : deployer = 0 boite, retirer = 1. Un seul
 *    clic ecrivait donc `/etc/sudoers.d/rootwarden-<user>` sur la machine — le
 *    geste qui DONNE etait libre, celui qui REPREND etait garde.
 *
 * 2. **LA PORTEE S'AFFICHE AVANT LE CHOIX, ET ELLE DIT VRAI.** L'aide vient du
 *    catalogue, le classement de `App\Services\Politiques::PORTEE`. Rien n'est
 *    recopie ici : ni un gabarit de regle sudoers, ni une affirmation sur ce
 *    qu'un prereglage accorde.
 */
(function () {
    'use strict';

    var PASSERELLE = '/api/gateway';

    var libelles = {};
    try {
        var bloc = document.getElementById('politiques-libelles');
        if (bloc) { libelles = JSON.parse(bloc.textContent || '{}'); }
    } catch (e) { libelles = {}; }

    var form = document.querySelector('[data-rw="politique-form"]');
    if (! form) { return; }

    var choixPrereglage = form.querySelector('[data-rw="politique-prereglage"]');
    var zonePortee = form.querySelector('[data-rw="politique-portee"]');
    var zoneAide = form.querySelector('[data-rw="politique-aide"]');
    var blocRegles = form.querySelector('[data-rw="politique-bloc-regles"]');
    var blocServices = form.querySelector('[data-rw="politique-bloc-services"]');

    var panneau = document.querySelector('[data-rw="politique-panneau"]');
    var panneauTitre = document.querySelector('[data-rw="politique-panneau-titre"]');
    var panneauTexte = document.querySelector('[data-rw="politique-panneau-texte"]');
    var panneauDetail = document.querySelector('[data-rw="politique-panneau-detail"]');
    var boutonConfirmer = document.querySelector('[data-rw="politique-confirmer"]');
    var boutonAnnuler = document.querySelector('[data-rw="politique-annuler"]');
    var zoneResultat = document.querySelector('[data-rw="politique-resultat"]');
    var zoneSortie = document.querySelector('[data-rw="politique-sortie"]');
    var zoneAnnonce = document.querySelector('[data-rw="politique-annonce"]');

    /* ═══ LA PORTEE DU PREREGLAGE ═════════════════════════════════════════ */

    function porteeDe(prereglage) {
        return (libelles.portee && libelles.portee[prereglage]) || 'inconnu';
    }

    function montreLaPortee() {
        var p = choixPrereglage.value;
        var classe = porteeDe(p);

        zoneAide.textContent = (libelles.aide && libelles.aide[p]) || '';

        // Le marqueur ne parait QUE pour ce qui n'est pas borne : un bandeau
        // affiche sur les six prereglages ne distinguerait plus rien.
        if (classe === 'borne') {
            zonePortee.hidden = true;
        } else {
            zonePortee.hidden = false;
            zonePortee.textContent = libelles['portee_' + classe] + ' — '
                + libelles['portee_' + classe + '_detail'];
        }

        blocRegles.hidden = (p !== 'custom');
        blocServices.hidden = (p !== 'systemctl_specific');
    }

    choixPrereglage.addEventListener('change', montreLaPortee);
    montreLaPortee();

    /* ═══ LE CORPS ENVOYE ═════════════════════════════════════════════════ */

    /**
     * Les cles sont celles que `backend/routes/policies.py` LIT. Comparees une a
     * une au `collectBody()` du legacy : meme jeu, meme orthographe —
     * `machine_id`, `server_user_id`, `preset`, `nopasswd`, `runas`,
     * `custom_rules`, `services`.
     *
     * `preset` PART TOUJOURS, et ce n'est pas une precaution de style :
     * `sudo_deploy` fait `data.get('preset', 'apt_only')`. Une requete qui
     * l'omet obtient donc le prereglage EQUIVALENT ROOT. Le repli dangereux
     * n'est pas seulement a l'ecran, il est aussi dans le backend.
     */
    function corps() {
        var services = form.querySelector('[data-rw="politique-services"]');
        var regles = form.querySelector('[data-rw="politique-regles"]');
        var envoi = {
            machine_id: parseInt(form.dataset.machine, 10),
            server_user_id: parseInt(form.dataset.compte, 10),
            preset: choixPrereglage.value,
            nopasswd: form.querySelector('[data-rw="politique-nopasswd"]').checked,
            runas: form.querySelector('[data-rw="politique-runas"]').value,
        };
        if (choixPrereglage.value === 'custom' && regles) {
            envoi.custom_rules = regles.value;
        }
        if (choixPrereglage.value === 'systemctl_specific' && services) {
            // Decoupage sur virgules ET espaces, comme le legacy. Avec un
            // decoupage sur la seule virgule, « nginx redis » partait en UN
            // jeton, que la liste blanche du backend (`^[A-Za-z0-9@._-]+$`)
            // rejette — l'ecart se serait vu en erreur, pas en parite.
            envoi.services = services.value.split(/[,\s]+/)
                .filter(function (s) { return s.length > 0; });
        }

        return envoi;
    }

    /**
     * Appelle la passerelle. FAIL-CLOSED : sans `success === true` on annonce un
     * echec. Un `undefined` affiche comme « fait » serait un mensonge, et c'est
     * ici un mensonge sur les droits root d'un compte.
     */
    function appelle(chemin, envoi) {
        // Le resultat du geste PRECEDENT ne reste pas affiche pendant celui-ci.
        annonce('');
        zoneResultat.hidden = true;

        return fetch(PASSERELLE + chemin, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(envoi),
        }).then(function (r) {
            return r.json().catch(function () { return null; });
        }).then(function (d) {
            /*
             * ⚠ LE CORPS REMONTE DESORMAIS, et c'est la piece qui manquait.
             *
             * Ce helper ne rendait que `{ok, texte}` : le statut ET
             * `step_up_required` etaient AVALES. Un `403` exigeant une
             * re-authentification arrivait donc comme un echec ordinaire, avec
             * pour seule trace son message — celui qui disait d'aller sur
             * l'ancien portail. L'ecran ne POUVAIT pas offrir le defi : il ne
             * savait pas qu'on le lui demandait.
             *
             * `corps` est AJOUTE, pas substitue : les appelants existants
             * lisent `ok` et `texte`, et ne changent pas.
             */
            /*
             * ⚠ DEUX ETATS QUI NE SONT PAS DES ECHECS ORDINAIRES (audit n°2,
             * lot D). `etat_intermediaire` : la machine n'a PAS ete remise dans
             * son etat anterieur — ni l'etat demande, ni celui d'avant ; il faut
             * aller voir. `etat_illisible` (502) : l'etat precedent n'a pas pu
             * etre lu, rien n'a ete applique. Le texte est le `message` du
             * backend, seul : un `output` ou un `content` partiel le masquerait.
             */
            var etat = (d && d.etat_intermediaire === true) ? 'intermediaire'
                : ((d && d.etat_illisible === true) ? 'illisible' : '');
            if (etat) {
                return { corps: d, ok: false, etat: etat,
                    texte: typeof d.message === 'string' ? d.message : '' };
            }

            // `incertain` : la passerelle a coupe sur DELAI, la machine travaille
            // peut-etre encore. Teste AVANT `success` : ce n'est pas un echec.
            if (d && d.incertain === true) { return { corps: d, ok: false, etat: '', inconnue: true, texte: '' }; }

            var ok = !!(d && d.success === true);

            return { corps: d, ok: ok, etat: '', texte: (d && (ok ? d.content : (d.message || d.error))) || '' };
        }).catch(function () {
            // La demande est partie et la reponse n'est pas revenue.
            return { corps: null, ok: false, etat: '', inconnue: true, texte: '' };
        });
    }

    /*
     * ══ LE DEFI DE RE-AUTHENTIFICATION — A5, ce module en est le consommateur
     *
     * `deploy` et `remove` figurent dans `RoutesBackend::MOTIFS_STEP_UP`. La
     * passerelle les refuse par un `403` qui porte `step_up_required` ET
     * `action` — l'action etant DERIVEE DU CHEMIN cote serveur.
     *
     * ⚠ ON NE COMPOSE PAS CE NOM ICI. Le legacy fusionne les trois routes root
     * sous `policy_action`, si bien qu'un step-up consenti pour ANNULER une
     * politique autorise un DEPLOIEMENT SUDO pendant quinze minutes. Le
     * portage nomme l'action par la route ; un client qui la devinerait
     * recollerait le defaut.
     *
     * Le module est PARTAGE avec l'autre ecran de politiques : trois
     * implementations d'une meme regle divergent, et celle-ci garde des
     * ecritures `sudo` et `sftp` sur des machines reelles.
     */
    var libellesStepUp = {};
    try {
        var blocSU = document.getElementById('politiques-stepup-libelles');
        if (blocSU) { libellesStepUp = JSON.parse(blocSU.textContent || '{}'); }
    } catch (e) { libellesStepUp = {}; }

    var stepUp = window.rwStepUp ? window.rwStepUp.installe({
        panneau: document.querySelector('[data-rw="politiques-panneau-stepup"]'),
        champ: document.querySelector('[data-rw="politiques-stepup-code"]'),
        valider: document.querySelector('[data-rw="politiques-stepup-valider"]'),
        annuler: document.querySelector('[data-rw="politiques-stepup-annuler"]'),
        textes: libellesStepUp,
        dis: function (texte) { zoneResultat.hidden = true; annonce(texte, 'echec'); },
    }) : null;

    function annonce(texte, ton) {
        if (! zoneAnnonce) { return; }
        zoneAnnonce.className = 'rw-annonce' + (ton ? ' rw-annonce--' + ton : '');
        zoneAnnonce.textContent = texte || '';
    }

    /** Les champs d'une phrase, substitues dans l'ordre du geste : machine, compte, fichier. */
    function phrase(cle, corps) {
        return String(libelles[cle] || '')
            .replace(':machine', function () { return form.dataset.nomMachine || '?'; })
            .replace(':compte', function () { return form.dataset.nomCompte || '?'; })
            .replace(':chemin', function () { return (corps && corps.target_path) || '?'; });
    }

    /**
     * CHAQUE ISSUE A SA PHRASE, annoncee ; le cadre « Resultat » ne parait que
     * s'il a un contenu a montrer. Un cadre vide pour une reussite, un echec et
     * un reseau coupe ne se distinguaient que par une bordure — sur un geste qui
     * donne ou retire un acces.
     *
     * `geste` : deploy, remove, rollback ou audit.
     */
    function affiche(verdict, geste) {
        var texte = verdict.texte || '';
        var cle;
        if (verdict.inconnue) {
            cle = geste === 'audit' ? 'issue_audit_inconnue' : 'issue_inconnue';
        } else if (verdict.etat) {
            cle = '';       // l'alerte d'etat porte deja le message, et s'annonce
        } else if (! verdict.ok) {
            cle = 'issue_' + geste + '_echec';
        } else if (geste === 'audit') {
            var c = verdict.corps || {};
            // Le fichier ABSENT est une reponse, pas un contenu vide.
            cle = c.exists === false ? 'issue_audit_absent'
                : (texte.trim() === '' ? 'issue_audit_vide' : 'issue_audit_ok');
            if (cle !== 'issue_audit_ok') { texte = ''; }
        } else {
            cle = 'issue_' + geste + '_ok';
            texte = '';
        }
        annonce(cle ? phrase(cle, verdict.corps) : '',
            verdict.inconnue ? 'attention' : (verdict.ok ? 'ok' : (cle ? 'echec' : '')));

        zoneResultat.hidden = texte === '';
        zoneSortie.textContent = texte;
        zoneResultat.classList.toggle('rw-resultat--externe', ! verdict.ok);
        // Une ALERTE distincte, pas un echec de plus : la forme change (cadre,
        // role) et pas seulement la couleur, et un lecteur d'ecran l'annonce.
        zoneResultat.classList.toggle('rw-resultat--etat-intermediaire', verdict.etat === 'intermediaire');
        zoneResultat.classList.toggle('rw-resultat--etat-illisible', verdict.etat === 'illisible');
        if (verdict.etat) { zoneResultat.setAttribute('role', 'alert'); }
        else { zoneResultat.removeAttribute('role'); }
    }

    /* ═══ LES DEUX GESTES QUI ECRIVENT : PANNEAU D'ABORD ══════════════════ */

    var enCours = null;

    function ferme() {
        panneau.hidden = true;
        enCours = null;
    }

    function ouvre(geste) {
        var estDeploiement = (geste === 'deploy');
        // JS-8 : le corps est FIGE a l'ouverture, avec le texte qu'il produit.
        // Le relire au clic envoyait ce que le formulaire portait AU CLIC : un
        // reglage modifie panneau ouvert partait sans avoir ete annonce.
        enCours = {
            geste: geste,
            envoi: estDeploiement ? corps() : {
                machine_id: parseInt(form.dataset.machine, 10),
                server_user_id: parseInt(form.dataset.compte, 10),
            },
        };
        var p = choixPrereglage.value;

        panneauTitre.textContent = estDeploiement ? libelles.confirmer_titre : libelles.retirer_titre;
        panneauTexte.textContent = estDeploiement ? libelles.confirmer_intro : libelles.retirer_intro;

        // LE PANNEAU NOMME CE SUR QUOI IL PORTE. Une confirmation qui ne dit ni
        // la machine ni le compte ne fait que ralentir le clic.
        var detail = libelles.confirmer_machine + ' : ' + (form.dataset.nomMachine || '?')
            + ' · ' + libelles.confirmer_compte + ' : ' + (form.dataset.nomCompte || '?');
        if (estDeploiement) {
            detail += ' · ' + libelles.confirmer_portee + ' : '
                + libelles['portee_' + porteeDe(p)];
            if (porteeDe(p) === 'root') { detail += ' — ' + libelles.confirmer_root; }
        }
        detail += ' · ' + libelles.reauth;
        panneauDetail.textContent = detail;

        boutonConfirmer.textContent = estDeploiement ? libelles.confirmer_valider : libelles.retirer_valider;
        panneau.hidden = false;
        boutonConfirmer.focus();
    }

    form.querySelector('[data-rw="politique-deployer"]')
        .addEventListener('click', function () { ouvre('deploy'); });
    form.querySelector('[data-rw="politique-retirer"]')
        .addEventListener('click', function () { ouvre('remove'); });
    boutonAnnuler.addEventListener('click', ferme);

    /*
     * LE GESTE EST EXTRAIT POUR ETRE REJOUABLE. Apres un second facteur
     * valide, il repart de lui-meme : sans cela l'operateur devrait
     * recommencer, et une re-authentification qui ne sert a rien se transforme
     * en gene qu'on cherche a contourner.
     *
     * ⚠ LE CORPS CONSENTI EST CAPTURE, pas relu. Si le formulaire bouge
     * pendant la saisie du code, le rejeu doit envoyer CE QUI A ETE CONFIRME —
     * pas ce que la page porte au retour du defi.
     */
    function envoieGeste(geste, envoi) {
        boutonConfirmer.disabled = true;

        return appelle('/policy/sudo/' + geste, envoi).then(function (verdict) {
            boutonConfirmer.disabled = false;
            ferme();
            // Le defi d'abord : s'il prend en charge le refus, on n'affiche
            // pas un echec par-dessus le panneau qu'il vient d'ouvrir.
            if (stepUp && stepUp.intercepte(verdict, function () {
                envoieGeste(geste, envoi);
            })) { return verdict; }
            affiche(verdict, geste);

            return verdict;
        });
    }

    boutonConfirmer.addEventListener('click', function () {
        var decide = enCours;
        if (! decide) { return; }
        envoieGeste(decide.geste, decide.envoi);
    });

    /* ═══ L'ANNULATION D'UN DEPLOIEMENT — ROUVERTE LE 2026-09-07 ══════════
     *
     * Ce geste etait un LIEN vers l'ancien portail, vers une page depuis
     * ARCHIVEE : il envoyait sur un 404. Et la route backend avait elle aussi
     * ete retiree, au motif qu'elle etait orpheline — **son seul appelant etant
     * ce lien, qu'une sonde du portage ne voit pas.**
     *
     * ⚠ IL PASSE PAR `appelle()` ET PAR `stepUp`, comme ses deux soeurs.
     * `/policy/rollback` figure dans `RoutesBackend::MOTIFS_STEP_UP` : le
     * premier appel rend un `403 step_up_required`, et `intercepte` rejoue le
     * geste APRES le defi. **Le nom de l'action n'est pas compose ici** — il est
     * derive du chemin cote serveur, et le composer recollerait le defaut du
     * legacy, ou un step-up consenti pour ANNULER autorisait un DEPLOIEMENT.
     *
     * `deployment_id` vient de la LIGNE cliquee, jamais d'un etat de page : une
     * annulation qui viserait la ligne survolee plutot que la ligne confirmee
     * reecrirait le mauvais sudoers.
     */
    function annule(idDeploiement, bouton) {
        bouton.disabled = true;

        return appelle('/policy/rollback', {
            machine_id: parseInt(form.dataset.machine, 10),
            deployment_id: idDeploiement,
        }).then(function (verdict) {
            bouton.disabled = false;
            if (stepUp && stepUp.intercepte(verdict, function () {
                annule(idDeploiement, bouton);
            })) { return verdict; }
            affiche(verdict, 'rollback');

            return verdict;
        });
    }

    document.addEventListener('click', function (evenement) {
        var bouton = evenement.target && evenement.target.closest
            ? evenement.target.closest('[data-rw="politique-rollback"]') : null;
        if (! bouton) { return; }
        var id = parseInt(bouton.getAttribute('data-deploiement'), 10);
        if (! id) { return; }
        // Audit n°2 (L6-20) : la question NOMME ce qu'elle annule — la machine,
        // le compte et la date du deploiement vise —, pas seulement le geste.
        var ligne = bouton.closest('tr');
        var date = ligne && ligne.querySelector('td') ? (ligne.querySelector('td').textContent || '').trim() : '';
        var cible = [form.dataset.nomMachine || '', form.dataset.nomCompte || '', date]
            .filter(function (x) { return x !== ''; }).join(' — ');
        if (! window.confirm((libelles.rollback_confirme || '') + (cible ? '\n\n' + cible : ''))) { return; }
        annule(id, bouton);
    });

    /* ═══ L'AUDIT : UNE LECTURE, DONC AUCUN PANNEAU ═══════════════════════ */

    form.querySelector('[data-rw="politique-auditer"]').addEventListener('click', function () {
        var bouton = this;
        bouton.disabled = true;
        appelle('/policy/sudo/audit', {
            machine_id: parseInt(form.dataset.machine, 10),
            server_user_id: parseInt(form.dataset.compte, 10),
        }).then(function (verdict) {
            bouton.disabled = false;
            affiche(verdict, 'audit');
        });
    });
}());
