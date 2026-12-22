/**
 * permissions.js - Module `adm/`, sous-lot D5.
 *
 * LA CASE NE BOUGE QU'APRES LA REPONSE, et le refus de step-up OUVRE un panneau.
 *
 * Le legacy fait tout le contraire, sans le vouloir : sa case part en htmx, le
 * serveur repond 403 `step_up_required`, le modal qui permettrait d'y repondre
 * n'ecoute que `window.fetch`, et htmx ne remplace rien sur un 4xx. Resultat
 * mesure : le POST part, le refus revient, la base ne bouge pas, et l'ecran non
 * plus. Trois pieces correctes qui forment une impasse (PARITE E-119).
 */
(function () {
    'use strict';

    const L = JSON.parse(document.getElementById('perms-libelles').textContent);
    const annonce = document.querySelector('[data-rw="perms-annonce"]');
    const panneau = document.querySelector('[data-rw="perms-panneau-stepup"]');
    if (! annonce) return;

    let enAttente = null;

    function jetonCsrf() {
        const m = document.querySelector('meta[name="csrf-token"]');

        return m ? m.content : '';
    }

    function dis(texte, type) {
        annonce.textContent = texte;
        annonce.className = 'rw-annonce' + (type ? ' rw-annonce--' + type : '');
    }

    function garnis(modele, valeurs) {
        // Utilitaire commun (socle.js) : nom ENTIER du parametre, `:n` ne mange pas `:noms` (audit n°2, L6-05).
        return window.RW.remplit(modele, valeurs);
    }

    /**
     * Le resume d'un compte se RECOMPTE dans la grille, apres chaque geste
     * confirme. Il est rendu au chargement : sans ce recompte, il dirait
     * « 3 machines » au-dessus d'une grille qui en ouvre quatre.
     */
    function recompte(id) {
        const carte = document.querySelector(`[data-rw="perms-carte-${id}"]`);
        if (! carte) return;
        const cases = carte.querySelectorAll('input[data-permission]');
        const droits = carte.querySelector('[data-rw="perms-resume-droits"]');
        // Sans cases, le compte a tous les droits par son role : le libelle
        // rendu par le serveur reste.
        if (droits && cases.length) {
            droits.textContent = garnis(L.resume_droits, {
                n: [...cases].filter((c) => c.checked).length, total: cases.length,
            });
        }
        const listes = carte.querySelectorAll('select[data-machine-id]');
        const machines = carte.querySelector('[data-rw="perms-resume-machines"]');
        if (machines) {
            machines.textContent = garnis(L.resume_machines, {
                n: [...listes].filter((l) => (l.dataset.actuel || '') !== '').length, total: listes.length,
            });
        }
    }

    async function appelle(chemin, corps) {
        try {
            const r = await fetch(chemin, {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-TOKEN': jetonCsrf(),
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(corps || {}),
            });
            let json = null;
            try { json = await r.json(); } catch (e) { /* reponse non JSON */ }

            return { ok: r.ok, statut: r.status, corps: json };
        } catch (e) {
            return { ok: false, statut: 0, corps: null };
        }
    }

    /*
     * Audit n°2 (L6-23, C8) : UNE REPONSE SANS VERDICT N'EST PAS UN REFUS.
     * Requete perdue, delai depasse apres execution, page de connexion, 502 :
     * `perms.err_reseau` disait « Rien n'a ete modifie », un etat certain que
     * personne n'a verifie. Le changement a pu avoir lieu. Seul un corps qui
     * porte `success` booleen est un verdict.
     * DEPENDANCE lot B (cle `perms.err_incertain`, parametre `:statut`) : tant
     * qu'elle manque, le repli est l'ancienne phrase.
     *
     * Rend `true` (et le dit) si la reponse n'a pas de verdict.
     */
    function sansVerdict(r) {
        if (r.corps && typeof r.corps.success === 'boolean') return false;
        dis(garnis(L.err_incertain || L.err_reseau, { statut: r.statut }), 'attention');

        return true;
    }

    function demandeStepUp(action, rejouer) {
        enAttente = { action, rejouer };
        const champ = panneau.querySelector('[data-rw="perms-stepup-code"]');
        champ.value = '';
        panneau.hidden = false;
        champ.focus();
    }

    async function valideStepUp() {
        if (! enAttente) return;
        const champ = panneau.querySelector('[data-rw="perms-stepup-code"]');
        const bouton = panneau.querySelector('[data-rw="perms-stepup-valider"]');
        // Un envoi en cours : le meme code renvoye serait refuse par l'anti-rejeu.
        if (bouton.disabled) return;
        bouton.disabled = true;
        const r = await appelle('/profil/step-up',
            { action: enAttente.action, code: champ.value.trim() });
        bouton.disabled = false;
        if (! r.ok || ! r.corps || r.corps.success !== true) {
            dis((r.corps && r.corps.message) || garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        panneau.hidden = true;
        const rejouer = enAttente.rejouer;
        enAttente = null;
        await rejouer();
    }

    /**
     * Une bascule. La case REPREND son etat d'avant tant que le serveur n'a pas
     * confirme : une case cochee qui ne l'est pas en base est un mensonge.
     */
    async function bascule(caseCible) {
        const voulu = caseCible.checked;
        caseCible.checked = ! voulu;
        caseCible.disabled = true;

        const id = caseCible.dataset.userId;
        const estAcces = !! caseCible.dataset.machineId;
        const chemin = estAcces ? `/permissions/${id}/acces` : `/permissions/${id}`;
        const corps = estAcces
            ? { machine_id: caseCible.dataset.machineId, value: voulu ? 1 : 0 }
            : { permission: caseCible.dataset.permission, value: voulu ? 1 : 0 };

        const r = await appelle(chemin, corps);
        caseCible.disabled = false;

        if (r.corps && r.corps.step_up_required) {
            // Le refus s'ANNONCE, et il ouvre le chemin pour y repondre.
            dis(r.corps.message, 'attention');

            return demandeStepUp(r.corps.action, async () => {
                caseCible.checked = voulu;
                await bascule(caseCible);
            });
        }
        if (sansVerdict(r)) { return; }
        if (! r.ok || r.corps.success !== true) { dis(r.corps.message, 'echec'); return; }

        caseCible.checked = r.corps.actif;
        recompte(id);
        dis(r.corps.message, 'ok');
    }

    /**
     * Le prereglage sudo d'un couple (compte, machine). UN seul controle porte
     * tout l'etat : chaine vide = pas d'acces, sinon un prereglage de la liste
     * fermee du serveur.
     *
     * LA LISTE REVIENT A SON ETAT CONFIRME tant que le serveur n'a pas repondu,
     * comme la case a cocher. Et elle affiche ensuite `r.corps.preset` — ce que
     * le serveur a ECRIT — jamais la valeur demandee : une liste qui montrerait
     * « sudo complet » alors que la base porte autre chose ferait decider la
     * suite sur une croyance fausse. Sur un ecran de privilege c'est le defaut
     * le plus couteux.
     */
    /** Le texte d'une option de la liste, pour une question lisible. */
    function texteOption(liste, valeur) {
        const o = [...liste.options].find((x) => x.value === valeur);

        return o ? (o.textContent || '').trim() : valeur;
    }

    /**
     * Audit n°2 (L6-20, C4) : LE PREREGLAGE NE PART PAS AU SEUL `change`. Une
     * fleche au clavier sur une liste fermee emet `change` dans certains
     * navigateurs : elle octroyait `all_nopasswd` (equivalent root) en un
     * geste, sans un mot. La question nomme le compte, la machine, l'etat
     * confirme et l'etat demande ; refusee, la liste revient a son etat
     * confirme et rien ne part.
     */
    function confirmePreset(liste, avant, voulu) {
        const carte = liste.closest('details');
        const resume = carte ? carte.querySelector('summary') : null;
        const premier = resume && resume.childNodes && resume.childNodes[0];
        const compte = premier ? String(premier.textContent || '').trim() : '';
        const etiquette = liste.id ? document.querySelector(`label[for="${liste.id}"]`) : null;
        const machine = etiquette ? (etiquette.textContent || '').trim() : '';
        const qui = [compte, machine].filter((x) => x !== '').join(' — ');

        return window.confirm(`${qui}\n${texteOption(liste, avant)} → ${texteOption(liste, voulu)}`);
    }

    async function changePreset(liste, dejaConfirme) {
        const voulu = liste.value;
        const avant = liste.dataset.actuel || '';
        liste.value = avant;
        if (voulu === avant) return;
        if (! dejaConfirme && ! confirmePreset(liste, avant, voulu)) return;
        liste.disabled = true;

        const corps = { machine_id: liste.dataset.machineId, value: voulu ? 1 : 0 };
        if (voulu) { corps.preset = voulu; }

        const r = await appelle(`/permissions/${liste.dataset.userId}/acces`, corps);
        liste.disabled = false;

        if (r.corps && r.corps.step_up_required) {
            dis(r.corps.message, 'attention');

            return demandeStepUp(r.corps.action, async () => {
                liste.value = voulu;
                await changePreset(liste, true);
            });
        }
        if (sansVerdict(r)) { return; }
        if (! r.ok || r.corps.success !== true) { dis(r.corps.message, 'echec'); return; }

        const ecrit = typeof r.corps.preset === 'string' ? r.corps.preset : '';
        liste.value = ecrit;
        liste.dataset.actuel = ecrit;
        const ligne = liste.closest('[data-preset]');
        if (ligne) ligne.dataset.preset = ecrit;
        recompte(liste.dataset.userId);
        dis(r.corps.message, 'ok');
    }

    /**
     * Une cle d'un compte, posee ou retiree sur UNE machine. Meme discipline que
     * `bascule` : la case reprend son etat d'avant, et ne prend que celui que le
     * serveur a ECRIT (`r.corps.actif`).
     */
    async function basculeCle(caseCible) {
        const voulu = caseCible.checked;
        caseCible.checked = ! voulu;
        caseCible.disabled = true;

        const r = await appelle(`/permissions/${caseCible.dataset.userId}/cles/${caseCible.dataset.cleId}`,
            { machine_id: caseCible.dataset.cleMachine, value: voulu ? 1 : 0 });
        caseCible.disabled = false;

        /*
         * Audit n°2 (L4-04) : POSER une cle sur une machine de plus exige un
         * step-up ; le retrait ferme et n'en demande pas. Meme forme que
         * `bascule` : la case garde son etat confirme, le refus ouvre la
         * saisie du code, et la pose repart une fois le code valide.
         */
        if (r.corps && r.corps.step_up_required === true) {
            dis(r.corps.message, 'attention');

            return demandeStepUp(r.corps.action, async () => {
                caseCible.checked = voulu;
                await basculeCle(caseCible);
            });
        }
        if (sansVerdict(r)) { return; }
        if (! r.ok || r.corps.success !== true) { dis(r.corps.message, 'echec'); return; }

        caseCible.checked = r.corps.actif;
        const bloc = caseCible.closest('details');
        const resume = bloc ? bloc.querySelector('summary') : null;
        if (resume) {
            const cases = bloc.querySelectorAll('input[data-cle-id]');
            resume.textContent = garnis(L.cles_resume, {
                n: [...cases].filter((c) => c.checked).length, total: cases.length,
            });
        }
        dis(r.corps.message, 'ok');
    }

    /**
     * Ajouter une cle a un compte. Le serveur exige un step-up : le refus
     * ouvre le panneau, et le geste repart une fois le code valide. En cas de
     * succes la page se RECHARGE — la liste des cles et leur repartition par
     * machine se relisent du serveur, le message suit en session.
     */
    async function ajouteCle(bouton) {
        const bloc = bouton.closest('[data-rw^="cle-ajout-"]');
        if (! bloc || bouton.disabled) return;
        const lis = (champ) => bloc.querySelector(`[data-champ="${champ}"]`);
        const portee = bloc.querySelector('[data-champ="portee"]:checked');
        const corps = {
            libelle: lis('libelle').value,
            cle_ssh: lis('cle_ssh').value,
            portee: portee ? portee.value : 'toutes',
            machines: [...bloc.querySelectorAll('[data-champ="machines"]:checked')].map((c) => c.value),
        };

        bouton.disabled = true;
        const r = await appelle(`/permissions/${bouton.dataset.userId}/cles`, corps);
        bouton.disabled = false;

        if (r.corps && r.corps.step_up_required) {
            dis(r.corps.message, 'attention');

            return demandeStepUp(r.corps.action, () => ajouteCle(bouton));
        }
        if (sansVerdict(r)) { return; }
        if (! r.ok || r.corps.success !== true) { dis(r.corps.message, 'echec'); return; }
        window.location.reload();
    }

    /** Retirer une cle d'un compte : pas de step-up, retirer ferme. */
    async function retireCle(bouton) {
        if (bouton.disabled) return;
        bouton.disabled = true;
        const r = await appelle(`/permissions/${bouton.dataset.userId}/cles/${bouton.dataset.cleId}/retirer`, {});
        bouton.disabled = false;
        if (sansVerdict(r)) { return; }
        if (! r.ok || r.corps.success !== true) { dis(r.corps.message, 'echec'); return; }
        window.location.reload();
    }

    document.addEventListener('change', (ev) => {
        const c = ev.target;
        if (c instanceof HTMLInputElement && c.type === 'checkbox' && c.dataset.cleId) {
            basculeCle(c);
        }
        // `dataset.machineId` a QUITTE les cases a cocher : les machines sont
        // desormais une liste de prereglages. Le laisser dans la condition
        // ci-dessous ferait croire qu'un chemin existe encore ici.
        if (c instanceof HTMLInputElement && c.type === 'checkbox' && c.dataset.permission) {
            bascule(c);
        }
        if (c instanceof HTMLSelectElement && c.dataset.machineId) {
            changePreset(c);
        }
    });
    document.addEventListener('click', (ev) => {
        const rw = ev.target instanceof HTMLElement ? (ev.target.dataset.rw || '') : '';
        if (rw === 'perms-stepup-annuler') { panneau.hidden = true; enAttente = null; }
        if (rw === 'perms-stepup-valider') valideStepUp();
        if (rw === 'cle-ajouter') ajouteCle(ev.target);
        if (rw === 'cle-retirer') retireCle(ev.target);
    });
    // ENTREE VALIDE LE CODE. Le panneau n'est pas un formulaire : sans cet
    // ecouteur, Entree ne faisait rien et le geste restait en attente, muet.
    document.addEventListener('keydown', (ev) => {
        if (ev.key !== 'Enter' || ! ev.target.matches('[data-rw="perms-stepup-code"]')) return;
        ev.preventDefault();
        valideStepUp();
    });

    /* ═══ Permissions temporaires — sous-lot D5b ══════════════════════════
     *
     * L'OCTROI PASSE PAR LA PASSERELLE, et c'est la seule raison qui vaille :
     * `POST /admin/temp_permissions` NOTIFIE le compte concerne
     * (`admin.py:196`). Reecrire l'insertion cote portage priverait la personne
     * de son avertissement, sans que rien ne le signale.
     *
     * La REVOCATION, elle, est un formulaire : elle n'a aucun effet de bord, et
     * un formulaire n'a pas de plomberie a oublier. C'est la lecon de D6b, ou
     * QUATRE gestes mouraient sur un jeton que l'enrobage n'injectait pas.
     */
    const boutonTemp = document.querySelector('[data-rw="temp-accorder"]');
    if (boutonTemp) {
        const etatTemp = document.querySelector('[data-rw="temp-etat"]');
        const ditTemp = (t) => { if (etatTemp) etatTemp.textContent = t || ''; };
        const lisTemp = (sel) => {
            const e = document.querySelector(sel);

            return e ? e.value : '';
        };

        boutonTemp.addEventListener('click', async () => {
            const compte = parseInt(lisTemp('[data-rw="temp-compte"]'), 10);
            const permission = lisTemp('[data-rw="temp-permission"]');
            if (! compte || ! permission) return;

            boutonTemp.disabled = true;
            ditTemp(L.temp_en_cours);

            try {
                const r = await fetch('/api/gateway/admin/temp_permissions', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        user_id: compte,
                        permission,
                        hours: parseInt(lisTemp('[data-rw="temp-duree"]'), 10),
                        reason: lisTemp('[data-rw="temp-raison"]'),
                    }),
                });
                const d = await r.json().catch(() => null);
                /* FAIL-CLOSED : sans `success === true`, on annonce un echec.
                 * Un `undefined` affiche comme « accorde » ferait croire a un
                 * droit qui n'existe pas. */
                if (d && d.success === true) {
                    ditTemp(L.temp_accorde);
                    /* LA LISTE SE RELIT DU SERVEUR. La reconstruire ici
                     * dupliquerait la regle « non expire », qui vit dans le
                     * service — et deux versions d'une regle finissent par
                     * diverger. */
                    window.location.reload();

                    return;
                }
                ditTemp(L.temp_echec);
            } catch (e) {
                ditTemp(L.temp_echec);
            }
            boutonTemp.disabled = false;
        });
    }
})();
