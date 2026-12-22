/**
 * comptes.js - Module `adm/`, sous-lot D3 : comptes, roles, mots de passe.
 *
 * AUCUNE BOITE NATIVE, et ici ce n'est pas seulement une convention de style.
 * Le legacy place ses chaines traduites dans des litteraux JavaScript entre
 * apostrophes ; deux des trois chaines francaises en contiennent une, le
 * litteral se ferme, l'`onclick` ne s'analyse pas — et les deux actions
 * destructrices partent SANS confirmation, en francais seulement (E-114). Ici le
 * texte traduit est du CONTENU (`textContent`), jamais du code : le probleme ne
 * peut pas exister.
 *
 * LE MOT DE PASSE GENERE ne vient pas du HTML de la page : il arrive dans la
 * reponse du geste qui l'a demande, s'affiche une fois, et n'est jamais rendu
 * ailleurs. Le legacy le place dans la page — d'ou il part dans l'historique du
 * navigateur — et `strip_tags` l'ampute au passage (E-113).
 */
(function () {
    'use strict';

    const L = JSON.parse(document.getElementById('comptes-libelles').textContent);
    const annonce = document.querySelector('[data-rw="comptes-annonce"]');
    const secret = document.querySelector('[data-rw="comptes-secret"]');
    const panneauTotp = document.querySelector('[data-rw="comptes-panneau-totp"]');
    if (! annonce) return;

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

    /** TOUT echec rend un objet, jamais une exception : un bouton doit revenir. */
    async function appelle(chemin, corps, methode) {
        try {
            const r = await fetch(chemin, {
                method: methode || 'POST',
                credentials: 'same-origin',
                headers: {
                    'X-Requested-With': 'XMLHttpRequest',
                    'X-CSRF-TOKEN': jetonCsrf(),
                    'Content-Type': 'application/json',
                },
                body: (methode || 'POST') === 'GET' ? undefined : JSON.stringify(corps || {}),
            });
            let json = null;
            try { json = await r.json(); } catch (e) { /* reponse non JSON */ }

            // Un corps illisible devient {} : `r.corps.message` ne leve plus.
            return { ok: r.ok, statut: r.status, corps: json && typeof json === 'object' ? json : {} };
        } catch (e) {
            return { ok: false, statut: 0, corps: null };
        }
    }

    /** Le message du serveur, ou a defaut l'echec de transport avec son statut. */
    function messageDe(r) {
        return (r.corps && r.corps.message) || garnis(L.err_reseau || '', { statut: r.statut });
    }

    function montreLeSecret(valeur) {
        secret.querySelector('[data-rw="comptes-secret-valeur"]').textContent = valeur;
        secret.hidden = false;
    }

    /* ── Mot de passe ─────────────────────────────────────────────────────── */

    /**
     * Audit n°2 (L6-20, C-12) : sudo global, suspension, role et mot de passe
     * partaient en UN clic, sans le nom du compte. La question nomme le compte
     * (lu dans SA ligne) et le geste (le libelle du bouton, ou l'avant/apres
     * du role). Refusee, rien ne part.
     */
    function nomDuCompte(id) {
        const ligne = document.querySelector(`[data-rw="compte-ligne-${id}"]`);
        const cellule = ligne ? ligne.querySelector('td') : null;

        return cellule ? (cellule.textContent || '').trim() : '';
    }

    function confirmeSur(id, geste) {
        return window.confirm(`${nomDuCompte(id) || '#' + id}\n${geste}`);
    }

    /**
     * Audit n°2 (L4-04, branchement du lot JS) : mot de passe, lien d'acces,
     * second facteur, role et OCTROI du sudo global exigent un step-up. Le
     * refus `step_up_required` OUVRE la saisie du code, et le geste DEJA
     * CONFIRME repart tel quel une fois le code valide — memes valeurs, sans
     * reposer la question. Sans ce branchement, le 403 s'affichait comme un
     * echec ordinaire et le geste etait inutilisable depuis l'ecran.
     *
     * Rend `true` si le refus etait un step-up (l'appelant s'arrete la).
     */
    function siStepUp(r, rejouer) {
        if (! r.corps || r.corps.step_up_required !== true) return false;
        dis(messageDe(r), 'attention');
        demandeStepUp(r.corps.action, rejouer);

        return true;
    }

    async function poseMotDePasse(bouton, generer) {
        const id = bouton.dataset.id;
        const champ = document.querySelector(`[data-rw="compte-mdp"][data-id="${id}"]`);
        const saisi = champ ? champ.value : '';
        if (! generer && saisi.trim() === '') {
            dis(L.mdp_vide, 'echec');

            return;
        }
        if (! confirmeSur(id, (bouton.textContent || '').trim())) return;
        await envoieMotDePasse(bouton, id, champ, generer, saisi);
    }

    /** L'envoi seul, rejoue apres un step-up avec la saisie CONFIRMEE. */
    async function envoieMotDePasse(bouton, id, champ, generer, saisi) {
        bouton.disabled = true;
        const r = await appelle(`/comptes/${id}/mot-de-passe`,
            generer ? { generer: true } : { mot_de_passe: saisi });
        // Le bouton revient AVANT toute decision d'affichage.
        bouton.disabled = false;

        if (siStepUp(r, () => envoieMotDePasse(bouton, id, champ, generer, saisi))) return;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        if (! r.ok || r.corps.success !== true) {
            // Le refus de la politique arrive ici, avec son motif. Le legacy,
            // lui, accepte (E-112).
            dis(messageDe(r), 'echec');

            return;
        }
        if (champ) champ.value = '';
        if (r.corps.genere) montreLeSecret(r.corps.genere);
        dis(messageDe(r), 'ok');
    }

    /* ── Lien d'acces par courriel ────────────────────────────────────────────
     *
     * Aucune decision a prendre en page : le geste ne change pas le mot de
     * passe actuel, il envoie un lien. Le message du serveur dit s'il est
     * parti, ou seulement ecrit dans le journal faute de transport.
     */
    async function envoieLien(bouton) {
        bouton.disabled = true;
        const r = await appelle(`/comptes/${bouton.dataset.id}/lien-acces`, {});
        bouton.disabled = false;
        if (siStepUp(r, () => envoieLien(bouton))) return;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        if (! r.ok || r.corps.success !== true) { dis(messageDe(r), 'echec'); return; }
        dis(messageDe(r), r.corps.envoye === false ? 'attention' : 'ok');
    }

    /* ── Second facteur : decision EN PAGE ────────────────────────────────── */

    let cibleTotp = null;

    async function confirmeTotp() {
        if (cibleTotp === null) return;
        const id = cibleTotp;
        panneauTotp.hidden = true;
        cibleTotp = null;
        await envoieTotp(id);
    }

    /** L'envoi seul, pour le compte FIGE a la confirmation : il se rejoue. */
    async function envoieTotp(id) {
        const bouton = panneauTotp.querySelector('[data-rw="comptes-totp-confirmer"]');
        bouton.disabled = true;
        const r = await appelle(`/comptes/${id}/second-facteur`, {});
        bouton.disabled = false;

        if (siStepUp(r, () => envoieTotp(id))) return;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    /* ── Deverrouillage ───────────────────────────────────────────────────── */

    async function deverrouille(bouton) {
        bouton.disabled = true;
        const r = await appelle(`/comptes/${bouton.dataset.id}/deverrouiller`, {});
        bouton.disabled = false;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    /* ── Suspension / activation ─────────────────────────────────────────────
     *
     * Geste PERDU a l'extinction du legacy (`adm/api/toggle_user.php`) et
     * reporte le 2026-09-09. Sans lui, suspendre un compte le temps d'un
     * preavis imposait de le DETRUIRE : la seule ecriture vivante de
     * `users.active` etait celle de l'anonymisation, irreversible.
     *
     * ⚠ `data-actif` porte l'etat VOULU, LU DANS LE DOM et non deduit ici.
     *    L'API prend un booleen explicite : le legacy lisait `active` puis
     *    l'inversait, donc deux appels concurrents s'annulaient et un rejeu ne
     *    rendait pas le meme etat. Envoyer l'etat voulu rend le geste
     *    idempotent.
     */
    async function basculeActivite(bouton) {
        const actif = bouton.dataset.actif === '1';
        if (! confirmeSur(bouton.dataset.id, (bouton.textContent || '').trim())) return;
        bouton.disabled = true;
        const r = await appelle(`/comptes/${bouton.dataset.id}/activite`, { actif });
        bouton.disabled = false;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    /* ── Sudo global ─────────────────────────────────────────────────────────
     *
     * Troisieme et dernier geste perdu a l'extinction, reporte le 2026-09-09.
     *
     * ⚠ `data-sudo` porte l'etat VOULU, comme `data-actif` pour la suspension :
     *   le legacy lisait `sudo` puis l'inversait. Meme forme, meme raison.
     */
    async function basculeSudo(bouton) {
        const sudo = bouton.dataset.sudo === '1';
        if (! confirmeSur(bouton.dataset.id, (bouton.textContent || '').trim())) return;
        await envoieSudo(bouton, bouton.dataset.id, sudo);
    }

    /** L'envoi seul : l'etat VOULU confirme repart tel quel apres un step-up. */
    async function envoieSudo(bouton, id, sudo) {
        bouton.disabled = true;
        const r = await appelle(`/comptes/${id}/sudo`, { sudo });
        bouton.disabled = false;
        if (siStepUp(r, () => envoieSudo(bouton, id, sudo))) return;
        if (! r.corps) {
            dis(garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    /* ── Role ────────────────────────────────────────────────────────────────
     *
     * Second geste perdu a l'extinction, reporte le 2026-09-09.
     *
     * ⚠ LE SELECTEUR REVIENT A SA VALEUR PRECEDENTE SI LE SERVEUR REFUSE, et
     *   ici ca compte plus qu'ailleurs : SIX gardes peuvent refuser. Un
     *   selecteur qui garde le choix refuse affiche un etat que la base ne
     *   porte pas — et la personne repart en croyant avoir promu quelqu'un.
     *   La forme est celle de l'exemption d'expiration, plus bas.
     */
    async function changeRole(el) {
        const precedent = el.dataset.precedent !== undefined ? el.dataset.precedent : '';
        const texte = (v) => {
            const o = [...el.options].find((x) => x.value === v);

            return o ? (o.textContent || '').trim() : v;
        };
        if (! confirmeSur(el.dataset.id, `${texte(precedent)} → ${texte(el.value)}`)) {
            el.value = precedent;

            return;
        }
        await envoieRole(el, el.value, precedent);
    }

    /**
     * L'envoi seul. En attente d'un step-up, le selecteur montre l'etat
     * CONFIRME (`precedent`) : le role demande n'est pas en base. Il ne prend
     * la valeur voulue qu'au succes.
     */
    async function envoieRole(el, voulu, precedent) {
        el.disabled = true;
        const r = await appelle(`/comptes/${el.dataset.id}/role`, { role: voulu });
        el.disabled = false;
        if (r.corps && r.corps.step_up_required === true) { el.value = precedent; }
        if (siStepUp(r, () => envoieRole(el, voulu, precedent))) return;
        if (r.corps && r.corps.success === true) {
            el.value = voulu;
            el.dataset.precedent = voulu;
            dis(messageDe(r), 'ok');
        } else {
            el.value = precedent;
            dis((r.corps && r.corps.message) || garnis(L.err_reseau, { statut: r.statut }), 'echec');
        }
    }

    /* ── Suppression / anonymisation, et le step-up qui les garde ────────── */

    const panneauSuppr = document.querySelector('[data-rw="comptes-panneau-suppression"]');
    const panneauStepUp = document.querySelector('[data-rw="comptes-panneau-stepup"]');
    /** Le geste en attente, remis en jeu apres un step-up reussi. */
    let enAttente = null;

    function fermeLesPanneaux() {
        if (panneauSuppr) panneauSuppr.hidden = true;
        if (panneauStepUp) panneauStepUp.hidden = true;
    }

    /**
     * Un 403 qui NOMME son action ouvre le panneau de step-up et met le geste en
     * attente. C'est la piece que le sous-lot A5 avait differee « a son premier
     * consommateur » : D4 est ce consommateur.
     */
    function demandeStepUp(action, rejouer) {
        enAttente = { action, rejouer };
        const champ = panneauStepUp.querySelector('[data-rw="comptes-stepup-code"]');
        champ.value = '';
        panneauSuppr.hidden = true;
        panneauStepUp.hidden = false;
        champ.focus();
    }

    async function valideStepUp() {
        if (! enAttente) return;
        const champ = panneauStepUp.querySelector('[data-rw="comptes-stepup-code"]');
        const bouton = panneauStepUp.querySelector('[data-rw="comptes-stepup-valider"]');
        // Un envoi en cours : le meme code renvoye serait refuse par l'anti-rejeu.
        if (bouton.disabled) return;
        bouton.disabled = true;
        const r = await appelle('/profil/step-up',
            { action: enAttente.action, code: champ.value.trim() });
        bouton.disabled = false;

        if (! r.corps || ! r.ok || r.corps.success !== true) {
            dis((r.corps && r.corps.message) || garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        panneauStepUp.hidden = true;
        const rejouer = enAttente.rejouer;
        enAttente = null;
        // Le geste repart de lui-meme : sans cela, l'operateur devrait
        // recommencer, et une re-authentification qui ne sert a rien se
        // transforme en gene qu'on cherche a contourner.
        await rejouer();
    }

    /** Ouvre le panneau de suppression APRES avoir demande l'etat au serveur. */
    async function ouvreSuppression(bouton) {
        const id = bouton.dataset.id;
        const nom = bouton.dataset.nom || '';
        bouton.disabled = true;
        const r = await appelle(`/comptes/${id}/etat-suppression`, null, 'GET');
        bouton.disabled = false;
        if (! r.ok || ! r.corps || r.corps.success !== true) {
            dis((r.corps && r.corps.message) || garnis(L.err_reseau, { statut: r.statut }), 'echec');

            return;
        }
        if (r.corps.refus) { dis(r.corps.refus, 'echec'); return; }

        const journaux = r.corps.journaux;
        panneauSuppr.querySelector('[data-rw="comptes-suppression-texte"]').textContent =
            garnis(L.suppr_question, { nom });
        panneauSuppr.querySelector('[data-rw="comptes-suppression-detail"]').textContent =
            journaux === 0
                ? L.suppr_sans_journal
                : garnis(L.suppr_avec_journal, { nombre: journaux });
        panneauSuppr.querySelector('[data-rw="comptes-suppression-consigne"]').textContent =
            garnis(L.suppr_consigne, { nom });
        const saisie = panneauSuppr.querySelector('[data-rw="comptes-suppression-saisie"]');
        saisie.value = '';
        saisie.dataset.nom = nom;
        saisie.dataset.id = id;
        const confirmer = panneauSuppr.querySelector('[data-rw="comptes-suppression-confirmer"]');
        // La suppression n'est meme pas PROPOSEE quand le compte porte un
        // journal : c'est l'anonymisation qui l'est. Le legacy, lui, ne propose
        // que la suppression — et elle emporte le journal (E-116).
        confirmer.hidden = journaux !== 0;
        confirmer.disabled = true;
        const anon = panneauSuppr.querySelector('[data-rw="comptes-suppression-anonymiser"]');
        anon.hidden = false;
        anon.dataset.id = id;
        anon.dataset.nom = nom;
        panneauStepUp.hidden = true;
        panneauSuppr.hidden = false;
    }

    /*
     * Audit n°2 (L6-19) : UNE suppression ou anonymisation a la fois. Un double
     * clic envoyait deux DELETE ; le second revenait en 404 et son message
     * d'echec recouvrait la reussite du premier.
     */
    let effacementEnVol = false;

    async function supprime(id, nom) {
        if (effacementEnVol) return;
        effacementEnVol = true;
        let r;
        try { r = await appelle(`/comptes/${id}`, null, 'DELETE'); } finally { effacementEnVol = false; }
        if (r.corps && r.corps.step_up_required) {
            return demandeStepUp(r.corps.action, () => supprime(id, nom));
        }
        fermeLesPanneaux();
        if (! r.corps) { dis(garnis(L.err_reseau, { statut: r.statut }), 'echec'); return; }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    async function anonymise(id, nom) {
        if (effacementEnVol) return;
        effacementEnVol = true;
        let r;
        try { r = await appelle(`/comptes/${id}/anonymiser`, {}); } finally { effacementEnVol = false; }
        if (r.corps && r.corps.step_up_required) {
            return demandeStepUp(r.corps.action, () => anonymise(id, nom));
        }
        fermeLesPanneaux();
        if (! r.corps) { dis(garnis(L.err_reseau, { statut: r.statut }), 'echec'); return; }
        dis(messageDe(r), r.ok && r.corps.success === true ? 'ok' : 'echec');
        if (r.ok && r.corps.success === true) setTimeout(() => location.reload(), 1200);
    }

    if (panneauSuppr) {
        const saisie = panneauSuppr.querySelector('[data-rw="comptes-suppression-saisie"]');
        const confirmer = panneauSuppr.querySelector('[data-rw="comptes-suppression-confirmer"]');
        // Elle EMPECHE : le bouton ne s'active qu'a l'egalite exacte du nom.
        saisie.addEventListener('input', () => {
            confirmer.disabled = saisie.value.trim() !== (saisie.dataset.nom || '');
        });
    }

    /*
     * ⚠ L'EXEMPTION D'EXPIRATION PART SUR `change`, ET LE CHAMP EST REMIS A SA
     * VALEUR PRECEDENTE SI LE SERVEUR REFUSE.
     *
     * Un selecteur qui garde le choix qu'on vient de faire alors que rien n'a
     * ete enregistre affiche un etat que la base ne porte pas — et la personne
     * repart en croyant avoir regle quelque chose.
     */
    /*
     * ⚠ LE TIRET DE `compte-role-` EST PORTEUR. Le formulaire de CREATION porte
     * deja `data-rw="compte-role"` SANS suffixe : un selecteur en
     * `^="compte-role"` le capterait et enverrait un changement de role a la
     * creation d'un compte. Le tiret l'exclut.
     */
    document.addEventListener('change', async (ev) => {
        const role = ev.target.closest('[data-rw^="compte-role-"]');
        if (role) { return changeRole(role); }
        const el = ev.target.closest('[data-rw^="compte-expiration-"]');
        if (! el) { return; }
        const precedent = el.dataset.precedent !== undefined ? el.dataset.precedent : '';
        el.disabled = true;
        const r = await appelle(`/comptes/${el.dataset.id}/expiration`, { override: el.value });
        el.disabled = false;
        if (r.corps && r.corps.success === true) {
            el.dataset.precedent = el.value;
            dis(messageDe(r), 'ok');
        } else {
            el.value = precedent;
            // `L` et `garnis`, comme partout dans ce fichier — `t()` n'existe
            // pas ici, et `node --check` ne l'aurait pas vu.
            dis((r.corps && r.corps.message) || garnis(L.err_reseau, { statut: r.statut }), 'echec');
        }
    });

    document.addEventListener('click', (ev) => {
        const el = ev.target;
        if (! (el instanceof HTMLElement)) return;
        const rw = el.dataset.rw || '';

        if (rw.startsWith('compte-supprimer-')) return ouvreSuppression(el);
        if (rw.startsWith('compte-anonymiser-')) {
            panneauStepUp.hidden = true;
            panneauSuppr.querySelector('[data-rw="comptes-suppression-texte"]').textContent =
                garnis(L.anon_question, { nom: el.dataset.nom || '' });
            panneauSuppr.querySelector('[data-rw="comptes-suppression-detail"]').textContent = '';
            panneauSuppr.querySelector('[data-rw="comptes-suppression-consigne"]').textContent = '';
            panneauSuppr.querySelector('[data-rw="comptes-suppression-confirmer"]').hidden = true;
            const a = panneauSuppr.querySelector('[data-rw="comptes-suppression-anonymiser"]');
            a.hidden = false; a.dataset.id = el.dataset.id; a.dataset.nom = el.dataset.nom || '';
            panneauSuppr.hidden = false;

            return;
        }
        if (rw === 'comptes-suppression-annuler') { fermeLesPanneaux(); return; }
        if (rw === 'comptes-suppression-confirmer') {
            const s = panneauSuppr.querySelector('[data-rw="comptes-suppression-saisie"]');
            // Le nom tape est REVERIFIE au clic : le bouton n'en est que le reflet.
            if (s.value.trim() !== (s.dataset.nom || '')) { el.disabled = true; return; }

            return supprime(s.dataset.id, s.dataset.nom);
        }
        if (rw === 'comptes-suppression-anonymiser') return anonymise(el.dataset.id, el.dataset.nom);
        if (rw === 'comptes-stepup-annuler') { fermeLesPanneaux(); enAttente = null; return; }
        if (rw === 'comptes-stepup-valider') return valideStepUp();
        if (rw.startsWith('compte-mdp-poser-')) return poseMotDePasse(el, false);
        if (rw.startsWith('compte-mdp-generer-')) return poseMotDePasse(el, true);
        if (rw.startsWith('compte-lien-')) return envoieLien(el);
        if (rw.startsWith('compte-deverrouiller-')) return deverrouille(el);
        if (rw.startsWith('compte-activite-')) return basculeActivite(el);
        if (rw.startsWith('compte-sudo-')) return basculeSudo(el);
        // L'expiration est un `change` sur un `<select>`, pas un clic : le
        // repartiteur de clics ne la voit pas. Voir l'ecouteur dedie plus bas.
        if (rw.startsWith('compte-totp-')) {
            cibleTotp = el.dataset.id;
            // Le texte est pose par `textContent` : une apostrophe y est un
            // caractere, pas un delimiteur.
            panneauTotp.querySelector('[data-rw="comptes-panneau-totp-texte"]').textContent =
                garnis(L.totp_question, { nom: el.dataset.nom || '' });
            panneauTotp.hidden = false;

            return;
        }
        if (rw === 'comptes-totp-annuler') { panneauTotp.hidden = true; cibleTotp = null; return; }
        if (rw === 'comptes-totp-confirmer') return confirmeTotp();
        if (rw === 'comptes-secret-fermer') {
            secret.querySelector('[data-rw="comptes-secret-valeur"]').textContent = '';
            secret.hidden = true;
        }
    });

    // ENTREE VALIDE LE CODE. Le panneau n'est pas un formulaire : sans cet
    // ecouteur, Entree ne faisait rien et le geste restait en attente, muet.
    document.addEventListener('keydown', (ev) => {
        if (ev.key !== 'Enter' || ! ev.target.matches('[data-rw="comptes-stepup-code"]')) return;
        ev.preventDefault();
        valideStepUp();
    });
})();
