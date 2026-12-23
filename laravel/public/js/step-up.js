/**
 * step-up.js — LE DEFI DE RE-AUTHENTIFICATION, EN UN SEUL ENDROIT.
 *
 * ══ POURQUOI CE FICHIER EXISTE ═══════════════════════════════════════════
 *
 * Chaque ecran qui demande un code s'en sert : une copie de cette regle dans un
 * script de page finit par diverger, et elle garde des deploiements sudo et des
 * comptes.
 *
 * Il n'y a pas d'etape de construction dans ce projet : pas d'`import`, donc
 * un fichier charge par les deux pages est ce qui s'approche le plus de
 * « reutiliser ».
 *
 * ══ CE QUE LE SERVEUR NOMME, LE CLIENT NE LE DEVINE PAS ══════════════════
 *
 * `PasserelleController` refuse avec un `403` qui porte
 * `step_up_required: true` ET `action`. L'action est DERIVEE DU CHEMIN
 * (`/policy/sudo/deploy` -> `policy_sudo_deploy`), et c'est le raffinement du
 * sous-lot A5 : le legacy fusionne les trois routes root sous `policy_action`,
 * si bien qu'un step-up consenti pour ANNULER une politique autorise un
 * DEPLOIEMENT SUDO pendant quinze minutes.
 *
 * **Ce module ne compose donc JAMAIS le nom de l'action.** Il transmet celui
 * que le serveur a nomme. Un client qui le devinerait recollerait le defaut.
 *
 * ══ CE QU'IL NE FAIT PAS ═════════════════════════════════════════════════
 *
 * Il n'appelle aucun geste. Il valide un second facteur puis REJOUE ce que
 * l'appelant lui a confie — sans cela, l'operateur devrait recommencer, et une
 * re-authentification qui ne sert a rien se transforme en gene qu'on cherche a
 * contourner.
 */
window.rwStepUp = (function () {
    'use strict';

    /**
     * @param {object} o
     * @param {Element} o.panneau   le panneau de decision, masque
     * @param {Element} o.champ     le champ du code a six chiffres
     * @param {Element} o.valider
     * @param {Element} o.annuler
     * @param {function} o.dis      (texte, type) — l'annonce de l'appelant
     * @param {object} o.textes     les libelles, deja substitues
     */
    function installe(o) {
        var enAttente = null;

        function ferme() {
            if (o.panneau) { o.panneau.hidden = true; }
            // Audit n°2 (L6-27) : le code consomme ne reste pas dans le champ
            // masque, ou un defi suivant le renverrait (refuse par l'anti-rejeu).
            if (o.champ) { o.champ.value = ''; }
            enAttente = null;
        }

        /**
         * Ouvre le defi et met le geste en attente.
         *
         * @param {string} action   NOMMEE PAR LE SERVEUR, jamais composee ici
         * @param {function} rejouer
         */
        function demande(action, rejouer) {
            if (! o.panneau || ! o.champ) { return; }
            enAttente = { action: action, rejouer: rejouer };
            o.champ.value = '';
            o.panneau.hidden = false;
            /*
             * ⚠ `center`, ET CE MANQUE A ETE MESURE SUR CE PANNEAU-CI.
             *
             * Le module ne defilait pas du tout. Mesure d'une autre session
             * sur les deux pages et les deux grandes largeurs :
             *
             *   /politiques  @1920   champ y=1008   dans la vue
             *   /politiques  @1400   champ y=905    SOUS LE PLI
             *   /acces-sftp  @1920   champ y=1085   SOUS LE PLI
             *   /acces-sftp  @1400   champ y=905    SOUS LE PLI
             *
             *   panneau : 177 px de haut, dont 102 visibles dans 3 cas sur 4
             *
             * **Ce n'est PAS le defaut de F6** : l'en-tete collant s'arrete a
             * 65 px et ne recouvre jamais ce panneau. C'est l'autre
             * consequence du meme manque — il tombe sous le pli.
             *
             * ET CE QUI COMPTE N'EST PAS LE POURCENTAGE, C'EST CE QUI EST
             * COUPE : les 75 px manquants portent LE CHAMP DE SAISIE ET LE
             * BOUTON. L'utilisateur lit qu'on lui demande un code a six
             * chiffres et ne voit pas ou le taper. Il peut defiler — c'est une
             * friction, pas un blocage — mais un panneau de defi qui s'ouvre
             * sans montrer sa saisie est l'ecran qu'on abandonne.
             *
             * `center` et non `nearest` : `nearest` fait le defilement
             * MINIMUM, donc il aligne en haut, exactement la ou l'en-tete
             * collant recouvrirait — le defaut que F6 a paye. Meme idiome que
             * `fail2ban.js:1012`, repris et non reecrit.
             */
            o.panneau.scrollIntoView({ block: 'center' });
            o.champ.focus();
        }

        function valide() {
            // Bouton desactive = un envoi en cours. Un second envoi du meme code
            // reviendrait refuse par l'anti-rejeu, et son message d'echec
            // recouvrirait la reussite du premier.
            if (! enAttente || (o.valider && o.valider.disabled)) { return; }
            if (o.valider) { o.valider.disabled = true; }
            // JS-12 : la demande VALIDEE est capturee. « Annuler » pendant
            // l'envoi remettait `enAttente` a null, et la reponse lisait
            // `enAttente.rejouer` sur null (TypeError, bouton deja rendu) ; un
            // autre defi ouvert entre-temps aurait vu SON geste rejoue avec le
            // code donne pour le premier.
            var attente = enAttente;

            fetch('/profil/step-up', {
                method: 'POST',
                credentials: 'same-origin',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                    'X-CSRF-TOKEN': (document.querySelector('meta[name="csrf-token"]') || {}).content || '',
                },
                body: JSON.stringify({ action: attente.action, code: (o.champ.value || '').trim() }),
            }).then(function (r) {
                return r.json().then(function (j) { return { ok: r.ok, corps: j }; },
                    function () { return { ok: false, corps: null }; });
            }).catch(function () { return { ok: false, corps: null }; })
            .then(function (r) {
                if (o.valider) { o.valider.disabled = false; }
                // Annulee ou remplacee pendant l'envoi : rien a annoncer, rien
                // a rejouer. Le geste n'est rejoue que si on l'attend encore.
                if (enAttente !== attente) { return; }
                if (! r.ok || ! r.corps || r.corps.success !== true) {
                    /*
                     * LE MESSAGE DU SERVEUR EST RENDU TEL QUEL. Les libelles de
                     * `step_up.php` sont deliberement peu bavards — ils disent
                     * qu'on refuse, pas ce qui manquerait pour reussir — et les
                     * reecrire ici les rendrait plus loquaces que voulu.
                     */
                    o.dis((r.corps && r.corps.message) || o.textes.panneau_echec, 'echec');

                    return;
                }
                var rejouer = attente.rejouer;
                ferme();
                if (typeof rejouer === 'function') { rejouer(); }
            });
        }

        if (o.valider) { o.valider.addEventListener('click', valide); }
        /*
         * ENTREE VALIDE. Le panneau n'est pas un formulaire : sans cet ecouteur,
         * taper le code puis Entree ne faisait rien, et le geste restait en
         * attente sans aucun message.
         */
        if (o.champ) {
            o.champ.addEventListener('keydown', function (ev) {
                if (ev.key === 'Enter') { ev.preventDefault(); valide(); }
            });
        }
        if (o.annuler) { o.annuler.addEventListener('click', ferme); }

        /**
         * Le point d'entree des appelants : rend `true` s'il a PRIS EN CHARGE
         * un refus de step-up, `false` sinon.
         *
         * ⚠ La detection porte sur `step_up_required`, PAS sur le message ni
         * sur le statut : un texte se traduit, un 403 sert a d'autres refus.
         */
        function intercepte(verdict, rejouer) {
            var c = verdict && verdict.corps;
            if (! c || c.step_up_required !== true || ! c.action) { return false; }
            demande(c.action, rejouer);

            return true;
        }

        /**
         * Un FORMULAIRE dont la reponse est une page (secret montre une fois).
         *
         * Il est d'abord envoye par `fetch` avec `verifier_code`, fichier compris :
         * le serveur dit si un code manque et n'ecrit rien. Puis il part pour de
         * vrai, depuis la page : le fichier choisi est toujours dans son champ.
         */
        function garde(formulaire) {
            if (! formulaire) { return; }
            var bouton = formulaire.querySelector('[type="submit"]');

            function envoie() {
                var corps = new FormData(formulaire);
                corps.append('verifier_code', '1');
                if (bouton) { bouton.disabled = true; }
                fetch(formulaire.getAttribute('action'), {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: { 'Accept': 'application/json' },
                    body: corps,
                }).then(function (r) {
                    return r.json().then(function (j) { return j; }, function () { return {}; });
                }, function () { return null; }).then(function (j) {
                    if (bouton) { bouton.disabled = false; }
                    if (j === null) { o.dis(o.textes.sans_reponse, 'echec'); return; }
                    if (intercepte({ corps: j }, envoie)) { o.dis(j.message, 'attention'); return; }
                    // Pret, ou refus d'une autre nature (saisie invalide, session
                    // expiree) : l'envoi ordinaire l'affichera.
                    formulaire.submit();
                });
            }

            formulaire.addEventListener('submit', function (ev) {
                ev.preventDefault();
                if (bouton && bouton.disabled) { return; }
                envoie();
            });
        }

        return { intercepte: intercepte, ferme: ferme, garde: garde };
    }

    /**
     * Le raccourci des pages qui rendent `composants/step-up.blade.php`.
     *
     * @param {string} prefixe  celui du panneau (`data-rw="<prefixe>-stepup-code"`)
     * @param {function} dis    (texte, type)
     */
    function installePour(prefixe, dis) {
        var q = function (nom) { return document.querySelector('[data-rw="' + prefixe + '-' + nom + '"]'); };
        var bloc = document.getElementById(prefixe + '-stepup-libelles');

        return installe({
            panneau: q('panneau-stepup'), champ: q('stepup-code'),
            valider: q('stepup-valider'), annuler: q('stepup-annuler'),
            dis: dis, textes: bloc ? JSON.parse(bloc.textContent || '{}') : {},
        });
    }

    return { installe: installe, installePour: installePour };
})();
