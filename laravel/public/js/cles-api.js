/*
 * cles-api.js - Creer une cle d'API demande un code recent (`step-up.js`).
 */
(function () {
    'use strict';

    const annonce = document.querySelector('[data-rw="cles-annonce"]');

    window.rwStepUp.installePour('cles', function (texte, type) {
        annonce.textContent = texte;
        annonce.className = 'rw-annonce' + (type ? ' rw-annonce--' + type : '');
    }).garde(document.querySelector('[data-rw="cle-api-form"]'));
})();
