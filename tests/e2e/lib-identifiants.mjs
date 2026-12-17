/**
 * lib-identifiants.mjs - Les identifiants du banc E2E, lus HORS du depot.
 *
 * ══ POURQUOI CE MODULE ═══════════════════════════════════════════════════
 *
 * Le depot est PUBLIC. Jusqu'a l'audit du 2026-11-24 (INF-1), une centaine de
 * suites portaient en dur les DEUX facteurs des comptes de banc `rw-test-*`
 * (mot de passe + graine TOTP, dont un role 3) et un mot de passe par defaut de
 * `superadmin`. Un identifiant ecrit dans une suite est publie ; un identifiant
 * lu ici ne l'est pas.
 *
 * ══ OU POSER LES VALEURS ═════════════════════════════════════════════════
 *
 * Par ordre de priorite :
 *   1. l'environnement (`E2E_TEST_PASS=... node go-x.mjs`, ou le lanceur) ;
 *   2. le fichier local `tests/e2e/banc.env` — NON SUIVI (`*.env` est dans
 *      `.gitignore`), une ligne `NOM=valeur` par variable, `#` pour commenter.
 *      Un autre chemin se designe par `E2E_BANC_FICHIER`.
 * Le modele, sans aucune valeur reelle : `tests/e2e/banc.env.example`.
 *
 * ══ AUCUN DEFAUT, ET C'EST LA PROPRIETE ══════════════════════════════════
 *
 * Une valeur absente LEVE au chargement de la suite, avec le nom de la variable
 * a poser. Un repli « commode » serait exactement ce que l'audit a retire : une
 * valeur reelle ecrite dans le depot.
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ICI = dirname(fileURLToPath(import.meta.url));
export const FICHIER_BANC = process.env.E2E_BANC_FICHIER || join(ICI, 'banc.env');

/** Les variables d'un fichier `NOM=valeur` ; rien n'y est interprete. */
function litFichier(chemin) {
    const valeurs = {};
    for (const brute of readFileSync(chemin, 'utf-8').split(/\r?\n/)) {
        const ligne = brute.trim();
        if (ligne === '' || ligne.startsWith('#')) continue;
        const egal = ligne.indexOf('=');
        if (egal <= 0) continue;
        const nom = ligne.slice(0, egal).replace(/^export\s+/, '').trim();
        let valeur = ligne.slice(egal + 1).trim();
        // Des guillemets ENTOURANT la valeur ne font pas partie de la valeur.
        if (valeur.length >= 2 && /^(['"]).*\1$/.test(valeur)) valeur = valeur.slice(1, -1);
        valeurs[nom] = valeur;
    }
    return valeurs;
}

const LOCALES = existsSync(FICHIER_BANC) ? litFichier(FICHIER_BANC) : {};

/** La variable de chaque compte de banc qui porte sa graine TOTP. */
export const VARIABLES_TOTP = Object.freeze({
    'rw-test-user':  'E2E_TOTP_RW_TEST_USER',
    'rw-test-admin': 'E2E_TOTP_RW_TEST_ADMIN',
    'rw-test-super': 'E2E_TOTP_RW_TEST_SUPER',
});

/** Une valeur du banc, ou une erreur qui dit quoi poser et ou. */
export function valeurDeBanc(nom) {
    const env = process.env[nom];
    const valeur = env !== undefined && env !== '' ? env : LOCALES[nom];
    if (valeur === undefined || valeur === '') {
        throw new Error(
            `identifiant de banc absent : ${nom}. Pose-le dans l'environnement `
            + `ou dans ${FICHIER_BANC} (modele : tests/e2e/banc.env.example). `
            + `Rien n'est joue : aucune valeur par defaut n'est ecrite dans le depot.`);
    }
    return valeur;
}

/** Le mot de passe commun aux trois comptes `rw-test-*`. */
export function motDePasseDeBanc() {
    return valeurDeBanc('E2E_TEST_PASS');
}

/** La graine TOTP (base32) d'un compte `rw-test-*`. */
export function secretDe(compte) {
    const variable = VARIABLES_TOTP[compte];
    if (! variable) {
        throw new Error(`compte de banc inconnu : « ${compte} ». Comptes connus : `
            + Object.keys(VARIABLES_TOTP).join(', '));
    }
    return valeurDeBanc(variable);
}

/*
 * ══ LA MACHINE DE PRODUCTION DU PARC ═════════════════════════════════════
 *
 * Beaucoup de suites verifient qu'on N'Y TOUCHE PAS : sa ligne en base doit
 * rester intacte, aucune requete ne doit la nommer. Il leur faut donc son nom
 * et son adresse — qui sont ceux d'une machine reelle, et n'ont rien a faire
 * dans un depot public (audit 2026-11-24, INF-10).
 *
 * `E2E_PROD_NOM` et `E2E_PROD_IP` se posent comme les identifiants ci-dessus.
 * AUCUN DEFAUT : un garde-fou qui comparerait a une valeur inventee passerait
 * sans rien garder — il refuse donc de tourner. L'identifiant (1) n'est pas
 * une information : il reste ecrit dans les suites.
 */
function echappe(texte) {
    return texte.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

let production = null;

/** `{ id, nom, ip, motif, motifI, motifLigne }` de la machine de production. */
export function machineDeProduction() {
    if (production === null) {
        const nom = valeurDeBanc('E2E_PROD_NOM');
        const ip = valeurDeBanc('E2E_PROD_IP');
        production = Object.freeze({
            id: 1,
            nom,
            ip,
            /** Le nom, n'importe ou dans un texte. */
            motif: new RegExp(echappe(nom)),
            /** Idem, sans tenir compte de la casse. */
            motifI: new RegExp(echappe(nom), 'i'),
            /** Une ligne `nom|...` relue en base. */
            motifLigne: new RegExp(`^${echappe(nom)}\\|`),
        });
    }
    return production;
}
