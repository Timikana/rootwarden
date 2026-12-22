/**
 * code-totp.mjs - Imprime le code a six chiffres d'un compte de test.
 *
 * Aucun chemin d'authentification ne passe sans second facteur : pour se
 * connecter a la main, il faut ce code. Les graines des comptes `rw-test-*` ne
 * sont PAS dans le depot (public) : elles sont lues par `lib-identifiants.mjs`,
 * dans l'environnement ou dans `tests/e2e/banc.env` (non suivi). Le secret ne
 * circule donc pas, et il n'existe qu'a un seul endroit.
 *
 * Usage, depuis la VM :
 *   cd tests/e2e
 *   node code-totp.mjs                 # rw-test-admin par defaut
 *   node code-totp.mjs rw-test-super
 *   node code-totp.mjs rw-test-user
 *
 * Depuis un autre poste :
 *   ssh <vm> 'cd <depot>/tests/e2e && node code-totp.mjs'
 *
 * Le mot de passe des trois comptes est celui de `E2E_TEST_PASS`, lu au meme
 * endroit. Le code, lui, change toutes les 30 secondes : si la fenetre restante
 * affichee est courte, relancer plutot que de le saisir a la hate — un code
 * rejoue est refuse par le garde anti-rejeu du portage.
 */
import { createHmac } from 'crypto';
import { secretDe } from './lib-identifiants.mjs';

const compte = process.argv[2] || 'rw-test-admin';
let secret;
try {
    secret = secretDe(compte);
} catch (e) {
    console.error(e.message);
    process.exit(1);
}

function base32(s) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = '';
    for (const c of s.toUpperCase().replace(/=+$/, '')) {
        const v = alphabet.indexOf(c);
        if (v !== -1) bits += v.toString(2).padStart(5, '0');
    }
    const octets = [];
    for (let i = 0; i + 8 <= bits.length; i += 8) octets.push(parseInt(bits.slice(i, i + 8), 2));
    return Buffer.from(octets);
}

const compteur = Buffer.alloc(8);
compteur.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / 30)));
const h = createHmac('sha1', base32(secret)).update(compteur).digest();
const decalage = h[h.length - 1] & 0x0f;
const code = ((h.readUInt32BE(decalage) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
const reste = 30 - (Math.floor(Date.now() / 1000) % 30);

console.log(`${compte}  ->  ${code}   (encore ${reste} s${reste < 8 ? ' — mieux vaut relancer' : ''})`);
