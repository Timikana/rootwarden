/*
 * catalogues.mjs — LIRE `laravel/lang/<langue>/<fichier>.php` SOUS NODE.
 *
 * Le banc `ecrans-coherents.mjs` fabriquait les libelles d'une page en les
 * DERIVANT du script : chaque cle lue rendait son propre nom. Il etait donc
 * aveugle, par construction, a un libelle que le script lit et que le
 * catalogue n'a pas (audit n°2, L6-21 : `L.err_reseau` de cles-ssh.js, absent
 * de partout, laissait une zone vide). Les libelles viennent desormais du
 * catalogue REEL, lu ici.
 *
 * Pas de PHP sur le poste ni dans la CI des bancs : un petit analyseur suffit,
 * parce que les catalogues n'emploient qu'un sous-ensemble etroit de PHP —
 * `return [ 'cle' => 'texte', 'bloc' => [ ... ] ];`, chaines '…' ou "…",
 * concatenation par `.`, commentaires. Tout autre jeton LEVE : un catalogue qui
 * sortirait de ce sous-ensemble doit faire rougir le banc, pas etre lu a moitie.
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const LANG = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'lang');

function jetons(src, fichier) {
    const r = [];
    let i = src.indexOf('<?php');
    if (i === -1) { throw new Error(`catalogue ${fichier} : pas de <?php`); }
    i += 5;
    while (i < src.length) {
        const c = src[i];
        if (/\s/.test(c)) { i += 1; continue; }
        if (src.startsWith('//', i) || c === '#') { const f = src.indexOf('\n', i); i = f === -1 ? src.length : f; continue; }
        if (src.startsWith('/*', i)) { const f = src.indexOf('*/', i + 2); if (f === -1) { throw new Error(`catalogue ${fichier} : commentaire non ferme`); } i = f + 2; continue; }
        if (src.startsWith('=>', i)) { r.push({ t: '=>' }); i += 2; continue; }
        if (src.startsWith("<<<'", i)) {
            // Nowdoc : aucun echappement, la marque de fin peut etre indentee
            // (PHP 7.3+) et son indentation se retire de chaque ligne.
            const m = /^<<<'([A-Za-z_][A-Za-z0-9_]*)'\n/.exec(src.slice(i, i + 80));
            if (! m) { throw new Error(`catalogue ${fichier} : nowdoc illisible`); }
            const debut = i + m[0].length;
            const fin = new RegExp('\\n([ \\t]*)' + m[1] + '\\b', 'g');
            fin.lastIndex = debut - 1;
            const f = fin.exec(src);
            if (! f) { throw new Error(`catalogue ${fichier} : nowdoc non ferme`); }
            const retrait = f[1];
            const corps = src.slice(debut, f.index).split('\n')
                .map((l) => (l.startsWith(retrait) ? l.slice(retrait.length) : l)).join('\n');
            r.push({ t: 'str', v: corps });
            i = f.index + f[0].length;
            continue;
        }
        if ('[],.;()'.includes(c)) { r.push({ t: c }); i += 1; continue; }
        if (c === "'" || c === '"') {
            let s = '';
            let j = i + 1;
            for (;;) {
                if (j >= src.length) { throw new Error(`catalogue ${fichier} : chaine non fermee`); }
                const d = src[j];
                if (d === c) { break; }
                if (d === '\\') {
                    const e = src[j + 1];
                    if (c === "'") { s += (e === "'" || e === '\\') ? e : '\\' + e; }
                    else if (e === 'n') { s += '\n'; } else if (e === 't') { s += '\t'; }
                    else if (e === '"' || e === '\\' || e === '$') { s += e; } else { s += '\\' + e; }
                    j += 2;
                    continue;
                }
                if (c === '"' && d === '$') { throw new Error(`catalogue ${fichier} : interpolation "$…" non lue`); }
                s += d;
                j += 1;
            }
            r.push({ t: 'str', v: s });
            i = j + 1;
            continue;
        }
        const mot = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i, i + 64));
        if (mot) { r.push({ t: 'mot', v: mot[0] }); i += mot[0].length; continue; }
        const nombre = /^-?\d+(\.\d+)?/.exec(src.slice(i, i + 32));
        if (nombre) { r.push({ t: 'num', v: Number(nombre[0]) }); i += nombre[0].length; continue; }
        throw new Error(`catalogue ${fichier} : jeton inattendu ${JSON.stringify(src.slice(i, i + 20))}`);
    }
    return r;
}

function analyse(js, fichier) {
    let k = 0;
    const voit = (t) => js[k] && js[k].t === t;
    const prend = (t) => { if (! voit(t)) { throw new Error(`catalogue ${fichier} : « ${t} » attendu, lu ${JSON.stringify(js[k])}`); } return js[k++]; };
    function valeur() {
        let v = terme();
        while (voit('.')) { k += 1; const w = terme(); v = String(v) + String(w); }
        return v;
    }
    function terme() {
        if (voit('str')) { return js[k++].v; }
        if (voit('num')) { return js[k++].v; }
        if (voit('[')) { return tableau(']', () => k++); }
        if (voit('mot') && js[k].v === 'array' && js[k + 1] && js[k + 1].t === '(') { k += 2; return tableau(')'); }
        if (voit('mot') && ['true', 'false', 'null'].includes(js[k].v.toLowerCase())) {
            const m = js[k++].v.toLowerCase();
            return m === 'true' ? true : (m === 'false' ? false : null);
        }
        throw new Error(`catalogue ${fichier} : valeur non lue ${JSON.stringify(js[k])}`);
    }
    function tableau(fin, ouvre) {
        if (ouvre) { ouvre(); }
        const o = {};
        let n = 0;
        while (! voit(fin)) {
            const a = valeur();
            if (voit('=>')) { k += 1; o[String(a)] = valeur(); } else { o[String(n)] = a; n += 1; }
            if (voit(',')) { k += 1; } else if (! voit(fin)) { throw new Error(`catalogue ${fichier} : « , » ou « ${fin} » attendu`); }
        }
        k += 1;
        return o;
    }
    const m = prend('mot');
    if (m.v !== 'return') { throw new Error(`catalogue ${fichier} : « return » attendu`); }
    const v = valeur();
    prend(';');
    if (k !== js.length) { throw new Error(`catalogue ${fichier} : du code suit le tableau`); }
    return v;
}

const cache = new Map();

/** Le catalogue `<langue>/<nom>.php`, en objet. Leve s'il n'est pas lisible. */
export function catalogue(nom, langue) {
    const l = langue || 'fr';
    const cle = l + '/' + nom;
    if (! cache.has(cle)) {
        const f = join(LANG, l, nom + '.php');
        cache.set(cle, analyse(jetons(readFileSync(f, 'utf8'), cle), cle));
    }
    return cache.get(cle);
}

/** `__('nom.a.b')` — rend `undefined` si la cle n'existe pas. */
export function traduit(chemin, langue) {
    const [nom, ...reste] = String(chemin).split('.');
    let v = catalogue(nom, langue);
    for (const p of reste) {
        if (v === null || typeof v !== 'object' || ! Object.prototype.hasOwnProperty.call(v, p)) { return undefined; }
        v = v[p];
    }
    return v;
}
