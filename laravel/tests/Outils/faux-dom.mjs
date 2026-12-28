/*
 * faux-dom.mjs — UN DOM MINIMAL POUR FAIRE TOURNER LES SCRIPTS DU PORTAIL SOUS NODE.
 *
 * Aucune dependance : ni jsdom ni navigateur ne sont installes sur le poste ni
 * dans l'image du portail. Ce module offre juste ce que `laravel/public/js/*.js`
 * utilise — elements, selecteurs simples, evenements, `fetch` PILOTE par le
 * test — et rien de plus. Un script qui demanderait davantage LEVE une erreur
 * lisible au lieu de passer en silence : un banc indulgent ferait des verts
 * qui ne mesurent rien.
 *
 * Le `fetch` ne part nulle part. Chaque appel est CONSIGNE et reste en
 * attente jusqu'a ce que le test lui donne une reponse — c'est ce qui permet
 * de jouer une course (« la reponse de A arrive apres le passage a B »), que
 * ni un banc E2E ni une relecture ne savent reproduire a coup sur.
 *
 * ⛔ Aucune requete reseau, aucune machine jointe.
 */
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const VIDES = new Set(['input', 'meta', 'br', 'hr', 'img', 'link']);

/* ── Les noeuds ─────────────────────────────────────────────────────────── */

class Noeud {
    constructor(doc, tag, texte) {
        this.ownerDocument = doc;
        this.nodeType = tag === '#text' ? 3 : 1;
        this.tagName = tag === '#text' ? '#text' : tag.toUpperCase();
        this.localName = tag;
        this._attrs = new Map();
        this.childNodes = [];
        this.parentNode = null;
        this._texte = texte || '';
        this._ecouteurs = {};
        this.hidden = false;
        this.disabled = false;
        this.checked = false;
        this.readOnly = false;
        this.open = false;
        this.style = {};
        this.scrollTop = 0;
        this.scrollHeight = 0;
        this._valeur = null;
        const soi = this;
        this.dataset = new Proxy({}, {
            get(_c, k) {
                if (typeof k !== 'string') { return undefined; }
                const v = soi.getAttribute('data-' + k.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()));
                return v === null ? undefined : v;
            },
            set(_c, k, v) {
                soi.setAttribute('data-' + k.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()), String(v));
                return true;
            },
            deleteProperty(_c, k) {
                soi.removeAttribute('data-' + k.replace(/[A-Z]/g, (m) => '-' + m.toLowerCase()));
                return true;
            },
        });
        this.classList = {
            add: (...c) => { const s = soi._classes(); c.forEach((x) => s.add(x)); soi.className = [...s].join(' '); },
            remove: (...c) => { const s = soi._classes(); c.forEach((x) => s.delete(x)); soi.className = [...s].join(' '); },
            contains: (c) => soi._classes().has(c),
            toggle: (c, force) => {
                const s = soi._classes();
                const mettre = force === undefined ? ! s.has(c) : !! force;
                if (mettre) { s.add(c); } else { s.delete(c); }
                soi.className = [...s].join(' ');
                return mettre;
            },
        };
    }

    _classes() { return new Set(String(this.className || '').split(/\s+/).filter(Boolean)); }

    get className() { return this.getAttribute('class') || ''; }
    set className(v) { this.setAttribute('class', String(v)); }
    get id() { return this.getAttribute('id') || ''; }
    set id(v) { this.setAttribute('id', String(v)); }
    get name() { return this.getAttribute('name') || ''; }
    set name(v) { this.setAttribute('name', String(v)); }
    get type() { return this.getAttribute('type') || (this.localName === 'button' ? 'submit' : 'text'); }
    set type(v) { this.setAttribute('type', String(v)); }
    get title() { return this.getAttribute('title') || ''; }
    set title(v) { this.setAttribute('title', String(v)); }
    get href() { return this.getAttribute('href') || ''; }
    set href(v) { this.setAttribute('href', String(v)); }
    get content() { return this.getAttribute('content') || ''; }
    get colSpan() { return Number(this.getAttribute('colspan') || 1); }
    set colSpan(v) { this.setAttribute('colspan', String(v)); }

    get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
    get firstChild() { return this.childNodes[0] || null; }
    get firstElementChild() { return this.children[0] || null; }
    get lastChild() { return this.childNodes[this.childNodes.length - 1] || null; }
    get nextSibling() {
        if (! this.parentNode) { return null; }
        const f = this.parentNode.childNodes;
        return f[f.indexOf(this) + 1] || null;
    }
    get previousSibling() {
        if (! this.parentNode) { return null; }
        const f = this.parentNode.childNodes;
        return f[f.indexOf(this) - 1] || null;
    }
    get parentElement() { return this.parentNode && this.parentNode.nodeType === 1 ? this.parentNode : null; }
    get isConnected() {
        let n = this;
        while (n.parentNode) { n = n.parentNode; }
        return n === this.ownerDocument.documentElement;
    }
    get offsetParent() {
        let n = this;
        while (n) { if (n.hidden) { return null; } n = n.parentNode; }
        return this.isConnected ? this.ownerDocument.body : null;
    }

    get textContent() {
        if (this.nodeType === 3) { return this._texte; }
        return this.childNodes.map((n) => n.textContent).join('');
    }
    set textContent(v) {
        if (this.nodeType === 3) { this._texte = String(v); return; }
        this.childNodes.forEach((n) => { n.parentNode = null; });
        this.childNodes = [];
        const s = v == null ? '' : String(v);
        if (s !== '') { this.appendChild(this.ownerDocument.createTextNode(s)); }
    }
    get innerText() { return this.textContent; }
    set innerText(v) { this.textContent = v; }
    get innerHTML() { return this.textContent; }
    set innerHTML(v) {
        // Les scripts du portail ne s'en servent que pour VIDER. Autre chose
        // serait une interpolation, que le portage s'interdit : on le refuse.
        if (String(v) !== '') { throw new Error('faux-dom : innerHTML non vide refuse (' + String(v).slice(0, 40) + ')'); }
        this.textContent = '';
    }

    /* La valeur d'un champ. Un <select> rend celle de son option choisie. */
    get options() { return this._descendants().filter((n) => n.localName === 'option'); }
    get selectedIndex() {
        if (this.localName !== 'select') { return -1; }
        const o = this.options;
        const i = o.findIndex((x) => x.selected);
        return i === -1 ? (o.length ? 0 : -1) : i;
    }
    set selectedIndex(i) { this.options.forEach((o, k) => { o.selected = (k === i); }); }
    get value() {
        if (this.localName === 'select') {
            const o = this.options[this.selectedIndex];
            return o ? o.value : '';
        }
        if (this.localName === 'option') {
            return this.hasAttribute('value') ? this.getAttribute('value') : this.textContent;
        }
        if (this._valeur !== null) { return this._valeur; }
        if (this.localName === 'textarea') { return this.textContent; }
        if (this.localName === 'input' && (this.type === 'checkbox' || this.type === 'radio')) {
            return this.hasAttribute('value') ? this.getAttribute('value') : 'on';
        }
        return this.getAttribute('value') || '';
    }
    set value(v) {
        if (this.localName === 'select') {
            const s = String(v);
            const o = this.options;
            const i = o.findIndex((x) => x.value === s);
            o.forEach((x, k) => { x.selected = (k === i); });
            if (i === -1) { this._aucun = true; }
            return;
        }
        // Une <option> porte sa valeur dans son ATTRIBUT, comme dans un
        // navigateur : `o.value = '2'` puis `o.value` rend '2', pas son texte.
        if (this.localName === 'option') { this.setAttribute('value', v == null ? '' : String(v)); return; }
        this._valeur = v == null ? '' : String(v);
    }

    getAttribute(n) { return this._attrs.has(n) ? this._attrs.get(n) : null; }
    setAttribute(n, v) { this._attrs.set(n, String(v)); }
    removeAttribute(n) { this._attrs.delete(n); }
    hasAttribute(n) { return this._attrs.has(n); }

    _detache(n) {
        if (n.parentNode) {
            const f = n.parentNode.childNodes;
            f.splice(f.indexOf(n), 1);
            n.parentNode = null;
        }
    }
    appendChild(n) { this._detache(n); n.parentNode = this; this.childNodes.push(n); return n; }
    append(...ns) { ns.forEach((n) => this.appendChild(typeof n === 'string' ? this.ownerDocument.createTextNode(n) : n)); }
    prepend(...ns) { ns.reverse().forEach((n) => this.insertBefore(typeof n === 'string' ? this.ownerDocument.createTextNode(n) : n, this.firstChild)); }
    insertBefore(n, ref) {
        if (! ref) { return this.appendChild(n); }
        this._detache(n);
        n.parentNode = this;
        this.childNodes.splice(this.childNodes.indexOf(ref), 0, n);
        return n;
    }
    removeChild(n) { this._detache(n); return n; }
    remove() { this._detache(this); }
    replaceChildren(...ns) { this.textContent = ''; this.append(...ns); }
    before(...ns) { ns.forEach((n) => this.parentNode.insertBefore(n, this)); }
    after(...ns) {
        let ref = this.nextSibling;
        ns.forEach((n) => this.parentNode.insertBefore(n, ref));
    }
    contains(n) { while (n) { if (n === this) { return true; } n = n.parentNode; } return false; }
    closest(sel) {
        let n = this;
        while (n && n.nodeType === 1) { if (correspond(n, sel)) { return n; } n = n.parentNode; }
        return null;
    }
    matches(sel) { return correspond(this, sel); }

    _descendants() {
        const r = [];
        const voir = (n) => { n.childNodes.forEach((c) => { if (c.nodeType === 1) { r.push(c); voir(c); } }); };
        voir(this);
        return r;
    }
    querySelectorAll(sel) { return this._descendants().filter((n) => correspond(n, sel)); }
    querySelector(sel) { return this._descendants().find((n) => correspond(n, sel)) || null; }
    getElementsByTagName(t) { return this._descendants().filter((n) => n.localName === t.toLowerCase()); }

    addEventListener(type, f) { (this._ecouteurs[type] = this._ecouteurs[type] || []).push(f); }
    removeEventListener(type, f) {
        this._ecouteurs[type] = (this._ecouteurs[type] || []).filter((x) => x !== f);
    }
    /* Les evenements REMONTENT (sauf focus, blur, toggle) : la delegation
     * d'un ecouteur pose sur un <tbody> en depend. */
    dispatchEvent(ev) {
        ev.target = ev.target || this;
        const remonte = ! ['focus', 'blur', 'toggle', 'DOMContentLoaded'].includes(ev.type);
        let n = this;
        while (n) {
            ev.currentTarget = n;
            (n._ecouteurs[ev.type] || []).slice().forEach((f) => f.call(n, ev));
            if (! remonte || ev._arrete) { break; }
            if (! n.parentNode && n === this.ownerDocument.documentElement) {
                (this.ownerDocument._ecouteurs[ev.type] || []).slice().forEach((f) => f(ev));
            }
            n = n.parentNode;
        }
        return ! ev.defaultPrevented;
    }
    /* Un clic sur un bouton DESACTIVE ne fait rien, comme dans un navigateur. */
    click() {
        if (this.disabled) { return; }
        if (this.localName === 'input' && (this.type === 'checkbox' || this.type === 'radio')) {
            this.checked = ! this.checked;
            this.dispatchEvent(evenement('change'));
        }
        this.dispatchEvent(evenement('click'));
    }
    replaceWith(autre) {
        const p = this.parentNode;
        p.childNodes[p.childNodes.indexOf(this)] = autre;
        autre.parentNode = p;
        this.parentNode = null;
    }
    focus() { this.ownerDocument.activeElement = this; }
    blur() {}
    select() {}
    scrollIntoView() { this.vue = (this.vue || 0) + 1; }
    getBoundingClientRect() { return { top: 0, left: 0, width: 10, height: this.hidden ? 0 : 10 }; }
    getClientRects() { return this.offsetParent ? [this.getBoundingClientRect()] : []; }
}

function evenement(type, extra) {
    return Object.assign({
        type,
        defaultPrevented: false,
        preventDefault() { this.defaultPrevented = true; },
        stopPropagation() { this._arrete = true; },
    }, extra || {});
}

/* ── Les selecteurs : ce que les scripts emploient, rien de plus ─────────── */

function decoupeVirgules(sel) {
    const r = []; let p = 0; let cour = '';
    for (const c of sel) {
        if (c === '[' || c === '(') { p++; } else if (c === ']' || c === ')') { p--; }
        if (c === ',' && p === 0) { r.push(cour.trim()); cour = ''; } else { cour += c; }
    }
    if (cour.trim()) { r.push(cour.trim()); }
    return r;
}

function decoupeEtapes(sel) {
    // Descendance (espace) et enfant direct (>). Les crochets protegent leurs espaces.
    const etapes = []; let p = 0; let cour = ''; let lien = ' ';
    const pousse = () => { if (cour.trim()) { etapes.push({ lien, compose: cour.trim() }); } cour = ''; };
    for (let i = 0; i < sel.length; i++) {
        const c = sel[i];
        if (c === '[' || c === '(') { p++; } else if (c === ']' || c === ')') { p--; }
        if (p === 0 && (c === ' ' || c === '>')) {
            if (cour.trim()) { pousse(); lien = ' '; }
            if (c === '>') { lien = '>'; }
            continue;
        }
        cour += c;
    }
    pousse();
    return etapes;
}

function correspondCompose(n, compose) {
    let reste = compose;
    const tag = reste.match(/^[a-zA-Z][a-zA-Z0-9-]*|^\*/);
    if (tag) {
        if (tag[0] !== '*' && n.localName !== tag[0].toLowerCase()) { return false; }
        reste = reste.slice(tag[0].length);
    }
    while (reste.length) {
        let m;
        if ((m = reste.match(/^#([\w-]+)/))) {
            if (n.id !== m[1]) { return false; }
        } else if ((m = reste.match(/^\.([\w-]+)/))) {
            if (! n.classList.contains(m[1])) { return false; }
        } else if ((m = reste.match(/^\[([\w-]+)(?:([\^*$~|]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]*)))?\s*\]/))) {
            const v = n.getAttribute(m[1]);
            if (v === null) { return false; }
            const attendu = m[3] ?? m[4] ?? m[5];
            const op = m[2];
            if (op === '=' && v !== attendu) { return false; }
            if (op === '^=' && ! v.startsWith(attendu)) { return false; }
            if (op === '*=' && ! v.includes(attendu)) { return false; }
            if (op === '$=' && ! v.endsWith(attendu)) { return false; }
            if (op === '~=' && ! v.split(/\s+/).includes(attendu)) { return false; }
        } else if ((m = reste.match(/^:checked/))) {
            if (! n.checked) { return false; }
        } else if ((m = reste.match(/^:not\(([^)]*)\)/))) {
            if (correspondCompose(n, m[1])) { return false; }
        } else {
            throw new Error('faux-dom : selecteur non pris en charge « ' + compose + ' »');
        }
        reste = reste.slice(m[0].length);
    }
    return true;
}

function correspond(n, sel) {
    return decoupeVirgules(sel).some((un) => {
        const etapes = decoupeEtapes(un);
        // On remonte de la derniere etape vers la premiere.
        const essai = (noeud, i) => {
            if (! correspondCompose(noeud, etapes[i].compose)) { return false; }
            if (i === 0) { return true; }
            if (etapes[i].lien === '>') {
                return !! noeud.parentNode && noeud.parentNode.nodeType === 1 && essai(noeud.parentNode, i - 1);
            }
            let a = noeud.parentNode;
            while (a && a.nodeType === 1) { if (essai(a, i - 1)) { return true; } a = a.parentNode; }
            return false;
        };
        return essai(n, etapes.length - 1);
    });
}

/* ── Un analyseur HTML pour des FIXTURES bien formees, et seulement elles ── */

function decodeEntites(s) {
    return s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>').replace(/&amp;/g, '&');
}

function analyse(doc, html, parent) {
    const pile = [parent];
    const re = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9-]+)\s*>|<([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s=/>]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>|([^<]+)/g;
    let m;
    while ((m = re.exec(html))) {
        const haut = pile[pile.length - 1];
        if (m[0].startsWith('<!--')) { continue; }
        if (m[1]) {
            const t = m[1].toLowerCase();
            if (haut.localName !== t) { throw new Error('faux-dom : </' + t + '> ferme <' + haut.localName + '>'); }
            pile.pop();
            continue;
        }
        if (m[2]) {
            const t = m[2].toLowerCase();
            const el = doc.createElement(t);
            const ra = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g;
            let a;
            while ((a = ra.exec(m[3] || ''))) {
                const v = a[2] ?? a[3] ?? a[4];
                el.setAttribute(a[1], v === undefined ? '' : decodeEntites(v));
            }
            ['hidden', 'disabled', 'checked', 'readonly', 'open', 'selected'].forEach((b) => {
                if (el.hasAttribute(b)) { el[b === 'readonly' ? 'readOnly' : b] = true; }
            });
            haut.appendChild(el);
            if (! m[4] && ! VIDES.has(t)) {
                if (t === 'script' || t === 'textarea') {
                    // Contenu BRUT : un ilot JSON contient des « < » qu'on ne doit pas analyser.
                    const fin = html.indexOf('</' + t + '>', re.lastIndex);
                    if (fin === -1) { throw new Error('faux-dom : <' + t + '> non ferme'); }
                    const brut = html.slice(re.lastIndex, fin);
                    if (brut) { el.appendChild(doc.createTextNode(t === 'textarea' ? decodeEntites(brut) : brut)); }
                    re.lastIndex = fin + t.length + 3;
                } else {
                    pile.push(el);
                }
            }
            continue;
        }
        if (m[5] && m[5].trim() !== '') { haut.appendChild(doc.createTextNode(decodeEntites(m[5]))); }
    }
    if (pile.length !== 1) { throw new Error('faux-dom : <' + pile[pile.length - 1].localName + '> non ferme'); }
}

/* ── La page : document, fenetre, fetch pilote ──────────────────────────── */

/**
 * Une reponse HTTP fabriquee. `corps` objet => JSON ; chaine => texte brut.
 * `redirige` imite un `fetch` qui a SUIVI une redirection vers la page de
 * connexion : statut 200, corps HTML — le cas du faux succes (JS-6).
 */
export function reponse(statut, corps, options) {
    const o = options || {};
    const texte = typeof corps === 'string' ? corps : JSON.stringify(corps === undefined ? {} : corps);
    const type = o.type || (typeof corps === 'string' ? 'text/plain' : 'application/json');
    return {
        ok: statut >= 200 && statut < 300,
        status: statut,
        redirected: !! o.redirige,
        url: o.url || '',
        headers: { get: (n) => (String(n).toLowerCase() === 'content-type' ? type : null) },
        json: () => Promise.resolve().then(() => JSON.parse(texte)),
        text: () => Promise.resolve(texte),
        body: {
            getReader() {
                let fini = false;
                return {
                    read: () => Promise.resolve(fini ? { done: true }
                        : (fini = true, { done: false, value: new TextEncoder().encode(texte) })),
                    cancel: () => Promise.resolve(),
                };
            },
        },
    };
}

/** La page de connexion, telle que `fetch` la recoit apres avoir suivi un 302. */
export function pageDeConnexion() {
    return reponse(200, '<!DOCTYPE html><html><body><form action="/connexion"></form></body></html>',
        { type: 'text/html; charset=UTF-8', redirige: true, url: '/connexion' });
}

export function creePage(html, options) {
    const o = options || {};
    const doc = {
        activeElement: null,
        readyState: 'complete',
        _ecouteurs: {},
    };
    doc.createElement = (t) => new Noeud(doc, String(t).toLowerCase());
    doc.createElementNS = (_ns, t) => doc.createElement(t);
    doc.createTextNode = (s) => new Noeud(doc, '#text', String(s));
    doc.createDocumentFragment = () => new Noeud(doc, 'fragment');
    doc.documentElement = new Noeud(doc, 'html');
    doc.head = new Noeud(doc, 'head');
    doc.body = new Noeud(doc, 'body');
    doc.documentElement.appendChild(doc.head);
    doc.documentElement.appendChild(doc.body);
    doc.getElementById = (id) => doc.documentElement._descendants().find((n) => n.id === id) || null;
    doc.querySelector = (s) => doc.documentElement.querySelector(s);
    doc.querySelectorAll = (s) => doc.documentElement.querySelectorAll(s);
    doc.addEventListener = (t, f) => { (doc._ecouteurs[t] = doc._ecouteurs[t] || []).push(f); };
    doc.removeEventListener = () => {};
    doc.dispatchEvent = (ev) => { (doc._ecouteurs[ev.type] || []).forEach((f) => f(ev)); return true; };

    analyse(doc, '<meta name="csrf-token" content="jeton-de-test">', doc.head);
    // `theme-tete.blade.php` ; `fuseau: null` = une page qui ne le porte pas.
    if (o.fuseau !== null) {
        analyse(doc, '<meta name="rw-fuseau" content="' + (o.fuseau || 'Europe/Paris') + '">', doc.head);
    }
    analyse(doc, html, doc.body);

    const appels = [];
    const erreurs = [];
    const page = {
        document: doc,
        appels,
        erreurs,
        confirmations: [],
        rechargements: 0,
        /** Le prochain `confirm()` rend cette valeur (vrai par defaut). */
        reponseConfirm: true,
        /** Le nombre d'appels a `window.print()`. */
        impressions: 0,
    };

    function fetchPilote(url, init) {
        const i = init || {};
        let corps = i.body;
        try { corps = typeof i.body === 'string' ? JSON.parse(i.body) : i.body; } catch (e) { corps = i.body; }
        const appel = {
            url: String(url),
            methode: String(i.method || 'GET').toUpperCase(),
            entetes: i.headers || {},
            corps,
            regle: false,
        };
        const promesse = new Promise((res, rej) => { appel.repond = (r) => { appel.regle = true; res(r); }; appel.rejette = (e) => { appel.regle = true; rej(e || new TypeError('Failed to fetch')); }; });
        appels.push(appel);
        if (o.fetchAuto) { const r = o.fetchAuto(appel); if (r) { appel.repond(r); } }
        return promesse;
    }

    const fenetre = {
        document: doc,
        console: o.bavard ? console : { log() {}, warn() {}, info() {}, debug() {}, error() {} },
        setTimeout, clearTimeout, setInterval, clearInterval,
        TextDecoder, TextEncoder, URLSearchParams, URL, JSON, Promise, Date, Math, Number, String,
        Object, Array, Boolean, Error, TypeError, RegExp, Map, Set, Symbol, parseInt, parseFloat, isNaN,
        encodeURIComponent, decodeURIComponent,
        // Des noms simples dans les scenarios : rien a echapper.
        CSS: { escape: (x) => String(x) },
        fetch: fetchPilote,
        // Les champs nommes d'un formulaire ; un champ `file` rend le fichier que
        // le test y a pose (`champ.fichier`).
        FormData: class {
            constructor(formulaire) {
                this.entrees = {};
                formulaire._descendants().filter((n) => n.name && ['input', 'select', 'textarea'].includes(n.localName))
                    .forEach((n) => { this.entrees[n.name] = n.type === 'file' ? n.fichier : n.value; });
            }
            append(k, v) { this.entrees[k] = v; }
        },
        confirm: (q) => { page.confirmations.push(q); return page.reponseConfirm; },
        alert: () => {},
        // Compte les impressions demandees : la delegation `[data-imprime]`
        // du socle est mesuree par cet effet, pas par la presence d'une chaine.
        print: () => { page.impressions += 1; },
        prompt: () => null,
        location: { href: 'https://portail.test/', origin: 'https://portail.test', pathname: '/', search: '', hash: '',
            reload() { page.rechargements += 1; }, assign() {}, replace() {} },
        navigator: { clipboard: { writeText: () => Promise.resolve() }, userAgent: 'faux-dom' },
        // `options.session` (un Map) survit d'une page a l'autre, comme un rechargement.
        sessionStorage: { getItem: (k) => o.session?.get(k) ?? null, setItem(k, v) { o.session?.set(k, String(v)); },
            removeItem(k) { o.session?.delete(k); } },
        requestAnimationFrame: (f) => setTimeout(f, 0),
        // Le style calcule est FOURNI par le test (`options.styleCalcule`) : un
        // banc qui le lit dans la vraie feuille (rw.css) mesure l'accord entre
        // le script et la feuille, pas une constante recopiee des deux cotes.
        getComputedStyle: (el) => ({ getPropertyValue: (n) => (o.styleCalcule ? String(o.styleCalcule(el, n) ?? '') : '') }),
        matchMedia: () => ({ matches: false, addEventListener() {}, addListener() {} }),
        addEventListener: (t, f) => doc.addEventListener(t, f),
        removeEventListener() {},
        Event: function (type) { return evenement(type); },
        CustomEvent: function (type, init) { return evenement(type, { detail: init && init.detail }); },
        Node: { ELEMENT_NODE: 1, TEXT_NODE: 3 },
        HTMLElement: Noeud,
        Element: Noeud,
        // `instanceof` sur un type de champ : vrai pour la seule balise nommee,
        // pas pour tout noeud (un test d'appartenance trop large ferait passer
        // une case a cocher pour un selecteur).
        HTMLInputElement: { [Symbol.hasInstance]: (n) => n instanceof Noeud && n.localName === 'input' },
        HTMLSelectElement: { [Symbol.hasInstance]: (n) => n instanceof Noeud && n.localName === 'select' },
        HTMLTextAreaElement: { [Symbol.hasInstance]: (n) => n instanceof Noeud && n.localName === 'textarea' },
        localStorage: o.localStorage || { getItem: () => null, setItem() {}, removeItem() {} },
    };
    fenetre.window = fenetre;
    fenetre.self = fenetre;
    fenetre.globalThis = fenetre;
    page.fenetre = fenetre;
    const contexte = vm.createContext(fenetre);

    /** Charge un script SERVI (lu tel quel, jamais recopie). */
    page.charge = (chemin) => {
        const src = readFileSync(chemin, 'utf8');
        try {
            vm.runInContext(src, contexte, { filename: chemin });
        } catch (e) {
            erreurs.push(e);
            throw e;
        }
        doc.dispatchEvent(evenement('DOMContentLoaded'));
        doc._ecouteurs.DOMContentLoaded = [];
    };

    /** Raccourcis de test. */
    page.q = (sel) => doc.querySelector(sel);
    page.rw = (nom) => doc.querySelector('[data-rw="' + nom + '"]');
    page.choisit = (el, valeur) => { el.value = valeur; el.dispatchEvent(evenement('change')); };
    page.saisit = (el, valeur) => { el.value = valeur; el.dispatchEvent(evenement('input')); };
    page.evenement = evenement;
    /** Les appels encore sans reponse dont l'URL contient `motif`. */
    page.enAttente = (motif) => appels.filter((a) => ! a.regle && a.url.includes(motif));
    page.dernier = (motif) => {
        const l = appels.filter((a) => a.url.includes(motif));
        return l[l.length - 1] || null;
    };

    return page;
}

/** Laisse s'ecouler les micro-taches et les minuteries nulles. */
export async function laisse(n) {
    for (let i = 0; i < (n || 12); i++) {
        await new Promise((r) => setImmediate(r));
    }
}
