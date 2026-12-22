/*
 * ÉPREUVE — UN ÉCRAN ÉCRIT SUR CE QU'IL AFFICHE, ET N'ANNONCE QUE CE QUI A EU LIEU.
 *
 * Audit du 2026-11-24, constats JS-1 a JS-12. Chaque scenario charge le script
 * SERVI (`laravel/public/js/<nom>.js`, lu tel quel) dans `faux-dom.mjs`, joue
 * le geste par des CLICS et des changements de selecteur, et repond lui-meme a
 * chaque `fetch` — dans l'ordre qu'il choisit. C'est ce qui rend les courses
 * jouables : « la reponse de A arrive apres le passage a B » se FABRIQUE ici,
 * elle ne s'attend pas.
 *
 * La propriete mesuree est toujours la meme, sous douze formes : **la requete
 * qui part porte la cible que l'ecran nommait au moment ou l'on a decide**, et
 * **un succes ne s'annonce que si une reponse JSON le dit**.
 *
 * Usage :
 *     node laravel/tests/Outils/ecrans-coherents.mjs
 *     node laravel/tests/Outils/ecrans-coherents.mjs --seul JS-4
 *     node laravel/tests/Outils/ecrans-coherents.mjs --source <dossier>
 *
 * `--source` charge les scripts depuis un AUTRE dossier — c'est l'epreuve de
 * mutation : sur les scripts d'avant le correctif
 * (`git archive <base> laravel/public/js | tar -x -C <dossier>`), chaque
 * constat doit rougir ; un constat qui resterait vert ne prouverait rien.
 *
 * ⛔ Aucune requete reseau, aucune machine jointe : `fetch` est un double.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { creePage, reponse, pageDeConnexion, laisse } from './faux-dom.mjs';

const ICI = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const iSource = args.indexOf('--source');
const JS = iSource !== -1 ? args[iSource + 1] : join(ICI, '..', '..', 'public', 'js');
const iSeul = args.indexOf('--seul');
const SEUL = iSeul !== -1 ? args[iSeul + 1] : null;

/* ── Le petit cadre ─────────────────────────────────────────────────────── */

const scenarios = [];
function scenario(constat, nom, corps) { scenarios.push({ constat, nom, corps }); }

let verifications = [];
function verifie(libelle, ok, detail) {
    verifications.push({ libelle, ok: !! ok, detail: detail === undefined ? '' : String(detail) });
}

/**
 * Les libelles d'une page, DERIVES du script : chaque cle lue par
 * `libelles.x`, `L.x`, `textes.x`, `S.x` ou `t('x')` rend son propre nom. Un
 * libelle absent ferait lever `.replace` sur `undefined` — une erreur du banc,
 * pas du script.
 */
function libellesDe(nom, surcharges) {
    const src = readFileSync(join(JS, nom), 'utf8');
    const l = {};
    for (const m of src.matchAll(/\b(?:libelles|L|textes|S|T)\.([a-z][a-z0-9_]*)/g)) { l[m[1]] = m[1]; }
    for (const m of src.matchAll(/\bt\('([a-z][a-z0-9_]*)'/g)) { l[m[1]] = m[1]; }
    return Object.assign(l, surcharges || {});
}

/** Un ilot JSON de libelles, a poser dans la fixture. */
function ilot(id, objet) {
    return '<script id="' + id + '" type="application/json">' + JSON.stringify(objet) + '</script>';
}

function page(html, scripts, options) {
    const p = creePage(html, options);
    (Array.isArray(scripts) ? scripts : [scripts]).forEach((s) => p.charge(join(JS, s)));
    return p;
}

/* ═══ JS-1 — supervision.js ════════════════════════════════════════════════ */

function routesSupervision() {
    const r = {};
    [['zabbix', '/z'], ['centreon', '/c']].forEach(([p, pre]) => {
        r[p] = {};
        ['lecture', 'ecriture', 'sauvegardes', 'restauration', 'desinstallation',
            'reconfiguration', 'deploiement', 'version'].forEach((g) => { r[p][g] = pre + '/' + g; });
    });
    return r;
}

function pageSupervision() {
    const lib = libellesDe('supervision.js', {
        routes_machine: JSON.stringify(routesSupervision()),
        chemins_config: JSON.stringify({ zabbix: '/etc/zabbix/z.conf', centreon: '/etc/centreon/c.conf' }),
        depl_bloque: '{}', reconf_bloque: '{}',
        depl_versions: JSON.stringify({ zabbix: '7.0', centreon: '24.04' }),
    });
    const panneau = (g) => `
        <div data-rw="superv-panneau-${g}" hidden>
            <p data-rw="superv-${g}-cout"></p><p data-rw="superv-${g}-prod" hidden></p>
            <p data-rw="superv-reconf-effet-fusion"></p>
            <button data-rw="superv-${g}-annuler">non</button>
            <button data-rw="superv-${g}-confirmer">oui</button>
        </div>
        <p data-rw="superv-${g}-message"></p><p data-rw="superv-${g}-verif"></p>
        <pre data-rw="superv-${g}-journal" hidden></pre>`;
    return page(`
        ${ilot('superv-libelles', lib)}
        <select data-rw="superv-plateforme">
            <option value="zabbix" selected>Zabbix</option><option value="centreon">Centreon</option>
        </select>
        <div id="config-zabbix"></div><div id="config-centreon" hidden></div>
        <button data-rw="superv-desinstaller" data-machine="2" data-nom="srv-a" data-environnement="DEV">x</button>
        <button data-rw="superv-reconfigurer" data-machine="2" data-nom="srv-a">x</button>
        <button data-rw="superv-deployer" data-machine="2" data-nom="srv-a" data-environnement="DEV">x</button>
        ${panneau('desinst')}${panneau('reconf')}${panneau('depl')}
        <select data-rw="superv-serveur">
            <option value="">--</option><option value="2">srv-a</option><option value="3">srv-b</option>
        </select>
        <button data-rw="superv-lire-config">lire</button>
        <p data-rw="superv-editeur-message"></p>
        <span data-rw="superv-editeur-chemin-etiquette">Fichier cible :</span>
        <code data-rw="superv-editeur-chemin">/etc/zabbix/z.conf</code>
        <textarea data-rw="superv-editeur-contenu"></textarea>
        <button data-rw="superv-sauver">sauver</button>
        <div data-rw="superv-panneau-sauver" hidden>
            <p data-rw="superv-sauver-cout"></p>
            <button data-rw="superv-sauver-annuler">non</button>
            <button data-rw="superv-sauver-confirmer">oui</button>
        </div>
        <p data-rw="superv-sauver-message"></p>
        <button data-rw="superv-lire-sauvegardes">lister</button>
        <div data-rw="superv-sauvegardes"></div>
        <div data-rw="superv-panneau-restaurer" hidden>
            <p data-rw="superv-restaurer-cout"></p>
            <button data-rw="superv-restaurer-annuler">non</button>
            <button data-rw="superv-restaurer-confirmer">oui</button>
        </div>
        <p data-rw="superv-restaurer-message"></p>`, 'supervision.js');
}

/** Les requetes d'ECRITURE (tout sauf lecture, sauvegardes et version). */
function ecrituresSupervision(p) {
    return p.appels.filter((a) => /\/(ecriture|restauration|desinstallation|reconfiguration|deploiement)$/.test(a.url));
}

scenario('JS-1', 'changer de plateforme vide l\'editeur, le dit, et ne laisse rien ecrire ailleurs', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-lire-config').click();
    p.dernier('/z/lecture').repond(reponse(200, { success: true, path: '/etc/zabbix/z.conf', config: 'Server=zabbix-A' }));
    await laisse();
    verifie('temoin : la lecture Zabbix remplit l\'editeur', p.rw('superv-editeur-contenu').value === 'Server=zabbix-A');

    p.choisit(p.rw('superv-plateforme'), 'centreon');
    verifie('l\'editeur est vide apres le passage a Centreon', p.rw('superv-editeur-contenu').value === '',
        'contenu=' + JSON.stringify(p.rw('superv-editeur-contenu').value));
    verifie('le vidage est ANNONCE, par son propre libelle',
        p.rw('superv-editeur-message').textContent === 'editeur_change_plateforme',
        'message=' + JSON.stringify(p.rw('superv-editeur-message').textContent));

    p.rw('superv-sauver').click();
    p.rw('superv-sauver-confirmer').click();
    await laisse();
    const parties = ecrituresSupervision(p).filter((a) => a.corps && a.corps.config === 'Server=zabbix-A');
    verifie('la conf Zabbix ne part vers AUCUNE route Centreon', ! parties.some((a) => a.url.startsWith('/c/')),
        parties.map((a) => a.url).join(', '));
});

scenario('JS-1', 'un panneau ouvert se referme au changement de plateforme et garde sa route', async () => {
    for (const g of ['desinst', 'reconf', 'depl']) {
        const p = pageSupervision();
        const ouvrir = { desinst: 'superv-desinstaller', reconf: 'superv-reconfigurer', depl: 'superv-deployer' }[g];
        p.rw(ouvrir).click();
        verifie(g + ' : temoin, le panneau s\'ouvre', ! p.rw('superv-panneau-' + g).hidden);
        p.choisit(p.rw('superv-plateforme'), 'centreon');
        verifie(g + ' : le panneau se referme au changement de plateforme', p.rw('superv-panneau-' + g).hidden);
        // Meme force (un panneau rouvert par un autre chemin), la route envoyee
        // est celle qui etait AFFICHEE a l'ouverture — jamais celle de Centreon.
        p.rw('superv-' + g + '-confirmer').click();
        await laisse();
        const vers = ecrituresSupervision(p).map((a) => a.url);
        verifie(g + ' : aucune ecriture vers Centreon', ! vers.some((u) => u.startsWith('/c/')), vers.join(', '));
    }
});

scenario('JS-1', 'la route d\'ecriture est capturee a l\'ouverture du panneau', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-editeur-contenu').value = 'Server=x';
    p.rw('superv-sauver').click();
    p.rw('superv-sauver-confirmer').click();
    await laisse();
    const e = p.dernier('/ecriture');
    verifie('temoin : sans bascule, la sauvegarde part vers Zabbix, machine 2',
        e && e.url === '/z/ecriture' && e.corps.machine_id === 2 && e.corps.config === 'Server=x',
        e ? e.url + ' ' + JSON.stringify(e.corps) : 'aucun appel');
});

scenario('JS-1', 'une lecture de A arrivee apres le passage a B n\'ecrit pas dans l\'editeur', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-lire-config').click();
    p.choisit(p.rw('superv-serveur'), '3');
    p.dernier('/z/lecture').repond(reponse(200, { success: true, path: '/etc/zabbix/z.conf', config: 'Hostname=srv-a' }));
    await laisse();
    verifie('l\'editeur reste vide', p.rw('superv-editeur-contenu').value === '',
        'contenu=' + JSON.stringify(p.rw('superv-editeur-contenu').value));
    p.rw('superv-sauver').click();
    p.rw('superv-sauver-confirmer').click();
    await laisse();
    const e = ecrituresSupervision(p).find((a) => a.corps && a.corps.config === 'Hostname=srv-a' && a.corps.machine_id === 3);
    verifie('la conf de A n\'est jamais ecrite sur B', ! e, e ? JSON.stringify(e.corps) : '');
    verifie('le bouton de lecture est rendu', ! p.rw('superv-lire-config').disabled);
});

scenario('JS-1', 'une restauration vise la machine dont la liste a ete lue', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-lire-sauvegardes').click();
    p.dernier('/z/sauvegardes').repond(reponse(200, { success: true, backups: [{ filename: 'a.bak' }] }));
    await laisse();
    const bouton = p.rw('superv-restaurer');
    verifie('temoin : la liste de A est rendue', !! bouton);
    if (! bouton) { return; }
    bouton.click();
    p.choisit(p.rw('superv-serveur'), '3');
    verifie('changer de serveur referme le panneau de restauration', p.rw('superv-panneau-restaurer').hidden);
    p.rw('superv-restaurer-confirmer').click();
    await laisse();
    const e = p.dernier('/restauration');
    verifie('la sauvegarde de A n\'est pas restauree sur B', ! e || e.corps.machine_id === 2,
        e ? JSON.stringify(e.corps) : 'aucun appel');
});

/* ═══ JS-2 — wazuh.js ═════════════════════════════════════════════════════ */

function pageWazuh() {
    return page(`
        ${ilot('wazuh-libelles', libellesDe('wazuh.js'))}
        <select data-rw="wazuh-serveur"><option value="">--</option><option value="1">a</option><option value="2">b</option></select>
        <div data-rw="wazuh-options"></div>
        <form data-rw="wazuh-options-form" hidden>
            <select data-rw="wazuh-opt-format"><option value="syslog">syslog</option><option value="json">json</option></select>
            <input data-rw="wazuh-opt-freq" value="">
            <textarea data-rw="wazuh-opt-fim"></textarea>
            <input type="checkbox" data-rw="wazuh-opt-ar"><input type="checkbox" data-rw="wazuh-opt-sca">
            <input type="checkbox" data-rw="wazuh-opt-rk">
        </form>
        <div data-rw="wazuh-options-actions" hidden><button data-rw="wazuh-options-enregistrer">ok</button></div>
        <p data-rw="wazuh-options-annonce"></p>`, 'wazuh.js');
}

const OPTIONS_A = { success: true, options: { log_format: 'json', syscheck_frequency: 600,
    fim_paths: ['/etc-de-A'], active_response_enabled: true, sca_enabled: false, rootcheck_enabled: false } };

scenario('JS-2', 'un echec de lecture sur B masque le formulaire de A, qui ne part pas sur B', async () => {
    const p = pageWazuh();
    p.choisit(p.rw('wazuh-serveur'), '1');
    p.dernier('machine_id=1').repond(reponse(200, OPTIONS_A));
    await laisse();
    verifie('temoin : le formulaire de A parait', ! p.rw('wazuh-options-form').hidden);
    p.choisit(p.rw('wazuh-serveur'), '2');
    p.dernier('machine_id=2').repond(reponse(500, { success: false }));
    await laisse();
    verifie('le formulaire est masque apres l\'echec sur B', p.rw('wazuh-options-form').hidden);
    p.rw('wazuh-options-enregistrer').click();
    await laisse();
    const e = p.appels.find((a) => a.methode === 'POST' && a.url.endsWith('/wazuh/options'));
    verifie('aucune ecriture des valeurs de A sur B', ! e, e ? JSON.stringify(e.corps) : '');
});

scenario('JS-2', 'des options VIDES sur B masquent aussi le formulaire', async () => {
    const p = pageWazuh();
    p.choisit(p.rw('wazuh-serveur'), '1');
    p.dernier('machine_id=1').repond(reponse(200, OPTIONS_A));
    await laisse();
    p.choisit(p.rw('wazuh-serveur'), '2');
    p.dernier('machine_id=2').repond(reponse(200, { success: true, options: {} }));
    await laisse();
    verifie('le formulaire est masque', p.rw('wazuh-options-form').hidden);
    p.rw('wazuh-options-enregistrer').click();
    await laisse();
    verifie('aucune ecriture', ! p.appels.some((a) => a.methode === 'POST'));
});

scenario('JS-2', 'la reponse la plus lente ne gagne pas', async () => {
    const p = pageWazuh();
    p.choisit(p.rw('wazuh-serveur'), '1');
    p.choisit(p.rw('wazuh-serveur'), '2');
    p.dernier('machine_id=2').repond(reponse(200, { success: true, options: { log_format: 'syslog',
        syscheck_frequency: 900, fim_paths: ['/etc-de-B'] } }));
    await laisse();
    p.dernier('machine_id=1').repond(reponse(200, OPTIONS_A));
    await laisse();
    verifie('le formulaire porte les valeurs de B', p.rw('wazuh-opt-fim').value === '/etc-de-B',
        'fim=' + JSON.stringify(p.rw('wazuh-opt-fim').value));
    p.rw('wazuh-options-enregistrer').click();
    await laisse();
    const e = p.dernier('/wazuh/options');
    verifie('l\'ecriture porte machine 2 et les valeurs de B',
        e && e.methode === 'POST' && e.corps.machine_id === 2 && e.corps.fim_paths[0] === '/etc-de-B',
        e ? JSON.stringify(e.corps) : 'aucun appel');
});

/* ═══ JS-3 — pare-feu.js ══════════════════════════════════════════════════ */

function pagePareFeu() {
    const src = readFileSync(join(JS, 'pare-feu.js'), 'utf8');
    const ancres = [...new Set([...src.matchAll(/data-rw="(ipt-[a-z0-9-]+)"/g)].map((m) => m[1]))];
    const html = ancres.filter((a) => a !== 'ipt-serveur').map((a) => {
        if (a === 'ipt-appl-gabarit') { return `<select data-rw="${a}"><option value="">--</option></select>`; }
        if (a === 'ipt-histo-corps') { return `<table><tbody data-rw="${a}"></tbody></table>`; }
        if (/(relever|charger|enregistrer|lancer|bouton|-ok|-non)$/.test(a)) { return `<button data-rw="${a}">${a}</button>`; }
        return `<div data-rw="${a}"></div>`;
    }).join('\n');
    return page(`
        ${ilot('ipt-textes', libellesDe('pare-feu.js'))}
        ${ilot('ipt-ports', { 1: 22, 2: 22 })}
        <select data-rw="ipt-serveur"><option value="">--</option>
            <option value="1" data-nom="srv-a">a</option><option value="2" data-nom="srv-b">b</option></select>
        ${html}`, ['pare-feu-gabarits.js', 'pare-feu-ssh-ouvert.js', 'pare-feu-retour-visible.js', 'pare-feu.js']);
}

const RELEVE_A = { success: true, current_rules_v4: '-A INPUT -s 192.0.2.1 -j ACCEPT # A',
    current_rules_v6: '', file_rules_v4: '-A INPUT -j ACCEPT # regles-de-A', file_rules_v6: '' };

scenario('JS-3', 'un releve de A arrive apres le passage a B ne s\'enregistre pas sous B', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-relever').click();
    p.choisit(p.rw('ipt-serveur'), '2');
    p.dernier('/iptables').repond(reponse(200, RELEVE_A));
    await laisse();
    verifie('l\'enregistrement reste desactive sous B', p.rw('ipt-copie-enregistrer').disabled);
    verifie('le releve de A n\'est pas rendu sous B', ! p.rw('ipt-blocs').textContent.includes('regles-de-A'));
    // Meme force : la garde est l'etat, pas seulement le bouton.
    p.rw('ipt-copie-enregistrer').disabled = false;
    p.rw('ipt-copie-enregistrer').click();
    await laisse();
    const e = p.dernier('/pare-feu/copie/enregistrer');
    verifie('les regles de A ne partent pas sous machine_id 2',
        ! e || ! String(e.corps.rules_v4).includes('regles-de-A'), e ? JSON.stringify(e.corps) : '');
    verifie('le bouton de releve est rendu', ! p.rw('ipt-relever').disabled
        && p.rw('ipt-relever').textContent === 'ipt-relever');
});

scenario('JS-3', 'temoin : sans bascule, le releve s\'enregistre sous sa machine', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-relever').click();
    p.dernier('/iptables').repond(reponse(200, RELEVE_A));
    await laisse();
    verifie('l\'enregistrement s\'active', ! p.rw('ipt-copie-enregistrer').disabled);
    p.rw('ipt-copie-enregistrer').click();
    await laisse();
    const e = p.dernier('/pare-feu/copie/enregistrer');
    verifie('machine 1, regles de A', e && e.corps.machine_id === 1 && e.corps.rules_v4.includes('regles-de-A'),
        e ? JSON.stringify(e.corps) : 'aucun appel');
});

scenario('JS-3', 'une copie ou un historique de A arrives apres le passage a B ne s\'affichent pas', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-copie-charger').click();
    p.choisit(p.rw('ipt-serveur'), '2');
    const copies = p.appels.filter((a) => a.url === '/pare-feu/copie');
    copies[0].repond(reponse(200, { success: true, rules_v4: '-A INPUT # copie-de-A', rules_v6: '', lignes: 1 }));
    const histos = p.appels.filter((a) => a.url === '/pare-feu/historique' && a.corps.machine_id === 1);
    histos.forEach((h) => h.repond(reponse(200, { success: true, versions: [{ id: 7, date: 'd', auteur: 'x', motif: 'histo-de-A' }], total: 1 })));
    await laisse();
    verifie('temoin : l\'historique de A a bien ete demande', histos.length === 1);
    verifie('la validation reste desactivee sous B', p.rw('ipt-valid-lancer').disabled);
    verifie('la copie de A n\'est pas rendue', ! p.rw('ipt-copie-blocs').textContent.includes('copie-de-A'));
    verifie('l\'historique de A n\'est pas rendu', ! p.rw('ipt-histo-corps').textContent.includes('histo-de-A'));
    verifie('le bouton de chargement est rendu', ! p.rw('ipt-copie-charger').disabled);
});

/* ═══ JS-4 — cles-ssh.js ══════════════════════════════════════════════════ */

function pageClesSsh() {
    const ligne = (id, nom) => `<label class="machine-item"><input type="checkbox" name="selected_machines[]" value="${id}">
        <span data-rw="ssh-nom">${nom}</span></label>`;
    return page(`
        ${ilot('ssh-libelles', libellesDe('cles-ssh.js', { url_deployer: '/cles-ssh/deployer', url_journal: '/cles-ssh/journal' }))}
        ${ligne(1, 'srv-a')}${ligne(2, 'srv-b')}
        <p id="ssh-compte-selection"></p>
        <button id="deploy-btn">deployer</button>
        <div id="deploy-panneau" hidden><p id="deploy-cibles"></p>
            <button data-rw="ssh-annuler">non</button><button data-rw="ssh-confirmer">oui</button></div>
        <button id="journal-btn">journal</button><div id="journal-flux" hidden></div>`, 'cles-ssh.js');
}

scenario('JS-4', 'le deploiement porte sur la selection NOMMEE a l\'ouverture du panneau', async () => {
    const p = pageClesSsh();
    const cases = p.document.querySelectorAll('input[name="selected_machines[]"]');
    cases[0].click();
    p.q('#deploy-btn').click();
    verifie('temoin : le panneau nomme srv-a seul', p.q('#deploy-cibles').textContent === 'srv-a',
        p.q('#deploy-cibles').textContent);
    cases[1].click();
    p.rw('ssh-confirmer').click();
    await laisse();
    const e = p.dernier('/cles-ssh/deployer');
    verifie('seule la machine nommee part', e && JSON.stringify(e.corps.machines) === '[1]',
        e ? JSON.stringify(e.corps) : 'aucun appel');
});

scenario('JS-4', 'apres un succes, rouvrir le panneau rend le bouton de confirmation', async () => {
    const p = pageClesSsh();
    p.document.querySelectorAll('input[name="selected_machines[]"]')[0].click();
    p.q('#deploy-btn').click();
    p.rw('ssh-confirmer').click();
    await laisse();
    p.dernier('/cles-ssh/deployer').repond(reponse(200, { success: true, message: 'parti' }));
    await laisse();
    verifie('temoin : le panneau se referme sur le succes', p.q('#deploy-panneau').hidden);
    p.q('#deploy-btn').click();
    verifie('le bouton de confirmation est actif a la reouverture', ! p.rw('ssh-confirmer').disabled);
});

/* ═══ JS-5 et JS-10 — bashrc.js ═══════════════════════════════════════════ */

function pageBashrc() {
    return page(`
        ${ilot('bashrc-textes', libellesDe('bashrc.js'))}
        <p data-rw="bashrc-compteur"></p>
        <input type="checkbox" data-rw="bashrc-cible-1" value="1">
        <input type="checkbox" data-rw="bashrc-cible-2" value="2">
        <p data-rw="bashrc-comptes-etat"></p>
        <div data-rw="bashrc-comptes" hidden><table><tbody data-rw="bashrc-comptes-corps"></tbody></table></div>
        <button data-rw="bashrc-apercu">apercu</button>
        <div data-rw="bashrc-apercu-panneau" hidden><pre data-rw="bashrc-apercu-contenu"></pre></div>
        <button data-rw="bashrc-deployer">deployer</button>
        <p data-rw="bashrc-ecriture-etat"></p>`, 'bashrc.js');
}

const compte = (nom) => ({ name: nom, uid: 1000, home: '/home/' + nom, exists: true, size: 10 });

scenario('JS-5', 'une restauration qui echoue le dit et rend le bouton', async () => {
    const p = pageBashrc();
    p.rw('bashrc-cible-1').click();
    p.dernier('/bashrc/users').repond(reponse(200, { success: true, users: [compte('alice')] }));
    await laisse();
    const bouton = p.rw('bashrc-restaurer-alice');
    verifie('temoin : le compte est rendu avec son bouton', !! bouton);
    if (! bouton) { return; }
    bouton.click();
    p.dernier('/bashrc/backups').repond(reponse(200, { success: true,
        backups: [{ name: 'bashrc.1', mtime: 1700000000, size: 12 }] }));
    await laisse();
    p.dernier('/bashrc/restore').repond(reponse(500, { success: false, message: 'refus' }));
    await laisse();
    verifie('le bouton de restauration est rendu', ! bouton.disabled);
    verifie('l\'echec est annonce', p.rw('bashrc-ecriture-etat').textContent === 'restore_echec',
        JSON.stringify(p.rw('bashrc-ecriture-etat').textContent));
});

scenario('JS-10', 'bashrc : la liste des comptes de A ne s\'affiche pas sous B', async () => {
    const p = pageBashrc();
    p.rw('bashrc-cible-1').click();
    p.rw('bashrc-cible-1').click();
    p.rw('bashrc-cible-2').click();
    p.dernier('machine_id=2').repond(reponse(200, { success: true, users: [compte('bob')] }));
    await laisse();
    p.dernier('machine_id=1').repond(reponse(200, { success: true, users: [compte('alice')] }));
    await laisse();
    verifie('le tableau porte les comptes de B', !! p.rw('bashrc-restaurer-bob') && ! p.rw('bashrc-restaurer-alice'));
});

/* ═══ JS-6 — une page de connexion servie en 200 n'est pas une reussite ════ */

function pageListeBlanche() {
    return page(`
        ${ilot('lb-libelles', libellesDe('liste-blanche-cve.js', { url_liste: '/scan-cve/liste-blanche' }))}
        <p data-rw="lb-annonce"></p><span data-rw="lb-compte"></span>
        <input data-rw="lb-cve"><input data-rw="lb-motif"><select data-rw="lb-machine"><option value="">*</option></select>
        <input data-rw="lb-expiration"><input type="checkbox" data-rw="lb-sans-expiration">
        <button data-rw="lb-poser">poser</button>
        <table><tbody data-rw="lb-corps"></tbody></table>`, 'liste-blanche-cve.js');
}

async function poseUneEntree(p, laReponse) {
    p.dernier('/scan-cve/liste-blanche').repond(reponse(200, { success: true, entrees: [] }));
    await laisse();
    p.rw('lb-cve').value = 'CVE-2024-0001';
    p.rw('lb-motif').value = 'motif suffisamment long';
    p.rw('lb-poser').click();
    p.dernier('/scan-cve/liste-blanche').repond(laReponse);
    await laisse();
}

scenario('JS-6', 'liste blanche : une page de connexion en 200 n\'annonce pas « posee »', async () => {
    const p = pageListeBlanche();
    await poseUneEntree(p, pageDeConnexion());
    const a = p.rw('lb-annonce');
    verifie('l\'annonce n\'est pas un succes', a.textContent !== 'posee', JSON.stringify(a.textContent));
    verifie('l\'annonce est un echec', a.className.includes('echec'), a.className);
    verifie('la saisie est conservee', p.rw('lb-cve').value === 'CVE-2024-0001');
});

scenario('JS-6', 'liste blanche : temoin — un succes JSON s\'annonce', async () => {
    const p = pageListeBlanche();
    await poseUneEntree(p, reponse(200, { success: true, id: 4 }));
    verifie('« posee » est annoncee', p.rw('lb-annonce').textContent === 'posee', p.rw('lb-annonce').textContent);
});

scenario('JS-6', 'liste blanche : un 401 lisible est relaye tel quel', async () => {
    const p = pageListeBlanche();
    await poseUneEntree(p, reponse(401, { success: false, session_expiree: true, message: 'session expiree' }));
    verifie('le message du serveur est affiche', p.rw('lb-annonce').textContent === 'session expiree',
        p.rw('lb-annonce').textContent);
});

function pagePlanification() {
    return page(`
        ${ilot('planif-libelles', libellesDe('planification-cve.js', { url_planifs: '/scan-cve/planifications', url_apercu: '/scan-cve/apercu' }))}
        <span id="schedule-count"></span>
        <div class="rw-tableau-cadre"><table><tbody id="schedules-list"></tbody></table></div>
        <input id="sched-name" value="hebdo"><input id="sched-cron" value="0 3 * * 1">
        <input id="sched-cvss" value="7"><select id="sched-source"><option value="hybrid">h</option></select>
        <select id="sched-target"><option value="tag:inexistant">t</option></select>
        <p id="cron-preview"></p>
        <button data-rw="planif-ajouter">ajouter</button>`, 'planification-cve.js');
}

scenario('JS-6', 'planification : une page de connexion en 200 n\'annonce pas « creee »', async () => {
    const p = pagePlanification();
    p.dernier('/scan-cve/planifications').repond(reponse(200, { success: true, planifications: [] }));
    await laisse();
    p.rw('planif-ajouter').click();
    await laisse();
    const post = p.enAttente('/scan-cve/planifications').find((a) => a.methode === 'POST');
    verifie('temoin : la creation est partie', !! post);
    if (! post) { return; }
    post.repond(pageDeConnexion());
    await laisse(20);
    const m = p.q('#planif-message');
    verifie('« creee » n\'est pas annoncee', !! m && m.textContent !== 'creee', m && m.textContent);
    verifie('le nom saisi est conserve', p.q('#sched-name').value === 'hebdo');
});

function pageScanCve() {
    return page(`
        ${ilot('cve-libelles', libellesDe('scan-cve.js', { url_reprio: '/api/gateway/cve_reprioritize' }))}
        ${ilot('suivi-libelles', { url_ticket: '/api/gateway/tickets', url_suivi: '/scan-cve/suivi',
            peut_ticket: true, choisissables: [], statuts: {}, ticket_cree: 'ticket_cree',
            ticket_existant: 'ticket_existant', ticket_echec: 'ticket_echec' })}
        ${ilot('cve-findings', { 7: [{ c: 'CVE-2024-0001', s: 'HIGH', v: 8.1, p: 'openssl', i: '1.0' }] })}
        ${ilot('cve-suivi', {})}
        <div class="rw-entete-page"></div>
        <table><tbody id="findings-body-7"></tbody></table>
        <button id="reprio-btn-7" data-machine="7">reprio</button>
        <div id="reprio-panneau-7" hidden><button data-reprio-confirme="7">oui</button></div>`, 'scan-cve.js');
}

scenario('JS-6', 'scan CVE : un ticket « cree » ne s\'annonce pas sur une page de connexion', async () => {
    const p = pageScanCve();
    const bouton = p.rw('cve-ticket-CVE-2024-0001');
    verifie('temoin : la ligne porte son bouton de ticket', !! bouton);
    if (! bouton) { return; }
    bouton.click();
    p.dernier('/api/gateway/tickets').repond(pageDeConnexion());
    await laisse();
    const a = p.q('#cve-annonce');
    verifie('le ticket n\'est pas annonce cree', !! a && a.textContent !== 'ticket_cree', a && a.textContent);
});

scenario('JS-6', 'scan CVE : une re-priorisation ne recharge pas la page sur une page de connexion', async () => {
    const p = pageScanCve();
    p.q('[data-reprio-confirme="7"]').click();
    p.dernier('/api/gateway/cve_reprioritize').repond(pageDeConnexion());
    await laisse();
    verifie('aucun rechargement (il effacerait l\'annonce d\'echec)', p.rechargements === 0, p.rechargements);
    verifie('le succes n\'est pas annonce', p.q('#cve-annonce').textContent !== 'reprio_ok', p.q('#cve-annonce').textContent);
});

function pageMisesAJour() {
    // Chaque identifiant que le script lit existe : la fixture se DERIVE du
    // script, elle ne se recopie pas a la main.
    const src = readFileSync(join(JS, 'mises-a-jour.js'), 'utf8');
    const ids = [...new Set([...src.matchAll(/getElementById\('([a-z0-9-]+)'\)/g)].map((m) => m[1]))]
        .filter((i) => ! ['server-table-body', 'maj-libelles', 'maj-parc', 'maj-planif-libelles'].includes(i));
    const html = ids.map((i) => (/-btn$|^(sched|reboot|secu|action)-(save|confirmer|annuler|cancel)$/.test(i)
        ? `<button id="${i}">${i}</button>` : `<input id="${i}">`)).join('\n');
    const p = page(`
        ${ilot('maj-libelles', libellesDe('mises-a-jour.js'))}
        ${ilot('maj-parc', [])}
        ${ilot('maj-planif-libelles', {})}
        <p id="maj-annonce"></p>
        <table><tbody id="server-table-body"></tbody></table>
        ${html}`, 'mises-a-jour.js');
    p.journal = [];
    p.fenetre.rwJournal = { ajoute: (t, g, srv) => p.journal.push({ t, g, srv }), vide() {} };
    return p;
}

scenario('JS-6', 'mises a jour : une page HTML n\'est pas un flux, et ne finit pas « ok »', async () => {
    const p = pageMisesAJour();
    p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
    p.q('#dry-run-btn').click();
    await laisse();
    p.dernier('/dry_run_update').repond(pageDeConnexion());
    await laisse(20);
    const html = p.journal.filter((l) => l.t.includes('<form') || l.t.includes('<!DOCTYPE'));
    verifie('aucune ligne HTML dans le journal', html.length === 0, JSON.stringify(html.map((l) => l.t)));
    verifie('la machine n\'est pas declaree finie', ! p.journal.some((l) => l.t === 'flux_fini'),
        JSON.stringify(p.journal.map((l) => l.t)));
    verifie('l\'annonce finale est un echec', p.q('#maj-annonce').className.includes('echec'), p.q('#maj-annonce').className);
});

function creeLigneMachine(p, id, nom) {
    const d = p.fenetre.document;
    const tr = d.createElement('tr');
    const td = d.createElement('td');
    const c = d.createElement('input');
    c.setAttribute('type', 'checkbox');
    c.setAttribute('name', 'selected_machines[]');
    c.value = String(id);
    c.checked = true;
    td.append(c);
    const tdNom = d.createElement('td');
    tdNom.className = 'server-name';
    tdNom.textContent = nom;
    tr.append(td, tdNom);
    return [tr];
}

/* ═══ JS-7 — un panneau partage s'ouvre toujours desarme ═══════════════════ */

function pageGroupes() {
    const p = page(`
        ${ilot('groupes-libelles', {})}
        <p data-rw="groupes-annonce"></p>
        <div data-rw="groupes-liste"></div>
        <div data-rw="groupes-panneau" hidden>
            <h2 data-rw="groupes-panneau-titre"></h2><p data-rw="groupes-panneau-texte"></p>
            <ul data-rw="groupes-panneau-effets"></ul>
            <a data-rw="groupes-panneau-legacy">legacy</a>
            <button data-rw="groupes-panneau-fermer">fermer</button>
            <button data-rw="groupes-panneau-confirmer" hidden>confirmer</button>
        </div>`, 'groupes.js');
    p.dernier('/groups').repond(reponse(200, { success: true,
        groups: [{ id: 1, name: 'g-un', group_type: 'static' }, { id: 2, name: 'g-deux', group_type: 'static' }] }));
    return p;
}

const MEMBRES = { success: true, members: [{ id: 5, name: 'm5', environment: 'DEV' }] };
const nieme = (p, ancre, i) => p.fenetre.document.querySelectorAll('[data-rw="' + ancre + '"]')[i];

scenario('JS-7', 'groupes : le panneau CVE ouvert apres la derive n\'offre pas « Lancer »', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-derive', 0).click();
    p.dernier('/groups/1/members').repond(reponse(200, MEMBRES));
    await laisse();
    const c = p.rw('groupes-panneau-confirmer');
    verifie('temoin : la derive de g-un est armee', ! c.hidden && c.textContent === 'der_lancer', c.textContent);
    nieme(p, 'groupes-cve', 1).click();
    verifie('le panneau CVE ne montre pas de confirmation', c.hidden);
    p.dernier('/groups/2/members').repond(reponse(200, MEMBRES));
    await laisse();
    verifie('...ni apres la lecture des membres', c.hidden);
    c.click();
    await laisse();
    verifie('aucun lancement ne part', p.enAttente('/run').length === 0,
        JSON.stringify(p.enAttente('/run').map((a) => a.url)));
});

scenario('JS-7', 'groupes : une lecture lente ne rouvre pas son panneau par-dessus un autre', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-supprimer', 0).click();
    const lectureUn = p.dernier('/groups/1/members');
    nieme(p, 'groupes-derive', 1).click();
    p.dernier('/groups/2/members').repond(reponse(200, MEMBRES));
    await laisse();
    lectureUn.repond(reponse(200, MEMBRES));
    await laisse();
    verifie('le panneau reste celui de la derive', p.rw('groupes-panneau-titre').textContent === 'der_titre',
        p.rw('groupes-panneau-titre').textContent);
    p.rw('groupes-panneau-confirmer').click();
    await laisse();
    const parti = p.enAttente('/groups/');
    verifie('la confirmation lance la derive de g-deux, pas la suppression de g-un',
        parti.length === 1 && parti[0].methode === 'POST' && parti[0].url.includes('/groups/2/run'),
        JSON.stringify(parti.map((a) => a.methode + ' ' + a.url)));
});

scenario('JS-7', 'groupes : une derive illisible apres un panneau arme ne garde pas son bouton', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-derive', 0).click();
    p.dernier('/groups/1/members').repond(reponse(200, MEMBRES));
    await laisse();
    nieme(p, 'groupes-derive', 1).click();
    p.dernier('/groups/2/members').repond(reponse(500, { success: false }));
    await laisse();
    verifie('aucune confirmation sur une portee illisible', p.rw('groupes-panneau-confirmer').hidden);
});

function pageAuditSsh() {
    const ancres = ['config-bloc', 'config-contenu', 'config-titre', 'flotte', 'historique', 'planif-bloc',
        'planif-message', 'planifs', 'planif-valeur-aide', 'planif-valeur-bloc', 'politique', 'relever-message'];
    return page(`
        ${ilot('audit-ssh-libelles', {})}
        <select data-rw="audit-ssh-serveur"><option value="">--</option>
            <option value="1">srv-a</option><option value="2">srv-b</option></select>
        <button data-rw="audit-ssh-relever">relever</button><button data-rw="audit-ssh-config">config</button>
        <button data-rw="audit-ssh-parc">parc</button>
        <input data-rw="audit-ssh-planif-nom"><select data-rw="audit-ssh-planif-portee"><option value="all">all</option></select>
        <select data-rw="audit-ssh-planif-freq"><option value="0 3 * * *">q</option></select>
        <input data-rw="audit-ssh-planif-valeur">
        <button data-rw="audit-ssh-planif-creer">c</button><button data-rw="audit-ssh-planif-annuler">a</button>
        <button data-rw="audit-ssh-planif-valider">v</button>
        ${ancres.map((a) => `<div data-rw="audit-ssh-${a}"></div>`).join('')}
        <div data-rw="audit-ssh-panneau" hidden>
            <h2 data-rw="audit-ssh-panneau-titre"></h2><p data-rw="audit-ssh-panneau-texte"></p>
            <ul data-rw="audit-ssh-panneau-effets"></ul>
            <a data-rw="audit-ssh-panneau-legacy">legacy</a>
            <button data-rw="audit-ssh-panneau-fermer">fermer</button>
            <button data-rw="audit-ssh-panneau-confirmer" hidden>confirmer</button>
        </div>`, 'audit-ssh.js');
}

scenario('JS-7', 'audit SSH : le panneau « parc » ouvert apres « Relever » n\'offre rien a confirmer', async () => {
    const p = pageAuditSsh();
    p.choisit(p.rw('audit-ssh-serveur'), '1');
    await laisse();
    p.rw('audit-ssh-relever').click();
    const c = p.rw('audit-ssh-panneau-confirmer');
    verifie('temoin : le releve est arme', ! c.hidden && c.textContent === 'relever_lancer', c.textContent);
    p.rw('audit-ssh-parc').click();
    verifie('le panneau « parc » ne montre pas de confirmation', c.hidden);
    verifie('son lien vers l\'ancien portail revient', ! p.rw('audit-ssh-panneau-legacy').hidden);
    c.click();
    await laisse();
    verifie('aucun releve ne part', p.enAttente('/ssh-audit/scan').length === 0);
});

/* ═══ JS-8 — la confirmation envoie ce que le panneau a annonce ════════════ */

function pagePolitiques() {
    return page(`
        ${ilot('politiques-libelles', libellesDe('politiques.js', { portee: { borne: 'borne', root_all: 'root' }, aide: {},
            portee_borne: 'portee_borne', portee_root: 'portee_root' }))}
        <form data-rw="politique-form" data-machine="2" data-compte="9" data-nom-machine="srv-b" data-nom-compte="alice">
            <select data-rw="politique-prereglage"><option value="borne">b</option><option value="root_all">r</option></select>
            <div data-rw="politique-portee"></div><div data-rw="politique-aide"></div>
            <div data-rw="politique-bloc-regles"></div><div data-rw="politique-bloc-services"></div>
            <input type="checkbox" data-rw="politique-nopasswd"><input data-rw="politique-runas" value="root">
            <button type="button" data-rw="politique-deployer">d</button><button type="button" data-rw="politique-auditer">a</button><button type="button" data-rw="politique-retirer">r</button>
        </form>
        <div data-rw="politique-panneau" hidden><h2 data-rw="politique-panneau-titre"></h2>
            <p data-rw="politique-panneau-texte"></p><p data-rw="politique-panneau-detail"></p>
            <button data-rw="politique-confirmer">ok</button><button data-rw="politique-annuler">non</button></div>
        <div data-rw="politique-resultat" hidden><pre data-rw="politique-sortie"></pre></div>
        <div data-rw="politiques-panneau-stepup" hidden><input data-rw="politiques-stepup-code">
            <button data-rw="politiques-stepup-valider">valider</button>
            <button data-rw="politiques-stepup-annuler">annuler</button></div>`, ['step-up.js', 'politiques.js']);
}

scenario('JS-8', 'politiques : un prereglage change panneau ouvert ne part pas', async () => {
    const p = pagePolitiques();
    p.rw('politique-deployer').click();
    const annonce = p.rw('politique-panneau-detail').textContent;
    p.choisit(p.rw('politique-prereglage'), 'root_all');
    p.rw('politique-confirmer').click();
    const envoi = p.dernier('/policy/sudo/deploy');
    verifie('temoin : le panneau annoncait la portee bornee', annonce.includes('portee_borne'), annonce);
    verifie('le prereglage envoye est celui du panneau', envoi && envoi.corps.preset === 'borne',
        envoi && JSON.stringify(envoi.corps));
});

function pageSftp() {
    return page(`
        ${ilot('sftp-libelles', libellesDe('acces-sftp.js'))}
        <form data-rw="sftp-form" data-machine="2" data-compte="9" data-nom-machine="srv-b" data-nom-compte="alice">
            <input data-rw="sftp-chroot" value="/srv/sftp"><input data-rw="sftp-working" value="">
            <label><input type="checkbox" name="allow_shell" data-effet="ouvre"><span data-rw="sftp-titre-shell">shell</span></label>
            <button type="button" data-rw="sftp-deployer">d</button><button type="button" data-rw="sftp-auditer">a</button><button type="button" data-rw="sftp-retirer">r</button>
        </form>
        <div data-rw="sftp-panneau" hidden><h2 data-rw="sftp-panneau-titre"></h2>
            <p data-rw="sftp-panneau-texte"></p><p data-rw="sftp-panneau-detail"></p>
            <button data-rw="sftp-confirmer">ok</button><button data-rw="sftp-annuler">non</button></div>
        <div data-rw="sftp-resultat" hidden><pre data-rw="sftp-sortie"></pre></div>`, 'acces-sftp.js');
}

scenario('JS-8', 'acces SFTP : un reglage coche panneau ouvert ne part pas', async () => {
    const p = pageSftp();
    p.rw('sftp-deployer').click();
    const annonce = p.rw('sftp-panneau-detail').textContent;
    p.q('input[name="allow_shell"]').click();
    p.rw('sftp-confirmer').click();
    const envoi = p.dernier('/policy/sftp/deploy');
    verifie('temoin : le panneau annoncait qu\'aucun reglage n\'elargit', annonce.includes('aucun_reglage_ouvert'), annonce);
    verifie('le reglage non annonce ne part pas', envoi && envoi.corps.allow_shell === false,
        envoi && JSON.stringify(envoi.corps));
});

/* ═══ JS-9 — un fetch qui rejette ne fige aucun bouton ═════════════════════ */

/*
 * Une seule propriete, mesuree sur les sept scripts : la passerelle est
 * INJOIGNABLE (chaque `fetch` rejette), on joue chaque bouton de la page, et
 * a la fin (1) aucune promesse rejetee n'a echappe au script, (2) aucun bouton
 * n'est reste desactive.
 */
const FIXTURES_JS9 = {
    'tickets.js': () => `
        ${ilot('tickets-libelles', libellesDe('tickets.js'))}
        <p id="tickets-annonce"></p><p id="tickets-status"></p>
        <table><tbody id="tickets-tbody"></tbody></table>
        <button id="new-ticket-btn">nouveau</button>
        <div id="ticket-form" hidden>
            <select id="t-machine"><option value="">--</option><option value="3">m3</option></select>
            <input id="t-summary" value="un resume"><textarea id="t-desc"></textarea><p id="t-collision"></p>
            <button id="t-save">creer</button><button id="t-cancel">annuler</button>
        </div>`,
    'approbations.js': () => `
        ${ilot('appr-libelles', libellesDe('approbations.js'))}
        <table><tbody id="appr-tbody"></tbody></table>`,
    'taches.js': () => `
        ${ilot('task-libelles', libellesDe('taches.js'))}
        <p id="task-annonce"></p><div id="task-stats"></div>
        <select id="task-filter"><option value="">tout</option></select><input type="checkbox" id="task-autorefresh">
        <table><tbody id="task-tbody"></tbody></table>`,
    'derive-config.js': () => `
        ${ilot('drift-libelles', libellesDe('derive-config.js'))}
        <p id="drift-annonce"></p><div id="drift-summary"></div>
        <table><tbody id="drift-tbody"></tbody></table>
        <button id="scan-all-btn">scanner</button>`,
    'sauvegardes.js': () => `
        ${ilot('backup-libelles', libellesDe('sauvegardes.js'))}
        ${ilot('backup-superadmin', true)}
        <p id="backup-annonce"></p>
        <table><tbody id="backup-tbody"></tbody></table>
        <button id="create-btn">creer</button>`,
    'recherche.js': () => `
        ${ilot('search-libelles', libellesDe('recherche.js'))}
        ${ilot('search-liens', {})}
        <input id="search-input" value="srv"><p id="search-meta"></p><div id="search-results"></div>`,
    'journal-commandes.js': () => `
        ${ilot('cmdlog-libelles', libellesDe('journal-commandes.js'))}
        <select id="f-context"><option value="">tout</option></select>
        <select id="f-machine"><option value="">tout</option></select>
        <table><tbody id="cmdlog-tbody"></tbody></table>
        <button id="refresh-btn">rafraichir</button>`,
};

for (const [nomJs, fixture] of Object.entries(FIXTURES_JS9)) {
    scenario('JS-9', `${nomJs} : passerelle injoignable, aucun bouton fige, aucune promesse perdue`, async () => {
        const echappees = [];
        const ecoute = (raison) => { echappees.push(String(raison && raison.message || raison)); };
        process.on('unhandledRejection', ecoute);
        try {
            const scripts = nomJs === 'recherche.js' ? ['liens-legacy.js', nomJs] : [nomJs];
            const p = page(fixture(), scripts, { fetchAuto: (a) => { a.rejette(); return null; } });
            await laisse(40);
            const boutons = p.fenetre.document.querySelectorAll('button');
            for (const b of boutons) { b.click(); await laisse(40); }
            // `ticket-form` : « nouveau » l'a ouvert, « creer » a donc ete joue.
            await laisse(40);
            await new Promise((r) => setTimeout(r, 350));       // debounce de la recherche
            await laisse(40);
            const figes = [...p.fenetre.document.querySelectorAll('button')]
                .filter((b) => b.disabled).map((b) => b.id || b.getAttribute('data-rw') || b.textContent);
            verifie('temoin : au moins un appel est parti', p.dernier('') !== null);
            verifie('aucune promesse rejetee n\'echappe au script', echappees.length === 0, JSON.stringify(echappees));
            verifie('aucun bouton ne reste desactive', figes.length === 0, JSON.stringify(figes));
        } finally {
            await new Promise((r) => setTimeout(r, 5));
            process.off('unhandledRejection', ecoute);
        }
    });
}

/* ═══ JS-10 — une reponse perimee n'ecrit pas, un changement de cible vide ══ */

/**
 * Une fixture DERIVEE du script : chaque ancre `data-rw` qu'il lit existe. Le
 * type d'element se deduit du nom ; `surcharges` impose le HTML d'une ancre.
 */
function fixtureParAncres(nomJs, surcharges) {
    const src = readFileSync(join(JS, nomJs), 'utf8');
    const noms = new Set();
    for (const m of src.matchAll(/data-rw="([a-z0-9-]+)"/g)) { noms.add(m[1]); }
    for (const m of src.matchAll(/\bq\('([a-z0-9-]+)'\)/g)) { noms.add(m[1]); }
    const sur = surcharges || {};
    return [...noms].map((n) => {
        if (sur[n] !== undefined) { return sur[n]; }
        if (/(-corps|-tableau|-tbody)$/.test(n)) { return `<table><tbody data-rw="${n}"></tbody></table>`; }
        if (/-(active|nopasswd)$/.test(n)) { return `<input type="checkbox" data-rw="${n}">`; }
        if (/-contenu$/.test(n) && ! /statut|config|logs/.test(n)) { return `<textarea data-rw="${n}"></textarea>`; }
        if (/-(serveur|protocole|filtre-etat|filtre-categorie|portee|source)$/.test(n)) { return `<select data-rw="${n}"><option value="">--</option></select>`; }
        if (/-(hote|port|ip|bantime|findtime|maxretry|nom|desc|recopie|ca|burst|interval|recherche|champ)$/.test(n)) { return `<input data-rw="${n}">`; }
        if (/(charger|relever|enregistrer|nouveau|supprimer|rafraichir|confirmer|annuler|ajouter|installer|redemarrer|bannir|fermer|activer|relire|voir-|debannir|parc)/.test(n)) { return `<button data-rw="${n}">${n}</button>`; }
        return `<div data-rw="${n}"></div>`;
    }).join('\n');
}

const SERVEURS = (nom) => `<select data-rw="${nom}"><option value="">--</option>
    <option value="1" data-nom="srv-a">srv-a</option><option value="2" data-nom="srv-b">srv-b</option></select>`;

function pageServices() {
    return page(`
        ${ilot('services-textes', libellesDe('services.js'))}
        ${fixtureParAncres('services.js', { 'services-serveur': SERVEURS('services-serveur'),
            'services-panneau': `<div data-rw="services-panneau" hidden><h3 data-rw="services-panneau-titre"></h3>
                <p data-rw="services-panneau-texte"></p><button data-rw="services-panneau-confirmer">ok</button>
                <button data-rw="services-panneau-annuler">non</button></div>`,
            'services-panneau-titre': '', 'services-panneau-texte': '', 'services-panneau-confirmer': '', 'services-panneau-annuler': '' })}`,
        'services.js');
}

const SVC = (nom) => ({ success: true, services: [{ name: nom + '.service', active: 'active', sub: 'running',
    unit_file_state: 'enabled', category: 'web' }] });

scenario('JS-10', 'services : changer de serveur vide le tableau et ferme le panneau de A', async () => {
    const p = pageServices();
    p.choisit(p.rw('services-serveur'), '1');
    p.rw('services-charger').click();
    p.dernier('/services/list').repond(reponse(200, SVC('nginx')));
    await laisse();
    const action = p.rw('services-action-restart-nginx');
    verifie('temoin : le tableau de A porte son bouton', !! action);
    if (! action) { return; }
    action.click();
    verifie('temoin : le panneau de A est ouvert', ! p.rw('services-panneau').hidden);
    p.choisit(p.rw('services-serveur'), '2');
    verifie('le panneau de A est ferme', p.rw('services-panneau').hidden);
    verifie('les lignes de A ne sont plus offertes sous B', ! p.rw('services-action-restart-nginx'));
    p.rw('services-panneau-confirmer').click();
    await laisse();
    verifie('aucun geste ne part', p.enAttente('/services/restart').length === 0);
});

scenario('JS-10', 'services : une liste de A arrivee apres celle de B ne la remplace pas', async () => {
    const p = pageServices();
    p.choisit(p.rw('services-serveur'), '1');
    p.rw('services-charger').click();
    const lectureA = p.dernier('/services/list');
    p.choisit(p.rw('services-serveur'), '2');
    p.rw('services-charger').click();
    p.dernier('/services/list').repond(reponse(200, SVC('postgres')));
    await laisse();
    lectureA.repond(reponse(200, SVC('nginx')));
    await laisse();
    verifie('le tableau porte les services de B',
        !! p.rw('services-action-restart-postgres') && ! p.rw('services-action-restart-nginx'));
});

function pageFail2ban() {
    return page(`
        ${ilot('f2b-textes', libellesDe('fail2ban.js'))}
        ${ilot('f2b-noms', {})}
        ${ilot('f2b-portee-donnees', { installer: [], bannir: [] })}
        ${fixtureParAncres('fail2ban.js', { 'f2b-serveur': SERVEURS('f2b-serveur') })}`, 'fail2ban.js');
}

scenario('JS-10', 'fail2ban : un releve de A arrive sous B ne s\'affiche pas', async () => {
    const p = pageFail2ban();
    p.choisit(p.rw('f2b-serveur'), '1');
    p.rw('f2b-relever').click();
    const releveA = p.dernier('/fail2ban/status');
    p.choisit(p.rw('f2b-serveur'), '2');
    releveA.repond(reponse(200, { success: true, installed: true, running: true, jails: [] }));
    await laisse();
    verifie('le statut de A n\'apparait pas sous B', p.rw('f2b-statut').hidden);
    verifie('les gestes de lecture ne se rouvrent pas sur B', p.rw('f2b-voir-config').hidden);
});

scenario('JS-10', 'fail2ban : temoin — un releve de la machine choisie s\'affiche', async () => {
    const p = pageFail2ban();
    p.choisit(p.rw('f2b-serveur'), '1');
    p.rw('f2b-relever').click();
    p.dernier('/fail2ban/status').repond(reponse(200, { success: true, installed: true, running: true, jails: [] }));
    await laisse();
    verifie('le statut est affiche', ! p.rw('f2b-statut').hidden);
});

scenario('JS-10', 'audit SSH : l\'historique et la politique de A n\'apparaissent pas sous B', async () => {
    const p = pageAuditSsh();
    p.choisit(p.rw('audit-ssh-serveur'), '1');
    const histoA = p.dernier('/ssh-audit/results');
    const polA = p.dernier('/ssh-audit/policies');
    p.choisit(p.rw('audit-ssh-serveur'), '2');
    p.dernier('/ssh-audit/results').repond(reponse(200, { success: true, results: [{ score: 50, grade: 'B' }] }));
    p.dernier('/ssh-audit/policies').repond(reponse(200, { success: true, policies: [{ directive: 'regle-de-B', audit: true }] }));
    await laisse();
    histoA.repond(reponse(200, { success: true, results: [{ score: 90, grade: 'A' }] }));
    polA.repond(reponse(200, { success: true, policies: [{ directive: 'regle-de-A', audit: true }] }));
    await laisse();
    const h = p.rw('audit-ssh-historique').textContent;
    const pol = p.rw('audit-ssh-politique').textContent;
    verifie('l\'historique est celui de B', h.includes('lettre B') && ! h.includes('lettre A'), h);
    verifie('la politique est celle de B', pol.includes('regle-de-B') && ! pol.includes('regle-de-A'), pol);
});

function pageRechercheMenu() {
    return page(`
        ${ilot('rw-recherche-libelles', libellesDe('recherche-menu.js'))}
        ${ilot('rw-liens-legacy', {})}
        <details data-rw="recherche-menu"><summary>r</summary>
            <input data-rw="recherche-menu-champ"><p data-rw="recherche-menu-etat"></p>
            <div data-rw="recherche-menu-resultats"></div></details>`, ['liens-legacy.js', 'recherche-menu.js']);
}

scenario('JS-10', 'recherche du menu : les resultats d\'un terme abandonne ne s\'affichent pas', async () => {
    const p = pageRechercheMenu();
    p.saisit(p.rw('recherche-menu-champ'), 'srv');
    await new Promise((r) => setTimeout(r, 300));
    const ancienne = p.dernier('/search?q=srv');
    verifie('temoin : la recherche est partie', !! ancienne);
    if (! ancienne) { return; }
    p.saisit(p.rw('recherche-menu-champ'), '');
    await new Promise((r) => setTimeout(r, 300));
    ancienne.repond(reponse(200, { success: true, total: 1,
        results: { machines: [{ title: 'srv-a', url: '/serveurs', type: 'machine' }] } }));
    await laisse();
    const etat = p.rw('recherche-menu-etat').textContent;
    verifie('la consigne du champ vide reste affichee', etat === 'hint_min', etat);
});

function pageGraylog() {
    return page(`
        ${ilot('graylog-libelles', libellesDe('graylog.js'))}
        <button data-onglet="templates">gabarits</button>
        ${fixtureParAncres('graylog.js', { 'graylog-gabarit-panneau': '<div data-rw="graylog-gabarit-panneau" hidden></div>' })}`,
        'graylog.js');
}

scenario('JS-10', 'graylog : le gabarit ouvert en premier ne remplace pas celui choisi ensuite', async () => {
    const p = pageGraylog();
    p.q('[data-onglet="templates"]').click();
    p.dernier('/graylog/templates').repond(reponse(200, { success: true,
        templates: [{ name: 'gabarit-a', enabled: true }, { name: 'gabarit-b', enabled: true }] }));
    await laisse();
    const boutons = p.fenetre.document.querySelectorAll('[data-rw="graylog-gabarit-ouvrir"]');
    verifie('temoin : deux gabarits sont offerts', boutons.length === 2, boutons.length);
    if (boutons.length !== 2) { return; }
    boutons[0].click();
    const lectureA = p.dernier('/graylog/templates/gabarit-a');
    boutons[1].click();
    p.dernier('/graylog/templates/gabarit-b').repond(reponse(200, { success: true,
        template: { name: 'gabarit-b', content: 'contenu-b', enabled: true } }));
    await laisse();
    lectureA.repond(reponse(200, { success: true, template: { name: 'gabarit-a', content: 'contenu-a', enabled: true } }));
    await laisse();
    verifie('le formulaire montre le gabarit choisi en dernier', p.rw('graylog-gabarit-nom').value === 'gabarit-b',
        p.rw('graylog-gabarit-nom').value);
});

/* ═══ JS-11 — docker.js : un bilan du parc, pas une pile ══════════════════ */

function pageDocker() {
    return page(`
        ${ilot('docker-libelles', libellesDe('docker.js'))}
        ${fixtureParAncres('docker.js', {
            'docker-machine': '<select data-rw="docker-machine"><option value="">--</option><option value="1">a</option></select>',
            'docker-message': '<div><p data-rw="docker-message"></p></div>',
            'docker-scan-sans-fin': '', 'docker-scan-echecs': '',
            'docker-scan-un': '<button data-rw="docker-scan-un">un</button>',
            'docker-scan-tout': '<button data-rw="docker-scan-tout">tout</button>' })}`, 'docker.js');
}

const FLUX_PARC = '{"type":"done","machine_id":1}\n{"type":"error","machine_id":2,"name":"srv-b"}\n';

scenario('JS-11', 'docker : deux scans du parc laissent UN bilan, pas deux', async () => {
    const p = pageDocker();
    for (let i = 0; i < 2; i += 1) {
        p.rw('docker-scan-tout').click();
        p.dernier('/docker/scan_all').repond(reponse(200, FLUX_PARC));
        await laisse(20);
    }
    const n = (a) => p.fenetre.document.querySelectorAll('[data-rw="' + a + '"]').length;
    verifie('une seule borne', n('docker-scan-sans-fin') === 1, n('docker-scan-sans-fin'));
    verifie('une seule liste d\'echecs', n('docker-scan-echecs') === 1, n('docker-scan-echecs'));
});

/* ═══ JS-12 — un geste en vol ne part pas deux fois ════════════════════════ */

scenario('JS-12', 'approbations : un double clic sur « Approuver » n\'envoie qu\'une decision', async () => {
    const p = page(FIXTURES_JS9['approbations.js'](), 'approbations.js');
    p.dernier('/approvals').repond(reponse(200, { success: true,
        approvals: [{ id: 7, status: 'pending', action_type: 'reboot', target: 'srv-a', is_own: false }] }));
    await laisse();
    const approuver = [...p.fenetre.document.querySelectorAll('#appr-tbody button')]
        .find((b) => b.textContent === 'approve');
    verifie('temoin : la demande porte son bouton', !! approuver);
    if (! approuver) { return; }
    approuver.click();
    approuver.disabled = false;      // le clic suivant ne doit pas dependre du seul bouton
    approuver.click();
    await laisse();
    verifie('une seule decision part', p.enAttente('/approvals/7/approve').length === 1,
        p.enAttente('/approvals/7/approve').length);
});

scenario('JS-12', 'liste blanche : un double clic sur « Poser » n\'envoie qu\'une entree', async () => {
    const p = pageListeBlanche();
    p.dernier('/scan-cve/liste-blanche').repond(reponse(200, { success: true, entrees: [] }));
    await laisse();
    p.rw('lb-cve').value = 'CVE-2024-0001';
    p.rw('lb-motif').value = 'motif suffisamment long';
    p.rw('lb-poser').click();
    p.rw('lb-poser').disabled = false;
    p.rw('lb-poser').click();
    await laisse();
    const posts = p.enAttente('/scan-cve/liste-blanche').filter((a) => a.methode === 'POST');
    verifie('un seul POST', posts.length === 1, posts.length);
});

scenario('JS-12', 'step-up : annuler pendant la verification ne leve rien et ne rejoue rien', async () => {
    const echappees = [];
    const ecoute = (raison) => { echappees.push(String(raison && raison.message || raison)); };
    process.on('unhandledRejection', ecoute);
    try {
        const p = pagePolitiques();
        p.rw('politique-deployer').click();
        p.rw('politique-confirmer').click();
        p.dernier('/policy/sudo/deploy').repond(reponse(403, { success: false, step_up_required: true,
            action: 'policy_sudo_deploy' }));
        await laisse();
        verifie('temoin : le defi est ouvert', ! p.rw('politiques-panneau-stepup').hidden);
        p.rw('politiques-stepup-code').value = '123456';
        p.rw('politiques-stepup-valider').click();
        p.rw('politiques-stepup-annuler').click();
        p.dernier('/profil/step-up').repond(reponse(200, { success: true }));
        await laisse(20);
        await new Promise((r) => setTimeout(r, 5));
        const deploiements = p.fenetre.document && p.enAttente('/policy/sudo/deploy').length;
        verifie('aucune erreur n\'echappe', echappees.length === 0, JSON.stringify(echappees));
        verifie('le geste annule n\'est pas rejoue', deploiements === 0, deploiements);
        verifie('« Valider » est rendu', ! p.rw('politiques-stepup-valider').disabled);
    } finally {
        process.off('unhandledRejection', ecoute);
    }
});

/* ═══ L'execution ══════════════════════════════════════════════════════════ */

const parConstat = new Map();
let rouges = 0;
for (const s of scenarios) {
    if (SEUL && s.constat !== SEUL) { continue; }
    verifications = [];
    let exception = null;
    try { await s.corps(); } catch (e) { exception = e; }
    const echecs = verifications.filter((v) => ! v.ok);
    const ok = ! exception && echecs.length === 0 && verifications.length > 0;
    if (! ok) { rouges += 1; }
    if (! parConstat.has(s.constat)) { parConstat.set(s.constat, { ok: 0, ko: 0 }); }
    parConstat.get(s.constat)[ok ? 'ok' : 'ko'] += 1;
    console.log(`${ok ? '  VERT ' : '  ROUGE'} ${s.constat.padEnd(5)} ${s.nom}`);
    for (const v of verifications) {
        if (! v.ok) { console.log(`           ✗ ${v.libelle}${v.detail ? ' — ' + v.detail : ''}`); }
    }
    if (exception) { console.log('           ✗ exception : ' + (exception.stack || exception).toString().split('\n').slice(0, 3).join(' | ')); }
    if (verifications.length === 0 && ! exception) { console.log('           ✗ aucune verification : le scenario ne mesure rien'); }
}

console.log('\n  par constat :');
for (const [c, n] of parConstat) {
    console.log(`    ${c.padEnd(6)} ${n.ko === 0 ? 'VERT ' : 'ROUGE'}  ${n.ok} vert(s), ${n.ko} rouge(s)`);
}
console.log(`\n  ${scenarios.filter((s) => ! SEUL || s.constat === SEUL).length} scenario(s), ${rouges} rouge(s)`);
process.exit(rouges === 0 ? 0 : 1);
