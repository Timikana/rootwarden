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
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { creePage, reponse, pageDeConnexion, laisse } from './faux-dom.mjs';
import { traduit } from './catalogues.mjs';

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

/*
 * ══ LES LIBELLES VIENNENT DU CATALOGUE, PAS DU SCRIPT ══════════════════════
 *
 * Audit n°2 (L6-21) : les libelles etaient DERIVES du script — chaque cle lue
 * par `L.x` rendait son propre nom. Un libelle que le script lit et que le
 * catalogue n'a pas (`L.err_reseau` de cles-ssh.js) etait donc invisible au
 * banc PAR CONSTRUCTION. Desormais chaque cle lue doit exister :
 *
 *   - dans le catalogue `laravel/lang/fr/<cat>.php` du script (meme nom) ;
 *   - ou sous un ALIAS (le controleur la renomme : `une` <- `selection_une`) ;
 *   - ou etre declaree HORS catalogue (une URL, un drapeau calcule par le
 *     controleur), chaque fois avec sa raison.
 *
 * Une cle qui n'est nulle part fait ROUGIR le scenario qui monte la page.
 * La VALEUR rendue reste le nom de la cle (les assertions s'ecrivent sur des
 * noms stables) ; `traduit()` donne le vrai texte quand un scenario en a besoin.
 */
const LIBELLES = {
    'acces-sftp.js': { cat: ['sftp'] },
    'approbations.js': { cat: ['appr'] },
    'audit-ssh.js': { cat: ['ssh_audit'] },
    'bashrc.js': { cat: ['bashrc'], alias: {
        aucune: 'aucune_selection', une: 'selection_une', plusieurs: 'selection_n', avec_prod: 'selection_prod',
        choisir: 'comptes_choisir', plusieurs_cochees: 'comptes_plusieurs', chargement: 'comptes_chargement',
        echec: 'comptes_echec', aucun: 'comptes_aucun', absent: 'bashrc_absent', illisible: 'bashrc_illisible', root: 'compte_root',
        root_aide: 'compte_root_aide', taille: 'apercu_taille', g_chargement: 'gabarit_chargement',
        g_echec: 'gabarit_echec', g_modifie: 'gabarit_modifie', g_enregistre: 'gabarit_enregistre',
        g_erreur: 'gabarit_erreur', g_encours: 'gabarit_encours', g_confirmer: 'gabarit_confirmer',
        d_reconnu: 'danger_reconnu', d_confirmer: 'danger_confirmer' },
    hors: { motifs: 'Bashrc::MOTIFS_DANGEREUX, une donnee' } },
    'chatops.js': { cat: ['chatops'] },
    'cle-plateforme.js': { cat: ['plateforme'] },
    'cles-ssh.js': { cat: ['ssh'], hors: { url_comptes_distants: 'route', url_preflight: 'route',
        url_journal: 'route', url_deployer: 'route', marqueur_fin: 'jeton de protocole' } },
    'comptes.js': { cat: ['comptes'], alias: { mdp_vide: 'err_mdp_vide' } },
    'comptes-distants.js': { cat: ['distants'], hors: { url_inventaire: 'route' } },
    'derive-config.js': { cat: ['drift'] },
    'distants-cles.js': { cat: ['distants'], alias: { confirme: 'cle_confirme', retiree: 'cle_retiree', echec: 'cle_echec',
        incertain: 'cle_incertain' } },
    'docker.js': { cat: ['docker'] },
    'fail2ban.js': { cat: ['fail2ban'] },
    'graylog.js': { cat: ['graylog'] },
    'groupes.js': { cat: ['groups'] },
    'journal-audit.js': { cat: ['audit'] },
    'journal-commandes.js': { cat: ['cmdlog'] },
    'liste-blanche-cve.js': { cat: ['liste_blanche'], hors: { url_liste: 'route' } },
    'maintenance.js': { cat: ['maint'] },
    'notifications.js': { cat: ['notif'] },
    'mises-a-jour.js': { cat: ['maj'] },
    'pare-feu.js': { cat: ['pare-feu'] },
    'permissions.js': { cat: ['perms'] },
    'planification-cve.js': { cat: ['planif'], hors: { url_planifs: 'route', url_apercu: 'route' } },
    'politiques.js': { cat: ['politiques'], hors: { portee: 'Politiques::PORTEE', aide: 'calcule' } },
    'recherche.js': { cat: ['search'] },
    'recherche-menu.js': { cat: ['search'] },
    'sauvegardes.js': { cat: ['backup'] },
    'scan-cve.js': { cat: ['cve', 'suivi'], hors: { statuts: 'table calculee', choisissables: 'SuiviCve',
        peut_ticket: 'droit calcule', url_suivi: 'route', url_ticket: 'route', url_reprio: 'route',
        url_scan: 'route', url_comparaison: 'route' } },
    'services.js': { cat: ['services'] },
    'supervision.js': { cat: ['superv'], hors: { url_profil: 'route', chemins_config: 'calcule', url_version: 'route',
        routes_machine: 'calcule', url_releve_parc: 'route', url_taches: 'route', depl_versions: 'calcule',
        profils_lus_par: 'SupervisionController::PLATEFORMES_A_PROFIL' } },
    'taches.js': { cat: ['tasks'] },
    'tickets.js': { cat: ['tickets'] },
    'wazuh.js': { cat: ['wazuh'], hors: { status_: 'prefixe : t(\'status_\' + x)' } },
};

/** Les cles qu'un script LIT dans ses libelles. */
function clesLues(nom) {
    const src = readFileSync(join(JS, nom), 'utf8');
    const l = new Set();
    for (const m of src.matchAll(/\b(?:libelles|L|textes|S|T)\.([a-z][a-z0-9_]*)/g)) { l.add(m[1]); }
    for (const m of src.matchAll(/\bt\('([a-z][a-z0-9_]*)'/g)) { l.add(m[1]); }
    return l;
}

function libellesDe(nom, surcharges) {
    const decl = LIBELLES[nom];
    const s = surcharges || {};
    const l = {};
    const manquantes = [];
    for (const cle of clesLues(nom)) {
        l[cle] = cle;
        if (Object.prototype.hasOwnProperty.call(s, cle)) { continue; }
        if (! decl) { manquantes.push(cle); continue; }
        const source = (decl.alias && decl.alias[cle]) || cle;
        const trouvee = decl.cat.some((c) => traduit(c + '.' + source) !== undefined);
        const horsCatalogue = decl.hors && Object.prototype.hasOwnProperty.call(decl.hors, cle);
        if (! trouvee && ! horsCatalogue) { manquantes.push(cle); }
    }
    verifie('libelles : chaque cle lue par ' + nom + ' existe au catalogue', ! decl ? false : manquantes.length === 0,
        ! decl ? 'aucun catalogue declare pour ce script' : manquantes.join(', '));
    return Object.assign(l, s);
}

/** Un ilot JSON de libelles, a poser dans la fixture. */
function ilot(id, objet) {
    return '<script id="' + id + '" type="application/json">' + JSON.stringify(objet) + '</script>';
}

/*
 * Chaque page charge D'ABORD `socle.js`, comme les deux gabarits du portail :
 * c'est lui qui pose l'en-tete CSRF sur toute ecriture et qui fournit
 * `RW.remplit`. Un banc qui ne le chargerait pas mesurerait une page que
 * personne ne sert.
 */
let pagesDuScenario = [];
function page(html, scripts, options) {
    const p = creePage(html, options);
    pagesDuScenario.push(p);
    if (! (options && options.sansSocle)) { p.charge(join(JS, 'socle.js')); }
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
        depl_bloque: '{}', reconf_bloque: '{}', profils_lus_par: '["zabbix"]',
        url_profil: '/api/gateway/supervision/machines/{mid}/profile', url_releve_parc: '/releve',
        depl_versions: JSON.stringify({ zabbix: '7.0', centreon: '24.04' }),
        url_version: '/api/gateway/supervision/zabbix/version',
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
        <div id="reconf-zabbix"></div><div id="reconf-centreon" hidden></div>
        <a data-rw="superv-reglages-lien-2" href="/supervision?reglages=2&plateforme=zabbix#reglages">r</a>
        <input type="hidden" data-rw="superv-reglages-plateforme" value="zabbix">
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
        <p data-rw="superv-restaurer-message"></p>
        ${ilot('superv-profils-donnees', { zabbix: [{ id: 7, name: 'Interne' }, { id: 8, name: 'Externe' }],
            centreon: [{ id: 9, name: 'Interne' }] })}
        ${ilot('superv-assignations-donnees', { zabbix: { 2: 7 }, centreon: { 2: 9 } })}
        <select data-rw="superv-affectation-2" data-machine="2"></select>
        <button data-rw="superv-relever-parc">parc</button>
        <div data-rw="superv-panneau-releve" hidden><button data-rw="superv-releve-annuler">non</button>
            <button data-rw="superv-releve-confirmer">oui</button></div>
        <p data-rw="superv-releve-message"></p>
        <button data-rw="superv-detecter-version" data-machine="2" data-nom="srv-a">version</button>
        <p data-rw="superv-version-message"></p>`, 'supervision.js');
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

scenario('L6-24', 'supervision : « detecter la version » suit la plateforme choisie', async () => {
    const p = pageSupervision();
    p.rw('superv-detecter-version').click();
    const z = p.dernier('/version');
    verifie('temoin : Zabbix interroge la route Zabbix', !! z && z.url === '/api/gateway/supervision/zabbix/version', z && z.url);
    p.choisit(p.rw('superv-plateforme'), 'centreon');
    p.rw('superv-detecter-version').disabled = false;
    p.rw('superv-detecter-version').click();
    const c = p.dernier('/version');
    verifie('Centreon interroge la route Centreon', !! c && c.url === '/api/gateway/supervision/centreon/version', c && c.url);
});

scenario('P5-10', 'supervision : « Reglages » emporte la plateforme choisie, et les avis de reconfiguration la suivent', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-plateforme'), 'centreon');
    verifie('le lien garde la machine et porte Centreon',
        p.rw('superv-reglages-lien-2').getAttribute('href') === '/supervision?reglages=2&plateforme=centreon#reglages',
        p.rw('superv-reglages-lien-2').getAttribute('href'));
    verifie('le formulaire ouvert porte Centreon', p.rw('superv-reglages-plateforme').value === 'centreon');
    const d = p.fenetre.document;
    verifie('l\'avis de Zabbix laisse la place a celui de Centreon',
        d.getElementById('reconf-zabbix').hidden && ! d.getElementById('reconf-centreon').hidden);
});

scenario('P5-11', 'supervision : le panneau de reconfiguration dit fusion pour Zabbix, remplacement ailleurs', async () => {
    const p = pageSupervision();
    p.rw('superv-reconfigurer').click();
    verifie('temoin : Zabbix fusionne', p.rw('superv-reconf-effet-fusion').textContent === 'reconf_effet_fusion'
        && p.rw('superv-reconf-cout').textContent === 'reconf_cout', p.rw('superv-reconf-effet-fusion').textContent);
    p.choisit(p.rw('superv-plateforme'), 'centreon');
    p.rw('superv-reconfigurer').click();
    verifie('Centreon remplace le fichier entier', p.rw('superv-reconf-effet-fusion').textContent === 'reconf_effet_remplace'
        && p.rw('superv-reconf-cout').textContent === 'reconf_cout_remplace', p.rw('superv-reconf-effet-fusion').textContent);
});

/** Le flux d'un deploiement Zabbix, sous la forme que `zabbix_deploy` rend. */
const FLUX_DEPOT_EN_ECHEC = `START_MACHINE::2::Deploiement agent zabbix-agent2 v7.0 sur srv-a.
E: depot injoignable
Exécution terminée (code 5).
WARN: Depot Zabbix : code 5. L'installation du paquet dira si cela porte a consequence.
Exécution terminée (code 0).
INFO: Fichier /etc/zabbix/zabbix_agent2.conf mis a jour avec succes.
`;

async function deploieAvec(flux) {
    const p = pageSupervision();
    p.rw('superv-deployer').click();
    p.rw('superv-depl-confirmer').click();
    p.dernier('/z/deploiement').repond(reponse(200, flux));
    await laisse();
    await laisse();
    return p;
}

scenario('P5-18', 'supervision : un depot en echec tolere par le backend n\'est pas un deploiement en echec', async () => {
    const p = await deploieAvec(FLUX_DEPOT_EN_ECHEC + 'SUCCESS_MACHINE::2::Deploiement reussie pour srv-a.\n');
    const m = p.rw('superv-depl-message');
    verifie('le verdict suit le marqueur final', m.textContent.startsWith('depl_reussi'), m.textContent);
    verifie('l\'etape toleree se dit par un avertissement, pas en vert',
        m.textContent.includes('reconf_avertissements') && m.className.includes('--attention'), m.className);
});

scenario('P5-18', 'supervision : un marqueur final en erreur reste un echec, et nomme ses seuls codes', async () => {
    const lib = traduit('superv.depl_echouee');
    verifie('temoin : le libelle porte les codes', lib.includes(':codes'));
    const p = await deploieAvec(FLUX_DEPOT_EN_ECHEC
        + 'ERROR_MACHINE::2::Deploiement echouee sur srv-a — installation du paquet (code 100), dechiffrement de la cle PSK (code illisible). L\'inventaire n\'a pas ete modifie.\n');
    const m = p.rw('superv-depl-message');
    verifie('echec annonce', m.textContent.startsWith('depl_echouee') && m.className.includes('--echec'), m.textContent);
    const coupe = await deploieAvec(FLUX_DEPOT_EN_ECHEC);
    verifie('sans marqueur, le deploiement est inacheve', coupe.rw('superv-depl-message').textContent === 'depl_inachevee',
        coupe.rw('superv-depl-message').textContent);
});

scenario('P5-21', 'supervision : un rattachement refuse rend au selecteur la valeur enregistree', async () => {
    const p = pageSupervision();
    const sel = p.rw('superv-affectation-2');
    verifie('temoin : le profil enregistre est affiche', sel.value === '7', sel.value);
    p.choisit(sel, '8');
    p.dernier('/profile?platform=zabbix').repond(reponse(500, { success: false, message: 'Erreur interne' }));
    await laisse();
    verifie('la valeur refusee ne reste pas affichee', sel.value === '7' && ! sel.disabled, sel.value);
    verifie('le refus se dit', p.rw('superv-depl-message').className.includes('--echec'));
    p.choisit(sel, '8');
    p.dernier('/profile?platform=zabbix').repond(reponse(200, { success: true }));
    await laisse();
    verifie('temoin : accepte, le nouveau profil reste', sel.value === '8', sel.value);
});

scenario('P5-21', 'supervision : une plateforme qui ne lit pas les profils n\'offre pas de rattachement', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-plateforme'), 'centreon');
    const sel = p.rw('superv-affectation-2');
    verifie('le selecteur est desactive et dit pourquoi', sel.disabled && sel.textContent === 'profil_non_lu', sel.textContent);
    p.choisit(p.rw('superv-plateforme'), 'zabbix');
    verifie('temoin : Zabbix le rend', ! sel.disabled && sel.value === '7', sel.value);
});

scenario('INCERTAIN', 'supervision : un geste sans reponse (504 ou reseau coupe) se dit inconnu, sans verification', async () => {
    const gestes = [
        ['depl', 'superv-deployer', '/z/deploiement', 'depl_refus'],
        ['reconf', 'superv-reconfigurer', '/z/reconfiguration', 'reconf_refus'],
        ['desinst', 'superv-desinstaller', '/z/desinstallation', 'desinst_refus'],
        ['releve', 'superv-relever-parc', '/releve', 'releve_refus'],
        ['sauver', 'superv-sauver', '/z/ecriture', 'editeur_sauver_refus'],
    ];
    for (const [g, ouvrir, route, refus] of gestes) {
        for (const cas of ['504', 'coupure', 'refus']) {
            const p = pageSupervision();
            p.choisit(p.rw('superv-serveur'), '2');
            p.rw('superv-editeur-contenu').value = 'Server=x';
            p.rw(ouvrir).click();
            p.rw('superv-' + g + '-confirmer').click();
            const appel = p.dernier(route);
            if (cas === 'coupure') { appel.rejette(); }
            else if (cas === '504') { appel.repond(reponse(504, { success: false, incertain: true, message: 'delai' })); }
            else { appel.repond(reponse(400, { success: false, message: 'non' })); }
            await laisse();
            const m = p.rw('superv-' + g + '-message');
            const attendu = cas === 'refus' ? refus : (g === 'releve' ? 'releve_inconnu' : 'issue_inconnue');
            verifie(g + ', ' + cas, m.textContent === attendu
                && m.className.includes(cas === 'refus' ? '--echec' : '--attention'), m.className + ' ' + m.textContent);
            verifie(g + ', ' + cas + ' : aucune verification lancee', ! p.appels.some((a) => a.url.endsWith('/version')));
        }
    }
});

scenario('INCERTAIN', 'supervision : une restauration et un rattachement sans reponse se disent inconnus', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-lire-sauvegardes').click();
    p.dernier('/z/sauvegardes').repond(reponse(200, { success: true, backups: [{ filename: 'a.bak' }] }));
    await laisse();
    p.rw('superv-restaurer').click();
    p.rw('superv-restaurer-confirmer').click();
    p.dernier('/z/restauration').repond(reponse(504, { success: false, incertain: true, message: 'delai' }));
    await laisse();
    verifie('restauration', p.rw('superv-restaurer-message').textContent === 'issue_inconnue', p.rw('superv-restaurer-message').textContent);
    p.choisit(p.rw('superv-affectation-2'), '8');
    p.dernier('/profile?platform=zabbix').rejette();
    await laisse();
    verifie('rattachement', p.rw('superv-depl-message').textContent === 'profil_inconnu', p.rw('superv-depl-message').textContent);
});

scenario('L6-20', 'supervision : le panneau d\'ecriture nomme le serveur, pas « le serveur choisi »', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '3');
    p.rw('superv-editeur-contenu').value = 'Server=x';
    p.rw('superv-sauver').click();
    const cout = p.rw('superv-sauver-cout').textContent;
    verifie('temoin : le panneau est ouvert', ! p.rw('superv-panneau-sauver').hidden);
    verifie('le cout nomme srv-b', cout.startsWith('srv-b — '), cout);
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

scenario('L6-22', 'supervision : la liste des sauvegardes de A revenue apres le passage a B ne s\'affiche pas (S3)', async () => {
    const p = pageSupervision();
    p.choisit(p.rw('superv-serveur'), '2');
    p.rw('superv-lire-sauvegardes').click();
    const lente = p.dernier('/z/sauvegardes');
    p.choisit(p.rw('superv-serveur'), '3');
    lente.repond(reponse(200, { success: true, backups: [{ filename: 'sauvegarde-de-A.bak' }] }));
    await laisse();
    verifie('aucune ligne de A sous B', ! p.rw('superv-sauvegardes').textContent.includes('sauvegarde-de-A'),
        p.rw('superv-sauvegardes').textContent);
    verifie('aucun bouton de restauration n\'est offert', ! p.rw('superv-restaurer'));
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

function pageWazuhRegles() {
    const p = page(`
        ${ilot('wazuh-libelles', libellesDe('wazuh.js', { suppr_question: 'supprimer :nom ?' }))}
        <div data-rw="wazuh-regles"></div>
        <input data-rw="wazuh-regle-nom"><select data-rw="wazuh-regle-type"><option value="rules">r</option></select>
        <textarea data-rw="wazuh-regle-contenu"></textarea>
        <button data-rw="wazuh-regle-nouvelle">n</button><button data-rw="wazuh-regle-enregistrer">e</button>
        <button data-rw="wazuh-regle-supprimer">s</button><p data-rw="wazuh-regle-annonce"></p>
        <div data-rw="wazuh-suppr-panneau" hidden><p data-rw="wazuh-suppr-question"></p>
            <button data-rw="wazuh-suppr-annuler">non</button><button data-rw="wazuh-suppr-confirmer">oui</button></div>`, 'wazuh.js');
    return p;
}
async function listeReglesWazuh(p) {
    const l = p.appels.filter((a) => a.url.endsWith('/wazuh/rules') && ! a.regle).pop();
    if (l) { l.repond(reponse(200, { success: true, rules: [{ name: 'regle-a', rule_type: 'rules' }, { name: 'regle-b', rule_type: 'rules' }] })); }
    await laisse();
    return [...p.fenetre.document.querySelectorAll('[data-rw="wazuh-regle-ouvrir"]')];
}
const regleWazuh = (nom) => reponse(200, { success: true, rule: { name: nom, rule_type: 'rules', content: '<x/>' } });

scenario('P5-14', 'wazuh : un agent releve sans identifiant n\'est pas « aucun agent »', async () => {
    const p = page(`${ilot('wazuh-libelles', libellesDe('wazuh.js', { status_active: 'status_active',
        status_never_connected: 'status_never_connected', status_unknown: 'status_unknown' }))}
        <div data-rw="wazuh-agents"></div>`, 'wazuh.js');
    const ligne = (id, plus) => Object.assign({ id, name: 'srv-' + id, agent_id: null, version: null, status: null,
        group_name: null, environment: 'DEV' }, plus);
    // La forme de `list_servers` : LEFT JOIN, colonnes d'agent a null sans agent.
    p.dernier('/wazuh/servers').repond(reponse(200, { success: true, servers: [
        ligne(1, { version: 'v4.14.5', status: 'active', group_name: 'web' }),
        ligne(2, { agent_id: '004', version: 'v4.14.5', status: 'never_connected' }),
        ligne(3, { status: 'unknown' }),
        ligne(4, { status: 'never_connected' }),
        ligne(5, {}),
    ] }));
    await laisse();
    const lignes = p.fenetre.document.querySelectorAll('[data-rw="wazuh-agent"]')
        .map((l) => l.children.map((td) => td.textContent).join('|'));
    verifie('actif sans identifiant', lignes[0] === 'srv-1|—|status_active|v4.14.5|web|DEV', lignes[0]);
    verifie('identifiant affiche, statut traduit', lignes[1] === 'srv-2|004|status_never_connected|v4.14.5|—|DEV', lignes[1]);
    verifie('un paquet reste apres une desinstallation : etat inconnu', lignes[2].includes('status_unknown'), lignes[2]);
    verifie('temoin : desinstalle, ou jamais eu d\'agent', lignes[3].includes('sans_agent') && lignes[4].includes('sans_agent'),
        lignes[3] + ' / ' + lignes[4]);
});

scenario('P5-14', 'wazuh : chaque statut de la base a son libelle, dans les deux langues', async () => {
    const statuts = ['active', 'disconnected', 'never_connected', 'pending', 'unknown'];
    for (const langue of ['fr', 'en']) {
        const cat = readFileSync(join(JS, '../../lang/' + langue + '/wazuh.php'), 'utf8');
        verifie(langue, statuts.every((x) => cat.includes("'status_" + x + "'")));
    }
});

scenario('INCERTAIN', 'wazuh : un enregistrement sans reponse n\'affirme pas que rien n\'est enregistre', async () => {
    for (const cas of ['504', 'coupure']) {
        const p = pageWazuhRegles();
        p.rw('wazuh-regle-nom').value = 'r1';
        p.rw('wazuh-regle-enregistrer').click();
        const e = p.appels.filter((a) => a.methode === 'POST').pop();
        if (cas === '504') { e.repond(reponse(504, { success: false, incertain: true, message: 'delai' })); } else { e.rejette(); }
        await laisse();
        verifie(cas, p.rw('wazuh-regle-annonce').textContent === 'enr_reseau', p.rw('wazuh-regle-annonce').textContent);
    }
    verifie('le libelle le dit', /inconnue/.test(traduit('wazuh.enr_reseau')) && ! /Rien n'a été/.test(traduit('wazuh.enr_reseau')));
});

scenario('L6-09', 'wazuh : ouvrir une autre regle question posee ne supprime pas une regle non nommee', async () => {
    const p = pageWazuhRegles();
    const [ouvrirA, ouvrirB] = await listeReglesWazuh(p);
    verifie('temoin : la liste porte deux regles', !! ouvrirA && !! ouvrirB);
    if (! ouvrirB) { return; }
    ouvrirA.click();
    p.dernier('/wazuh/rules/regle-a').repond(regleWazuh('regle-a'));
    await laisse();
    p.rw('wazuh-regle-supprimer').click();
    verifie('temoin : la question nomme regle-a', p.rw('wazuh-suppr-question').textContent.includes('regle-a'));
    ouvrirB.click();
    p.dernier('/wazuh/rules/regle-b').repond(regleWazuh('regle-b'));
    await laisse();
    p.rw('wazuh-suppr-confirmer').click();
    await laisse();
    const suppr = p.appels.filter((a) => a.methode === 'DELETE');
    verifie('aucune regle n\'est supprimee sans avoir ete nommee', suppr.length === 0, suppr.map((a) => a.url).join(', '));
    verifie('la question s\'est refermee', p.rw('wazuh-suppr-panneau').hidden);
});

scenario('L6-09', 'wazuh : temoin — la regle nommee par la question est celle qui part', async () => {
    const p = pageWazuhRegles();
    const [ouvrirA] = await listeReglesWazuh(p);
    if (! ouvrirA) { verifie('temoin : liste', false); return; }
    ouvrirA.click();
    p.dernier('/wazuh/rules/regle-a').repond(regleWazuh('regle-a'));
    await laisse();
    p.rw('wazuh-regle-supprimer').click();
    p.rw('wazuh-suppr-confirmer').click();
    p.rw('wazuh-suppr-confirmer').click();     // double clic : une seule suppression (L6-19)
    await laisse();
    const d = p.appels.filter((a) => a.methode === 'DELETE');
    verifie('un seul DELETE, sur regle-a', d.length === 1 && d[0].url.endsWith('/wazuh/rules/regle-a'), d.map((a) => a.url).join(', '));
});

scenario('L6-22', 'wazuh : la lecture de A arrivee apres celle de B ne remplit pas l\'editeur', async () => {
    const p = pageWazuhRegles();
    const [ouvrirA, ouvrirB] = await listeReglesWazuh(p);
    if (! ouvrirB) { verifie('temoin : liste', false); return; }
    ouvrirA.click();
    ouvrirB.click();
    p.dernier('/wazuh/rules/regle-b').repond(regleWazuh('regle-b'));
    await laisse();
    p.dernier('/wazuh/rules/regle-a').repond(regleWazuh('regle-a'));
    await laisse();
    verifie('l\'editeur porte regle-b, la derniere choisie', p.rw('wazuh-regle-nom').value === 'regle-b', p.rw('wazuh-regle-nom').value);
});

scenario('L6-23', 'wazuh : un enregistrement sans `success: true` ne s\'annonce pas reussi', async () => {
    const p = pageWazuhRegles();
    p.rw('wazuh-regle-nom').value = 'r1';
    p.rw('wazuh-regle-enregistrer').click();
    await laisse();
    const e = p.appels.find((a) => a.methode === 'POST');
    verifie('temoin : l\'ecriture part', !! e);
    if (! e) { return; }
    e.repond(reponse(200, { success: 'non' }));
    await laisse();
    verifie('pas d\'annonce « enr_ok »', p.rw('wazuh-regle-annonce').textContent !== 'enr_ok', p.rw('wazuh-regle-annonce').textContent);
});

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

/* ── L6-24 (B-4) : la copie n'enregistre que des FICHIERS de regles ── */

scenario('L6-24', 'pare-feu : sans fichier v4, la sortie de `iptables -L` n\'est pas enregistree comme copie', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-relever').click();
    p.dernier('/iptables').repond(reponse(200, { ...RELEVE_A, file_rules_v4: '' }));
    await laisse();
    p.rw('ipt-copie-enregistrer').click();
    await laisse();
    verifie('rien ne part', ! p.dernier('/pare-feu/copie/enregistrer'),
        p.dernier('/pare-feu/copie/enregistrer') && JSON.stringify(p.dernier('/pare-feu/copie/enregistrer').corps));
    verifie('la raison est dite', p.rw('ipt-copie-annonce').textContent === 'copie_rien_a_enregistrer',
        p.rw('ipt-copie-annonce').textContent);
});

scenario('L6-24', 'pare-feu : le marqueur « No IPv6 rules » n\'est pas enregistre comme regles v6', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-relever').click();
    p.dernier('/iptables').repond(reponse(200, { ...RELEVE_A, file_rules_v6: 'No IPv6 rules\n' }));
    await laisse();
    p.rw('ipt-copie-enregistrer').click();
    await laisse();
    const e = p.dernier('/pare-feu/copie/enregistrer');
    verifie('temoin : la copie v4 part', !! e && e.corps.rules_v4.includes('regles-de-A'), e && JSON.stringify(e.corps));
    verifie('le v6 part vide', !! e && e.corps.rules_v6 === '', e && JSON.stringify(e.corps));
});

/* ── L6-24 (B-2) et L6-23 (B-1) : le retour arriere ── */

// Forme d'`iptables-save` : la garde Q2 (lot E) exige la politique de chaque chaine
// decisive — sans `:OUTPUT`, elle rend « je ne sais pas » et rien ne s'arme.
const REGLES_OUVERTES = '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n'
    + '-A INPUT -p tcp --dport 22 -j ACCEPT\nCOMMIT\n';

async function versionLue(p, v) {
    p.rw('ipt-rb-choisir-' + v).click();
    const lect = p.appels.filter((a) => a.url === '/pare-feu/version' && a.corps.version_id === v).pop();
    lect.repond(reponse(200, { success: true, rules_v4: REGLES_OUVERTES, port_ssh: 22, created_at: 'd' + v }));
    await laisse();
}

async function pagePareFeuHistorique() {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.appels.filter((a) => a.url === '/pare-feu/historique').forEach((h) => h.repond(reponse(200, { success: true,
        versions: [{ id: 7, date: 'd7', auteur: 'x', motif: 'm' }, { id: 8, date: 'd8', auteur: 'x', motif: 'm' }], total: 2 })));
    await laisse();
    await versionLue(p, 7);
    return p;
}

/** Repond a la lecture de l'etat en place que l'ouverture d'un panneau emet. */
const RETOUR_POSSIBLE = { possible: true, motif: null, famille: null };
async function etatLu(p, corps, statut) {
    const lect = p.appels.filter((a) => a.url === '/api/gateway/iptables' && ! a.regle).pop();
    if (lect) {
        lect.repond(reponse(statut || 200, corps || { ...RELEVE_A, chemin: null, retour: RETOUR_POSSIBLE }));
        await laisse();
    }
    return lect;
}

async function lanceRetour(p) {
    p.rw('ipt-rb-bouton').click();
    await etatLu(p);
    p.rw('ipt-rb-conf-ok').click();
}

scenario('L6-24', 'pare-feu : une validation perimee ne laisse pas son libelle « en cours » au bouton du geste suivant', async () => {
    const p = await pagePareFeuHistorique();
    verifie('temoin : le bouton est arme', ! p.rw('ipt-rb-bouton').disabled);
    await lanceRetour(p);
    const valid = p.dernier('/iptables-validate');
    verifie('temoin : la validation part', !! valid);
    await versionLue(p, 8);
    verifie('le bouton a repris son libelle de repos', p.rw('ipt-rb-bouton').textContent === 'ipt-rb-bouton',
        p.rw('ipt-rb-bouton').textContent);
    valid.repond(reponse(200, { success: true, output: '' }));
    await laisse();
    verifie('la validation perimee ne lance rien', ! p.dernier('/iptables-rollback'));
    await lanceRetour(p);
    p.dernier('/iptables-validate').repond(reponse(200, { success: false, output: 'ligne 3' }));
    await laisse();
    verifie('apres le geste suivant, le libelle est toujours celui de repos',
        p.rw('ipt-rb-bouton').textContent === 'ipt-rb-bouton', p.rw('ipt-rb-bouton').textContent);
});

scenario('L6-24', 'pare-feu : un retour arriere en vol ne se relance pas sur une autre version, et son verdict est dit', async () => {
    const p = await pagePareFeuHistorique();
    await lanceRetour(p);
    p.dernier('/iptables-validate').repond(reponse(200, { success: true, output: '' }));
    await laisse();
    const rb = p.dernier('/iptables-rollback');
    verifie('temoin : le retour arriere part', !! rb && ! rb.regle);
    await versionLue(p, 8);
    verifie('le bouton reste desarme tant que le geste est en vol', p.rw('ipt-rb-bouton').disabled);
    p.rw('ipt-rb-bouton').disabled = false;
    await lanceRetour(p);
    await laisse();
    verifie('aucune seconde validation ne part', p.appels.filter((a) => a.url.endsWith('/iptables-validate')).length === 1);
    rb.repond(reponse(200, { success: true, message: 'ok', output: '' }));
    await laisse();
    const dit = p.rw('ipt-rb-annonce').textContent;
    verifie('le verdict perime est dit avec la machine', dit.startsWith('a — '), dit);
    verifie('le bouton se rearme sur la version affichee', ! p.rw('ipt-rb-bouton').disabled
        && p.rw('ipt-rb-bouton').textContent === 'ipt-rb-bouton', p.rw('ipt-rb-bouton').textContent);
});

scenario('L6-23', 'pare-feu : une page de connexion rendue a la validation n\'accuse pas les regles', async () => {
    const p = await pagePareFeuHistorique();
    await lanceRetour(p);
    const v = p.dernier('/iptables-validate');
    verifie('la validation demande du JSON', !! v && v.entetes.Accept === 'application/json', v && JSON.stringify(v.entetes));
    v.repond(pageDeConnexion());
    await laisse();
    const dit = p.rw('ipt-rb-annonce').textContent;
    verifie('retour arriere : pas « regles invalides »', dit !== 'rb_valid_invalide', dit);
    p.rw('ipt-copie-charger').click();
    p.appels.filter((a) => a.url === '/pare-feu/copie').pop()
        .repond(reponse(200, { success: true, rules_v4: '-A INPUT -j ACCEPT', rules_v6: '', lignes: 1 }));
    await laisse();
    p.rw('ipt-valid-lancer').click();
    const va = p.dernier('/iptables-validate');
    verifie('temoin : la validation a blanc part', !! va && va !== v);
    va.repond(pageDeConnexion());
    await laisse();
    verifie('validation a blanc : pas « regles invalides »', p.rw('ipt-valid-annonce').textContent !== 'valid_invalide_court',
        p.rw('ipt-valid-annonce').textContent);
});

/* ── P11 (lot E) : le DOUTE de Q2 refuse, a l'application comme au retour arriere ──
 *
 * Le juge `rwLaisseLeSshOuvert` (lot E) rend true, false ou null. On le
 * remplace ici par un juge qui rend la valeur voulue : ce qui est mesure est
 * la LECTURE que fait pare-feu.js de ces trois valeurs, pas le juge.
 */
for (const [nom, juge, arme] of [['doute (null)', null, false], ['temoin : ouvert (true)', true, true]]) {
    scenario('P11', `pare-feu : Q2 rend ${nom} — l'application ${arme ? 's\'arme' : 'ne s\'arme pas'}`, async () => {
        const p = pagePareFeu();
        p.fenetre.rwLaisseLeSshOuvert = () => juge;
        p.choisit(p.rw('ipt-serveur'), '1');
        const g = p.rw('ipt-appl-gabarit');
        p.choisit(g, g.options[1] && g.options[1].value);
        verifie(arme ? 'le bouton s\'arme' : 'le bouton reste desarme', p.rw('ipt-appl-bouton').disabled === ! arme);
        p.rw('ipt-appl-bouton').disabled = false;
        p.rw('ipt-appl-bouton').click();
        await etatLu(p);
        p.rw('ipt-appl-conf-ok').click();
        await laisse();
        verifie(arme ? 'l\'application part' : 'aucune application ne part', !! p.dernier('/iptables-apply') === arme);
    });
    scenario('P11', `pare-feu : Q2 rend ${nom} — le retour arriere ${arme ? 's\'arme' : 'ne s\'arme pas'}`, async () => {
        const p = pagePareFeu();
        p.fenetre.rwLaisseLeSshOuvert = () => juge;
        p.choisit(p.rw('ipt-serveur'), '1');
        p.appels.filter((a) => a.url === '/pare-feu/historique').forEach((h) => h.repond(reponse(200, { success: true,
            versions: [{ id: 7, date: 'd7', auteur: 'x', motif: 'm' }], total: 1 })));
        await laisse();
        await versionLue(p, 7);
        verifie(arme ? 'le bouton s\'arme' : 'le bouton reste desarme', p.rw('ipt-rb-bouton').disabled === ! arme);
        p.rw('ipt-rb-bouton').disabled = false;
        await lanceRetour(p);
        await laisse();
        verifie(arme ? 'la validation part' : 'aucune validation ne part', !! p.dernier('/iptables-validate') === arme);
    });
}

/* ── Audit n°3 : l'aller sans retour, et ce que l'ecran repete du backend ── */

const CHEMIN = { source: '203.0.113.5', destination: '192.0.2.10', interface: 'eth0', port: 22, famille: 4, traduite: false };
const PAR_CARTE = REGLES_OUVERTES.replace('-p tcp --dport 22', '-i eth0 -p tcp --dport 22');
const V6_FERMEES = '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n';

function choisitUnJeu(p) {
    p.choisit(p.rw('ipt-serveur'), '1');
    const g = p.rw('ipt-appl-gabarit');
    p.choisit(g, g.options[1].value);
    p.rw('ipt-appl-bouton').click();
}

for (const [retour, dit] of [
    [RETOUR_POSSIBLE, 'conf_retour_possible'],
    [{ possible: false, motif: 'indecidable', famille: 'IPv4' }, 'conf_retour_doute'],
    [{ possible: false, motif: 'ferme', famille: 'IPv4' }, 'conf_retour_ferme'],
    [{ possible: false, motif: 'etat_vide', famille: null }, 'conf_retour_vide'],
]) {
    scenario('P3-01', `pare-feu : avant d'appliquer, l'ecran dit ${dit}`, async () => {
        const p = pagePareFeu();
        choisitUnJeu(p);
        verifie('rien ne se confirme avant la lecture', p.rw('ipt-appl-conf-ok').disabled
            && p.rw('ipt-appl-conf-retour').textContent === 'conf_lecture');
        await etatLu(p, { ...RELEVE_A, chemin: CHEMIN, retour });
        verifie('la phrase est la bonne', p.rw('ipt-appl-conf-retour').textContent === dit, p.rw('ipt-appl-conf-retour').textContent);
        verifie('elle avertit si le retour est impossible',
            p.rw('ipt-appl-conf-retour').className.includes('attention') === (dit !== 'conf_retour_possible'));
        verifie('le geste reste permis', ! p.rw('ipt-appl-conf-ok').disabled);
        verifie('aucune ecriture n\'est partie', ! p.dernier('/iptables-apply'));
    });
}

scenario('P3-01', 'pare-feu : un etat en place illisible se dit, sans promettre de retour', async () => {
    const p = pagePareFeu();
    choisitUnJeu(p);
    await etatLu(p, { success: false, message: 'refuse' }, 502);
    verifie('conf_retour_inconnu', p.rw('ipt-appl-conf-retour').textContent === 'conf_retour_inconnu', p.rw('ipt-appl-conf-retour').textContent);
    verifie('le geste reste permis', ! p.rw('ipt-appl-conf-ok').disabled);
});

scenario('P3-01', 'pare-feu : le port reellement recu par la machine desarme un jeu qui ne l\'ouvre pas', async () => {
    const p = pagePareFeu();
    choisitUnJeu(p);
    await etatLu(p, { ...RELEVE_A, chemin: { ...CHEMIN, port: 2222, traduite: true }, retour: RETOUR_POSSIBLE });
    verifie('le panneau se referme', p.rw('ipt-appl-conf').hidden);
    verifie('et le bouton se desarme', p.rw('ipt-appl-bouton').disabled);
});

scenario('P3-01', 'pare-feu : la lecture de A revenue sous B n\'arme pas le panneau', async () => {
    const p = pagePareFeu();
    choisitUnJeu(p);
    const lect = p.dernier('/iptables');
    p.choisit(p.rw('ipt-serveur'), '2');
    lect.repond(reponse(200, { ...RELEVE_A, chemin: CHEMIN, retour: RETOUR_POSSIBLE }));
    await laisse();
    verifie('la confirmation reste desarmee', p.rw('ipt-appl-conf-ok').disabled);
});

async function versionAvec(corps) {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.appels.filter((a) => a.url === '/pare-feu/historique').forEach((h) => h.repond(reponse(200, { success: true,
        versions: [{ id: 7, date: 'd7', auteur: 'x', motif: 'm' }], total: 1 })));
    await laisse();
    p.rw('ipt-rb-choisir-7').click();
    p.dernier('/pare-feu/version').repond(reponse(200, { success: true, port_ssh: 22, created_at: 'd7', ...corps }));
    await laisse();
    return p;
}

scenario('P3-01', 'pare-feu : une version limitee a une carte se restaure une fois le chemin lu', async () => {
    const p = await versionAvec({ rules_v4: PAR_CARTE, rules_v6: '' });
    verifie('sans le chemin : verification, bouton desarme', p.rw('ipt-rb-bouton').disabled
        && p.rw('ipt-rb-ssh').textContent === 'rb_ssh_verifie', p.rw('ipt-rb-ssh').textContent);
    await etatLu(p, { ...RELEVE_A, chemin: CHEMIN, retour: RETOUR_POSSIBLE });
    verifie('avec : ouvert, bouton arme', ! p.rw('ipt-rb-bouton').disabled
        && p.rw('ipt-rb-ssh').textContent === 'rb_ssh_ouvert', p.rw('ipt-rb-ssh').textContent);
});

scenario('P3-01', 'pare-feu : la meme version par une autre carte ferme, et le chemin illisible laisse le doute', async () => {
    for (const [chemin, dit] of [[{ ...CHEMIN, interface: 'eth1' }, 'rb_ssh_ferme'], [{ ...CHEMIN, interface: null }, 'rb_ssh_doute']]) {
        const p = await versionAvec({ rules_v4: PAR_CARTE, rules_v6: '' });
        await etatLu(p, { ...RELEVE_A, chemin, retour: RETOUR_POSSIBLE });
        verifie(dit, p.rw('ipt-rb-ssh').textContent === dit && p.rw('ipt-rb-bouton').disabled, p.rw('ipt-rb-ssh').textContent);
    }
});

scenario('P3-09', 'pare-feu : une version dont le jeu IPv6 coupe SSH n\'est pas proposee', async () => {
    const p = await versionAvec({ rules_v4: REGLES_OUVERTES, rules_v6: V6_FERMEES });
    await etatLu(p, { ...RELEVE_A, chemin: { ...CHEMIN, famille: null }, retour: RETOUR_POSSIBLE });
    verifie('IPv6 ferme : refus a l\'ecran', p.rw('ipt-rb-ssh').textContent === 'rb_ssh_ferme' && p.rw('ipt-rb-bouton').disabled,
        p.rw('ipt-rb-ssh').textContent);
    verifie('le jeu IPv6 est montre', p.rw('ipt-rb-apercu').textContent.includes('# ip6tables'));
    const t = await versionAvec({ rules_v4: REGLES_OUVERTES, rules_v6: 'No IPv6 rules' });
    verifie('temoin : le marqueur d\'absence n\'est pas un jeu', ! t.rw('ipt-rb-bouton').disabled);
});

scenario('P3-01', 'pare-feu : le retour arriere ne promet plus de se defaire quand c\'est faux', async () => {
    const p = await versionAvec({ rules_v4: REGLES_OUVERTES, rules_v6: '' });
    p.rw('ipt-rb-bouton').click();
    verifie('desarme pendant la lecture', p.rw('ipt-rb-conf-ok').disabled);
    await etatLu(p, { ...RELEVE_A, chemin: CHEMIN, retour: { possible: false, motif: 'indecidable', famille: 'IPv4' } });
    verifie('conf_retour_doute', p.rw('ipt-rb-conf-retour').textContent === 'conf_retour_doute', p.rw('ipt-rb-conf-retour').textContent);
    verifie('le geste reste permis', ! p.rw('ipt-rb-conf-ok').disabled);
});

for (const [nom, statut, corps, dit, dessous] of [
    ['un 409 donne son vrai motif', 409, { success: false, ssh_ouvert: false, famille: 'IPv6', message: 'motif du backend' },
        'ipt_retour_refus_ferme', 'motif du backend'],
    ['un 409 sans preuve n\'accuse pas', 409, { success: false, ssh_ouvert: null, famille: 'IPv4', message: 'motif du backend' },
        'ipt_retour_refus_doute', 'motif du backend'],
    ['une archive manquee avertit', 200, { success: true, message: 'ok', archive: false, archive_motif: 'echec_archivage' },
        'ipt_retour_succes ipt_avert_archive_echec', ''],
    ['une requete coupee ne dit pas « rien n\'a ete applique »', 0, null, 'ipt_retour_inabouti', ''],
]) {
    scenario('P3-09', 'pare-feu : ' + nom, async () => {
        const p = pagePareFeu();
        await appliqueSurA(p);
        const app = p.dernier('/iptables-apply');
        if (statut === 0) { app.rejette(); } else { app.repond(reponse(statut, corps)); }
        await laisse();
        verifie('l\'annonce', p.rw('ipt-appl-annonce').textContent === dit, p.rw('ipt-appl-annonce').textContent);
        verifie('pas en vert', ! p.rw('ipt-appl-annonce').className.includes('--ok'));
        verifie('la phrase du backend', p.rw('ipt-appl-etat').textContent === dessous, p.rw('ipt-appl-etat').textContent);
    });
}

scenario('P3-09', 'le texte d\'une requete coupee laisse l\'issue ouverte', async () => {
    verifie('fr', traduit('pare-feu.ipt_retour_inabouti').includes('peut-être'), traduit('pare-feu.ipt_retour_inabouti'));
});

scenario('P3-08', 'pare-feu : un releve rate dit son motif, un vide n\'est jamais « tout est accepte »', async () => {
    const p = pagePareFeu();
    p.choisit(p.rw('ipt-serveur'), '1');
    p.rw('ipt-relever').click();
    p.dernier('/iptables').repond(reponse(502, { success: false, famille: 'IPv4', message: 'Lecture impossible (IPv4)' }));
    await laisse();
    verifie('le motif', p.rw('ipt-annonce').textContent === 'Lecture impossible (IPv4)', p.rw('ipt-annonce').textContent);
    p.rw('ipt-relever').click();
    p.dernier('/iptables').repond(reponse(200, { success: true, current_rules_v4: '', current_rules_v6: 'No IPv6 rules',
        file_rules_v4: '', file_rules_v6: 'No IPv6 rules' }));
    await laisse();
    const vu = p.rw('ipt-blocs').textContent;
    verifie('actives vides : lecture sans reponse', vu.includes('bloc_illisible'), vu);
    verifie('pas d\'IPv6 : dit comme tel, pas « fichier absent »', vu.includes('ipv6_absent'), vu);
});

/* ── L6-12 : le verdict d'une application revenu apres un changement de machine ── */

async function appliqueSurA(p) {
    p.choisit(p.rw('ipt-serveur'), '1');
    const g = p.rw('ipt-appl-gabarit');
    const nom = g.options[1] && g.options[1].value;
    p.choisit(g, nom);
    p.rw('ipt-appl-bouton').click();
    await etatLu(p);
    p.rw('ipt-appl-conf-ok').click();
    return nom;
}

scenario('L6-12', 'le verdict de A revenu sous B nomme A et ne relit pas l\'historique de B', async () => {
    const p = pagePareFeu();
    const nom = await appliqueSurA(p);
    const app = p.dernier('/iptables-apply');
    verifie('temoin : l\'application est partie sur la machine 1', !! nom && app && app.corps.machine_id === 1,
        app ? JSON.stringify(app.corps) : 'aucun appel');
    p.choisit(p.rw('ipt-serveur'), '2');
    const histosAvant = p.appels.filter((a) => a.url === '/pare-feu/historique').length;
    app.repond(reponse(200, { success: true, message: 'ok', output: '' }));
    await laisse();
    const dit = p.rw('ipt-appl-annonce').textContent;
    verifie('l\'annonce nomme la machine visee', dit.startsWith('a — '), dit);
    verifie('l\'annonce porte le verdict', dit.endsWith('ipt_retour_succes'), dit);
    verifie('l\'historique de B n\'est pas relu pour le geste de A',
        p.appels.filter((a) => a.url === '/pare-feu/historique').length === histosAvant);
    verifie('le bouton suit le jeu de B (aucun gabarit choisi sous B)', p.rw('ipt-appl-bouton').disabled);
});

scenario('L6-12', 'temoin : sans bascule, le verdict est dit sans prefixe et l\'historique relu', async () => {
    const p = pagePareFeu();
    await appliqueSurA(p);
    const histosAvant = p.appels.filter((a) => a.url === '/pare-feu/historique').length;
    p.dernier('/iptables-apply').repond(reponse(200, { success: true, message: 'ok', output: '' }));
    await laisse();
    const dit = p.rw('ipt-appl-annonce').textContent;
    verifie('le verdict seul', dit === 'ipt_retour_succes', dit);
    verifie('l\'historique est relu', p.appels.filter((a) => a.url === '/pare-feu/historique').length === histosAvant + 1);
    verifie('le bouton est rendu', ! p.rw('ipt-appl-bouton').disabled);
});

/* ═══ JS-4 — cles-ssh.js ══════════════════════════════════════════════════ */

function pageClesSsh(surcharges) {
    const ligne = (id, nom) => `<label class="machine-item"><input type="checkbox" name="selected_machines[]" value="${id}">
        <span data-rw="ssh-nom">${nom}</span></label>`;
    return page(`
        ${ilot('ssh-libelles', libellesDe('cles-ssh.js', { url_deployer: '/cles-ssh/deployer', url_journal: '/cles-ssh/journal', ...surcharges }))}
        ${ligne(1, 'srv-a')}${ligne(2, 'srv-b')}
        <p id="ssh-compte-selection"></p>
        <button id="deploy-btn">deployer</button>
        <div id="deploy-panneau" hidden><p id="deploy-cibles"></p>
            <button data-rw="ssh-annuler">non</button><button data-rw="ssh-confirmer">oui</button></div>
        <button id="journal-btn">journal</button>
        <p id="journal-verdict" class="rw-annonce"></p><div id="journal-flux" hidden></div>`, 'cles-ssh.js');
}

/* ═══ P2-09 — le verdict du deploiement, lu a la fin du journal ═══════════ */

const FIN = '[Fin du flux de logs]';
for (const [nom, lignes, ton, texte] of [
    ['reussi', ['2026 - srv-a - INFO - ok', '', '[RootWarden] Deploiement termine (code 0).', FIN],
        'ok', 'verdict_ok'],
    ['partiel, machine nommee', ['x', '[RootWarden] Machines en echec : srv.a, srv-b',
        "[RootWarden] PARTIEL : une partie du deploiement a echoue (code 3). Les gestes deja emis n'ont PAS ete annules.", FIN],
        'attention', 'verdict_partiel ECHECS=srv.a, srv-b'],
    ['partiel, compte nomme', ['x', '[RootWarden] Machines incompletes : srv-a (alice)',
        '[RootWarden] PARTIEL : une partie du deploiement a echoue (code 3).', FIN],
        'attention', 'verdict_partiel INCOMPLETES=srv-a (alice)'],
    ['en echec', ['x', '[RootWarden] Machines en echec : srv-a',
        "[RootWarden] ECHEC : aucune machine n'a ete configuree (code 4).", FIN],
        'echec', 'verdict_echec ECHECS=srv-a'],
    ['sans conclusion', ['2026 - srv-a - INFO - apt en cours', FIN], 'attention', 'verdict_inconnu'],
    ['un faux verdict suivi d\'une ligne ordinaire', ['[RootWarden] Deploiement termine (code 0).', 'suite', FIN],
        'attention', 'verdict_inconnu'],
    ['coupe avant la fin', ['2026 - srv-a - INFO - ok'], 'attention', 'verdict_inconnu'],
    ['journal vide', [FIN], '', ''],
]) {
    scenario('P2-09', 'cles SSH : un deploiement ' + nom, async () => {
        const p = pageClesSsh({ marqueur_fin: FIN, verdict_machines_echec: 'ECHECS={noms}',
            verdict_machines_incompletes: 'INCOMPLETES={noms}' });
        p.q('#journal-btn').click();
        p.dernier('/cles-ssh/journal').repond(reponse(200, lignes.map((l) => 'data: ' + l + '\n\n').join('')));
        await laisse();
        const z = p.q('#journal-verdict');
        verifie('le verdict est dit', z.textContent === texte, z.textContent);
        verifie('avec le bon ton', ton === '' ? z.className === 'rw-annonce' : z.className.includes('rw-annonce--' + ton),
            z.className);
    });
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

scenario('L6-21', 'cles SSH : une page de connexion en 200 n\'est pas un deploiement reussi', async () => {
    const p = pageClesSsh();
    p.document.querySelectorAll('input[name="selected_machines[]"]')[0].click();
    p.q('#deploy-btn').click();
    p.rw('ssh-confirmer').click();
    await laisse();
    p.dernier('/cles-ssh/deployer').repond(pageDeConnexion());
    await laisse();
    verifie('le panneau reste ouvert', ! p.q('#deploy-panneau').hidden);
    verifie('aucun journal ouvert comme apres un succes', p.appels.filter((a) => a.url.includes('/cles-ssh/journal')).length === 0);
    verifie('le bouton est rendu pour reessayer', ! p.rw('ssh-confirmer').disabled);
});

scenario('L6-19', 'cles SSH : rouvrir le panneau pendant un deploiement n\'en fait pas partir un second', async () => {
    const p = pageClesSsh();
    p.document.querySelectorAll('input[name="selected_machines[]"]')[0].click();
    p.q('#deploy-btn').click();
    p.rw('ssh-confirmer').click();
    await laisse();
    p.q('#deploy-btn').click();
    p.rw('ssh-confirmer').click();
    await laisse();
    verifie('un seul deploiement en vol', p.enAttente('/cles-ssh/deployer').length === 1, p.enAttente('/cles-ssh/deployer').length);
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
    verifie('l\'echec est annonce, avec son motif', p.rw('bashrc-ecriture-etat').textContent === 'restore_echec refus',
        JSON.stringify(p.rw('bashrc-ecriture-etat').textContent));
});

/** Une page bashrc dont les cases portent leur NOM, comme la vraie vue. */
function pageBashrcNommee() {
    return page(`
        ${ilot('bashrc-textes', libellesDe('bashrc.js'))}
        <p data-rw="bashrc-compteur"></p>
        <label><input type="checkbox" data-rw="bashrc-cible-1" value="1"><span>srv-a</span></label>
        <label><input type="checkbox" data-rw="bashrc-cible-2" value="2"><span>srv-prod</span></label>
        <p data-rw="bashrc-comptes-etat"></p>
        <div data-rw="bashrc-comptes" hidden><table><tbody data-rw="bashrc-comptes-corps"></tbody></table></div>
        <button data-rw="bashrc-apercu">apercu</button>
        <div data-rw="bashrc-apercu-panneau" hidden><pre data-rw="bashrc-apercu-contenu"></pre></div>
        <button data-rw="bashrc-deployer">deployer</button>
        <p data-rw="bashrc-ecriture-etat"></p>`, 'bashrc.js');
}
async function bashrcPretADeployer() {
    const p = pageBashrcNommee();
    p.rw('bashrc-cible-1').click();
    p.dernier('/bashrc/users').repond(reponse(200, { success: true, users: [compte('alice'), compte('bob')] }));
    await laisse();
    p.fenetre.document.querySelectorAll('[data-rw="bashrc-comptes-corps"] input[type="checkbox"]').forEach((c) => { c.checked = true; });
    return p;
}

scenario('L6-11', 'bashrc : `success: true` avec des comptes en echec n\'annonce pas « termine »', async () => {
    const p = await bashrcPretADeployer();
    p.rw('bashrc-deployer').click();
    const d = p.dernier('/bashrc/deploy');
    verifie('temoin : le deploiement part', !! d && d.corps.users.length === 2, d && JSON.stringify(d.corps));
    if (! d) { return; }
    d.repond(reponse(200, { success: true, mode: 'merge', summary: { total: 2, ok: 1, failed: 1 },
        results: [{ user: 'alice', ok: true }, { user: 'bob', ok: false, error: 'home non conforme' }] }));
    await laisse();
    const e = p.rw('bashrc-ecriture-etat');
    verifie('pas d\'annonce « deploy_fait »', e.textContent !== 'deploy_fait', e.textContent);
    verifie('le compte en echec est nomme, avec sa raison', e.textContent.includes('bob') && e.textContent.includes('home non conforme'), e.textContent);
    verifie('l\'annonce est dans le ton d\'un echec', e.className.includes('rw-aide--alerte'), e.className);
});

for (const [nom, rep, attendu] of [
    ['504 incertain : issue inconnue', () => reponse(504, { success: false, incertain: true, message: 'delai' }), 'geste_incertain'],
    ['reponse illisible : issue inconnue', () => reponse(502, '<html>'), 'geste_incertain'],
    ['un echec porte le motif du backend', () => reponse(502, { success: false, message: 'comptes illisibles' }), 'deploy_echec comptes illisibles'],
]) {
    scenario('P5-06', `bashrc : ${nom}`, async () => {
        const p = await bashrcPretADeployer();
        p.rw('bashrc-deployer').click();
        p.dernier('/bashrc/deploy').repond(rep());
        await laisse();
        verifie('le verdict', p.rw('bashrc-ecriture-etat').textContent === attendu, p.rw('bashrc-ecriture-etat').textContent);
    });
}

scenario('P5-19', 'bashrc : l\'apercu d\'un compte non lu dit pourquoi, sans « 0 o »', async () => {
    const p = await bashrcPretADeployer();
    p.rw('bashrc-apercu').click();
    p.dernier('/bashrc/preview').repond(reponse(200, { success: true, results: [
        { user: 'alice', error: 'le compte ne peut pas le lire' },
        { user: 'bob', current_bytes: 5, new_bytes: 9, diff: '+a' }] }));
    await laisse();
    const t = p.rw('bashrc-apercu-contenu').textContent;
    verifie('la raison est a l\'ecran', t.includes('le compte ne peut pas le lire'), t);
    verifie('temoin : bob garde son diff', t.includes('bob') && t.includes('+a'), t);
    verifie('une seule ligne de tailles', t.split('apercu_taille').length === 2 || t.split('taille').length === 2, t);
});

scenario('P3-13', 'bashrc : un fichier non examine se dit illisible, pas absent', async () => {
    const p = pageBashrc();
    p.rw('bashrc-cible-1').click();
    p.dernier('/bashrc/users').repond(reponse(200, { success: true,
        users: [{ ...compte('alice'), exists: null }, { ...compte('bob'), exists: false }] }));
    await laisse();
    const t = p.rw('bashrc-comptes-corps').textContent;
    verifie('alice illisible, bob absent', /alice.*illisible.*bob.*absent/s.test(t), t);
});

scenario('L6-11', 'bashrc : temoin — tous les comptes ecrits, « termine »', async () => {
    const p = await bashrcPretADeployer();
    p.rw('bashrc-deployer').click();
    p.dernier('/bashrc/deploy').repond(reponse(200, { success: true, results: [{ user: 'alice', ok: true }, { user: 'bob', ok: true, skipped: true }] }));
    await laisse();
    verifie('« deploy_fait »', p.rw('bashrc-ecriture-etat').textContent === 'deploy_fait', p.rw('bashrc-ecriture-etat').textContent);
});

scenario('L6-20', 'bashrc : la confirmation du deploiement NOMME la machine', async () => {
    const p = await bashrcPretADeployer();
    p.reponseConfirm = false;
    p.rw('bashrc-deployer').click();
    const q = p.confirmations[p.confirmations.length - 1] || '';
    verifie('la question nomme srv-a', q.includes('srv-a'), q);
    verifie('refuser n\'envoie rien', p.appels.filter((a) => a.url.endsWith('/bashrc/deploy')).length === 0);
});

scenario('L6-19', 'bashrc : un double clic sur « Deployer » n\'envoie qu\'un deploiement', async () => {
    const p = await bashrcPretADeployer();
    p.rw('bashrc-deployer').click();
    p.rw('bashrc-deployer').disabled = false;
    p.rw('bashrc-deployer').click();
    await laisse();
    verifie('un seul POST', p.appels.filter((a) => a.url.endsWith('/bashrc/deploy')).length === 1,
        p.appels.filter((a) => a.url.endsWith('/bashrc/deploy')).length);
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

scenario('L6-19', 'planification : un double clic sur « ajouter » ne cree qu\'une planification', async () => {
    const p = pagePlanification();
    p.dernier('/scan-cve/planifications').repond(reponse(200, { success: true, planifications: [] }));
    await laisse();
    p.rw('planif-ajouter').click();
    p.rw('planif-ajouter').click();
    await laisse();
    const posts = p.appels.filter((a) => a.url === '/scan-cve/planifications' && a.methode === 'POST');
    verifie('un seul POST', posts.length === 1, posts.length);
});

scenario('L6-22', 'planification : une liste ancienne revenue apres une plus recente ne la remplace pas', async () => {
    const p = pagePlanification();
    const premiere = p.dernier('/scan-cve/planifications');
    p.rw('planif-ajouter').click();
    await laisse();
    p.enAttente('/scan-cve/planifications').find((a) => a.methode === 'POST')
        .repond(reponse(200, { success: true }));
    await laisse();
    const lectures = p.appels.filter((a) => a.url === '/scan-cve/planifications' && a.methode === 'GET');
    verifie('temoin : deux lectures', lectures.length === 2, lectures.length);
    lectures[1].repond(reponse(200, { success: true, planifications: [{ id: 2, name: 'recente', enabled: true,
        cron_expression: '0 3 * * 1', target_type: 'tag', target_value: 'x', min_cvss: 7, scan_source: 'hybrid' }] }));
    await laisse();
    premiere.repond(reponse(200, { success: true, planifications: [] }));
    await laisse();
    verifie('la liste recente reste affichee', p.q('#schedules-list').textContent.includes('recente'),
        p.q('#schedules-list').textContent);
});

scenario('L6-22', 'planification : l\'apercu d\'une expression effacee ne revient pas apres coup', async () => {
    const p = pagePlanification();
    const ancien = p.dernier('/scan-cve/apercu');
    verifie('temoin : l\'apercu initial est demande', !! ancien);
    if (! ancien) { return; }
    p.saisit(p.q('#sched-cron'), '');
    await new Promise((r) => setTimeout(r, 330));
    ancien.repond(reponse(200, { success: true, valide: true, prochaines: ['2026-01-05 03:00:00'] }));
    await laisse();
    verifie('l\'apercu reste vide', p.q('#cron-preview').textContent === '', p.q('#cron-preview').textContent);
});

/*
 * La page du scan CVE NE PORTE PLUS les vulnerabilites : depuis cc79ba27 elles
 * sont DEMANDEES a la premiere ouverture du detail d'une machine
 * (`GET /scan-cve/machines/<id>/findings`). L'ancienne fixture posait encore
 * l'ilot `cve-findings` : la ligne n'etait jamais rendue, le temoin rougissait,
 * et la garde `success === true` de `creeTicket` n'etait plus prouvee par rien
 * (audit n°2, L6-02). La fixture suit desormais la vraie page : on deplie, on
 * repond a la lecture avec la forme que rend `FindingsCveController`.
 */
function pageScanCve(extra, options) {
    return page(`${extra || ''}
        ${ilot('cve-libelles', libellesDe('scan-cve.js', { url_reprio: '/api/gateway/cve_reprioritize' }))}
        ${ilot('suivi-libelles', { url_ticket: '/api/gateway/tickets', url_suivi: '/scan-cve/suivi',
            peut_ticket: true, choisissables: [], statuts: {}, ticket_cree: 'ticket_cree',
            ticket_existant: 'ticket_existant', ticket_echec: 'ticket_echec' })}
        <div class="rw-entete-page"></div>
        <div id="server-card-7">
            <button type="button" class="rw-repliable" id="results-7" data-rw="deplier-7"
                    data-cible="results-detail-7" aria-expanded="false"><span class="rw-repliable__aide"></span></button>
            <div id="results-detail-7" hidden data-url-findings="/scan-cve/machines/7/findings">
                <table><tbody id="findings-body-7"></tbody></table>
                <span id="findings-count-7"></span>
                <button id="load-more-7" hidden>plus</button>
            </div>
        </div>
        <button id="reprio-btn-7" data-machine="7">reprio</button>
        <div id="reprio-panneau-7" hidden><button data-reprio-confirme="7">oui</button></div>`, 'scan-cve.js', options);
}

/** Deplie la machine 7 et rend une ligne, telle que la sert `FindingsCveController`. */
async function deplieScanCve(p) {
    p.rw('deplier-7').click();
    const lecture = p.dernier('/scan-cve/machines/7/findings');
    verifie('temoin : deplier demande les lignes au serveur', !! lecture && lecture.methode === 'GET');
    if (! lecture) { return; }
    lecture.repond(reponse(200, { lignes: [{ b: false, c: 'CVE-2024-0001', s: 'HIGH', v: 8.1, p: 'openssl', i: '1.0' }],
        total: 1, page: 1, par_page: 50, suivi: {} }));
    await laisse();
}

scenario('M03', 'scan CVE : une page de lignes perimee (filtre change entre-temps) ne repeint pas le tableau', async () => {
    const p = pageScanCve(`<div class="rw-barre-filtres" data-machine="7">
        <button class="rw-onglet" data-sev="ALL">tout</button><button class="rw-onglet" data-sev="CRITICAL" data-rw="cve-filtre-crit">crit</button></div>`);
    p.rw('deplier-7').click();
    const lente = p.dernier('/scan-cve/machines/7/findings');
    p.rw('cve-filtre-crit').click();
    const recente = p.dernier('/scan-cve/machines/7/findings');
    verifie('temoin : deux lectures', !! lente && !! recente && lente !== recente);
    if (! lente || lente === recente) { return; }
    recente.repond(reponse(200, { lignes: [{ b: false, c: 'CVE-2024-0002', s: 'CRITICAL', v: 9.8, p: 'zlib', i: '1.2' }],
        total: 1, page: 1, par_page: 50, suivi: {} }));
    await laisse();
    lente.repond(reponse(200, { lignes: [{ b: false, c: 'CVE-2024-0001', s: 'HIGH', v: 8.1, p: 'openssl', i: '1.0' }],
        total: 1, page: 1, par_page: 50, suivi: {} }));
    await laisse();
    const corps = p.q('#findings-body-7').textContent;
    verifie('le tableau garde la reponse du filtre courant', corps.includes('CVE-2024-0002') && ! corps.includes('CVE-2024-0001'), corps);
});

scenario('JS-6', 'scan CVE : un ticket « cree » ne s\'annonce pas sur une page de connexion', async () => {
    const p = pageScanCve();
    await deplieScanCve(p);
    const bouton = p.rw('cve-ticket-CVE-2024-0001');
    verifie('temoin : la ligne porte son bouton de ticket', !! bouton);
    if (! bouton) { return; }
    bouton.click();
    p.dernier('/api/gateway/tickets').repond(pageDeConnexion());
    await laisse();
    const a = p.q('#cve-annonce');
    verifie('le ticket n\'est pas annonce cree', !! a && a.textContent !== 'ticket_cree', a && a.textContent);
});

scenario('JS-6', 'scan CVE : temoin — un ticket cree par le serveur s\'annonce cree', async () => {
    const p = pageScanCve();
    await deplieScanCve(p);
    const bouton = p.rw('cve-ticket-CVE-2024-0001');
    verifie('temoin : la ligne porte son bouton de ticket', !! bouton);
    if (! bouton) { return; }
    bouton.click();
    const post = p.dernier('/api/gateway/tickets');
    verifie('le ticket nomme la CVE et la machine', !! post && post.corps.ref === 'CVE-2024-0001' && post.corps.machine_id === 7,
        post && JSON.stringify(post.corps));
    post.repond(reponse(200, { success: true, deduped: false }));
    await laisse();
    verifie('le succes est annonce', p.q('#cve-annonce') && p.q('#cve-annonce').textContent === 'ticket_cree',
        p.q('#cve-annonce') && p.q('#cve-annonce').textContent);
});

/* Audit n°3, P4-18 : un ticket que le fournisseur n'a pas recu n'est pas « cree ». */
for (const [cas, corps, attendu, ton] of [
    ['repli local', { deduped: false, repli: true, transmis: false, provider: 'local' }, 'ticket_repli', 'echec'],
    ['ticket local transmis', { deduped: true, repli: false, transmis: true, provider: 'jira' }, 'ticket_transmis', 'ok'],
    ['temoin : deja transmis', { deduped: true, repli: false, transmis: false, provider: 'jira' }, 'ticket_existant', 'ok'],
]) {
    scenario('P4-18', `scan CVE : ticket — ${cas}`, async () => {
        const p = pageScanCve(ilot('suivi-libelles', { url_ticket: '/api/gateway/tickets', url_suivi: '/scan-cve/suivi',
            peut_ticket: true, choisissables: [], statuts: {}, ticket_cree: 'ticket_cree', ticket_existant: 'ticket_existant',
            ticket_repli: 'ticket_repli', ticket_transmis: 'ticket_transmis' }));
        await deplieScanCve(p);
        p.rw('cve-ticket-CVE-2024-0001').click();
        p.dernier('/api/gateway/tickets').repond(reponse(200, Object.assign({ success: true, id: 3 }, corps)));
        await laisse();
        const a = p.q('#cve-annonce');
        verifie('l\'annonce dit ce qui s\'est passe', a.textContent === attendu, a.textContent);
        verifie('et son ton', a.className.includes('rw-annonce--' + ton), a.className);
    });
}

scenario('JS-6', 'scan CVE : un JSON sans `success: true` n\'annonce pas de ticket', async () => {
    const p = pageScanCve();
    await deplieScanCve(p);
    const bouton = p.rw('cve-ticket-CVE-2024-0001');
    if (! bouton) { verifie('temoin : la ligne porte son bouton de ticket', false); return; }
    bouton.click();
    p.dernier('/api/gateway/tickets').repond(reponse(200, { deduped: false, message: '' }));
    await laisse();
    const a = p.q('#cve-annonce');
    verifie('pas d\'annonce « cree » sans success === true', !! a && a.textContent !== 'ticket_cree', a && a.textContent);
});

scenario('JS-6', 'scan CVE : une re-priorisation ne recharge pas la page sur une page de connexion', async () => {
    const p = pageScanCve();
    p.q('[data-reprio-confirme="7"]').click();
    p.dernier('/api/gateway/cve_reprioritize').repond(pageDeConnexion());
    await laisse();
    verifie('aucun rechargement (il effacerait l\'annonce d\'echec)', p.rechargements === 0, p.rechargements);
    verifie('le succes n\'est pas annonce', p.q('#cve-annonce').textContent !== 'reprio_ok', p.q('#cve-annonce').textContent);
});

/*
 * ══ AUDIT N°3, P4-03 : UN SCAN INCOMPLET N'EST JAMAIS VERT ══
 *
 * L'evenement `done` ci-dessous a la forme que rend `scan_server`
 * (backend/cve_scanner.py) : TOUS ses champs, pas seulement ceux que l'ecran lit.
 */
function finDeScan(surcharges) {
    return JSON.stringify(Object.assign({ type: 'done', machine_id: 7, scan_id: 99, total_findings: 0,
        packages_scanned: 1500, packages_queried: 1500, packages_skipped: 0, vendor: 'debian', status: 'completed',
        incomplete: false, source_errors: 0, sources_failed: [], timed_out: false,
        debian_fixed: 0, debian_status: 'ok' }, surcharges)) + '\n';
}

/** Les phrases du catalogue, avec les parametres que le controleur transmet. */
const COMPLEMENTS_CVE = {
    scan_incomplet_sources: traduit('cve.scan_incomplet_sources').replaceAll(':sources', '{sources}'),
    scan_incomplet_composants: traduit('cve.scan_incomplet_composants').replaceAll(':nombre', '{nombre}'),
    liaison_et: traduit('cve.liaison_et'),
    scan_debian_ecartes: traduit('cve.scan_debian_ecartes').replaceAll(':nombre', '{nombre}'),
};

async function joueScan(flux, options) {
    const p = pageScanCve(`<button data-rw="cve-scanner-7" data-machine="7" id="btn-7">scanner</button>
        <div id="scan-panneau-7" hidden><button data-scan-confirme="7">oui</button></div>
        ${ilot('cve-libelles', Object.assign(libellesDe('scan-cve.js'), { url_scan: '/api/gateway/cve_scan',
        scan_incomplet: 'scan_incomplet {cause}', ...COMPLEMENTS_CVE }))}`, options);
    p.q('[data-scan-confirme="7"]').click();
    p.dernier('/api/gateway/cve_scan').repond(typeof flux === 'string' ? reponse(200, flux) : flux);
    await laisse();
    return { p, a: p.q('#cve-annonce') };
}

scenario('P4-03', 'scan CVE : une source muette rend un echec NOMME, sans recharger', async () => {
    const { p, a } = await joueScan(finDeScan({ status: 'failed', incomplete: true, source_errors: 12,
        sources_failed: ['OpenCVE'] }));
    verifie('l\'annonce est un echec', a.className.includes('rw-annonce--echec'), a.className);
    verifie('elle nomme la source et le compte', a.textContent === 'scan_incomplet OpenCVE n’a pas répondu, 12 composants non vérifiés.', a.textContent);
    verifie('la page ne recharge pas', p.rechargements === 0, p.rechargements);
});

for (const [sources, erreurs, attendu] of [
    [['NVD', 'OpenCVE'], 1, 'NVD et OpenCVE n’ont pas répondu, 1 composant non vérifié.'],
    [['A', 'B', 'C'], 2, 'A, B et C n’ont pas répondu, 2 composants non vérifiés.'],
    [['NVD'], 1, 'NVD n’a pas répondu, 1 composant non vérifié.'],
]) {
    scenario('P4-03', `scan CVE : ${sources.length} source(s) muette(s), ${erreurs} composant(s) — la phrase s'accorde`, async () => {
        const { a } = await joueScan(finDeScan({ status: 'failed', incomplete: true, source_errors: erreurs, sources_failed: sources }));
        verifie('la phrase', a.textContent === 'scan_incomplet ' + attendu, a.textContent);
    });
}

scenario('P4-03', 'scan CVE : la duree maximale atteinte le dit', async () => {
    const { p, a } = await joueScan(finDeScan({ status: 'failed', incomplete: true, timed_out: true }));
    verifie('elle est amenee sous les yeux', a.vue === 1, a.vue);
    verifie('la cause est le delai', a.textContent === 'scan_incomplet scan_incomplet_delai', a.textContent);
    verifie('la page ne recharge pas', p.rechargements === 0, p.rechargements);
});

scenario('P4-03', 'scan CVE : temoin — un scan complet reste vert et recharge', async () => {
    const { p, a } = await joueScan(finDeScan({}));
    verifie('l\'annonce est une reussite', a.className.includes('rw-annonce--ok') && a.textContent === 'scan_termine', a.textContent);
    verifie('la page recharge', p.rechargements === 1, p.rechargements);
});

for (const [champs, attendu] of [
    [{ debian_fixed: 1 }, 'scan_termine 1 signalement écarté : déjà corrigé par Debian.'],
    [{ debian_fixed: 412 }, 'scan_termine 412 signalements écartés : déjà corrigés par Debian.'],
    [{ debian_status: 'indisponible' }, 'scan_termine scan_debian_indisponible'],
    [{ debian_fixed: 3, debian_status: 'termine' }, 'scan_termine 3 signalements écartés : déjà corrigés par Debian. scan_debian_termine'],
    [{ debian_status: null }, 'scan_termine'],
]) {
    scenario('CVE-DEBIAN', `scan CVE : ${JSON.stringify(champs)} — l'annonce finale explique le compte`, async () => {
        const { a } = await joueScan(finDeScan(champs));
        verifie('la phrase', a.textContent === attendu, a.textContent);
        verifie('elle reste une reussite', a.className.includes('rw-annonce--ok'), a.className);
    });
}

scenario('CVE-DEBIAN', 'scan CVE : l\'annonce survit au rechargement, et n\'est dite qu\'une fois', async () => {
    const session = new Map();
    await joueScan(finDeScan({ debian_fixed: 2 }), { session });
    // Sur la fiche du serveur scanne : en tete de page, elle est hors de vue.
    const apres = pageScanCve('', { session }).q('#server-card-7 .rw-annonce--ok');
    verifie('elle est redite', apres?.textContent === 'scan_termine 2 signalements écartés : déjà corrigés par Debian.', apres?.textContent);
    verifie('une seule fois', pageScanCve('', { session }).q('.rw-annonce') === null);
});

scenario('CVE-DEBIAN', 'scan CVE : un scan incomplet ne laisse rien a redire', async () => {
    const session = new Map();
    await joueScan(finDeScan({ status: 'failed', incomplete: true, timed_out: true }), { session });
    verifie('rien n\'est garde', session.size === 0, [...session]);
});

scenario('P4-03', 'scan CVE : une passerelle coupee sur delai dit « issue inconnue »', async () => {
    const { a } = await joueScan(reponse(504, { success: false, incertain: true, message: 'delai' }));
    verifie('l\'issue est inconnue', a.textContent === 'scan_interrompu', a.textContent);
});

function pageMisesAJour(parc, estAdmin) {
    // Chaque identifiant que le script lit existe : la fixture se DERIVE du
    // script, elle ne se recopie pas a la main.
    const src = readFileSync(join(JS, 'mises-a-jour.js'), 'utf8');
    const ids = [...new Set([...src.matchAll(/getElementById\('([a-z0-9-]+)'\)/g)].map((m) => m[1]))]
        .filter((i) => ! ['server-table-body', 'maj-libelles', 'maj-parc', 'maj-admin', 'maj-planif-libelles'].includes(i));
    const html = ids.map((i) => (/-btn$|^(sched|reboot|secu|action)-(save|confirmer|annuler|cancel)$/.test(i)
        ? `<button id="${i}">${i}</button>` : `<input id="${i}">`)).join('\n');
    const p = page(`
        ${ilot('maj-libelles', libellesDe('mises-a-jour.js'))}
        ${ilot('maj-parc', parc || [])}
        ${ilot('maj-admin', estAdmin !== false)}
        ${ilot('maj-planif-libelles', {})}
        <p id="maj-annonce"></p>
        <table><tbody id="server-table-body"></tbody></table>
        ${html}`, 'mises-a-jour.js');
    p.journal = [];
    p.fenetre.rwJournal = { ajoute: (t, g, srv) => p.journal.push({ t, g, srv }), vide() {} };
    return p;
}

scenario('P1-11', 'mises a jour : le releve du statut n\'est offert qu\'a qui peut l\'obtenir', async () => {
    const parc = [{ id: 5, name: 'srv-cinq', online_status: 'online' }];
    const offerts = (p) => p.q('#server-table-body').querySelectorAll('button').map((b) => b.dataset.rw || '').join(' ');
    const admin = offerts(pageMisesAJour(parc, true));
    const lecteur = offerts(pageMisesAJour(parc, false));
    verifie('temoin : l\'administrateur a le statut', admin.includes('statut-5'), admin);
    verifie('le role 1 garde la version, pas le statut', lecteur.includes('version-5') && ! lecteur.includes('statut-5'), lecteur);
});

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

for (const [cas, flux, attendu] of [
    ['apt echoue (code 100)', 'Début de l\'exécution...\nE: paquet casse\n\nExécution terminée (code 100).\n', false],
    ['verrou apt tenu (ERREUR:)', 'INFO: apt ou dpkg est deja en cours.\nERREUR: apt ou dpkg tient toujours le verrou apres 300 s.\n', false],
    ['flux coupe sans marqueur de fin', 'Début de l\'exécution...\nLecture des listes de paquets...\n', false],
    ['delai depasse', 'Début de l\'exécution...\n\nDélai dépassé (600 s) : exécution interrompue.\n', false],
    ['temoin : (code 0)', 'Début de l\'exécution...\n0 mis à jour\n\nExécution terminée (code 0).\n', true],
]) {
    scenario('L6-07', `mises a jour : un flux termine n'est pas un flux reussi — ${cas}`, async () => {
        const p = pageMisesAJour();
        p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
        p.q('#dry-run-btn').click();
        await laisse();
        p.dernier('/dry_run_update').repond(reponse(200, flux, { type: 'text/plain; charset=utf-8' }));
        await laisse(30);
        const fini = p.journal.some((l) => l.t === 'flux_fini');
        verifie(attendu ? 'la machine est declaree finie' : 'la machine n\'est pas declaree finie', fini === attendu,
            JSON.stringify(p.journal.map((l) => l.t)));
        verifie(attendu ? 'l\'annonce finale est un succes' : 'l\'annonce finale est un echec',
            p.q('#maj-annonce').className.includes(attendu ? 'ok' : 'echec'), p.q('#maj-annonce').className);
    });
}

/* ══ AUDIT N°3 : CE QUE LA ROUTE REND SE VOIT (P5-19, P4-09, P4-14) ══ */

/** Une page dont les libelles de planification sont ceux du catalogue. */
function pageMajPlanif(machine) {
    const planif = {};
    const vue = readFileSync(join(ICI, '..', '..', 'resources', 'views', 'mises-a-jour.blade.php'), 'utf8');
    const ligne = vue.slice(vue.indexOf('@php($planif = ['));
    for (const m of ligne.slice(0, ligne.indexOf('\n')).matchAll(/'([a-z_]+)' => __\('maj\.([a-z_]+)'\)/g)) {
        planif[m[1]] = traduit('maj.' + m[2]);
    }
    planif.fichiers = {}; planif.jours = ['l', 'm', 'me', 'j', 'v', 's', 'd'];
    const src = readFileSync(join(JS, 'mises-a-jour.js'), 'utf8');
    const ids = [...new Set([...src.matchAll(/getElementById\('([a-z0-9-]+)'\)/g)].map((m) => m[1]))]
        .filter((i) => ! ['server-table-body', 'maj-libelles', 'maj-parc', 'maj-planif-libelles'].includes(i));
    const p = page(`
        ${ilot('maj-libelles', libellesDe('mises-a-jour.js'))}
        ${ilot('maj-parc', [machine])}
        ${ilot('maj-planif-libelles', planif)}
        <p id="maj-annonce"></p>
        <table><tbody id="server-table-body"></tbody></table>
        ${ids.map((i) => (/-btn$|-(save|confirmer|annuler|cancel)$/.test(i) ? `<button id="${i}">${i}</button>`
        : /-(etat|existantes|apercu|titre|machine)$/.test(i) ? `<div id="${i}"></div>` : `<input id="${i}">`)).join('\n')}`,
        'mises-a-jour.js');
    p.journal = [];
    p.fenetre.rwJournal = { ajoute: (t, g, srv) => p.journal.push({ t, g, srv }), vide() {} };
    return p;
}
const MACHINE_PLANIFIEE = { id: 5, name: 'srv-cinq', ip: '192.0.2.5', port: 22, online_status: 'ONLINE',
    maj_secu_date: '2026-12-22T02:30:00', maj_secu_last_exec_date: null };

/** Une reponse de `/scheduled_updates`, tous champs compris (backend/routes/updates.py). */
function planifsRendues(execution, options) {
    const o = Object.assign({ suivi: true, present: true }, options);
    return reponse(200, { success: true, suivi: o.suivi, derniere_execution: execution, planifications: [
        { fichier: 'auto_update', present: false, expressions: [] },
        { fichier: 'auto_update_advanced', present: false, expressions: [] },
        { fichier: 'auto_security_update_advanced', present: o.present, expressions: o.present ? ['30 2 * * *'] : [] }] });
}

for (const [cas, execution, options, attendu, colonne] of [
    ['reussie', { le: '2026-12-22T02:31:00+00:00', code: 0 }, {}, /réussie/, '2026-12-22 03:31:00'],
    ['en echec', { le: '2026-12-22T02:31:00+00:00', code: 100 }, {}, /échec \(code 100\)/, 'execution_non_relevee'],
    ['pas encore faite', null, {}, /Pas encore exécutée/, 'execution_non_relevee'],
    ['posee avant le suivi', null, { suivi: false }, /non suivies/, 'execution_non_relevee'],
    ['unique, deja faite et retiree', { le: '2026-12-22T02:31:00+00:00', code: 0 }, { present: false }, /réussie/, '2026-12-22 03:31:00'],
]) {
    scenario('P4-09', `mises a jour : la derniere execution lue sur la machine — ${cas}`, async () => {
        const p = pageMajPlanif(MACHINE_PLANIFIEE);
        const cellule = p.q('.maj-secu-lastexec-date');
        verifie('la colonne ne dit pas « aucune » a tort', cellule.textContent === 'execution_non_relevee', cellule.textContent);
        p.rw('planifier-secu-5').click();
        p.dernier('/scheduled_updates').repond(planifsRendues(execution, options));
        await laisse();
        const li = p.rw('planif-derniere-execution');
        verifie('le panneau dit ce qui a eu lieu', !! li && attendu.test(li.textContent), li && li.textContent);
        verifie('la colonne suit', p.q('.maj-secu-lastexec-date').textContent === colonne, p.q('.maj-secu-lastexec-date').textContent);
    });
}

scenario('P4-14', 'mises a jour : l\'apercu d\'une execution unique ne promet pas de repetition', async () => {
    const p = pageMajPlanif(MACHINE_PLANIFIEE);
    p.rw('planifier-secu-5').click();
    p.q('#sched-date').value = '2027-01-05';
    p.q('#sched-time').value = '02:30';
    p.q('#sched-repeat').value = 'none';
    p.saisit(p.q('#sched-time'), '02:30');
    p.q('#sched-time').dispatchEvent(new p.fenetre.Event('change'));
    const apercu = p.q('#sched-apercu').textContent;
    verifie('l\'apercu porte la date et l\'expression', apercu.includes('5/1') && apercu.includes('30 2 5 1 *'), apercu);
    verifie('« chaque annee » n\'est plus dit', ! /année|undefined/.test(apercu), apercu);
});

for (const [cas, avertissement, count, ton] of [
    ['liste perimee, aucun paquet', 'Un depot au moins ne repond pas', 0, 'attention'],
    ['liste perimee, un paquet', 'Un depot au moins ne repond pas', 1, 'attention'],
    ['temoin : liste a jour, aucun paquet', undefined, 0, 'ok'],
]) {
    scenario('P5-19', `mises a jour : paquets en attente — ${cas}`, async () => {
        const p = pageMisesAJour();
        p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
        p.q('#pending-packages-btn').click();
        p.dernier('/pending_packages').repond(reponse(200, Object.assign({ success: true, count, machine_id: 5,
            packages: count ? [{ name: 'openssl', current: '3.0.11', available: '3.0.15' }] : [] },
        avertissement ? { avertissement } : {})));
        await laisse();
        const a = p.q('#maj-annonce');
        verifie('le ton de l\'annonce', a.className.includes('rw-annonce--' + ton), a.className + ' ' + a.textContent);
        verifie('l\'avertissement est au journal', p.journal.some((l) => l.t === avertissement) === !! avertissement);
        verifie('« aucun paquet » en vert seulement si l\'index est a jour',
            p.journal.some((l) => l.t === 'paquets_aucun' && l.g === 'ok') === (! avertissement && count === 0));
    });
}

for (const [cas, requis] of [['requis', true], ['non requis', false], ['inconnu', null]]) {
    scenario('P5-19', `mises a jour : le redemarrage ${cas} apres le releve`, async () => {
        const p = pageMajPlanif(MACHINE_PLANIFIEE);
        p.rw('reboot-5').click();
        p.dernier('/last_reboot').repond(reponse(200, { success: true, last_reboot: '2026-12-01 08:00:00', reboot_required: requis }));
        await laisse();
        const texte = p.q('.last-reboot').textContent;
        verifie('la date est la', texte.includes('2026-12-01 09:00:00'), texte);
        verifie('la marque suit le releve', texte.includes('redemarrage_requis') === (requis === true), texte);
        verifie('l\'annonce aussi', p.q('#maj-annonce').className.includes(requis ? 'attention' : 'ok'), p.q('#maj-annonce').className);
    });
}

scenario('P5-19', 'mises a jour : une planification coupee sur delai dit « issue inconnue »', async () => {
    const p = pageMisesAJour();
    p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
    p.q('#dry-run-btn').click();
    await laisse();
    p.dernier('/dry_run_update').repond(reponse(504, { success: false, incertain: true, message: 'delai' }));
    await laisse(20);
    verifie('le journal dit l\'issue inconnue', p.journal.some((l) => l.t === 'issue_inconnue'),
        JSON.stringify(p.journal.map((l) => l.t)));
});

scenario('L6-19', 'mises a jour : frapper dans le champ pendant l\'envoi ne rearme pas le redemarrage', async () => {
    const p = pageMisesAJour();
    p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
    p.q('#reboot-btn').click();
    p.saisit(p.q('#reboot-nombre'), '1');
    verifie('temoin : la recopie arme le bouton', ! p.q('#reboot-confirmer').disabled);
    p.q('#reboot-confirmer').click();
    await laisse();
    p.saisit(p.q('#reboot-nombre'), '1');
    verifie('le bouton reste desactive pendant l\'envoi', p.q('#reboot-confirmer').disabled);
    p.q('#reboot-confirmer').disabled = false;
    p.q('#reboot-confirmer').click();
    await laisse();
    verifie('une seule serie de redemarrages', p.appels.filter((a) => a.url.endsWith('/reboot_server')).length === 1,
        p.appels.filter((a) => a.url.endsWith('/reboot_server')).length);
});

scenario('L6-24', 'mises a jour : la reparation dpkg ne s\'ouvre pas pendant une simulation en cours', async () => {
    const p = pageMisesAJour();
    p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
    p.q('#dry-run-btn').click();
    await laisse();
    verifie('temoin : la simulation est en vol', p.enAttente('/dry_run_update').length === 1);
    p.q('#action-panneau').hidden = true;      // la fixture pose un champ, visible par defaut
    p.q('#dpkg-repair-btn').click();
    verifie('le panneau dpkg reste ferme', p.q('#action-panneau').hidden);
    p.saisit(p.q('#action-confirmation'), 'dpkg_mot');
    p.q('#action-confirmer').disabled = false;
    p.q('#action-confirmer').click();
    await laisse();
    verifie('aucune reparation ne part', p.appels.filter((a) => a.url.endsWith('/dpkg_repair')).length === 0);
});

scenario('L6-23', 'mises a jour : la relecture du parc apres un echec de securite ne repeint pas l\'annonce', async () => {
    const p = pageMisesAJour();
    p.q('#server-table-body').append(...creeLigneMachine(p, 5, 'srv-cinq'));
    p.q('#security-update-btn').click();
    p.saisit(p.q('#secu-confirmation'), 'secu_mot');
    p.q('#secu-confirmer').click();
    await laisse();
    p.dernier('/security_updates').repond(reponse(423, { success: false, message: 'hors fenetre' }));
    await laisse(20);
    verifie('temoin : l\'echec est annonce', p.q('#maj-annonce').className.includes('echec'), p.q('#maj-annonce').className);
    const relecture = p.dernier('/filter_servers');
    if (relecture) { relecture.repond(reponse(200, { success: true, machines: [] })); }
    await laisse(20);
    verifie('l\'annonce reste un echec apres la relecture', p.q('#maj-annonce').className.includes('echec'),
        p.q('#maj-annonce').className + ' / ' + p.q('#maj-annonce').textContent);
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

function pageGroupesFormulaire() {
    const p = page(`
        ${ilot('groupes-libelles', { portee_filtres: 'filtres :liste', portee_aucun_filtre: 'PARC ENTIER' })}
        <p data-rw="groupes-annonce"></p><div data-rw="groupes-liste"></div>
        <form data-rw="groupes-formulaire">
            <input data-rw="groupes-nom"><input data-rw="groupes-desc">
            <input type="radio" name="g-type" value="dynamic" checked><input type="radio" name="g-type" value="static">
            <div data-rw="groupes-filtres"><input type="checkbox" class="gf" data-col="environment" value="DEV"></div>
            <div data-rw="groupes-membres"></div><p data-rw="groupes-form-message"></p>
        </form>
        <button data-rw="groupes-enregistrer">enr</button>
        <div data-rw="groupes-panneau" hidden>
            <h2 data-rw="groupes-panneau-titre"></h2><p data-rw="groupes-panneau-texte"></p>
            <ul data-rw="groupes-panneau-effets"></ul><a data-rw="groupes-panneau-legacy">legacy</a>
            <button data-rw="groupes-panneau-fermer">fermer</button>
            <button data-rw="groupes-panneau-confirmer" hidden>confirmer</button>
        </div>`, 'groupes.js');
    p.dernier('/groups').repond(reponse(200, { success: true, groups: [] }));
    return p;
}

scenario('L6-10', 'groupes : le groupe enregistre est celui que le panneau a annonce, une seule fois', async () => {
    const p = pageGroupesFormulaire();
    await laisse();
    p.rw('groupes-nom').value = 'g-dev';
    p.q('.gf').click();
    p.rw('groupes-enregistrer').click();
    const annonce = p.rw('groupes-panneau-effets').textContent;
    verifie('temoin : le panneau annonce le filtre DEV', annonce.includes('DEV') && ! annonce.includes('PARC ENTIER'), annonce);
    // Panneau ouvert : on change le nom et on DECOCHE le seul critere (= parc entier).
    p.rw('groupes-nom').value = 'g-tout';
    p.q('.gf').click();
    p.rw('groupes-panneau-confirmer').click();
    p.rw('groupes-panneau-confirmer').disabled = false;   // le second clic ne doit pas dependre du seul bouton
    p.rw('groupes-panneau-confirmer').click();
    await laisse();
    const posts = p.appels.filter((a) => a.methode === 'POST' && a.url.endsWith('/groups'));
    verifie('un seul POST', posts.length === 1, posts.length);
    const c = posts[0] && posts[0].corps;
    verifie('le nom et les filtres sont ceux annonces', !! c && c.name === 'g-dev' && JSON.stringify(c.filters) === '{"environment":["DEV"]}',
        c && JSON.stringify(c));
});

const MEMBRES = { success: true, members: [{ id: 5, name: 'm5', environment: 'DEV' }] };
const nieme = (p, ancre, i) => p.fenetre.document.querySelectorAll('[data-rw="' + ancre + '"]')[i];

scenario('L6-23', 'groupes : une derive « lancee » ne s\'annonce pas sans `success: true`', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-derive', 0).click();
    p.dernier('/groups/1/members').repond(reponse(200, MEMBRES));
    await laisse();
    p.rw('groupes-panneau-confirmer').click();
    const run = p.dernier('/groups/1/run');
    verifie('temoin : la derive part', !! run);
    if (! run) { return; }
    run.repond(reponse(200, { queued: 3 }));
    await laisse();
    verifie('pas d\'annonce « der_lance »', p.rw('groupes-annonce').textContent !== 'der_lance', p.rw('groupes-annonce').textContent);
});

scenario('L6-19', 'groupes : un double clic sur « Supprimer » n\'envoie qu\'un DELETE', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-supprimer', 0).click();
    p.dernier('/groups/1/members').repond(reponse(200, MEMBRES));
    await laisse();
    const c = p.rw('groupes-panneau-confirmer');
    c.click();
    c.disabled = false;
    c.click();
    await laisse();
    verifie('un seul DELETE', p.appels.filter((x) => x.methode === 'DELETE').length === 1,
        p.appels.filter((x) => x.methode === 'DELETE').length);
});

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

/* ── L6-22 : groupes — chaque lecture de membres retient SON panneau (G3, G7, G6) et SON depliage ── */

scenario('L6-22', 'groupes : la lecture lente d\'une derive ne rouvre pas son panneau sur la suppression d\'un autre groupe', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-derive', 0).click();
    const lente = p.dernier('/groups/1/members');
    nieme(p, 'groupes-supprimer', 1).click();
    p.dernier('/groups/2/members').repond(reponse(200, MEMBRES));
    await laisse();
    lente.repond(reponse(200, MEMBRES));
    await laisse();
    verifie('le panneau reste celui de la suppression', p.rw('groupes-panneau-titre').textContent === 'supprimer_titre',
        p.rw('groupes-panneau-titre').textContent);
    p.rw('groupes-panneau-confirmer').click();
    await laisse();
    const parti = p.enAttente('/groups/');
    verifie('la confirmation supprime g-deux, ne lance pas la derive de g-un',
        parti.length === 1 && parti[0].methode === 'DELETE' && parti[0].url.includes('/groups/2'),
        JSON.stringify(parti.map((a) => a.methode + ' ' + a.url)));
});

scenario('L6-22', 'groupes : la lecture lente du panneau CVE ne desarme pas la derive ouverte ensuite', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-cve', 0).click();
    const lente = p.dernier('/groups/1/members');
    nieme(p, 'groupes-derive', 1).click();
    p.dernier('/groups/2/members').repond(reponse(200, MEMBRES));
    await laisse();
    verifie('temoin : la derive de g-deux est armee', ! p.rw('groupes-panneau-confirmer').hidden);
    lente.repond(reponse(200, MEMBRES));
    await laisse();
    verifie('le panneau reste celui de la derive', p.rw('groupes-panneau-titre').textContent === 'der_titre',
        p.rw('groupes-panneau-titre').textContent);
    verifie('...toujours armee', ! p.rw('groupes-panneau-confirmer').hidden);
});

scenario('L6-22', 'groupes : un panneau ferme ne se rouvre pas quand sa lecture rend', async () => {
    const p = pageGroupes();
    await laisse();
    nieme(p, 'groupes-derive', 0).click();
    const lente = p.dernier('/groups/1/members');
    p.rw('groupes-panneau-fermer').click();
    verifie('temoin : le panneau est ferme', p.rw('groupes-panneau').hidden);
    lente.repond(reponse(200, MEMBRES));
    await laisse();
    verifie('il reste ferme', p.rw('groupes-panneau').hidden);
    verifie('...et rien n\'est arme', p.rw('groupes-panneau-confirmer').hidden);
});

scenario('L6-22', 'groupes : un depliage de membres ancien ne remplace pas la liste du depliage courant', async () => {
    const p = pageGroupes();
    await laisse();
    const b = nieme(p, 'groupes-voir-membres', 0);
    const boite = nieme(p, 'groupes-carte-liste-membres', 0);
    b.click();
    const ancienne = p.dernier('/groups/1/members');
    b.click();
    b.click();
    const lectures = p.appels.filter((a) => a.url.includes('/groups/1/members'));
    verifie('temoin : deux lectures', lectures.length === 2, lectures.length);
    lectures[1].repond(reponse(200, { success: true, members: [{ id: 6, name: 'm-a-jour' }] }));
    await laisse();
    ancienne.repond(reponse(200, { success: true, members: [{ id: 5, name: 'm-perime' }] }));
    await laisse();
    verifie('la liste est celle de la lecture courante', boite.textContent.includes('m-a-jour')
        && ! boite.textContent.includes('m-perime'), boite.textContent);
});

/*
 * Audit n°3, P5-09 : la PLACE du message vient du gabarit, pas de la fixture. La
 * fixture le posait hors du formulaire alors que la vue l'y enfermait.
 */
function messagePlanifDansLaVue() {
    const vue = readFileSync(join(ICI, '..', '..', 'resources', 'views', 'audit-ssh.blade.php'), 'utf8');
    const debut = vue.indexOf('data-rw="audit-ssh-planif-bloc"');
    const message = vue.indexOf('data-rw="audit-ssh-planif-message"');
    // Le nombre de <div> encore ouverts entre le debut du formulaire et le message.
    const entre = vue.slice(debut, message);
    const profondeur = 1 + (entre.match(/<div\b/g) || []).length - (entre.match(/<\/div>/g) || []).length;
    const p = '<p data-rw="audit-ssh-planif-message"></p>';
    return profondeur > 0 ? `<div hidden>${p}</div>` : p;
}

function pageAuditSsh(planifParMachine) {
    const ancres = ['config-bloc', 'config-contenu', 'config-titre', 'flotte', 'historique', 'planifs', 'planif-valeur-aide', 'planif-valeur-bloc', 'politique', 'relever-message'];
    return page(`
        ${ilot('audit-ssh-libelles', libellesDe('audit-ssh.js', { np_sur_serveur: 'sur :nom' }))}
        <select data-rw="audit-ssh-serveur"><option value="">--</option>
            <option value="1">srv-a</option><option value="2">srv-b</option></select>
        <button data-rw="audit-ssh-relever">relever</button><button data-rw="audit-ssh-config">config</button>
        <button data-rw="audit-ssh-parc">parc</button>
        <button data-rw="audit-ssh-planif-creer">c</button>
        <div data-rw="audit-ssh-planif-bloc" hidden>
        <input data-rw="audit-ssh-planif-nom"><select data-rw="audit-ssh-planif-portee"><option value="all">all</option>
            ${planifParMachine ? '<option value="machines">machines</option>' : ''}</select>
        <select data-rw="audit-ssh-planif-freq"><option value="0 3 * * *">q</option></select>
        ${planifParMachine
        ? `${ilot('audit-ssh-planif-listes', { environment: [], tag: [], machines: [{ id: 1, nom: 'srv-a' }, { id: 2, nom: 'srv-b' }] })}
           <select data-rw="audit-ssh-planif-valeur"></select>`
        : '<input data-rw="audit-ssh-planif-valeur">'}
        <button data-rw="audit-ssh-planif-annuler">a</button>
        <button data-rw="audit-ssh-planif-valider">v</button>
        </div>
        ${messagePlanifDansLaVue()}
        ${ancres.map((a) => `<div data-rw="audit-ssh-${a}"></div>`).join('')}
        <div data-rw="audit-ssh-panneau" hidden>
            <h2 data-rw="audit-ssh-panneau-titre"></h2><p data-rw="audit-ssh-panneau-texte"></p>
            <ul data-rw="audit-ssh-panneau-effets"></ul>
            <a data-rw="audit-ssh-panneau-legacy">legacy</a>
            <button data-rw="audit-ssh-panneau-fermer">fermer</button>
            <button data-rw="audit-ssh-panneau-confirmer" hidden>confirmer</button>
        </div>`, 'audit-ssh.js');
}

/*
 * ══ AUDIT N°3, P5-03 : L'ECRAN LIT CE QUE LA ROUTE REND ══
 *
 * Les lignes ci-dessous ont la forme EXACTE de `ssh_audit_fleet`,
 * `ssh_audit_policies_get` et `ssh_audit_results` (backend/routes/ssh_audit.py) ;
 * `tests/test_audit3_contrat_ecran_audit_ssh.py` tient le meme contrat de l'autre cote.
 */
const PARC_RENDU = { machine_id: 1, server: 'srv-a', name: 'srv-a', ip: '192.0.2.1', score: 65, grade: 'C',
    critical_count: 1, high_count: 0, ssh_version: 'OpenSSH_9.2p1', last_scan: '2026-12-22T03:00:00+00:00' };
const POLITIQUE_RENDUE = { id: 1, machine_id: null, directive: 'PermitRootLogin', policy: 'audit', reason: null,
    updated_by: '1', updated_at: '2026-12-01T10:00:00+00:00' };
const RELEVE_RENDU = { id: 5, machine_id: 1, score: 65, grade: 'C', critical_count: 1, high_count: 0, medium_count: 1,
    low_count: 0, ssh_version: 'OpenSSH_9.2p1', audited_at: '2026-12-22T03:00:00+00:00', audited_by: '1', findings: [] };

scenario('P5-03', 'audit SSH : le parc releve s\'affiche', async () => {
    const p = pageAuditSsh();
    p.dernier('/ssh-audit/fleet').repond(reponse(200, { success: true, results: [PARC_RENDU], total: 1 }));
    await laisse();
    const texte = p.rw('audit-ssh-flotte').textContent;
    verifie('le serveur et sa note sont la', texte.includes('srv-a') && texte.includes('65') && texte.includes('2026-12-22'), texte);
    verifie('« aucun serveur releve » n\'est pas dit', ! texte.includes('flotte_vide'), texte);
});

scenario('P5-03', 'audit SSH : temoin — un parc jamais releve le dit', async () => {
    const p = pageAuditSsh();
    p.dernier('/ssh-audit/fleet').repond(reponse(200, { success: true, results: [], total: 0 }));
    await laisse();
    verifie('le vide est dit', p.rw('audit-ssh-flotte').textContent === 'flotte_vide', p.rw('audit-ssh-flotte').textContent);
});

scenario('P5-03', 'audit SSH : une directive auditee n\'est pas dite ignoree, l\'historique porte sa date', async () => {
    const p = pageAuditSsh();
    p.choisit(p.rw('audit-ssh-serveur'), '1');
    p.dernier('/ssh-audit/policies').repond(reponse(200, { success: true, total: 2, policies: [POLITIQUE_RENDUE,
        Object.assign({}, POLITIQUE_RENDUE, { id: 2, directive: 'X11Forwarding', policy: 'ignore', reason: 'poste graphique' })] }));
    p.dernier('/ssh-audit/results').repond(reponse(200, { success: true, results: [RELEVE_RENDU], total: 1 }));
    await laisse();
    const pol = p.rw('audit-ssh-politique').textContent;
    verifie('PermitRootLogin est auditee', pol.includes('PermitRootLoginpolitique_auditee'), pol);
    verifie('X11Forwarding est ignoree', pol.includes('X11Forwardingpolitique_ignoree'), pol);
    const h = p.rw('audit-ssh-historique').textContent;
    verifie('la date du releve est affichee', h.includes('2026-12-22 04:00:00'), h);
});

/* ══ P5-04 : UNE PLANIFICATION « SUR UNE MACHINE » PART EN LISTE ══ */
scenario('P5-04', 'audit SSH : la portee « machines » part en liste JSON', async () => {
    const p = pageAuditSsh(true);
    p.rw('audit-ssh-planif-creer').click();
    p.saisit(p.rw('audit-ssh-planif-nom'), 'nuit');
    p.choisit(p.rw('audit-ssh-planif-portee'), 'machines');
    p.choisit(p.rw('audit-ssh-planif-valeur'), '2');
    p.rw('audit-ssh-planif-valider').click();
    p.rw('audit-ssh-panneau-confirmer').click();
    const post = p.enAttente('/ssh-audit/schedules').find((a) => a.methode === 'POST');
    verifie('la requete part', !! post);
    if (! post) { return; }
    verifie('target_value est une liste', post.corps.target_value === '[2]', JSON.stringify(post.corps));
    post.repond(reponse(200, { success: true, message: 'Planification creee', next_run: '2026-12-23T03:00:00+00:00' }));
    await laisse();
    verifie('la creation se voit', visible(p.rw('audit-ssh-planif-message'))
        && p.rw('audit-ssh-planif-message').textContent.startsWith('planif_creee'), p.rw('audit-ssh-planif-message').textContent);
});

scenario('P5-04', 'audit SSH : une ancienne ligne « 3 » compte pour une machine, une illisible se dit', async () => {
    const p = pageAuditSsh(true);
    p.dernier('/ssh-audit/schedules').repond(reponse(200, { success: true, schedules: [
        Object.assign({}, PLANIF_RENDUE, { target_value: '3' }),
        Object.assign({}, PLANIF_RENDUE, { id: 5, name: 'casse', target_value: 'pas du json' })] }));
    await laisse();
    const texte = p.rw('audit-ssh-planifs').textContent;
    verifie('l\'ancienne ligne vise une machine', /planif_cible_machines/.test(texte), texte);
    verifie('l\'illisible se dit', texte.includes('planif_cible_inconnue'), texte);
});

/* ══ P5-09 : UN MESSAGE DE PLANIFICATION SE VOIT ══ */
const PLANIF_RENDUE = { id: 4, name: 'nuit', enabled: 1, target_type: 'machines', target_value: '[1]',
    cron_expression: '0 3 * * *', last_run: null, next_run: '2026-12-23T03:00:00+00:00', created_by: 1, created_at: '2026-12-01T10:00:00+00:00' };

function visible(noeud) {
    for (let n = noeud; n; n = n.parentNode) { if (n.hidden) { return false; } }
    return true;
}

scenario('P5-09', 'audit SSH : un echec de suppression se voit, formulaire ferme', async () => {
    const p = pageAuditSsh(true);
    p.dernier('/ssh-audit/schedules').repond(reponse(200, { success: true, schedules: [PLANIF_RENDUE] }));
    await laisse();
    p.rw('audit-ssh-planif-supprimer').click();
    p.rw('audit-ssh-panneau-confirmer').click();
    p.dernier('/ssh-audit/schedules/4').repond(reponse(500, { success: false, message: 'Erreur interne' }));
    await laisse();
    const m = p.rw('audit-ssh-planif-message');
    verifie('temoin : le message est ecrit', m.textContent.startsWith('planif_suppr_echec'), m.textContent);
    verifie('il est visible', visible(m));
});

scenario('P5-09', 'audit SSH : une suppression coupee sur delai dit « issue inconnue » et relit la liste', async () => {
    const p = pageAuditSsh(true);
    p.dernier('/ssh-audit/schedules').repond(reponse(200, { success: true, schedules: [PLANIF_RENDUE] }));
    await laisse();
    p.rw('audit-ssh-planif-supprimer').click();
    p.rw('audit-ssh-panneau-confirmer').click();
    p.dernier('/ssh-audit/schedules/4').repond(reponse(504, { success: false, incertain: true, message: 'delai' }));
    await laisse();
    verifie('l\'issue est inconnue', p.rw('audit-ssh-planif-message').textContent === 'issue_inconnue',
        p.rw('audit-ssh-planif-message').textContent);
    verifie('la liste est relue', p.enAttente('/ssh-audit/schedules').length === 1);
});

scenario('L6-20', 'audit SSH : la planification sur une machine nomme la machine dans le panneau', async () => {
    const p = pageAuditSsh(true);
    p.rw('audit-ssh-planif-creer').click();
    p.saisit(p.rw('audit-ssh-planif-nom'), 'nuit');
    p.choisit(p.rw('audit-ssh-planif-portee'), 'machines');
    p.choisit(p.rw('audit-ssh-planif-valeur'), '2');
    p.rw('audit-ssh-planif-valider').click();
    const effets = p.rw('audit-ssh-panneau-effets').textContent;
    verifie('temoin : le panneau est ouvert', ! p.rw('audit-ssh-panneau').hidden);
    verifie('il nomme srv-b', effets.includes('srv-b'), effets);
});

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

for (const [geste, route, titre] of [['relever', '/ssh-audit/scan', 'releve'], ['config', '/ssh-audit/config', 'lecture de config']]) {
    scenario('L6-08', `audit SSH : ${titre} — le serveur change panneau ouvert, rien ne part vers B`, async () => {
        const p = pageAuditSsh();
        p.choisit(p.rw('audit-ssh-serveur'), '1');
        await laisse();
        p.rw('audit-ssh-' + geste).click();
        verifie('temoin : le panneau nomme srv-a', p.rw('audit-ssh-panneau-effets').textContent.includes('srv-a'),
            p.rw('audit-ssh-panneau-effets').textContent);
        p.choisit(p.rw('audit-ssh-serveur'), '2');
        await laisse();
        p.rw('audit-ssh-panneau-confirmer').click();
        await laisse();
        const vers2 = p.appels.filter((a) => a.url.endsWith(route) && a.corps && a.corps.machine_id === 2);
        verifie('aucune requete vers B sous un panneau qui nommait A', vers2.length === 0, vers2.length);
        verifie('le panneau s\'est referme au changement de serveur', p.rw('audit-ssh-panneau').hidden);
    });

    scenario('L6-08', `audit SSH : ${titre} — temoin, la machine nommee part`, async () => {
        const p = pageAuditSsh();
        p.choisit(p.rw('audit-ssh-serveur'), '1');
        await laisse();
        p.rw('audit-ssh-' + geste).click();
        p.rw('audit-ssh-panneau-confirmer').click();
        await laisse();
        const e = p.dernier(route);
        verifie('la requete vise srv-a', !! e && e.corps.machine_id === 1, e && JSON.stringify(e.corps));
    });
}

scenario('L6-19', 'audit SSH : un double clic sur « Suspendre » n\'envoie qu\'une bascule', async () => {
    const p = pageAuditSsh();
    const liste = p.dernier('/ssh-audit/schedules');
    verifie('temoin : la page lit les planifications', !! liste);
    if (! liste) { return; }
    liste.repond(reponse(200, { success: true, schedules: [{ id: 4, name: 'nuit', enabled: true, target_type: 'all',
        cron_expression: '0 3 * * *', next_run: '2026-12-23 03:00' }] }));
    await laisse();
    const b = p.rw('audit-ssh-planif-suspendre');
    verifie('temoin : le bouton « Suspendre » est rendu', !! b);
    if (! b) { return; }
    b.click();
    b.click();
    await laisse();
    verifie('une seule bascule part', p.enAttente('/ssh-audit/schedules/4/toggle').length === 1,
        p.enAttente('/ssh-audit/schedules/4/toggle').length);
});

/* ═══ JS-8 — la confirmation envoie ce que le panneau a annonce ════════════ */

/** Les phrases d'issue : composees par le script (`'issue_' + geste`), le banc les pose donc nommement. */
const PHRASES_POLITIQUES = Object.fromEntries(['issue_deploy_ok', 'issue_deploy_echec', 'issue_remove_ok', 'issue_remove_echec',
    'issue_rollback_ok', 'issue_rollback_echec', 'issue_audit_ok', 'issue_audit_absent', 'issue_audit_vide',
    'issue_audit_echec', 'issue_audit_inconnue', 'issue_inconnue'].map((c) => [c, c + ' :compte@:machine :chemin']));

function pagePolitiques(extra) {
    return page(`
        ${extra || ''}
        ${ilot('politiques-libelles', libellesDe('politiques.js', { portee: { borne: 'borne', root_all: 'root' }, aide: {},
            portee_borne: 'portee_borne', portee_root: 'portee_root', ...PHRASES_POLITIQUES }))}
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
        <p data-rw="politique-annonce"></p>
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

function pageSftp(extra) {
    return page(`
        ${extra || ''}
        ${ilot('sftp-libelles', libellesDe('acces-sftp.js', PHRASES_POLITIQUES))}
        <form data-rw="sftp-form" data-machine="2" data-compte="9" data-nom-machine="srv-b" data-nom-compte="alice">
            <input data-rw="sftp-chroot" value="/srv/sftp"><input data-rw="sftp-working" value="">
            <label><input type="checkbox" name="allow_shell" data-effet="ouvre"><span data-rw="sftp-titre-shell">shell</span></label>
            <button type="button" data-rw="sftp-deployer">d</button><button type="button" data-rw="sftp-auditer">a</button><button type="button" data-rw="sftp-retirer">r</button>
        </form>
        <div data-rw="sftp-panneau" hidden><h2 data-rw="sftp-panneau-titre"></h2>
            <p data-rw="sftp-panneau-texte"></p><p data-rw="sftp-panneau-detail"></p>
            <button data-rw="sftp-confirmer">ok</button><button data-rw="sftp-annuler">non</button></div>
        <p data-rw="sftp-annonce"></p>
        <div data-rw="sftp-resultat" hidden><pre data-rw="sftp-sortie"></pre></div>`, 'acces-sftp.js');
}

/* ── L6-20 : permissions — le prereglage sudo ne part pas au seul `change` ── */

function pagePermissions() {
    return page(`
        ${ilot('perms-libelles', libellesDe('permissions.js'))}
        <p data-rw="perms-annonce"></p>
        <details data-rw="perms-carte-4" data-user-id="4"><summary>alice<span>role</span>
            <span data-rw="perms-resume-droits"></span><span data-rw="perms-resume-machines"></span></summary>
            <ul><li data-preset="none"><label for="acces-2-4">srv-b</label>
                <select id="acces-2-4" data-rw="acces-2-4" data-user-id="4" data-machine-id="2" data-actuel="none">
                    <option value="">aucun</option><option value="none" selected>acces sans sudo</option>
                    <option value="all_nopasswd">sudo complet sans mot de passe</option></select></li></ul>
        </details>
        <div data-rw="perms-panneau-stepup" hidden></div>`, ['step-up.js', 'permissions.js']);
}

scenario('L6-20', 'permissions : le prereglage sudo demande une confirmation qui nomme compte, machine et prereglage', async () => {
    const p = pagePermissions();
    p.reponseConfirm = false;
    p.choisit(p.rw('acces-2-4'), 'all_nopasswd');
    await laisse();
    const q = p.confirmations[0] || '';
    verifie('une question est posee', p.confirmations.length === 1);
    verifie('elle nomme le compte, la machine, l\'avant et l\'apres', q.includes('alice') && q.includes('srv-b')
        && q.includes('acces sans sudo') && q.includes('sudo complet sans mot de passe'), q);
    verifie('refusee, rien ne part', p.enAttente('/permissions/4/acces').length === 0);
    verifie('la liste revient a l\'etat confirme', p.rw('acces-2-4').value === 'none', p.rw('acces-2-4').value);
    p.reponseConfirm = true;
    p.choisit(p.rw('acces-2-4'), 'all_nopasswd');
    await laisse();
    const envoi = p.dernier('/permissions/4/acces');
    verifie('temoin : acceptee, le prereglage part', !! envoi && envoi.corps.preset === 'all_nopasswd',
        envoi && JSON.stringify(envoi.corps));
});

/* ── L6-20 : approbations — « Approuver » pose une question qui nomme la demande ── */

scenario('L6-20', 'approbations : approuver demande une confirmation nommee ; refusee, rien ne part', async () => {
    const p = page(FIXTURES_JS9['approbations.js'](), 'approbations.js');
    p.dernier('/approvals').repond(reponse(200, { success: true, approvals: [{ id: 12, status: 'pending', is_own: false,
        action_type: 'deploy_key', target: 'alice', machine_name: 'srv-b', requester: 'bob' }],
        requests: [{ id: 12, status: 'pending', is_own: false,
        action_type: 'deploy_key', target: 'alice', machine_name: 'srv-b', requester: 'bob' }] }));
    await laisse();
    const bouton = [...p.q('#appr-tbody').querySelectorAll('button')].find((b) => b.textContent === 'approve');
    verifie('temoin : le bouton « Approuver » est rendu', !! bouton);
    if (! bouton) { return; }
    p.reponseConfirm = false;
    bouton.click();
    await laisse();
    const q = p.confirmations[0] || '';
    verifie('la question nomme action, cible, machine et demandeur',
        ['deploy_key', 'alice', 'srv-b', 'bob'].every((x) => q.includes(x)), q);
    verifie('refusee, rien ne part', p.appels.filter((a) => a.methode === 'POST').length === 0);
    p.reponseConfirm = true;
    bouton.click();
    await laisse();
    verifie('temoin : acceptee, la decision part', p.enAttente('/approvals/12/approve').length === 1);
});

/* ── L6-20 : comptes — sudo global, suspension, role et mot de passe nomment le compte ── */

function pageComptes() {
    return page(`
        ${ilot('comptes-libelles', libellesDe('comptes.js'))}
        <p data-rw="comptes-annonce"></p><div data-rw="comptes-secret"></div>
        <table><tbody><tr data-rw="compte-ligne-7"><td>alice</td><td>
            <select id="role-7" data-rw="compte-role-7" data-id="7" data-precedent="1">
                <option value="1" selected>utilisateur</option><option value="2">administrateur</option></select>
            <input data-rw="compte-mdp" data-id="7">
            <button data-rw="compte-mdp-generer-7" data-id="7">Generer</button>
            <button data-rw="compte-activite-7" data-id="7" data-actif="0">Suspendre</button>
            <button data-rw="compte-sudo-7" data-id="7" data-sudo="1">Donner le sudo global</button>
            <button data-rw="compte-supprimer-7" data-id="7" data-nom="alice">Supprimer</button>
            <button data-rw="compte-lien-7" data-id="7">Envoyer un lien</button>
            <button data-rw="compte-totp-7" data-id="7" data-nom="alice">Reinitialiser le 2FA</button>
        </td></tr></tbody></table>
        <div data-rw="comptes-panneau-totp" hidden><p data-rw="comptes-panneau-totp-texte"></p>
            <button data-rw="comptes-totp-confirmer">oui</button><button data-rw="comptes-totp-annuler">non</button></div>
        <div data-rw="comptes-panneau-suppression" hidden><p data-rw="comptes-suppression-texte"></p>
            <p data-rw="comptes-suppression-detail"></p><p data-rw="comptes-suppression-consigne"></p>
            <input data-rw="comptes-suppression-saisie"><button data-rw="comptes-suppression-confirmer" disabled>ok</button>
            <button data-rw="comptes-suppression-anonymiser">anonymiser</button>
            <button data-rw="comptes-suppression-annuler">non</button></div>
        <div data-rw="comptes-panneau-stepup" hidden><input data-rw="comptes-stepup-code">
            <button data-rw="comptes-stepup-valider">valider</button><button data-rw="comptes-stepup-annuler">annuler</button></div>`, ['step-up.js', 'comptes.js']);
}

for (const [geste, joue, route, attendu] of [
    ['sudo global', (p) => p.rw('compte-sudo-7').click(), '/comptes/7/sudo', 'Donner le sudo global'],
    ['suspension', (p) => p.rw('compte-activite-7').click(), '/comptes/7/activite', 'Suspendre'],
    ['mot de passe genere', (p) => p.rw('compte-mdp-generer-7').click(), '/comptes/7/mot-de-passe', 'Generer'],
    ['role', (p) => p.choisit(p.rw('compte-role-7'), '2'), '/comptes/7/role', 'utilisateur → administrateur'],
]) {
    scenario('L6-20', `comptes : ${geste} — la question nomme le compte ; refusee, rien ne part`, async () => {
        const p = pageComptes();
        p.reponseConfirm = false;
        joue(p);
        await laisse();
        const q = p.confirmations[0] || '';
        verifie('la question nomme le compte et le geste', q.includes('alice') && q.includes(attendu), q);
        verifie('refusee, rien ne part', p.enAttente(route).length === 0);
        if (geste === 'role') { verifie('le role revient a l\'etat confirme', p.rw('compte-role-7').value === '1'); }
        p.reponseConfirm = true;
        joue(p);
        await laisse();
        verifie('temoin : acceptee, le geste part', p.enAttente(route).length === 1);
    });
}

scenario('L6-19', 'comptes : un double clic sur « supprimer » n\'envoie qu\'un DELETE, et le nom est reverifie', async () => {
    const p = pageComptes();
    p.rw('compte-supprimer-7').click();
    p.dernier('/comptes/7/etat-suppression').repond(reponse(200, { success: true, journaux: 0 }));
    await laisse();
    verifie('temoin : le panneau est ouvert', ! p.rw('comptes-panneau-suppression').hidden);
    p.rw('comptes-suppression-confirmer').disabled = false;
    p.rw('comptes-suppression-confirmer').click();
    await laisse();
    verifie('sans le nom tape, rien ne part', p.enAttente('/comptes/7').filter((a) => a.methode === 'DELETE').length === 0);
    p.saisit(p.rw('comptes-suppression-saisie'), 'alice');
    p.rw('comptes-suppression-confirmer').click();
    p.rw('comptes-suppression-confirmer').click();
    await laisse();
    const del = p.appels.filter((a) => a.methode === 'DELETE');
    verifie('un seul DELETE', del.length === 1, del.length);
});

/* ── L4-04 (lot A) : les gestes de comptes gardes par un step-up ouvrent la saisie et se rejouent ──
 *
 * Le portail du lot A repond `403 { step_up_required: true, action }` sur cinq
 * gestes de cet ecran. Sans branchement, le refus s'affichait comme un echec
 * ordinaire : le geste etait inutilisable. Ici : la saisie s'ouvre, le code
 * part avec l'action NOMMEE par le serveur, et le geste repart avec le MEME
 * corps, sans reposer la question. Temoin : un 403 sans `step_up_required`
 * reste un echec, sans saisie ni rejeu (comportement de main inchange).
 */
const GESTES_STEP_UP_COMPTES = [
    ['mot de passe genere', (p) => p.rw('compte-mdp-generer-7').click(), '/comptes/7/mot-de-passe', 'compte_mot_de_passe', 1],
    ['lien d\'acces', (p) => p.rw('compte-lien-7').click(), '/comptes/7/lien-acces', 'compte_lien_acces', 0],
    ['second facteur', (p) => { p.rw('compte-totp-7').click(); p.rw('comptes-totp-confirmer').click(); },
        '/comptes/7/second-facteur', 'compte_second_facteur', 0],
    ['sudo global (octroi)', (p) => p.rw('compte-sudo-7').click(), '/comptes/7/sudo', 'compte_sudo_global', 1],
    ['role', (p) => p.choisit(p.rw('compte-role-7'), '2'), '/comptes/7/role', 'compte_role', 1],
    ['reactivation', (p) => { p.rw('compte-activite-7').dataset.actif = '1'; p.rw('compte-activite-7').click(); },
        '/comptes/7/activite', 'compte_reactiver', 1],
];

for (const [geste, joue, route, action, questions] of GESTES_STEP_UP_COMPTES) {
    scenario('STEPUP', `comptes : ${geste} — un refus step_up_required ouvre la saisie, et le geste repart avec le code`, async () => {
        const p = pageComptes();
        joue(p);
        await laisse();
        const premier = p.dernier(route);
        verifie('temoin : le geste part', !! premier && ! premier.regle);
        if (! premier) { return; }
        const corps = JSON.stringify(premier.corps);
        premier.repond(reponse(403, { success: false, step_up_required: true, action, message: 'code exige' }));
        await laisse();
        verifie('la saisie du code est ouverte', ! p.rw('comptes-panneau-stepup').hidden);
        verifie('le refus s\'annonce sans etre un echec', p.rw('comptes-annonce').className.includes('attention'),
            p.rw('comptes-annonce').className);
        if (geste === 'role') {
            verifie('en attente, le role montre l\'etat confirme', p.rw('compte-role-7').value === '1', p.rw('compte-role-7').value);
        }
        p.rw('comptes-stepup-code').value = '123456';
        p.rw('comptes-stepup-valider').click();
        await laisse();
        const defi = p.dernier('/profil/step-up');
        verifie('le code part avec l\'action NOMMEE par le serveur', !! defi && defi.corps.action === action
            && defi.corps.code === '123456', defi && JSON.stringify(defi.corps));
        if (! defi) { return; }
        defi.repond(reponse(200, { success: true }));
        await laisse();
        const envois = p.appels.filter((a) => a.url.includes(route));
        verifie('le geste est rejoue une fois', envois.length === 2, envois.length);
        verifie('avec le MEME corps', envois.length === 2 && JSON.stringify(envois[1].corps) === corps,
            envois[1] && JSON.stringify(envois[1].corps));
        verifie('sans reposer la question', p.confirmations.length === questions, p.confirmations.length);
        if (envois.length !== 2) { return; }
        envois[1].repond(reponse(200, { success: true, message: 'fait' }));
        await laisse();
        verifie('le succes est annonce', p.rw('comptes-annonce').textContent === 'fait'
            && p.rw('comptes-annonce').className.includes('ok'), p.rw('comptes-annonce').className);
        if (geste === 'role') {
            verifie('au succes, le role montre la valeur ecrite', p.rw('compte-role-7').value === '2', p.rw('compte-role-7').value);
        }
    });
}

scenario('STEPUP', 'comptes : temoin — un 403 SANS step_up_required reste un echec, sans saisie ni rejeu', async () => {
    const p = pageComptes();
    p.rw('compte-sudo-7').click();
    await laisse();
    p.dernier('/comptes/7/sudo').repond(reponse(403, { success: false, message: 'hors de rang' }));
    await laisse();
    verifie('la saisie du code reste fermee', p.rw('comptes-panneau-stepup').hidden);
    verifie('l\'echec est annonce avec son motif', p.rw('comptes-annonce').textContent === 'hors de rang'
        && p.rw('comptes-annonce').className.includes('echec'), p.rw('comptes-annonce').className);
    verifie('rien n\'est rejoue', p.appels.filter((a) => a.url.includes('/comptes/7/sudo')).length === 1);
});

/** Un geste refuse pour step-up, la saisie ouverte et le code envoye : rend le defi en vol. */
async function codeEnVol(p, prefixe, route, action) {
    p.dernier(route).repond(reponse(403, { success: false, step_up_required: true, action, message: 'code exige' }));
    await laisse();
    p.rw(prefixe + '-stepup-code').value = '123456';
    p.rw(prefixe + '-stepup-valider').click();
    await laisse();
    return p.dernier('/profil/step-up');
}

scenario('P1-08', 'comptes : annuler pendant l\'envoi du code ne rejoue rien et ne leve pas', async () => {
    const p = pageComptes();
    p.rw('compte-sudo-7').click();
    await laisse();
    const defi = await codeEnVol(p, 'comptes', '/comptes/7/sudo', 'compte_sudo_global');
    verifie('temoin : le code est en vol', !! defi && ! defi.regle);
    p.rw('comptes-stepup-annuler').click();
    defi.repond(reponse(200, { success: true }));
    await laisse();
    verifie('le geste annule n\'est pas rejoue', p.appels.filter((a) => a.url.includes('/comptes/7/sudo')).length === 1);
});

scenario('P1-08', 'comptes : le code donne pour un geste n\'en rejoue pas un autre', async () => {
    const p = pageComptes();
    p.rw('compte-sudo-7').click();
    await laisse();
    const defi = await codeEnVol(p, 'comptes', '/comptes/7/sudo', 'compte_sudo_global');
    p.rw('compte-lien-7').click();
    await laisse();
    p.dernier('/comptes/7/lien-acces').repond(
        reponse(403, { success: false, step_up_required: true, action: 'compte_lien_acces', message: 'code exige' }));
    await laisse();
    defi.repond(reponse(200, { success: true }));
    await laisse();
    verifie('le second geste attend son propre code', p.appels.filter((a) => a.url.includes('/lien-acces')).length === 1);
    verifie('sa saisie reste ouverte', ! p.rw('comptes-panneau-stepup').hidden);
});

scenario('P1-08', 'permissions : annuler pendant l\'envoi du code ne rejoue rien et ne leve pas', async () => {
    const p = pagePermissionsCles();
    const c = p.rw('cle-5-2');
    c.checked = true;
    c.dispatchEvent(p.evenement('change'));
    await laisse();
    const defi = await codeEnVol(p, 'perms', '/permissions/4/cles/5', 'cle_ssh_basculer');
    p.rw('perms-stepup-annuler').click();
    defi.repond(reponse(200, { success: true }));
    await laisse();
    verifie('la pose annulee n\'est pas rejouee', p.appels.filter((a) => a.url.includes('/permissions/4/cles/5')).length === 1);
});

function pagePermissionsCles() {
    return page(`
        ${ilot('perms-libelles', libellesDe('permissions.js'))}
        <p data-rw="perms-annonce"></p>
        <details><summary>0/1</summary>
            <input type="checkbox" data-rw="cle-5-2" data-user-id="4" data-cle-id="5" data-cle-machine="2"></details>
        <div data-rw="perms-panneau-stepup" hidden><input data-rw="perms-stepup-code">
            <button data-rw="perms-stepup-valider">valider</button><button data-rw="perms-stepup-annuler">annuler</button></div>`,
    ['step-up.js', 'permissions.js']);
}

scenario('STEPUP', 'permissions : poser une cle — un refus step_up_required ouvre la saisie, la pose repart avec le code', async () => {
    const p = pagePermissionsCles();
    const c = p.rw('cle-5-2');
    c.checked = true;
    c.dispatchEvent(p.evenement('change'));
    await laisse();
    const premier = p.dernier('/permissions/4/cles/5');
    verifie('temoin : la pose part', !! premier && premier.corps.value === 1, premier && JSON.stringify(premier.corps));
    if (! premier) { return; }
    premier.repond(reponse(403, { success: false, step_up_required: true, action: 'cle_ssh_basculer', message: 'code exige' }));
    await laisse();
    verifie('la saisie du code est ouverte', ! p.rw('perms-panneau-stepup').hidden);
    verifie('en attente, la case montre l\'etat confirme', c.checked === false);
    p.rw('perms-stepup-code').value = '123456';
    p.rw('perms-stepup-valider').click();
    await laisse();
    const defi = p.dernier('/profil/step-up');
    verifie('le code part avec l\'action nommee', !! defi && defi.corps.action === 'cle_ssh_basculer', defi && JSON.stringify(defi.corps));
    if (! defi) { return; }
    defi.repond(reponse(200, { success: true }));
    await laisse();
    const envois = p.appels.filter((a) => a.url.includes('/permissions/4/cles/5'));
    verifie('la pose est rejouee, meme corps', envois.length === 2
        && JSON.stringify(envois[1].corps) === JSON.stringify(premier.corps), envois.length);
    if (envois.length !== 2) { return; }
    envois[1].repond(reponse(200, { success: true, actif: true, message: 'posee' }));
    await laisse();
    verifie('la case prend l\'etat ecrit', c.checked === true);
});

scenario('STEPUP', 'permissions : temoin — retirer une cle refuse sans step_up_required reste un echec, sans saisie', async () => {
    const p = pagePermissionsCles();
    const c = p.rw('cle-5-2');
    c.checked = false;
    c.dispatchEvent(p.evenement('change'));
    await laisse();
    p.dernier('/permissions/4/cles/5').repond(reponse(403, { success: false, message: 'hors de rang' }));
    await laisse();
    verifie('la saisie reste fermee', p.rw('perms-panneau-stepup').hidden);
    verifie('l\'echec est annonce', p.rw('perms-annonce').textContent === 'hors de rang');
    verifie('rien n\'est rejoue', p.appels.filter((a) => a.url.includes('/permissions/4/cles/5')).length === 1);
});

/* ── Audit n°3, P1-01 : ChatOps — on associe SON compte, avec un code ── */

/** Le panneau rendu par `composants/step-up.blade.php`. */
function panneauStepUp(prefixe) {
    return `<div data-rw="${prefixe}-panneau-stepup" hidden><input data-rw="${prefixe}-stepup-code">
        <button data-rw="${prefixe}-stepup-valider">valider</button><button data-rw="${prefixe}-stepup-annuler">annuler</button></div>`;
}

function pageChatops() {
    return page(`
        ${ilot('chatops-libelles', libellesDe('chatops.js'))}
        <span data-rw="chatops-etat"></span>
        <select data-rw="chatops-plateforme"><option value="slack" selected>Slack</option></select>
        <input data-rw="chatops-chatid"><input data-rw="chatops-etiquette"><button data-rw="chatops-ajouter">+</button>
        <table><tbody data-rw="chatops-corps"></tbody></table><p data-rw="chatops-message"></p>
        ${panneauStepUp('chatops')}`, ['step-up.js', 'chatops.js']);
}

scenario('P1-01', 'chatops : associer demande le code puis repart tel quel, sans nommer de compte', async () => {
    const p = pageChatops();
    p.dernier('/chatops/users').repond(reponse(200, { success: true, enabled: true, mappings: [] }));
    await laisse();
    p.saisit(p.rw('chatops-chatid'), 'U-MOI');
    p.rw('chatops-ajouter').click();
    await laisse();
    const premier = p.dernier('/chatops/users');
    verifie('l\'envoi ne nomme aucun compte', premier.methode === 'POST' && premier.corps.chat_user_id === 'U-MOI'
        && premier.corps.user_id === undefined, JSON.stringify(premier.corps));
    premier.repond(reponse(403, { success: false, step_up_required: true, action: 'chatops_associer', message: 'code exige' }));
    await laisse();
    verifie('la saisie du code est ouverte', ! p.rw('chatops-panneau-stepup').hidden);
    p.rw('chatops-stepup-code').value = '123456';
    p.rw('chatops-stepup-valider').click();
    await laisse();
    const defi = p.dernier('/profil/step-up');
    verifie('le code part avec l\'action nommee', defi && defi.corps.action === 'chatops_associer');
    if (! defi) { return; }
    defi.repond(reponse(200, { success: true }));
    await laisse();
    const envois = p.appels.filter((a) => a.methode === 'POST' && a.url.includes('/chatops/users'));
    verifie('le geste est rejoue avec le meme corps', envois.length === 2
        && JSON.stringify(envois[1].corps) === JSON.stringify(premier.corps), envois.length);
});

scenario('P1-01', 'chatops : seul le titulaire confirme, et on ne retire que ce qu\'on peut retirer', async () => {
    const p = pageChatops();
    const ligne = (chat, plus) => Object.assign({ platform: 'slack', chat_user_id: chat, user_id: 1, user_name: 'x', label: '' }, plus);
    p.dernier('/chatops/users').repond(reponse(200, { success: true, enabled: true, mappings: [
        ligne('U-MOI', { a_moi: true, confirmee: false, retirable: true }),
        ligne('U-AUTRE', { a_moi: false, confirmee: false, retirable: false }),
        ligne('U-OK', { a_moi: false, confirmee: true, retirable: true }),
    ] }));
    await laisse();
    const lignes = [...p.rw('chatops-corps').querySelectorAll('tr')];
    const boutons = (n) => [...lignes[n].querySelectorAll('button')].map((b) => b.dataset.rw).join(',');
    verifie('la mienne : confirmer et retirer', boutons(0) === 'chatops-confirmer-mienne,chatops-supprimer', boutons(0));
    verifie('celle d\'un autre, hors de rang : rien', boutons(1) === '', boutons(1));
    verifie('active et retirable : retirer seulement', boutons(2) === 'chatops-supprimer', boutons(2));
    lignes[0].querySelectorAll('button')[0].click();
    await laisse();
    const envoi = p.dernier('/chatops/users');
    verifie('confirmer renvoie l\'identifiant de la ligne', envoi.methode === 'POST' && envoi.corps.chat_user_id === 'U-MOI');
});

/* ── Audit n°3, P1-03 : creer un administrateur, importer, creer une cle, accorder pour un temps ── */

const FORMULAIRE_IMPORT = `<form action="/comptes/importer" data-rw="comptes-import-formulaire">
    <input type="file" name="fichier"><button type="submit">Importer</button></form>`;

/** Compte les envois ORDINAIRES du formulaire : ce sont eux qui font le geste. */
function espionneEnvoi(formulaire) {
    const envois = [];
    formulaire.submit = () => envois.push(formulaire.querySelector('[type="file"]')?.fichier ?? true);
    return envois;
}

async function soumet(p, formulaire) {
    const ev = p.evenement('submit');
    formulaire.dispatchEvent(ev);
    await laisse();
    return ev;
}

scenario('P1-03', 'comptes : un import privilegie demande le code, puis part avec le MEME fichier', async () => {
    const p = page(`${ilot('comptes-libelles', libellesDe('comptes.js'))}<p data-rw="comptes-annonce"></p>
        ${FORMULAIRE_IMPORT}${panneauStepUp('comptes')}`, ['step-up.js', 'comptes.js']);
    const f = p.rw('comptes-import-formulaire');
    f.querySelector('[type="file"]').fichier = 'comptes.csv';
    const envois = espionneEnvoi(f);
    const ev = await soumet(p, f);
    verifie('l\'envoi natif est retenu', ev.defaultPrevented === true);
    const essai = p.dernier('/comptes/importer');
    verifie('la verification porte le fichier et ne demande rien d\'autre qu\'un avis',
        essai && essai.corps.entrees.fichier === 'comptes.csv' && essai.corps.entrees.verifier_code === '1');
    const defi = await codeEnVol(p, 'comptes', '/comptes/importer', 'compte_importer');
    verifie('la saisie du code est ouverte', ! p.rw('comptes-panneau-stepup').hidden);
    verifie('rien n\'est encore parti', envois.length === 0);
    defi.repond(reponse(200, { success: true }));
    await laisse();
    p.dernier('/comptes/importer').repond(reponse(200, { success: true }));
    await laisse();
    verifie('le formulaire part une fois, avec son fichier', envois.length === 1 && envois[0] === 'comptes.csv', JSON.stringify(envois));
});

scenario('P1-03', 'comptes : temoin — un import ordinaire part sans saisie', async () => {
    const p = page(`${ilot('comptes-libelles', libellesDe('comptes.js'))}<p data-rw="comptes-annonce"></p>
        ${FORMULAIRE_IMPORT}${panneauStepUp('comptes')}`, ['step-up.js', 'comptes.js']);
    const f = p.rw('comptes-import-formulaire');
    const envois = espionneEnvoi(f);
    await soumet(p, f);
    p.dernier('/comptes/importer').repond(reponse(200, { success: true }));
    await laisse();
    verifie('le formulaire est parti', envois.length === 1);
    verifie('aucun code n\'est demande', p.rw('comptes-panneau-stepup').hidden);
});

scenario('P1-03', 'cles d\'API : reseau coupe pendant la verification — rien ne part, et l\'ecran le dit', async () => {
    const p = page(`<p data-rw="cles-annonce"></p><form action="/cles-api" data-rw="cle-api-form"><input name="nom">
        <button type="submit">Creer</button></form>${ilot('cles-stepup-libelles', { sans_reponse: traduit('step_up.sans_reponse') })}
        ${panneauStepUp('cles')}`, ['step-up.js', 'cles-api.js']);
    const f = p.rw('cle-api-form');
    const envois = espionneEnvoi(f);
    await soumet(p, f);
    p.dernier('/cles-api').rejette();
    await laisse();
    verifie('rien ne part', envois.length === 0);
    verifie('l\'ecran le dit', /Rien n'a été envoyé/.test(p.rw('cles-annonce').textContent), p.rw('cles-annonce').textContent);
    verifie('le bouton revient', f.querySelector('[type="submit"]').disabled === false);
});

function pagePermissionTemporaire() {
    return page(`${ilot('perms-libelles', libellesDe('permissions.js'))}<p data-rw="perms-annonce"></p>
        <select data-rw="temp-compte"><option value="4" selected>alice</option></select>
        <select data-rw="temp-permission"><option value="can_deploy_keys" selected>x</option></select>
        <select data-rw="temp-duree"><option value="24" selected>24</option></select><input data-rw="temp-raison">
        <button data-rw="temp-accorder">Accorder</button><p data-rw="temp-etat"></p>${panneauStepUp('perms')}`,
    ['step-up.js', 'permissions.js']);
}

scenario('P1-03', 'permissions : un octroi temporaire demande le code puis repart avec les memes valeurs', async () => {
    const p = pagePermissionTemporaire();
    p.rw('temp-accorder').click();
    await laisse();
    const premier = p.dernier('/admin/temp_permissions');
    const defi = await codeEnVol(p, 'perms', '/admin/temp_permissions', 'permission_temporaire');
    verifie('le code part avec l\'action nommee', defi && defi.corps.action === 'permission_temporaire');
    if (! defi) { return; }
    defi.repond(reponse(200, { success: true }));
    await laisse();
    const envois = p.appels.filter((a) => a.url.includes('/admin/temp_permissions'));
    verifie('l\'octroi repart, meme corps', envois.length === 2
        && JSON.stringify(envois[1].corps) === JSON.stringify(premier.corps), envois.length);
    if (envois.length !== 2) { return; }
    envois[1].repond(reponse(200, { success: true }));
    await laisse();
    verifie('la page se recharge', p.rechargements === 1);
});

scenario('P1-03', 'permissions : l\'issue inconnue d\'un octroi n\'est pas un echec', async () => {
    const p = pagePermissionTemporaire();
    p.rw('temp-accorder').click();
    await laisse();
    p.dernier('/admin/temp_permissions').repond(reponse(504, { success: false, incertain: true, message: 'x' }));
    await laisse();
    verifie('l\'ecran dit que le changement a pu avoir lieu', p.rw('temp-etat').textContent === 'err_incertain',
        p.rw('temp-etat').textContent);
});

/* ── L6-22 et L6-23 : comptes distants — le verdict nomme son compte, un refus garde son motif ── */

function pageDistants() {
    return page(`
        ${ilot('distants-libelles', libellesDe('comptes-distants.js'))}
        <select data-rw="distants-geste-compte"><option value="">--</option>
            <option value="alice">alice</option><option value="bob">bob</option></select>
        <button data-rw="distant-retirer-cles">Effacer ses cles</button><button data-rw="distant-sshd">sshd</button>
        <button data-rw="distant-supprimer">Supprimer le compte</button>
        <p data-rw="distant-geste-etat"></p>
        <div data-rw="distant-panneau" data-machine="3" data-nom-machine="srv-c" hidden>
            <h2 data-rw="distant-panneau-titre"></h2><p data-rw="distant-panneau-texte"></p>
            <button data-rw="distant-annuler">non</button><button data-rw="distant-confirmer">oui</button></div>`,
    'comptes-distants.js');
}

function gesteDistant(p, compte, bouton) {
    p.choisit(p.rw('distants-geste-compte'), compte);
    p.rw(bouton).click();
}

scenario('L6-22', 'comptes distants : la reponse du geste sur alice ne referme pas le panneau de bob', async () => {
    const p = pageDistants();
    gesteDistant(p, 'alice', 'distant-retirer-cles');
    p.rw('distant-confirmer').click();
    const a = p.dernier('/remove_user_keys');
    verifie('temoin : le geste sur alice part', !! a && a.corps.username === 'alice');
    gesteDistant(p, 'bob', 'distant-supprimer');
    a.repond(reponse(200, { success: true }));
    await laisse();
    verifie('le panneau de bob reste ouvert', ! p.rw('distant-panneau').hidden);
    const dit = p.rw('distant-geste-etat').textContent;
    verifie('le verdict nomme alice', dit === 'alice — geste_fait', dit);
    p.rw('distant-confirmer').click();
    await laisse();
    const b = p.dernier('/delete_remote_user');
    verifie('la confirmation vise bob', !! b && b.corps.username === 'bob', b && JSON.stringify(b.corps));
});

scenario('L6-23', 'comptes distants : un refus garde son motif, une reponse perdue n\'est pas dite « n\'a pas abouti »', async () => {
    const p = pageDistants();
    gesteDistant(p, 'alice', 'distant-sshd');
    p.rw('distant-confirmer').click();
    p.dernier('/sshd_allow_user').repond(reponse(403, { success: false, message: 'role insuffisant' }));
    await laisse();
    let dit = p.rw('distant-geste-etat').textContent;
    verifie('le refus porte son motif', dit === 'alice — geste_echec role insuffisant', dit);
    gesteDistant(p, 'alice', 'distant-sshd');
    p.rw('distant-confirmer').click();
    p.dernier('/sshd_allow_user').repond(reponse(502, '<html>passerelle</html>'));
    await laisse();
    dit = p.rw('distant-geste-etat').textContent;
    verifie('une reponse illisible est dite incertaine', dit === 'alice — geste_incertain', dit);
});

for (const [code, attendu] of [['nom_reserve', 'motif_nom_reserve'], ['constructor', 'motif_inconnu'], ['temoin-inconnu', 'motif_inconnu']]) {
    scenario('LOT-C', `comptes distants : le motif « ${code} » se dit « ${attendu} »`, async () => {
        const p = page(`
            ${ilot('distants-libelles', libellesDe('comptes-distants.js', { illisibles_texte: '{liste}' }))}
            <button data-rw="distants-scanner" data-machine="3">scanner</button>
            <p data-rw="distants-scan-etat"></p><div data-rw="distants-illisibles" hidden></div>`, 'comptes-distants.js');
        p.rw('distants-scanner').click();
        p.dernier('/scan_server_users').repond(reponse(200, { success: true, invalides_count: 1,
            users: [{ username: 'ALL', nom_valide: false, motif_invalide: code }] }));
        await laisse();
        const t = p.rw('distants-illisibles').textContent;
        verifie('le motif est traduit', t.includes('ALL (' + attendu + ')'), t);
    });
}

scenario('P2-04', 'comptes distants : la passerelle a coupe — issue inconnue pour les gestes et pour le scan', async () => {
    const coupure = () => reponse(504, { success: false, incertain: true, message: 'x' });
    const p = pageDistants();
    p.rw('distants-geste-compte').value = 'alice';
    p.rw('distant-supprimer').click();
    p.rw('distant-confirmer').click();
    p.dernier('/delete_remote_user').repond(coupure());
    await laisse();
    verifie('la suppression n\'est pas dite echouee', p.rw('distant-geste-etat').textContent === 'alice — geste_incertain', p.rw('distant-geste-etat').textContent);

    const scan = async (rep) => {
        const q = page(`${ilot('distants-libelles', libellesDe('comptes-distants.js'))}
            <button data-rw="distants-scanner" data-machine="3">scanner</button>
            <p data-rw="distants-scan-etat"></p><div data-rw="distants-illisibles" hidden></div>`, 'comptes-distants.js');
        q.rw('distants-scanner').click();
        q.dernier('/scan_server_users').repond(rep);
        await laisse();
        return q.rw('distants-scan-etat').textContent;
    };
    verifie('le scan non plus', await scan(coupure()) === 'scan_incertain');
    verifie('temoin : un scan refuse garde son motif', await scan(reponse(502, { success: false, message: 'injoignable' })) === 'scan_echec injoignable');
});

scenario('P2-03', 'comptes distants : un nom reserve garde les gestes qui retirent, pas celui qui pose', async () => {
    const LONG = 'x'.repeat(33);
    const p = page(`
        ${ilot('distants-libelles', libellesDe('comptes-distants.js', { url_inventaire: '/api/gateway/server_users_inventory', reserves_texte: 'R:{liste}', illisibles_texte: 'I:{nombre}:{liste}' }))}
        <button data-rw="distants-scanner" data-machine="3">scanner</button>
        <div data-rw="distants-illisibles" hidden></div><p data-rw="distants-reserves"></p>
        <table><tbody>
            <tr data-rw="distant-ligne" data-username="DEV"><td><span data-rw="distant-statut">gere</span></td></tr>
            <tr data-rw="distant-ligne" data-username="${LONG}"><td><span data-rw="distant-statut">gere</span></td></tr></tbody></table>
        <select data-rw="distants-geste-compte"><option value="">--</option>
            <option value="alice">alice</option><option value="DEV">DEV</option><option value="${LONG}">long</option></select>
        <button data-rw="distant-retirer-cles">Effacer</button><button data-rw="distant-sshd">sshd</button>
        <button data-rw="distant-supprimer">Supprimer</button><p data-rw="distant-geste-etat"></p>
        <div data-rw="distant-panneau" data-machine="3" data-nom-machine="srv-c" hidden>
            <h2 data-rw="distant-panneau-titre"></h2><p data-rw="distant-panneau-texte"></p>
            <button data-rw="distant-annuler">non</button><button data-rw="distant-confirmer">oui</button></div>`,
    'comptes-distants.js');
    p.dernier('/server_users_inventory').repond(reponse(200, { success: true, invalides_count: 1, comptes: [
        { username: 'alice', nom_valide: true, retrait_possible: true, motif_invalide: null },
        { username: 'DEV', nom_valide: false, retrait_possible: true, motif_invalide: 'nom_reserve' },
        { username: LONG, nom_valide: false, retrait_possible: false, motif_invalide: 'trop_long' }] }));
    await laisse();
    verifie('DEV est annonce a part', p.rw('distants-reserves').textContent === 'R:DEV', p.rw('distants-reserves').textContent);
    const ill = p.rw('distants-illisibles').textContent;
    verifie('seul le nom trop long est dit illisible', ill.includes('I:1:' + LONG + ' (') && ! ill.includes('DEV'), ill);
    const choix = [...p.document.querySelectorAll('[data-rw="distants-geste-compte"] option')].map((o) => o.value);
    verifie('DEV reste proposable, le nom trop long non', JSON.stringify(choix) === '["","alice","DEV"]', JSON.stringify(choix));
    gesteDistant(p, 'DEV', 'distant-sshd');
    verifie('autoriser dans sshd ne s\'ouvre pas', p.rw('distant-panneau').hidden
        && p.rw('distant-geste-etat').textContent === 'geste_reserve', p.rw('distant-geste-etat').textContent);
    gesteDistant(p, 'DEV', 'distant-supprimer');
    p.rw('distant-confirmer').click();
    const a = p.dernier('/delete_remote_user');
    verifie('la suppression part sur DEV', !! a && a.corps.username === 'DEV', a && JSON.stringify(a.corps));
});

scenario('L6-19', 'comptes distants : un double clic sur « confirmer » n\'envoie qu\'un geste', async () => {
    const p = pageDistants();
    gesteDistant(p, 'alice', 'distant-supprimer');
    const c = p.rw('distant-confirmer');
    c.click();
    c.disabled = false;
    c.click();
    await laisse();
    verifie('un seul userdel', p.appels.filter((a) => a.url.endsWith('/delete_remote_user')).length === 1,
        p.appels.filter((a) => a.url.endsWith('/delete_remote_user')).length);
});

/* ── L6-23 : permissions et cles distantes — une reponse sans verdict n'est pas un etat certain ── */

scenario('L6-23', 'permissions : une page de connexion rendue a une pose de cle n\'est pas « rien n\'a ete modifie »', async () => {
    const p = pagePermissionsCles();
    const c = p.rw('cle-5-2');
    c.checked = true;
    c.dispatchEvent(p.evenement('change'));
    await laisse();
    p.dernier('/permissions/4/cles/5').repond(pageDeConnexion());
    await laisse();
    verifie('l\'issue est dite incertaine', p.rw('perms-annonce').textContent === 'err_incertain'
        && p.rw('perms-annonce').className.includes('attention'), p.rw('perms-annonce').textContent);
});

scenario('L6-23', 'permissions : temoin — un refus motive reste un echec avec son motif', async () => {
    const p = pagePermissionsCles();
    const c = p.rw('cle-5-2');
    c.checked = true;
    c.dispatchEvent(p.evenement('change'));
    await laisse();
    p.dernier('/permissions/4/cles/5').repond(reponse(422, { success: false, message: 'machine inconnue' }));
    await laisse();
    verifie('le motif est dit', p.rw('perms-annonce').textContent === 'machine inconnue'
        && p.rw('perms-annonce').className.includes('echec'), p.rw('perms-annonce').textContent);
});

function pageDistantsCles() {
    return page(`
        ${ilot('distants-cles-libelles', libellesDe('distants-cles.js'))}
        <table><tbody data-rw="distants-cles-liste" data-machine="3" data-username="alice">
            <tr><td>SHA256:abc</td><td data-rw="distants-cle-verdict"></td>
                <td><button data-rw="distants-cle-retirer" data-empreinte="SHA256:abc">retirer</button></td></tr>
        </tbody></table>`, 'distants-cles.js');
}

scenario('LOT-C', 'cles distantes : le retrait d\'une cle n\'envoie jamais `force` (la cle plateforme reste hors de portee de l\'ecran)', async () => {
    const p = pageDistantsCles();
    p.rw('distants-cle-retirer').click();
    const a = p.dernier('/server_user_remove_key');
    verifie('temoin : le retrait part', !! a);
    verifie('trois champs, sans force', !! a && JSON.stringify(Object.keys(a.corps).sort()) === '["fingerprint_sha256","machine_id","username"]',
        a && JSON.stringify(a.corps));
});

for (const [cas, rep, attendu] of [
    ['une reponse illisible (502)', () => reponse(502, '<html>passerelle</html>'), 'incertain'],
    ['une requete perdue', null, 'incertain'],
    ['un delai depasse par la passerelle (P2-04)', () => reponse(504, { success: false, incertain: true, message: 'x' }), 'incertain'],
    ['temoin : un refus motive', () => reponse(400, { success: false, message: 'cle plateforme' }), 'cle plateforme'],
]) {
    scenario('L6-23', `cles distantes : ${cas} — ${attendu === 'incertain' ? 'l\'issue est dite incertaine' : 'le motif est dit'}`, async () => {
        const p = pageDistantsCles();
        p.rw('distants-cle-retirer').click();
        const a = p.dernier('/server_user_remove_key');
        verifie('temoin : le retrait part', !! a);
        if (! a) { return; }
        if (rep) { a.repond(rep()); } else { a.rejette(); }
        await laisse();
        verifie('l\'annonce', p.rw('distants-cle-verdict').textContent === attendu, p.rw('distants-cle-verdict').textContent);
        verifie('le bouton est rendu', ! p.rw('distants-cle-retirer').disabled);
    });
}

/* ── L6-20 et L6-23 : maintenance — la bascule nomme sa fenetre, un echec de lecture n'est pas une liste vide ── */

function pageMaintenance() {
    return page(`
        ${ilot('maint-libelles', libellesDe('maintenance.js'))}
        ${fixtureParAncres('maintenance.js', { 'maint-portee': '<select data-rw="maint-portee"><option value="global">g</option><option value="machine">m</option></select>',
            'maint-activee': '<input type="checkbox" data-rw="maint-activee">' })}`, 'maintenance.js');
}

const FENETRE = { id: 3, name: 'nuit-du-mardi', scope: 'global', days: [1], start_time: '02:00', end_time: '04:00', enabled: true };

scenario('L6-20', 'maintenance : couper une fenetre demande une confirmation qui la nomme', async () => {
    const p = pageMaintenance();
    p.dernier('/maintenance/windows').repond(reponse(200, { success: true, windows: [FENETRE] }));
    await laisse();
    const bouton = p.rw('maint-basculer');
    verifie('temoin : le bouton de bascule est rendu', !! bouton);
    if (! bouton) { return; }
    p.reponseConfirm = false;
    bouton.click();
    await laisse();
    const q = p.confirmations[0] || '';
    verifie('la question nomme la fenetre et le geste', q.includes('nuit-du-mardi') && q.includes('disable'), q);
    verifie('refusee, rien ne part', p.appels.filter((a) => a.methode === 'PUT').length === 0);
});

scenario('L6-23', 'maintenance : un echec de lecture ne s\'affiche pas comme « aucune fenetre »', async () => {
    const p = pageMaintenance();
    p.dernier('/maintenance/windows').repond(reponse(500, { success: false }));
    await laisse();
    const t = p.rw('maint-corps').textContent;
    verifie('le tableau ne dit pas « vide »', ! t.includes('empty'), t);
    verifie('il dit l\'echec de lecture', t.includes('err_load'), t);
});

/* ── L6-20 : journal d'audit — « taper le nombre exact » ne se contourne pas ── */

/* ── Lot B : le verdict d'integrite enrichi (cle par defaut, purge ancree, ancre alteree) ── */

for (const [cas, corps, attendu, ton] of [
    ['cle par defaut : « intacte » ne se dit pas en vert',
        { integre: true, scellees: 3, orphelines: 0, tete: 'ab12', erreur: null, purgees_jusqua: 0, cle_par_defaut: true },
        'chaine_intacte sans_cle', 'attention'],
    ['purge ancree : le point de depart est dit',
        { integre: true, scellees: 3, orphelines: 0, tete: 'ab12', erreur: null, purgees_jusqua: 120, cle_par_defaut: false },
        'chaine_intacte verif_purge', 'ok'],
    ['ancre alteree : sa phrase propre',
        { integre: false, scellees: 0, orphelines: 0, tete: null, purgees_jusqua: 120, cle_par_defaut: false,
            erreur: { id: 120, type: 'ANCRE_ALTEREE', attendu: 'aa', trouve: 'bb' } },
        'ancre_alteree verif_purge', 'echec'],
    ['temoin : verdict de main (sans les nouveaux champs)',
        { integre: true, scellees: 3, orphelines: 0, tete: 'ab12', erreur: null }, 'chaine_intacte', 'ok'],
]) {
    scenario('LOT-B', `journal d'audit : ${cas}`, async () => {
        const p = pageJournalAudit();
        p.rw('audit-verifier').click();
        p.dernier('/journal-audit/verifier').repond(reponse(200, corps));
        await laisse();
        const a = p.rw('audit-resultat');
        verifie('la phrase', a.textContent === attendu, a.textContent);
        verifie('le ton', a.className === 'rw-annonce rw-annonce--' + ton, a.className);
    });
}

function pageJournalAudit() {
    return page(`
        ${ilot('audit-libelles', libellesDe('journal-audit.js'))}
        <p data-rw="audit-resultat"></p>
        <button data-rw="audit-verifier">verifier</button><button data-rw="audit-sceller">sceller</button>
        <div data-rw="audit-panneau-sceller" hidden><p data-rw="audit-panneau-texte"></p>
            <p data-rw="audit-panneau-consigne"></p><input data-rw="audit-panneau-saisie">
            <button data-rw="audit-confirmer" disabled>confirmer</button><button data-rw="audit-annuler">annuler</button></div>`,
        'journal-audit.js');
}

scenario('L6-20', 'journal d\'audit : une seconde simulation n\'herite pas de la saisie de la premiere', async () => {
    const p = pageJournalAudit();
    p.rw('audit-sceller').click();
    p.dernier('/journal-audit/sceller?simulation=1').repond(reponse(200, { success: true, orphelines: 5 }));
    await laisse();
    p.saisit(p.rw('audit-panneau-saisie'), '5');
    verifie('temoin : le nombre exact active « confirmer »', ! p.rw('audit-confirmer').disabled);
    p.rw('audit-sceller').click();
    const simulations = p.appels.filter((a) => a.url.includes('simulation=1'));
    simulations[simulations.length - 1].repond(reponse(200, { success: true, orphelines: 7 }));
    await laisse();
    verifie('la saisie est videe', p.rw('audit-panneau-saisie').value === '', p.rw('audit-panneau-saisie').value);
    verifie('« confirmer » est redesactive', p.rw('audit-confirmer').disabled);
    p.rw('audit-confirmer').disabled = false;
    p.rw('audit-confirmer').click();
    await laisse();
    const scelle = p.appels.filter((a) => a.url === '/journal-audit/sceller');
    verifie('rien ne part sans le nouveau nombre tape', scelle.length === 0,
        scelle.map((a) => JSON.stringify(a.corps)).join(' '));
    p.saisit(p.rw('audit-panneau-saisie'), '7');
    p.rw('audit-confirmer').click();
    await laisse();
    const envoi = p.dernier('/journal-audit/sceller');
    verifie('temoin : le nombre tape part', !! envoi && envoi.corps.confirmation === 7, envoi && JSON.stringify(envoi.corps));
});

/* ── L6-20 : le retour arriere nomme la machine, le compte et le deploiement vise ── */

const HISTO_ROLLBACK = (ancre) => `<table><tbody><tr><td>2026-01-02 03:04:05</td><td>x</td>
    <td><button type="button" data-rw="${ancre}" data-deploiement="41">annuler</button></td></tr></tbody></table>`;

for (const [nom, fabrique, ancre, route] of [
    ['politiques', pagePolitiques, 'politique-rollback', '/policy/rollback'],
    ['acces SFTP', pageSftp, 'sftp-rollback', '/policy/rollback'],
]) {
    scenario('L6-20', `${nom} : la question du retour arriere nomme sa cible`, async () => {
        const p = fabrique(HISTO_ROLLBACK(ancre));
        p.reponseConfirm = false;
        p.rw(ancre).click();
        await laisse();
        const q = p.confirmations[0] || '';
        verifie('temoin : une question est posee', p.confirmations.length === 1);
        verifie('elle nomme la machine, le compte et la date',
            q.includes('srv-b') && q.includes('alice') && q.includes('2026-01-02 03:04:05'), q);
        verifie('refusee, rien ne part', p.appels.filter((a) => a.methode !== 'GET').length === 0);
    });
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
        <button class="appr-tab rw-onglet rw-onglet--actif" data-status="pending" data-rw="onglet-pending" aria-selected="true">p</button>
        <button class="appr-tab rw-onglet" data-status="approved" data-rw="onglet-approved" aria-selected="false">a</button>
        <p data-rw="appr-annonce"></p>
        <table><tbody id="appr-tbody"></tbody></table>`,
    'taches.js': () => `
        ${ilot('task-libelles', libellesDe('taches.js'))}
        <p id="task-annonce"></p><p id="task-etat"></p><div id="task-stats"></div>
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
        <button id="create-btn">creer</button>
        <div data-rw="sauvegardes-panneau-stepup" hidden><input data-rw="sauvegardes-stepup-code">
            <button data-rw="sauvegardes-stepup-valider">valider</button>
            <button data-rw="sauvegardes-stepup-annuler">annuler</button></div>`,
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
            const avant = { 'recherche.js': 'liens-legacy.js', 'sauvegardes.js': 'step-up.js' }[nomJs];
            const scripts = avant ? [avant, nomJs] : [nomJs];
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

/* ═══ Audit n°3, P5-15 et P5-17 — sauvegardes.js ═══════════════════════════ */

const FICHIER = 'rootwarden_backup_20260101_020000.sql.gz';

/** La page chargee, ses minuteries retenues (`p.minuteries`) au lieu d'attendre 10 s. */
async function pageSauvegardes(enCours) {
    const p = page(FIXTURES_JS9['sauvegardes.js'](), ['step-up.js', 'sauvegardes.js']);
    p.minuteries = [];
    p.fenetre.setTimeout = (f) => { p.minuteries.push(f); };
    p.liste = async (en_cours) => {
        p.dernier('/admin/backups').repond(reponse(200, { success: true, en_cours,
            backups: [{ filename: FICHIER, size_mb: 1, created_at: '2026-01-01T02:00:00+00:00' }] }));
        await laisse();
    };
    p.annonce = () => p.q('#backup-annonce').textContent;
    await p.liste(enCours || null);
    return p;
}

async function demandeRestauration(p) {
    p.rw('restaurer').click();
    p.saisit(p.rw('restauration-nom'), FICHIER);
    p.rw('restauration-confirmer').click();
    await laisse();
    return p.dernier('/admin/backups/restore');
}

scenario('P5-15', 'sauvegardes : restauration coupee par la passerelle — issue inconnue, et rien ne repart', async () => {
    const p = await pageSauvegardes();
    const envoi = await demandeRestauration(p);
    envoi.repond(reponse(504, { success: false, incertain: true, message: 'x' }));
    await laisse();
    verifie('l\'issue est dite inconnue', p.annonce() === 'issue_inconnue', p.annonce());
    await p.liste('restauration');
    verifie('la restauration est dite en cours', p.annonce() === 'en_cours_restauration', p.annonce());
    verifie('restaurer et creer sont desactives', p.rw('restaurer').disabled && p.q('#create-btn').disabled);
    p.rw('restaurer').click();
    verifie('aucun panneau ne s\'ouvre', p.rw('restauration-nom') === null);
    p.minuteries.shift()();
    await laisse();
    await p.liste(null);
    verifie('a la fin, l\'ecran renvoie au resultat et rend les boutons', p.annonce() === 'operation_finie'
        && ! p.rw('restaurer').disabled && ! p.q('#create-btn').disabled, p.annonce());
});

scenario('P5-15', 'sauvegardes : une creation sans reponse n\'est pas un echec ; temoin, un vrai refus en est un', async () => {
    const p = await pageSauvegardes();
    p.q('#create-btn').click();
    await laisse();
    p.appels.filter((a) => a.methode === 'POST').pop().rejette();
    await laisse();
    verifie('reponse perdue : issue inconnue', p.annonce() === 'issue_inconnue', p.annonce());
    await p.liste(null);
    p.q('#create-btn').click();
    await laisse();
    p.appels.filter((a) => a.methode === 'POST').pop().repond(reponse(409, { success: false, message: 'deja en cours' }));
    await laisse();
    verifie('temoin : le refus est dit', p.annonce() === 'deja en cours', p.annonce());
});

scenario('P5-15', 'sauvegardes : un controle coupe ne dit pas la sauvegarde corrompue', async () => {
    const p = await pageSauvegardes();
    p.rw('controler').click();
    await laisse();
    p.dernier('/admin/backups/verify').repond(reponse(504, { success: false, incertain: true, message: 'x' }));
    await laisse();
    verifie('aucun verdict sur le fichier', p.annonce() === 'verify_sans_reponse', p.annonce());
});

scenario('P5-17', 'sauvegardes : sans empreinte, une seconde confirmation nommee envoie la demande explicite', async () => {
    const p = await pageSauvegardes();
    const premier = await demandeRestauration(p);
    verifie('le premier envoi ne demande pas a passer outre', premier.corps.sans_empreinte === undefined, JSON.stringify(premier.corps));
    premier.repond(reponse(409, { success: false, empreinte_absente: true, message: 'Empreinte absente' }));
    await laisse();
    const bouton = p.rw('restauration-sans-empreinte');
    verifie('le second bouton est offert, dans le panneau encore ouvert', !! bouton && p.rw('restauration-confirmer') === null);
    if (! bouton) { return; }
    bouton.click();
    await laisse();
    const second = p.dernier('/admin/backups/restore');
    verifie('la demande explicite part pour ce fichier', second.corps.sans_empreinte === true && second.corps.filename === FICHIER,
        JSON.stringify(second.corps));
});

scenario('STEPUP', 'sauvegardes : sans droit de restaurer, la page se charge sans le module du code', async () => {
    const html = FIXTURES_JS9['sauvegardes.js']().replace(/(id="backup-superadmin"[^>]*>)true/, '$1false');
    const p = page(html, 'sauvegardes.js');
    p.dernier('/admin/backups').repond(reponse(200, { success: true, en_cours: null,
        backups: [{ filename: FICHIER, size_mb: 1, created_at: '2026-01-01T02:00:00+00:00' }] }));
    await laisse();
    verifie('la liste est affichee, sans bouton de restauration', !! p.rw('controler') && p.rw('restaurer') === null);
});

scenario('STEPUP', 'sauvegardes : la restauration ouvre la saisie du code, puis repart pour le MEME fichier', async () => {
    const p = await pageSauvegardes();
    const premier = await demandeRestauration(p);
    premier.repond(reponse(403, { success: false, step_up_required: true, action: 'admin_backups_restore', message: 'code exige' }));
    await laisse();
    verifie('la saisie du code est ouverte', ! p.rw('sauvegardes-panneau-stepup').hidden);
    verifie('le refus s\'annonce sans etre un echec', p.q('#backup-annonce').className.includes('attention'), p.q('#backup-annonce').className);
    verifie('le bouton est rendu : annuler le code permet de recommencer', ! p.rw('restauration-confirmer').disabled);
    p.rw('sauvegardes-stepup-code').value = '123456';
    p.rw('sauvegardes-stepup-valider').click();
    await laisse();
    const defi = p.dernier('/profil/step-up');
    verifie('le code part avec l\'action NOMMEE par le serveur', !! defi && defi.corps.action === 'admin_backups_restore', defi && JSON.stringify(defi.corps));
    if (! defi) { return; }
    defi.repond(reponse(200, { success: true }));
    await laisse();
    const envois = p.appels.filter((a) => a.url.includes('/admin/backups/restore'));
    verifie('la restauration repart une fois, pour ce fichier', envois.length === 2 && envois[1].corps.filename === FICHIER, envois.length);
});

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

function pageServices(surcharges) {
    return page(`
        ${ilot('services-textes', libellesDe('services.js', surcharges))}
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

scenario('L6-23', 'services : un refus 403 garde son motif dans le journal', async () => {
    const p = pageServices({ geste_echec: 'echec :service : :message' });
    p.choisit(p.rw('services-serveur'), '1');
    p.rw('services-charger').click();
    p.dernier('/services/list').repond(reponse(200, SVC('nginx')));
    await laisse();
    const action = p.rw('services-action-restart-nginx');
    verifie('temoin : le bouton du geste est rendu', !! action);
    if (! action) { return; }
    action.click();
    p.rw('services-panneau-confirmer').click();
    p.dernier('/services/restart').repond(reponse(403, { success: false, message: 'service protege' }));
    await laisse();
    const j = p.rw('services-journaux').textContent;
    verifie('le motif du refus est dit', j.includes('echec nginx : service protege'), j);
});

/** Redemarrer nginx sur A, requete en attente. */
async function servicesRedemarre() {
    const p = pageServices({ geste_echec: 'ECHEC :message', echec: 'ILLISIBLE' });
    p.choisit(p.rw('services-serveur'), '1');
    p.rw('services-charger').click();
    p.dernier('/services/list').repond(reponse(200, SVC('nginx')));
    await laisse();
    p.rw('services-action-restart-nginx').click();
    p.rw('services-panneau-confirmer').click();
    await laisse();
    return p;
}
const listes = (p) => p.appels.filter((a) => a.url.endsWith('/services/list')).length;

scenario('P3-20', 'services : une liste illisible dit pourquoi, pas « aucun service »', async () => {
    const p = pageServices({ echec: 'ILLISIBLE' });
    p.choisit(p.rw('services-serveur'), '1');
    p.rw('services-charger').click();
    p.dernier('/services/list').repond(reponse(502, { success: false, message: 'sudo: a refuse' }));
    await laisse();
    verifie('la raison', p.rw('services-etat').textContent === 'ILLISIBLE sudo: a refuse', p.rw('services-etat').textContent);
});

scenario('P5-06', 'services : 504 incertain — l\'issue est dite inconnue', async () => {
    const p = await servicesRedemarre();
    p.dernier('/services/restart').repond(reponse(504, { success: false, incertain: true, message: 'delai' }));
    await laisse();
    const j = p.rw('services-journaux').textContent;
    verifie('« issue inconnue »', j.includes('geste_incertain') && ! j.includes('ECHEC'), j);
});

scenario('P5-20', 'services : un geste sur A revenu sous B ne lit pas B', async () => {
    const p = await servicesRedemarre();
    const avant = listes(p);
    p.choisit(p.rw('services-serveur'), '2');
    p.dernier('/services/restart').repond(reponse(200, { success: true, message: 'ok' }));
    await laisse();
    verifie('aucune lecture de B', listes(p) === avant, listes(p) - avant);
});

scenario('P5-20', 'services : temoin — reste sur A, la liste est relue', async () => {
    const p = await servicesRedemarre();
    const avant = listes(p);
    p.dernier('/services/restart').repond(reponse(200, { success: true, message: 'ok' }));
    await laisse();
    verifie('une relecture', listes(p) === avant + 1, listes(p) - avant);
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

function pageFail2ban(portee, surcharges) {
    return page(`
        ${ilot('f2b-textes', libellesDe('fail2ban.js', surcharges))}
        ${ilot('f2b-noms', {})}
        ${ilot('f2b-portee-donnees', portee || { installer: [], bannir: [] })}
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

/* ── L6-13 : les huit lectures de fail2ban retiennent leur machine ── */

const RELEVE_F2B = { success: true, installed: true, running: true, jails: [] };

/** Releve sur A (installe) : ouvre les lectures, lance services et liste blanche. */
async function f2bReleveSurA(p) {
    p.choisit(p.rw('f2b-serveur'), '1');
    p.rw('f2b-relever').click();
    p.dernier('/fail2ban/status').repond(reponse(200, RELEVE_F2B));
    await laisse();
}

scenario('L6-13', 'fail2ban : configuration, journal, services et liste blanche de A n\'apparaissent pas sous B', async () => {
    const p = pageFail2ban();
    await f2bReleveSurA(p);
    verifie('temoin : la lecture de la configuration est offerte', ! p.rw('f2b-voir-config').hidden);
    p.rw('f2b-voir-config').click();
    p.rw('f2b-voir-logs').click();
    const config = p.dernier('/fail2ban/config');
    const logs = p.dernier('/fail2ban/logs');
    const services = p.dernier('/fail2ban/services');
    const blanche = p.appels.find((a) => a.url.endsWith('/fail2ban/whitelist') && a.corps.action === 'list');
    verifie('temoin : les quatre lectures sont parties sur la machine 1',
        [config, logs, services, blanche].every((a) => a && a.corps.machine_id === 1), p.appels.map((a) => a.methode + ' ' + a.url).join(' ; '));
    p.choisit(p.rw('f2b-serveur'), '2');
    config.repond(reponse(200, { success: true, config: 'config-de-A' }));
    logs.repond(reponse(200, { success: true, logs: 'journal-de-A' }));
    services.repond(reponse(200, { success: true, services: [{ name: 'service-de-A', installed: true, jails: [] }] }));
    blanche.repond(reponse(200, { success: true, ips: ['192.0.2.7'], lue: true }));
    await laisse();
    verifie('la configuration de A n\'est pas affichee', p.rw('f2b-config').hidden
        && ! p.rw('f2b-config-contenu').textContent.includes('config-de-A'));
    verifie('le journal de A n\'est pas affiche', p.rw('f2b-logs').hidden
        && ! p.rw('f2b-logs-contenu').textContent.includes('journal-de-A'));
    verifie('les services de A ne sont pas affiches', p.rw('f2b-services-bloc').hidden
        && ! p.rw('f2b-services').textContent.includes('service-de-A'));
    verifie('la liste blanche de A n\'est pas affichee', p.rw('f2b-blanche').hidden
        && ! p.rw('f2b-blanche-liste').textContent.includes('192.0.2.7'));
    verifie('les boutons de lecture sont rendus', ! p.rw('f2b-voir-config').disabled && ! p.rw('f2b-voir-logs').disabled);
});

scenario('L6-13', 'fail2ban : temoin — sans bascule, configuration et liste blanche s\'affichent', async () => {
    const p = pageFail2ban();
    await f2bReleveSurA(p);
    p.rw('f2b-voir-config').click();
    p.dernier('/fail2ban/config').repond(reponse(200, { success: true, config: 'config-de-A' }));
    p.appels.find((a) => a.url.endsWith('/fail2ban/whitelist')).repond(reponse(200, { success: true, ips: ['192.0.2.7'], lue: true }));
    await laisse();
    verifie('la configuration est affichee', p.rw('f2b-config-contenu').textContent.includes('config-de-A'));
    verifie('la liste blanche est affichee', p.rw('f2b-blanche-liste').textContent.includes('192.0.2.7'));
});

scenario('L6-13', 'fail2ban : historique et frise de A arrives sous B ne s\'affichent pas', async () => {
    const p = pageFail2ban();
    p.choisit(p.rw('f2b-serveur'), '1');
    const histoA = p.dernier('/fail2ban/history');
    const friseA = p.dernier('/fail2ban/stats');
    verifie('temoin : historique et frise demandes pour la machine 1',
        !! histoA && histoA.url.includes('server_id=1') && !! friseA && friseA.url.includes('server_id=1'));
    p.choisit(p.rw('f2b-serveur'), '2');
    histoA.repond(reponse(200, { success: true, history: [{ created_at: '2026-01-01 00:00:00', action: 'ban', ip: '198.51.100.9', jail: 'histo-de-A', performed_by: 'x' }] }));
    friseA.repond(reponse(200, { success: true, stats: [{ day: '2026-01-01', jail: 'sshd', bans: 3, unbans: 0 }] }));
    await laisse();
    verifie('l\'historique de A n\'est pas rendu', ! p.rw('f2b-historique-corps').textContent.includes('histo-de-A'));
    verifie('la frise de A n\'est pas rendue', p.rw('f2b-frise-cadre').hidden);
});

scenario('L6-13', 'fail2ban : le detail d\'une jail de A, ou d\'une jail refermee, ne se peint pas', async () => {
    const p = pageFail2ban();
    p.choisit(p.rw('f2b-serveur'), '1');
    p.rw('f2b-relever').click();
    p.dernier('/fail2ban/status').repond(reponse(200, { ...RELEVE_F2B,
        jails: [{ name: 'sshd', currently_banned: 1 }, { name: 'nginx', currently_banned: 0 }] }));
    await laisse();
    const carte = p.rw('f2b-jail-sshd');
    verifie('temoin : la carte de la jail est rendue', !! carte);
    if (! carte) { return; }
    carte.click();
    const lectureSshd = p.dernier('/fail2ban/jail');
    p.rw('f2b-jail-nginx').click();
    lectureSshd.repond(reponse(200, { success: true, config: { bantime: '600' }, banned_ips: ['203.0.113.5'] }));
    await laisse();
    verifie('les bannies de sshd ne s\'affichent pas sous nginx', ! p.rw('f2b-bannies-corps').textContent.includes('203.0.113.5'));
    const lectureNginx = p.dernier('/fail2ban/jail');
    p.choisit(p.rw('f2b-serveur'), '2');
    lectureNginx.repond(reponse(200, { success: true, config: { bantime: '600' }, banned_ips: ['203.0.113.6'] }));
    await laisse();
    verifie('les bannies de A ne s\'affichent pas sous B', ! p.rw('f2b-bannies-corps').textContent.includes('203.0.113.6'));
});

scenario('L6-24', 'fail2ban : la recopie du nombre de machines est reverifiee au clic', async () => {
    const parc = [{ id: 1, nom: 'srv-a', sensible: false, jamais: false }, { id: 2, nom: 'srv-b', sensible: false, jamais: false }];
    const p = pageFail2ban({ installer: parc, bannir: [] });
    p.rw('f2b-installer-parc').click();
    verifie('temoin : le panneau exige la recopie', p.rw('f2b-confirmer').disabled);
    // Le bouton reactive a la main (ou par un evenement `input` manque) ne suffit pas.
    p.rw('f2b-confirmer').disabled = false;
    p.rw('f2b-confirmer').click();
    await laisse();
    verifie('rien ne part sans le nombre recopie', p.enAttente('/fail2ban/install_all').length === 0);
    p.saisit(p.rw('f2b-recopie'), '2');
    p.rw('f2b-confirmer').click();
    await laisse();
    verifie('temoin : le nombre recopie fait partir le geste', p.enAttente('/fail2ban/install_all').length === 1);
});

/* ── Lot D : les reponses changees du backend fail2ban ── */

scenario('LOT-D', 'fail2ban : l\'installation de parc envoie les machines AFFICHEES (machine_ids)', async () => {
    const parc = [{ id: 1, nom: 'srv-a', sensible: false, jamais: false }, { id: 2, nom: 'srv-b', sensible: false, jamais: false }];
    const p = pageFail2ban({ installer: parc, bannir: [] });
    p.rw('f2b-installer-parc').click();
    p.saisit(p.rw('f2b-recopie'), '2');
    p.rw('f2b-confirmer').click();
    await laisse();
    const e = p.dernier('/fail2ban/install_all');
    verifie('machine_ids = la selection affichee', !! e && JSON.stringify(e.corps.machine_ids) === '[1,2]', e && JSON.stringify(e.corps));
});

async function f2bJailOuverte(p) {
    p.choisit(p.rw('f2b-serveur'), '1');
    p.rw('f2b-relever').click();
    p.dernier('/fail2ban/status').repond(reponse(200, { ...RELEVE_F2B, jails: [{ name: 'sshd', currently_banned: 0 }] }));
    await laisse();
    p.rw('f2b-jail-sshd').click();
    p.dernier('/fail2ban/jail').repond(reponse(200, { success: true, config: { bantime: '600' }, banned_ips: [] }));
    await laisse();
}

scenario('LOT-D', 'fail2ban : un bannissement refuse par la garde anti-coupure (409) dit son motif, en erreur', async () => {
    const p = pageFail2ban(undefined, { geste_echoue: 'echoue : :message' });
    await f2bJailOuverte(p);
    p.saisit(p.rw('f2b-ban-ip'), '192.0.2.10');
    p.rw('f2b-bannir').click();
    p.rw('f2b-confirmer').click();
    await laisse();
    const ban = p.dernier('/fail2ban/ban');
    verifie('temoin : le bannissement part', !! ban);
    if (! ban) { return; }
    ban.repond(reponse(409, { success: false, garde: 'anti-coupure',
        message: '192.0.2.10 est l\'adresse par laquelle RootWarden joint cette machine (garde anti-coupure).' }));
    await laisse();
    const lignes = [...p.rw('f2b-journal').querySelectorAll('p')];
    const motif = lignes.find((l) => l.textContent.includes('garde anti-coupure'));
    verifie('le motif est journalise', !! motif, lignes.map((l) => l.textContent).join(' | '));
    verifie('...en erreur', !! motif && motif.className === 'rw-non-resolu', motif && motif.className);
    verifie('le champ garde l\'adresse refusee', p.rw('f2b-ban-ip').value === '192.0.2.10');
});

for (const [forme, rep] of [['502 (lot D)', () => reponse(502, { success: false, message: 'injoignable' })],
    ['200 + success:false (main)', () => reponse(200, { success: false, message: 'injoignable' })]]) {
    scenario('LOT-D', `fail2ban : un statut en echec ${forme} se dit en echec, sans statut affiche`, async () => {
        const p = pageFail2ban();
        p.choisit(p.rw('f2b-serveur'), '1');
        p.rw('f2b-relever').click();
        p.dernier('/fail2ban/status').repond(rep());
        await laisse();
        verifie('le message d\'echec', p.rw('f2b-etat-message').textContent === 'echec', p.rw('f2b-etat-message').textContent);
        verifie('aucun statut', p.rw('f2b-statut').hidden);
    });
}

scenario('L6-13', 'fail2ban : un geste de liste blanche de A revenu sous B est journalise avec le nom de A', async () => {
    const p = pageFail2ban();
    await f2bReleveSurA(p);
    p.appels.find((a) => a.url.endsWith('/fail2ban/whitelist')).repond(reponse(200, { success: true, ips: [], lue: true }));
    await laisse();
    p.saisit(p.rw('f2b-blanche-ip'), '192.0.2.8');
    p.rw('f2b-blanche-ajouter').click();
    p.rw('f2b-confirmer').click();
    const geste = p.appels.find((a) => a.url.endsWith('/fail2ban/whitelist') && a.corps.action === 'add');
    verifie('temoin : le geste est parti sur la machine 1', geste && geste.corps.machine_id === 1,
        geste ? JSON.stringify(geste.corps) : 'aucun geste');
    if (! geste) { return; }
    p.choisit(p.rw('f2b-serveur'), '2');
    geste.repond(reponse(200, { success: true, message: 'ajoutee', ips: ['192.0.2.8'], lue: true }));
    await laisse();
    verifie('la liste de A n\'est pas peinte sous B', ! p.rw('f2b-blanche-liste').textContent.includes('192.0.2.8'));
    const j = p.rw('f2b-journal').textContent;
    verifie('le verdict est journalise avec le nom de A', j.includes('srv-a — '), j);
});

/* ── Audit n°3 : le motif d'un geste fail2ban, l'issue inconnue, le flux de parc ── */

const journalF2b = (p) => [...p.rw('f2b-journal').querySelectorAll('p')]
    .map((l) => ({ texte: l.textContent, erreur: l.className === 'rw-non-resolu' }));
const TEXTES_F2B = { geste_echoue: 'ECHEC :message', geste_reussi: ':message',
    geste_incertain: 'ISSUE INCONNUE', parc_resultat_machine: ':machine=:etat', parc_ok: 'OK',
    parc_echec: 'KO :message', parc_interrompu: 'INCOMPLET :nb/:total' };

/** Redemarrer sur srv-a, et rendre la requete en attente. */
async function f2bRedemarre() {
    const p = pageFail2ban(undefined, TEXTES_F2B);
    await f2bReleveSurA(p);
    p.rw('f2b-redemarrer').click();
    p.rw('f2b-confirmer').click();
    await laisse();
    return { p, geste: p.dernier('/fail2ban/restart') };
}
const releves = (p) => p.appels.filter((a) => a.url.endsWith('/fail2ban/status')).length;

scenario('P5-06', 'fail2ban : un redemarrage refuse affiche le motif du backend', async () => {
    const { p, geste } = await f2bRedemarre();
    geste.repond(reponse(502, { success: false, message: 'Have not found any log file' }));
    await laisse();
    const j = journalF2b(p);
    verifie('le motif est a l\'ecran, en erreur', j.some((l) => l.erreur && l.texte.includes('Have not found any log file')),
        JSON.stringify(j));
});

for (const [forme, rep] of [['504 incertain', () => reponse(504, { success: false, incertain: true, message: 'delai' })],
    ['reponse illisible', () => reponse(502, '<html>')]]) {
    scenario('P5-06', `fail2ban : ${forme} — l'issue est dite inconnue, pas un echec`, async () => {
        const { p, geste } = await f2bRedemarre();
        geste.repond(rep());
        await laisse();
        const j = journalF2b(p);
        verifie('« issue inconnue »', j.some((l) => l.erreur && l.texte === 'ISSUE INCONNUE'), JSON.stringify(j));
        verifie('aucun « ECHEC »', ! j.some((l) => l.texte.startsWith('ECHEC')), JSON.stringify(j));
    });
}

scenario('P5-20', 'fail2ban : un geste sur A revenu sous B nomme A et ne releve pas B', async () => {
    const { p, geste } = await f2bRedemarre();
    const avant = releves(p);
    p.choisit(p.rw('f2b-serveur'), '2');
    geste.repond(reponse(200, { success: true, message: 'redemarre' }));
    await laisse();
    verifie('le verdict nomme srv-a', journalF2b(p).some((l) => l.texte.includes('srv-a — redemarre')), JSON.stringify(journalF2b(p)));
    verifie('aucun releve de B', releves(p) === avant, releves(p) - avant);
});

scenario('P5-20', 'fail2ban : temoin — reste sur A, le geste est suivi d\'un releve', async () => {
    const { p, geste } = await f2bRedemarre();
    const avant = releves(p);
    geste.repond(reponse(200, { success: true, message: 'redemarre' }));
    await laisse();
    verifie('un releve part', releves(p) === avant + 1, releves(p) - avant);
});

scenario('P5-20', 'fail2ban : un debannissement sur A revenu sous B n\'ouvre pas la jail sur B', async () => {
    const p = pageFail2ban(undefined, TEXTES_F2B);
    await f2bJailOuverte(p);
    p.rw('f2b-tout-debannir').click();
    p.rw('f2b-confirmer').click();
    await laisse();
    const geste = p.dernier('/fail2ban/unban_all');
    const avant = p.appels.filter((a) => a.url.endsWith('/fail2ban/jail')).length;
    p.choisit(p.rw('f2b-serveur'), '2');
    geste.repond(reponse(200, { success: true, message: '2 debannies' }));
    await laisse();
    verifie('aucune jail lue sur B', p.appels.filter((a) => a.url.endsWith('/fail2ban/jail')).length === avant);
});

async function f2bInstalleParc(corps, statut) {
    const parc = [{ id: 1, nom: 'srv-a', sensible: false, jamais: false }, { id: 2, nom: 'srv-b', sensible: false, jamais: false }];
    const p = pageFail2ban({ installer: parc, bannir: [] }, TEXTES_F2B);
    p.rw('f2b-installer-parc').click();
    p.saisit(p.rw('f2b-recopie'), '2');
    p.rw('f2b-confirmer').click();
    await laisse();
    p.dernier('/fail2ban/install_all').repond(reponse(statut || 200, corps));
    await laisse(20);
    return journalF2b(p);
}
const LIGNES_PARC = [{ type: 'debut', server: 'srv-a' }, { type: 'resultat', server: 'srv-a', success: true },
    { type: 'debut', server: 'srv-b' }, { type: 'resultat', server: 'srv-b', success: false, error: 'E: apt' }]
    .map((l) => JSON.stringify(l) + '\n').join('');

scenario('P3-16', 'fail2ban : le flux d\'un geste de parc est rendu machine par machine', async () => {
    const j = await f2bInstalleParc(LIGNES_PARC
        + JSON.stringify({ type: 'fin', success: false, message: 'installe sur 1/2', total: 2, reussis: 1 }) + '\n');
    verifie('srv-a abouti', j.some((l) => l.texte === 'srv-a=OK' && ! l.erreur), JSON.stringify(j));
    verifie('srv-b en echec, avec son motif', j.some((l) => l.texte === 'srv-b=KO E: apt' && l.erreur));
    verifie('la phrase finale en erreur', j.some((l) => l.texte === 'installe sur 1/2' && l.erreur));
    verifie('rien n\'est dit incomplet', ! j.some((l) => l.texte.startsWith('INCOMPLET')));
});

for (const [geo, offerte] of [['0', false], ['1', true]]) {
    scenario('P3-20', `fail2ban : geolocaliser est ${offerte ? 'offert a l\'administrateur' : 'cache au role 1'}`, async () => {
        const p = page(`
            ${ilot('f2b-textes', libellesDe('fail2ban.js'))}${ilot('f2b-noms', {})}
            ${ilot('f2b-portee-donnees', { installer: [], bannir: [] })}
            ${fixtureParAncres('fail2ban.js', { 'f2b-serveur': SERVEURS('f2b-serveur'),
                'f2b-bannies-corps': `<table><tbody data-rw="f2b-bannies-corps" data-geo="${geo}"></tbody></table>` })}`, 'fail2ban.js');
        p.choisit(p.rw('f2b-serveur'), '1');
        p.rw('f2b-relever').click();
        p.dernier('/fail2ban/status').repond(reponse(200, { ...RELEVE_F2B, jails: [{ name: 'sshd', currently_banned: null }] }));
        await laisse();
        verifie('un compte illisible n\'est pas zero', p.rw('f2b-jail-sshd').textContent.includes('jail_inconnu'), p.rw('f2b-jail-sshd').textContent);
        p.rw('f2b-jail-sshd').click();
        p.dernier('/fail2ban/jail').repond(reponse(200, { success: true, banned_ips: ['192.0.2.7'] }));
        await laisse();
        verifie('le bouton', p.rw('f2b-geoip-192.0.2.7').hidden === ! offerte);
    });
}

scenario('P3-16', 'fail2ban : un flux coupe avant sa fin est dit incomplet', async () => {
    const j = await f2bInstalleParc(LIGNES_PARC);
    verifie('compte rendu incomplet, 2 sur 2 recus', j.some((l) => l.erreur && l.texte === 'INCOMPLET 2/2'), JSON.stringify(j));
});

scenario('P3-16', 'fail2ban : un refus du parc en JSON dit sa raison, sans « incomplet »', async () => {
    const j = await f2bInstalleParc({ success: false, message: 'machine_ids invalide' }, 400);
    verifie('la raison', j.some((l) => l.erreur && l.texte === 'ECHEC machine_ids invalide'), JSON.stringify(j));
    verifie('pas d\'« incomplet »', ! j.some((l) => l.texte.startsWith('INCOMPLET')));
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

/* ── L6-14 et L6-27 : la page /recherche, et le re-enracinement des liens ── */

const TABLE_LIENS = { base_legacy: 'https://legacy.example', remplacements: { '/adm/audit_log.php/': '/journal-audit' } };

function pageRecherche(valeur, table) {
    return page(`
        ${ilot('search-libelles', libellesDe('recherche.js'))}
        ${ilot('search-liens', table === undefined ? TABLE_LIENS : table)}
        <input id="search-input" value="${valeur || ''}"><p id="search-meta"></p><div id="search-results"></div>`,
        ['liens-legacy.js', 'recherche.js']);
}

const attendsLaFrappe = () => new Promise((r) => setTimeout(r, 330));
const UN_RESULTAT = (label, link) => ({ success: true, total: 1,
    results: { machines: [{ label: label, link: link }] } });

scenario('L6-14', 'recherche : la reponse d\'un terme abandonne sous le seuil ne s\'affiche pas', async () => {
    const p = pageRecherche('');
    p.saisit(p.q('#search-input'), 'ab');
    await attendsLaFrappe();
    const ancienne = p.dernier('/search?q=ab');
    verifie('temoin : la recherche « ab » est partie', !! ancienne);
    if (! ancienne) { return; }
    p.saisit(p.q('#search-input'), 'a');
    await attendsLaFrappe();
    ancienne.repond(reponse(200, UN_RESULTAT('srv-a', '/serveurs')));
    await laisse();
    const meta = p.q('#search-meta').textContent;
    verifie('la consigne reste affichee', meta === 'hint_min', meta);
    verifie('aucune carte n\'est rendue', p.q('#search-results').children.length === 0);
});

scenario('L6-14', 'recherche : temoin — la reponse du terme courant s\'affiche', async () => {
    const p = pageRecherche('');
    p.saisit(p.q('#search-input'), 'ab');
    await attendsLaFrappe();
    p.dernier('/search?q=ab').repond(reponse(200, UN_RESULTAT('srv-a', '/serveurs')));
    await laisse();
    verifie('une carte est rendue', p.q('#search-results').children.length === 1);
    verifie('le compte est dit', p.q('#search-meta').textContent.startsWith('1 '), p.q('#search-meta').textContent);
});

scenario('L6-23', 'recherche : un 200 sans success === true est un echec, pas une liste', async () => {
    const p = pageRecherche('srv');
    p.dernier('/search?q=srv').repond(reponse(200, { success: 'oui', total: 1,
        results: { machines: [{ label: 'srv-a', link: '/serveurs' }] } }));
    await laisse();
    verifie('l\'echec est dit', p.q('#search-meta').textContent === 'err', p.q('#search-meta').textContent);
    verifie('aucune carte', p.q('#search-results').children.length === 0);
});

scenario('L6-27', 'recherche : un libelle hostile est du TEXTE', async () => {
    const p = pageRecherche('srv');
    p.dernier('/search?q=srv').repond(reponse(200, UN_RESULTAT('<img src=x onerror=alert(1)>', '/serveurs')));
    await laisse();
    const zone = p.q('#search-results');
    verifie('aucun element img n\'est cree', zone.querySelectorAll('img').length === 0);
    verifie('le libelle est lu tel quel', zone.textContent.includes('<img src=x onerror=alert(1)>'), zone.textContent);
});

const HOSTILES = ['//evil.example/x', '////evil.example/x', '\\evil.example/x', '/\\evil.example/x',
    '\t//evil.example/x', '/\n/evil.example/x', 'https://evil.example/x', 'javascript:alert(1)'];

scenario('L6-27', 'liens : tout chemin hostile reste sous la base de l\'ancien portail', async () => {
    const p = pageRecherche('');
    const R = p.fenetre.RwLiens;
    verifie('temoin : un chemin connu va au portage', R.resout('/adm/audit_log.php', TABLE_LIENS).url === '/journal-audit');
    for (const h of HOSTILES) {
        const c = R.resout(h, TABLE_LIENS);
        const u = new URL(c.url, 'https://portail.example/');
        verifie('reste sur l\'hote connu : ' + JSON.stringify(h), u.host === 'legacy.example'
            && c.url.startsWith('https://legacy.example/') && ! /^https:\/\/legacy\.example\/[\/\\]/.test(c.url), c.url);
    }
});

scenario('L6-27', 'liens : sans base de l\'ancien portail, aucun lien n\'est fabrique', async () => {
    const p = pageRecherche('');
    const R = p.fenetre.RwLiens;
    const sansBase = { base_legacy: '', remplacements: {} };
    for (const h of ['\\evil.example/x', '/\t/evil.example/x', '/adm/inconnu.php']) {
        const c = R.resout(h, sansBase);
        verifie('aucune URL pour ' + JSON.stringify(h), c === null, JSON.stringify(c));
    }
});

/* ── L6-26 et M32 : tickets — une donnee n'est jamais un motif, un lien n'a qu'un schema web ── */

function pageTickets() {
    return page(`
        ${ilot('tickets-libelles', libellesDe('tickets.js', { collision: 'deja ouvert : :resume' }))}
        <p id="tickets-annonce"></p><p id="tickets-status"></p>
        <table><tbody id="tickets-tbody"></tbody></table>
        <button id="new-ticket-btn">nouveau</button>
        <div id="ticket-form" hidden>
            <select id="t-machine"><option value="">--</option><option value="3">m3</option></select>
            <input id="t-summary" value=""><textarea id="t-desc"></textarea><p id="t-collision"></p>
            <button id="t-save">creer</button><button id="t-cancel">annuler</button>
        </div>`, 'tickets.js');
}

const TICKETS_HOSTILES = [
    { id: 1, source: 'manual', ref: null, machine_id: null, summary: "a $& b $' c $` d", external_id: 'T-1',
      external_url: 'javascript:alert(1)' },
    { id: 2, source: 'cve', ref: 'CVE-1', external_id: 'T-2', external_url: 'https://suivi.example/T-2' },
    { id: 3, source: 'cve', ref: 'CVE-2', external_id: 'T-3', external_url: ' JaVaScRiPt:alert(1)' },
    { id: 4, source: 'cve', ref: 'CVE-3', external_id: 'T-4', external_url: 'data:text/html,<b>x</b>' },
    { id: 5, source: 'cve', ref: 'CVE-4', external_id: 'T-5', external_url: '//evil.example/x' },
];

scenario('L6-26', 'tickets : un resume portant $& $\' $` est affiche tel quel dans la collision', async () => {
    const p = pageTickets();
    p.dernier('/tickets').repond(reponse(200, { success: true, provider_enabled: false, tickets: TICKETS_HOSTILES }));
    await laisse();
    const dit = p.q('#t-collision').textContent;
    verifie('le resume est recopie, pas interprete', dit === "deja ouvert : a $& b $' c $` d", dit);
});

scenario('M32', 'tickets : seul un lien http(s) devient un lien ; tout autre schema reste du texte', async () => {
    const p = pageTickets();
    p.dernier('/tickets').repond(reponse(200, { success: true, provider_enabled: false, tickets: TICKETS_HOSTILES }));
    await laisse();
    const liens = [...p.q('#tickets-tbody').querySelectorAll('a')].map((a) => a.getAttribute('href'));
    verifie('temoin : le lien https est rendu', liens.includes('https://suivi.example/T-2'), JSON.stringify(liens));
    verifie('aucun autre lien', liens.length === 1, JSON.stringify(liens));
    verifie('les references restent lisibles', ['T-1', 'T-3', 'T-4', 'T-5'].every((x) => p.q('#tickets-tbody').textContent.includes(x)));
});

function pageGraylog() {
    return page(`
        ${ilot('graylog-libelles', libellesDe('graylog.js'))}
        <button data-onglet="templates">gabarits</button>
        ${fixtureParAncres('graylog.js', { 'graylog-gabarit-panneau': '<div data-rw="graylog-gabarit-panneau" hidden></div>' })}`,
        'graylog.js');
}

for (const [forme, corps, attendu] of [
    ['lot D : machines et categories', { success: true, scanned: 5, machines_with_drift: 2, categories_in_drift: 4 }, 'scan_done (5 / 2 / 4)'],
    ['temoin main : sans categories_in_drift, le compte (de categories) n\'est pas affiche',
        { success: true, scanned: 5, machines_with_drift: 4 }, 'scan_done (5)'],
]) {
    scenario('LOT-D', `derive : le bilan du scan global — ${forme}`, async () => {
        const p = page(`
            ${ilot('drift-libelles', libellesDe('derive-config.js', { scan_bilan: ':scannees / :machines / :categories' }))}
            <p id="drift-annonce"></p><div id="drift-summary"></div>
            <table><tbody id="drift-tbody"></tbody></table>
            <button id="scan-all-btn">scanner</button>`, 'derive-config.js');
        p.q('#scan-all-btn').click();
        p.dernier('/drift/scan_all').repond(reponse(200, corps));
        await laisse();
        verifie('le bilan', p.q('#drift-annonce').textContent === attendu, p.q('#drift-annonce').textContent);
    });
}

scenario('LOT-D', 'graylog : un deploiement refuse nomme les gabarits en echec (templates_failed)', async () => {
    const p = page(`
        ${ilot('graylog-libelles', libellesDe('graylog.js', { gabarits_echec: 'en echec : :noms' }))}
        <button data-onglet="deploy" data-rw="onglet-deploy">deployer</button><p data-rw="graylog-machines-etat"></p>
        ${fixtureParAncres('graylog.js', { 'graylog-gabarit-panneau': '<div data-rw="graylog-gabarit-panneau" hidden></div>' })}`,
    'graylog.js');
    p.rw('onglet-deploy').click();
    p.dernier('/graylog/servers').repond(reponse(200, { success: true, servers: [{ id: 4, name: 'srv-g', ip: '192.0.2.4' }] }));
    await laisse();
    p.rw('graylog-machine-deploy').click();
    p.rw('graylog-machine-confirmer').click();
    const d = p.dernier('/graylog/deploy');
    verifie('temoin : le deploiement part', !! d);
    if (! d) { return; }
    d.repond(reponse(200, { success: false, templates_pushed: ['tpl-ok'], templates_failed: ['tpl-x', 'tpl-y'], stderr: '' }));
    await laisse();
    const dit = p.rw('graylog-machines-etat').textContent;
    verifie('les gabarits refuses sont nommes', dit === 'err_deploiement · en echec : tpl-x, tpl-y', dit);
});

for (const [nom, rep, attendu, interdit] of [
    ['un echec dit l\'etat de la machine et le motif de rsyslog',
        () => reponse(200, { success: false, message: 'refuse, anciens fichiers remis', stderr: 'ligne 6' }),
        /anciens fichiers remis.*ligne 6/, /geste_incertain/],
    ['504 incertain : issue inconnue, pas un echec',
        () => reponse(504, { success: false, incertain: true, message: 'delai' }), /^geste_incertain$/, /delai/],
    ['reponse illisible : issue inconnue', () => reponse(502, '<html>'), /^geste_incertain$/, /err_/],
]) {
    scenario('P3-05', `graylog : ${nom}`, async () => {
        const p = page(`
            ${ilot('graylog-libelles', libellesDe('graylog.js'))}
            <button data-onglet="deploy" data-rw="onglet-deploy">deployer</button><p data-rw="graylog-machines-etat"></p>
            ${fixtureParAncres('graylog.js', { 'graylog-gabarit-panneau': '<div data-rw="graylog-gabarit-panneau" hidden></div>' })}`,
        'graylog.js');
        p.rw('onglet-deploy').click();
        p.dernier('/graylog/servers').repond(reponse(200, { success: true, servers: [{ id: 4, name: 'srv-g', ip: '192.0.2.4' }] }));
        await laisse();
        p.rw('graylog-machine-deploy').click();
        p.rw('graylog-machine-confirmer').click();
        p.dernier('/graylog/deploy').repond(rep());
        await laisse();
        const dit = p.rw('graylog-machines-etat').textContent;
        verifie('ce qui doit se lire', attendu.test(dit), dit);
        verifie('ce qui ne doit pas s\'y lire', ! interdit.test(dit), dit);
    });
}

scenario('LOT-D', 'wazuh : aucun ecran n\'emet `set_group` (501 au lot D) — la liste fermee le rend inexprimable', async () => {
    const sources = readdirSync(JS).filter((f) => f.endsWith('.js')).map((f) => readFileSync(join(JS, f), 'utf8'));
    verifie('temoin : la liste fermee de wazuh porte ses chemins', sources.some((s) => s.includes("'/wazuh/rules/'")));
    verifie('aucun script ne vise /wazuh/group', ! sources.some((s) => /['"`]\/wazuh\/group/.test(s)));
});

/* ── P5-08 : politiques sudo / SFTP — chaque issue a sa phrase, et le contenu se montre ── */

const ECRANS_POLITIQUES = [
    ['politiques sudo', pagePolitiques, 'politique', 'sudo', '/etc/sudoers.d/rootwarden-alice', 'alice ALL=(root) /usr/bin/journalctl\n'],
    ['acces SFTP', pageSftp, 'sftp', 'sftp', '/etc/ssh/sshd_config.d/rootwarden-alice.conf', 'Match User alice\n'],
];

scenario('P5-08', 'politiques : « Auditer » montre le contenu du fichier, et distingue absent, vide, illisible et inconnu', async () => {
    for (const [nom, fabrique, pre, type, chemin, contenu] of ECRANS_POLITIQUES) {
        const cas = [
            // La forme de `sudo_audit` / `sftp_audit`.
            [200, { success: true, exists: true, content: contenu, target_path: chemin }, 'issue_audit_ok', contenu],
            [200, { success: true, exists: false, content: '', target_path: chemin }, 'issue_audit_absent', null],
            [200, { success: true, exists: true, content: '', target_path: chemin }, 'issue_audit_vide', null],
            [500, { success: false, message: 'Erreur SSH' }, 'issue_audit_echec', 'Erreur SSH'],
            [504, { success: false, incertain: true, message: 'delai' }, 'issue_audit_inconnue', null],
        ];
        const p = fabrique();
        for (const [statut, corps, cle, detail] of cas) {
            p.rw(pre + '-auditer').click();
            p.dernier('/policy/' + type + '/audit').repond(reponse(statut, corps));
            await laisse();
            const attendue = cle + ' alice@srv-b ' + (corps.target_path || '?');
            verifie(nom + ' ' + cle, p.rw(pre + '-annonce').textContent === attendue, p.rw(pre + '-annonce').textContent);
            verifie(nom + ' ' + cle + ' : cadre', p.rw(pre + '-resultat').hidden === (detail === null)
                && (detail === null || p.rw(pre + '-sortie').textContent === detail),
                p.rw(pre + '-resultat').hidden + ' ' + p.rw(pre + '-sortie').textContent);
        }
    }
});

scenario('P5-08', 'politiques : reussite, echec et issue inconnue ont chacun leur phrase, jamais un cadre vide', async () => {
    for (const [nom, fabrique, pre, type, chemin] of ECRANS_POLITIQUES) {
        for (const geste of ['deploy', 'remove', 'rollback']) {
            const p = fabrique(`<table><tr><td>2026-12-01</td><td><button data-rw="${pre}-rollback" data-deploiement="7">annuler</button></td></tr></table>`);
            const joue = async (repond) => {
                if (geste === 'rollback') { p.rw(pre + '-rollback').click(); } else {
                    p.rw(pre + (geste === 'deploy' ? '-deployer' : '-retirer')).click();
                    p.rw(pre + '-confirmer').click();
                }
                repond(p.dernier(geste === 'rollback' ? '/policy/rollback' : '/policy/' + type + '/' + geste));
                await laisse();
                return [p.rw(pre + '-annonce').textContent, p.rw(pre + '-annonce').className, p.rw(pre + '-resultat').hidden];
            };
            const [ok, classeOk, videOk] = await joue((a) => a.repond(reponse(200, { success: true, target_path: chemin,
                previous_content: null, new_content: 'x', validation_output: 'parsed OK', deployment_id: 4 })));
            verifie(nom + ' ' + geste + ' reussi', ok === 'issue_' + geste + '_ok alice@srv-b ' + chemin
                && classeOk.includes('--ok') && videOk, ok + ' ' + classeOk);
            const [ko, classeKo, videKo] = await joue((a) => a.repond(reponse(400, { success: false, message: 'visudo refuse' })));
            verifie(nom + ' ' + geste + ' en echec', ko.startsWith('issue_' + geste + '_echec') && classeKo.includes('--echec')
                && ! videKo && p.rw(pre + '-sortie').textContent === 'visudo refuse', ko + ' ' + classeKo);
            for (const [cas, repond] of [['coupure', (a) => a.rejette()],
                ['504', (a) => a.repond(reponse(504, { success: false, incertain: true, message: 'delai' }))]]) {
                const [inc, classeInc, videInc] = await joue(repond);
                verifie(nom + ' ' + geste + ' ' + cas, inc.startsWith('issue_inconnue alice@srv-b')
                    && classeInc.includes('--attention') && videInc, inc + ' ' + classeInc);
            }
        }
        for (const cle of Object.keys(PHRASES_POLITIQUES)) {
            const vraie = traduit((pre === 'sftp' ? 'sftp.' : 'politiques.') + cle);
            verifie(nom + ' : ' + cle + ' existe et nomme la machine', !! vraie && vraie.includes(':machine'), vraie);
        }
    }
});

/*
 * ── LOT-D : politiques sudo / SFTP — `etat_intermediaire` et `etat_illisible`
 * sont des ALERTES distinctes d'un echec ordinaire. Le texte est le `message`
 * du backend, pose en texte (jamais interprete) ; un `output` partiel ne le
 * masque pas. Le temoin d'echec ordinaire garde son apparence d'echec.
 */
const MESSAGE_PIEGE = 'Etat intermediaire : <b>verifier</b> la machine';

function etatAffiche(p, prefixe) {
    const zone = p.rw(prefixe + '-resultat');
    return {
        visible: ! zone.hidden,
        texte: p.rw(prefixe + '-sortie').textContent,
        enfants: p.rw(prefixe + '-sortie').children.length,
        intermediaire: zone.classList.contains('rw-resultat--etat-intermediaire'),
        illisible: zone.classList.contains('rw-resultat--etat-illisible'),
        role: zone.getAttribute('role'),
        echec: zone.classList.contains('rw-resultat--externe'),
    };
}

scenario('LOT-D', 'politiques sudo : un deploiement en etat intermediaire s\'affiche en alerte distincte, son message en texte', async () => {
    const p = pagePolitiques();
    p.rw('politique-deployer').click();
    p.rw('politique-confirmer').click();
    p.dernier('/policy/sudo/deploy').repond(reponse(400, { success: false, etat_intermediaire: true,
        message: MESSAGE_PIEGE, validation_output: 'sortie partielle', output: 'sortie partielle' }));
    await laisse();
    const e = etatAffiche(p, 'politique');
    verifie('temoin : le resultat est affiche', e.visible);
    verifie('le texte est le message du backend, tel quel', e.texte === MESSAGE_PIEGE, e.texte);
    verifie('aucun balisage n\'est interprete', e.enfants === 0, e.enfants);
    verifie('l\'alerte « etat intermediaire » est posee', e.intermediaire, JSON.stringify(e));
    verifie('elle est annoncee (role alert)', e.role === 'alert', e.role);
    verifie('ce n\'est pas l\'alerte « illisible »', ! e.illisible);
});

scenario('LOT-D', 'acces SFTP : un audit sur etat illisible (502) s\'affiche en alerte distincte', async () => {
    const p = pageSftp();
    p.rw('sftp-auditer').click();
    p.dernier('/policy/sftp/audit').repond(reponse(502, { success: false, etat_illisible: true,
        message: 'Etat de la machine illisible : aucun changement.' }));
    await laisse();
    const e = etatAffiche(p, 'sftp');
    verifie('le texte est le message du backend', e.texte === 'Etat de la machine illisible : aucun changement.', e.texte);
    verifie('l\'alerte « etat illisible » est posee', e.illisible, JSON.stringify(e));
    verifie('elle est annoncee (role alert)', e.role === 'alert', e.role);
    verifie('ce n\'est pas l\'alerte « intermediaire »', ! e.intermediaire);
});

scenario('LOT-D', 'acces SFTP : un retour arriere en etat intermediaire s\'affiche en alerte, un contenu partiel ne masque pas le message', async () => {
    const p = pageSftp(`<table><tr><td>2026-12-01</td><td><button data-rw="sftp-rollback" data-deploiement="7">annuler</button></td></tr></table>`);
    p.rw('sftp-rollback').click();
    p.dernier('/policy/rollback').repond(reponse(400, { success: false, etat_intermediaire: true,
        message: MESSAGE_PIEGE, content: 'Match User alice' }));
    await laisse();
    const e = etatAffiche(p, 'sftp');
    verifie('temoin : la question a ete posee', p.confirmations.length === 1, p.confirmations.length);
    verifie('le texte est le message, pas le contenu partiel', e.texte === MESSAGE_PIEGE, e.texte);
    verifie('l\'alerte « etat intermediaire » est posee', e.intermediaire && e.role === 'alert', JSON.stringify(e));
});

scenario('LOT-D', 'politiques sudo : un retrait refuse sur etat illisible (502) s\'affiche en alerte distincte', async () => {
    const p = pagePolitiques();
    p.rw('politique-retirer').click();
    p.rw('politique-confirmer').click();
    p.dernier('/policy/sudo/remove').repond(reponse(502, { success: false, etat_illisible: true,
        message: 'Etat de la machine illisible : aucun changement.' }));
    await laisse();
    const e = etatAffiche(p, 'politique');
    verifie('l\'alerte « etat illisible » est posee', e.illisible && e.role === 'alert', JSON.stringify(e));
});

scenario('LOT-D', 'temoin : un echec ordinaire reste un echec, sans alerte d\'etat, et une alerte precedente est levee', async () => {
    for (const [nom, fabrique, prefixe, chemin] of [
        ['politiques', pagePolitiques, 'politique', '/policy/sudo/deploy'],
        ['acces SFTP', pageSftp, 'sftp', '/policy/sftp/deploy'],
    ]) {
        const p = fabrique();
        p.rw(prefixe + '-deployer').click();
        p.rw(prefixe + '-confirmer').click();
        p.dernier(chemin).repond(reponse(400, { success: false, etat_intermediaire: true, message: 'premier' }));
        await laisse();
        verifie(nom + ' — temoin : la premiere reponse pose l\'alerte', etatAffiche(p, prefixe).intermediaire);
        p.rw(prefixe + '-deployer').click();
        p.rw(prefixe + '-confirmer').click();
        p.dernier(chemin).repond(reponse(400, { success: false, message: 'visudo a refuse la regle' }));
        await laisse();
        const e = etatAffiche(p, prefixe);
        verifie(nom + ' — le texte est la cause', e.texte === 'visudo a refuse la regle', e.texte);
        verifie(nom + ' — c\'est un echec', e.echec);
        verifie(nom + ' — sans alerte d\'etat ni role alert', ! e.intermediaire && ! e.illisible && e.role === null,
            JSON.stringify(e));
    }
});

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

function pageDocker(surcharges) {
    return page(`
        ${ilot('docker-libelles', libellesDe('docker.js', surcharges))}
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

scenario('L6-05', 'docker : les serveurs en echec du scan du parc sont NOMMES', async () => {
    const p = pageDocker({ scan_all_echecs: traduit('docker.scan_all_echecs') });
    p.rw('docker-scan-tout').click();
    p.dernier('/docker/scan_all').repond(reponse(200, FLUX_PARC));
    await laisse(20);
    const zone = p.rw('docker-scan-echecs');
    verifie('temoin : la liste des echecs est posee', !! zone);
    if (! zone) { return; }
    const t = zone.textContent;
    verifie('l\'echec est nomme', t.includes('srv-b') && ! /\doms/.test(t), t);
});

scenario('P5-06', 'docker : un scan sans reponse n\'est pas annonce en echec', async () => {
    const p = pageDocker();
    p.choisit(p.rw('docker-machine'), '1');
    p.rw('docker-scan-un').click();
    p.dernier('/docker/scan').repond(reponse(504, { success: false, incertain: true, message: 'delai' }));
    await laisse();
    verifie('issue inconnue', p.rw('docker-message').textContent === 'scan_incertain', p.rw('docker-message').textContent);
});

scenario('L6-23', 'docker : un echec de lecture n\'affiche pas « aucun conteneur »', async () => {
    const p = pageDocker();
    const lecture = p.dernier('/docker/results');
    verifie('temoin : la page lit les resultats', !! lecture);
    if (! lecture) { return; }
    lecture.repond(reponse(500, { success: false }));
    await laisse();
    const corps = p.rw('docker-corps');
    verifie('le tableau ne dit pas « empty »', ! corps || ! corps.textContent.includes('empty'), corps && corps.textContent);
    verifie('l\'echec est annonce', p.rw('docker-message').textContent === 'err_load', p.rw('docker-message').textContent);
});

/* ═══ JS-12 — un geste en vol ne part pas deux fois ════════════════════════ */

/* ── P5-22 : ce qu'un lecteur d'ecran entend ── */

const DEMANDE = { id: 5, status: 'pending', action_type: 'sudo_deploy', target: 'alice', machine_name: 'srv-a', requester: 'bob', is_own: false };

async function pageApprobations() {
    const p = page(FIXTURES_JS9['approbations.js'](), 'approbations.js');
    p.dernier('/approvals?status=pending').repond(reponse(200, { success: true, approvals: [DEMANDE] }));
    await laisse();
    return p;
}

scenario('P5-22', 'approbations : l\'onglet choisi se declare selectionne, et lui seul', async () => {
    const p = await pageApprobations();
    p.rw('onglet-approved').click();
    verifie('aria-selected suit le choix', p.rw('onglet-approved').getAttribute('aria-selected') === 'true'
        && p.rw('onglet-pending').getAttribute('aria-selected') === 'false');
});

scenario('P5-22', 'approbations : une decision refusee ou sans reponse s\'annonce et ne remplace pas le tableau', async () => {
    const cas = [
        [(a) => a.repond(reponse(409, { success: false, message: 'Demande deja traitee' })), 'Demande deja traitee', '--echec'],
        [(a) => a.repond(reponse(500, {})), 'err_decide', '--echec'],
        [(a) => a.repond(reponse(504, { success: false, incertain: true, message: 'delai' })), 'err_inconnue', '--attention'],
        [(a) => a.rejette(), 'err_inconnue', '--attention'],
        [(a) => a.repond(reponse(200, { success: true })), 'done', '--ok'],
    ];
    for (const [repond, texte, classe] of cas) {
        const p = await pageApprobations();
        [...p.q('#appr-tbody').querySelectorAll('button')].find((b) => b.textContent === 'approve').click();
        repond(p.dernier('/approvals/5/approve'));
        await laisse();
        const zone = p.rw('appr-annonce');
        verifie('annonce : ' + texte, zone.textContent === texte && zone.className.includes(classe), zone.className + ' ' + zone.textContent);
        verifie(texte + ' : la liste reste, et se relit', p.q('#appr-tbody').textContent.includes('sudo_deploy')
            && p.enAttente('/approvals?status=pending').length === 1);
    }
});

scenario('P5-22', 'approbations : un chargement en echec s\'annonce', async () => {
    const p = page(FIXTURES_JS9['approbations.js'](), 'approbations.js');
    p.dernier('/approvals?status=pending').repond(reponse(500, {}));
    await laisse();
    verifie('annonce', p.rw('appr-annonce').textContent === 'err_load', p.rw('appr-annonce').textContent);
});

scenario('P5-22', 'taches : la zone annoncee ne change que si l\'etat change', async () => {
    const p = page(FIXTURES_JS9['taches.js']().replace('"etat_liste":"etat_liste"', '"etat_liste":":total/:en_cours/:echecs"'), 'taches.js');
    const etat = p.q('#task-etat');
    let ecritures = 0;
    const origine = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(etat), 'textContent')
        || Object.getOwnPropertyDescriptor(Object.getPrototypeOf(Object.getPrototypeOf(etat)), 'textContent');
    Object.defineProperty(etat, 'textContent', { get() { return origine.get.call(this); },
        set(v) { ecritures += 1; origine.set.call(this, v); } });
    const tour = async (taches) => {
        p.dernier('/tasks/list').repond(taches ? reponse(200, { success: true, tasks: taches }) : reponse(500, {}));
        p.dernier('/tasks/stats').repond(reponse(200, { success: true, last24h: {}, running: 0 }));
        await laisse();
        p.q('#task-filter').dispatchEvent(p.evenement('change'));      // le meme chargement que la minuterie
        return [etat.textContent, ecritures];
    };
    const enCours = { status: 'running', task_type: 'cve_scan', label: 't' };
    verifie('premier etat', String(await tour([enCours])) === '1/1/0,1', etat.textContent + ' ' + ecritures);
    verifie('rien de neuf : aucune ecriture', String(await tour([enCours])) === '1/1/0,1', ecritures);
    verifie('une tache echoue : annonce', String(await tour([{ ...enCours, status: 'error' }])) === '1/0/1,2', etat.textContent);
    verifie('un chargement en echec : annonce une fois', String(await tour(null)) === 'err_load,3' && String(await tour(null)) === 'err_load,3', ecritures);
    verifie('temoin : l\'heure reste affichee a chaque tour', p.q('#task-annonce').textContent !== '');
});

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

/* ── L6-27 : step-up, notifications, lien CVE ── */

scenario('L6-27', 'step-up : le code consomme ne reste pas dans le champ apres un defi reussi', async () => {
    const p = pagePolitiques();
    p.rw('politique-deployer').click();
    p.rw('politique-confirmer').click();
    p.dernier('/policy/sudo/deploy').repond(reponse(403, { success: false, step_up_required: true,
        action: 'policy_sudo_deploy' }));
    await laisse();
    verifie('temoin : le defi est ouvert', ! p.rw('politiques-panneau-stepup').hidden);
    p.rw('politiques-stepup-code').value = '123456';
    p.rw('politiques-stepup-valider').click();
    p.dernier('/profil/step-up').repond(reponse(200, { success: true }));
    await laisse();
    verifie('temoin : le geste est rejoue', p.enAttente('/policy/sudo/deploy').length === 1);
    verifie('le champ du code est vide', p.rw('politiques-stepup-code').value === '', p.rw('politiques-stepup-code').value);
});

/* ── M05 et M06 : step-up.js — seul `success: true` rejoue, et un code ne part qu'une fois ── */

async function defiPolitiques(p) {
    p.rw('politique-deployer').click();
    p.rw('politique-confirmer').click();
    p.dernier('/policy/sudo/deploy').repond(reponse(403, { success: false, step_up_required: true,
        action: 'policy_sudo_deploy' }));
    await laisse();
    p.rw('politiques-stepup-code').value = '123456';
}

scenario('M05', 'step-up : un 200 qui dit `success: false` ne rejoue pas le geste', async () => {
    const p = pagePolitiques();
    await defiPolitiques(p);
    p.rw('politiques-stepup-valider').click();
    p.dernier('/profil/step-up').repond(reponse(200, { success: false, message: 'code refuse' }));
    await laisse();
    verifie('le geste n\'est pas rejoue', p.enAttente('/policy/sudo/deploy').length === 0);
    verifie('le defi reste ouvert', ! p.rw('politiques-panneau-stepup').hidden);
});

/*
 * Un bouton desactive ne recoit pas de clic (navigateur comme faux DOM) : la
 * voie qui n'est gardee QUE par le verrou de `valide()` est la touche Entree
 * dans le champ, qui l'appelle directement.
 */
scenario('M06', 'step-up : « Valider » puis Entree pendant l\'envoi n\'envoient le code qu\'une fois', async () => {
    const p = pagePolitiques();
    await defiPolitiques(p);
    p.rw('politiques-stepup-valider').click();
    p.rw('politiques-stepup-code').dispatchEvent(p.evenement('keydown', { key: 'Enter' }));
    await laisse();
    verifie('un seul envoi du code', p.appels.filter((a) => a.url === '/profil/step-up').length === 1,
        p.appels.filter((a) => a.url === '/profil/step-up').length);
});

function pageNotifications() {
    return page(`
        ${ilot('notif-libelles', libellesDe('notifications.js', { err_reseau: 'echec :statut', tout_lu: ':nombre lues' }))}
        <span data-rw="notif-pastille">3</span><p data-rw="notif-annonce"></p>
        <table><tbody data-rw="notif-corps"></tbody></table>
        <button data-rw="notif-tout-lire">tout lire</button>`, 'notifications.js');
}

scenario('L6-23', 'notifications : « tout lire » sans success === true n\'annonce rien de lu', async () => {
    const p = pageNotifications();
    p.rw('notif-tout-lire').click();
    p.dernier('/notifications/tout-lire').repond(reponse(200, { message: 'autre contrat' }));
    await laisse();
    const dit = p.rw('notif-annonce').textContent;
    verifie('l\'echec est dit', dit.startsWith('echec'), dit);
    verifie('la pastille garde son compte', p.rw('notif-pastille').textContent === '3');
});

scenario('L6-27', 'notifications : un compte absent ne s\'affiche pas « undefined »', async () => {
    const p = pageNotifications();
    p.rw('notif-tout-lire').click();
    p.dernier('/notifications/tout-lire').repond(reponse(200, { success: true, touchees: 2 }));
    await laisse();
    verifie('la pastille ne dit pas undefined', p.rw('notif-pastille').textContent !== 'undefined',
        p.rw('notif-pastille').textContent);
    verifie('temoin : le verdict est dit', p.rw('notif-annonce').textContent === '2 lues', p.rw('notif-annonce').textContent);
});

scenario('L6-27', 'scan CVE : le lien vers cve.org ne transmet pas l\'adresse du portail', async () => {
    const p = pageScanCve();
    await deplieScanCve(p);
    const a = p.q('#findings-body-7').querySelector('a');
    verifie('temoin : le lien est rendu', !! a);
    if (! a) { return; }
    const rel = String(a.rel || a.getAttribute('rel') || '');
    verifie('noopener et noreferrer', /\bnoopener\b/.test(rel) && /\bnoreferrer\b/.test(rel), rel);
});

/* ═══ L6-15 / L6-18 / L6-05 — socle.js : theme, jeton, parametres ══════════ */

/*
 * Le style calcule est LU DANS rw.css : la propriete personnalisee demandee
 * est cherchee dans le bloc `:root[data-theme="dark"]` si la racine porte
 * `data-theme="dark"`, sinon dans `:root`. Le banc mesure donc l'ACCORD entre
 * le script et la feuille — c'est leur desaccord (#0f1722 contre #0c1518) qui
 * cassait la bascule.
 */
const FEUILLE = readFileSync(join(ICI, '..', '..', 'public', 'css', 'rw.css'), 'utf8');
function blocCss(selecteur) {
    const i = FEUILLE.indexOf(selecteur + ' {');
    if (i === -1) { return ''; }
    return FEUILLE.slice(i, FEUILLE.indexOf('}', i));
}
function styleDeLaFeuille(el, nom) {
    const sombre = el && el.getAttribute && el.getAttribute('data-theme') === 'dark';
    const bloc = sombre ? blocCss(':root[data-theme="dark"]') : blocCss(':root');
    const m = new RegExp('(?:^|[;{\\s])' + nom.replace(/[-]/g, '\\-') + '\\s*:\\s*([^;]+);').exec(bloc);
    return m ? m[1].trim() : '';
}

scenario('L6-15', 'theme : depuis le sombre, la bascule revient au clair (et repart au sombre)', async () => {
    const stockage = {};
    const p = page('<button data-rw="theme-bascule">t</button>', [], {
        styleCalcule: styleDeLaFeuille,
        localStorage: { getItem: (k) => stockage[k] ?? null, setItem: (k, v) => { stockage[k] = String(v); }, removeItem() {} },
    });
    const racine = p.fenetre.document.documentElement;
    racine.setAttribute('data-theme', 'dark');
    verifie('temoin : la feuille declare un theme sombre et un clair',
        styleDeLaFeuille(racine, '--rw-fond') !== '' && styleDeLaFeuille({ getAttribute: () => null }, '--rw-fond') !== '');
    p.rw('theme-bascule').click();
    verifie('depuis le sombre, un clic passe au clair', racine.getAttribute('data-theme') === 'light', racine.getAttribute('data-theme'));
    verifie('le choix est retenu', stockage['rw-theme'] === 'light', stockage['rw-theme']);
    p.rw('theme-bascule').click();
    verifie('depuis le clair, un clic passe au sombre', racine.getAttribute('data-theme') === 'dark', racine.getAttribute('data-theme'));
});

/* ── P02, P03, P09 : les trois delegations du socle, mesurees par leur EFFET ──
 * `CspScriptsTest` ne verifie que la presence de la chaine `[data-…]` ; ici
 * l'impression part, le formulaire s'envoie, l'envoi natif est empeche — et
 * chacun a son temoin sans l'attribut.
 */
scenario('P02', 'socle : un clic dans [data-imprime] imprime, ailleurs non', async () => {
    const p = page('<button data-imprime><span data-rw="dedans">imprimer</span></button><button data-rw="autre">x</button>', []);
    p.rw('autre').click();
    verifie('temoin : un autre bouton n\'imprime pas', p.impressions === 0, p.impressions);
    p.rw('dedans').click();
    verifie('le clic imprime', p.impressions === 1, p.impressions);
});

scenario('P03', 'socle : un selecteur [data-soumet-au-changement] envoie son formulaire, un autre non', async () => {
    const p = page(`<form><select data-rw="soumet" data-soumet-au-changement><option value="a">a</option><option value="b">b</option></select>
        <select data-rw="simple"><option value="a">a</option><option value="b">b</option></select></form>`, []);
    let envois = 0;
    const formulaire = { submit() { envois += 1; } };
    p.rw('soumet').form = formulaire;
    p.rw('simple').form = formulaire;
    p.choisit(p.rw('simple'), 'b');
    verifie('temoin : un selecteur ordinaire n\'envoie rien', envois === 0, envois);
    p.choisit(p.rw('soumet'), 'b');
    verifie('le changement envoie le formulaire', envois === 1, envois);
});

scenario('P09', 'socle : un formulaire [data-sans-envoi] n\'est pas envoye au serveur, un autre si', async () => {
    const p = page('<form data-rw="sans" data-sans-envoi></form><form data-rw="normal"></form>', []);
    const envoi = (f) => f.dispatchEvent(p.evenement('submit'));
    verifie('temoin : un formulaire ordinaire part', envoi(p.rw('normal')) === true);
    verifie('l\'envoi natif est empeche', envoi(p.rw('sans')) === false);
});

scenario('L6-18', 'jeton CSRF : pose sur une ecriture locale, jamais envoye a une autre origine', async () => {
    const p = page('<p>x</p>', []);
    const f = p.fenetre.fetch;
    f('/local/ecriture', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    f('https://portail.test/absolu', { method: 'DELETE' });
    f('/lecture', { method: 'GET' });
    f('https://tiers.example/x', { method: 'POST', headers: {} });
    f('//tiers.example/y', { method: 'POST' });
    f('/deja', { method: 'POST', headers: { 'x-csrf-token': 'autre' } });
    const de = (u) => p.appels.find((a) => a.url === u);
    verifie('POST local : jeton pose', enteteCsrf(de('/local/ecriture').entetes) === 'jeton-de-test');
    verifie('POST local : les autres en-tetes sont gardes', de('/local/ecriture').entetes['Content-Type'] === 'application/json');
    verifie('DELETE absolu sur la meme origine : jeton pose', enteteCsrf(de('https://portail.test/absolu').entetes) === 'jeton-de-test');
    verifie('GET : rien d\'ajoute', enteteCsrf(de('/lecture').entetes) === null);
    verifie('autre origine : JAMAIS de jeton', enteteCsrf(de('https://tiers.example/x').entetes) === null);
    verifie('`//hote` est une autre origine : JAMAIS de jeton', enteteCsrf(de('//tiers.example/y').entetes) === null);
    verifie('un jeton deja pose n\'est pas double', enteteCsrf(de('/deja').entetes) === 'autre'
        && Object.keys(de('/deja').entetes).length === 1, JSON.stringify(de('/deja').entetes));
    // Le scenario a VOLONTAIREMENT emis des ecritures sans jeton (vers un tiers) :
    // elles sont retirees du controle general, qui ne vaut que pour les pages.
    p.appels.splice(0, p.appels.length);
});

scenario('L6-05', 'RW.remplit : `:n` ne mange pas `:noms`, l\'ordre des cles ne compte pas, `$&` reste une donnee', async () => {
    const p = page('<p>x</p>', []);
    const r = p.fenetre.RW.remplit;
    const modele = traduit('plateforme.panneau_cible_n');
    verifie('temoin : le libelle reel porte :n et :noms', /:n\b/.test(modele) && /:noms/.test(modele), modele);
    const t = r(modele, { n: 3, noms: 'srv-a, srv-b, srv-c' });
    verifie('les cibles sont nommees', t.includes('srv-a, srv-b, srv-c') && ! t.includes('3oms'), t);
    verifie('ordre inverse, meme texte', r(modele, { noms: 'srv-a, srv-b, srv-c', n: 3 }) === t);
    verifie('`$&` dans une donnee reste litteral', r('compte :nom', { nom: 'a$&b' }) === 'compte a$&b');
    verifie('un parametre inconnu reste tel quel', r(':inconnu et :n', { n: 1 }) === ':inconnu et 1');
});

/* ═══ L6-05 / L6-06 / L6-19 / L6-23 — cle-plateforme.js ═══════════════════ */

function pageClePlateforme() {
    const textes = libellesDe('cle-plateforme.js', {
        // Le VRAI libelle : c'est lui qui portait `:n` et `:noms`.
        panneau_cible_n: traduit('plateforme.panneau_cible_n'),
        panneau_cible_une: traduit('plateforme.panneau_cible_une'),
        geste_ligne_echec: traduit('plateforme.geste_ligne_echec'),
        geste_en_cours: traduit('plateforme.geste_en_cours'),
        geste_echec_reseau: traduit('plateforme.geste_echec_reseau'),
        panneaux: {
            ressaisir: { titre: 'ressaisir', texte: '', effets: [], bouton: 'ressaisir' },
            deployer: { titre: 'deployer', texte: '', effets: [], bouton: 'deployer' },
            effacer: { titre: 'effacer', texte: '', effets: [], bouton: 'effacer' },
            rotation: { titre: 'rotation', texte: '', effets: [], bouton: 'rotation' },
        },
        ...Object.fromEntries(['rotation_refusee', 'rotation_bloquante', 'rotation_faite', 'rotation_a_redeployer',
            'rotation_archivee', 'rotation_ancienne_restante'].map((c) => [c, traduit('plateforme.' + c)])),
        rotation_motifs: { injoignable: 'ne répond pas', inconnu: 'n\'a pas reçu la clé' },
        bornes: {},
    });
    const portees = { deployer: { ids: [1, 2, 3], noms: ['srv-a', 'srv-b', 'srv-c'], sensibles: [] } };
    return page(`
        ${ilot('cle-textes', textes)}${ilot('cle-portees', portees)}
        <div data-rw="cle-message"></div><code data-rw="cle-valeur"></code>
        <button data-geste="ressaisir" data-machine="1" data-nom="srv-a">r</button>
        <button data-geste="ressaisir" data-machine="2" data-nom="srv-b">r</button>
        <button data-geste="effacer" data-machine="2" data-nom="srv-b">e</button>
        <button data-portee="parc" data-geste="deployer">d</button>
        <button data-portee="flotte" data-geste="rotation" data-total="3">rot</button>
        <div data-rw="cle-panneau" hidden>
            <h3 data-rw="cle-panneau-titre"></h3><p data-rw="cle-panneau-texte"></p><ul data-rw="cle-panneau-effets"></ul>
            <p data-rw="cle-panneau-cibles"></p><p data-rw="cle-panneau-prod"></p><p data-rw="cle-panneau-borne"></p>
            <div data-rw="cle-panneau-champ"><input type="password" data-rw="cle-panneau-mdp"></div>
            <div data-rw="cle-panneau-motif"><input data-rw="cle-panneau-motif-valeur"></div>
            <div data-rw="cle-panneau-recopie"><input data-rw="cle-panneau-recopie-valeur"></div>
            <button data-rw="cle-panneau-annuler">annuler</button><button data-rw="cle-panneau-confirmer">ok</button>
        </div>
        <div data-rw="cle-geste-journal"></div><button data-rw="cle-recharger" hidden>r</button>`, 'cle-plateforme.js');
}
const boutonLigne = (p, geste, id) => p.q('[data-geste="' + geste + '"][data-machine="' + id + '"]');
const journalCle = (p) => p.rw('cle-geste-journal').textContent;

scenario('L6-06', 'cle de plateforme : le mot de passe saisi pour A ne part pas vers B', async () => {
    const p = pageClePlateforme();
    boutonLigne(p, 'ressaisir', 1).click();
    p.rw('cle-panneau-mdp').value = 'secret-A';
    boutonLigne(p, 'ressaisir', 2).click();
    verifie('temoin : le panneau nomme B', p.rw('cle-panneau-cibles').textContent.includes('srv-b'), p.rw('cle-panneau-cibles').textContent);
    verifie('le champ est vide a l\'ouverture du panneau de B', p.rw('cle-panneau-mdp').value === '', p.rw('cle-panneau-mdp').value);
    p.rw('cle-panneau-confirmer').click();
    await laisse();
    const envois = p.appels.filter((a) => a.url.endsWith('/reenter_ssh_password'));
    verifie('aucun envoi sans saisie pour B', envois.length === 0, JSON.stringify(envois.map((a) => a.corps)));
    p.rw('cle-panneau-mdp').value = 'secret-B';
    p.rw('cle-panneau-confirmer').click();
    await laisse();
    const e = p.dernier('/reenter_ssh_password');
    verifie('temoin : la saisie pour B part vers B', !! e && e.corps.machine_id === 2 && e.corps.password === 'secret-B',
        e && JSON.stringify(e.corps));
});

scenario('L6-05', 'cle de plateforme : le panneau d\'un geste de parc NOMME ses machines', async () => {
    const p = pageClePlateforme();
    p.q('[data-portee="parc"]').click();
    const t = p.rw('cle-panneau-cibles').textContent;
    verifie('les trois machines sont nommees', ['srv-a', 'srv-b', 'srv-c'].every((n) => t.includes(n)), t);
    verifie('aucun « 3oms »', ! /\doms/.test(t), t);
});

scenario('L6-19', 'cle de plateforme : aucun second geste root ne part pendant le premier', async () => {
    const p = pageClePlateforme();
    boutonLigne(p, 'effacer', 2).click();
    p.rw('cle-panneau-confirmer').click();
    verifie('temoin : le premier geste est en vol', p.enAttente('/remove_ssh_password').length === 1);
    p.q('[data-portee="parc"]').click();
    p.rw('cle-panneau-confirmer').click();
    await laisse();
    verifie('aucun deploiement ne part pendant l\'effacement', p.appels.filter((a) => a.url.endsWith('/deploy_platform_key')).length === 0,
        p.appels.map((a) => a.url).join(', '));
    verifie('le refus se dit dans le journal', journalCle(p).includes('srv-b'), journalCle(p));
    p.dernier('/remove_ssh_password').repond(reponse(200, { success: true, message: 'ok' }));
    await laisse();
    p.q('[data-portee="parc"]').click();
    p.rw('cle-panneau-confirmer').click();
    verifie('temoin : une fois le premier rendu, le second part', p.enAttente('/deploy_platform_key').length === 1);
});

scenario('L6-23', 'cle de plateforme : un refus 403 sans `results` se dit refus, pas « peut-etre »', async () => {
    const p = pageClePlateforme();
    p.q('[data-portee="parc"]').click();
    p.rw('cle-panneau-confirmer').click();
    p.dernier('/deploy_platform_key').repond(reponse(403, { success: false, message: 'Permission refusee' }));
    await laisse();
    const j = journalCle(p);
    verifie('le message du serveur est relaye', j.includes('Permission refusee'), j);
    verifie('pas d\'annonce « sans verdict »', ! j.includes('geste_sans_verdict'), j);
});

scenario('L6-23', 'cle de plateforme : temoin — un 502 muet reste « sans verdict »', async () => {
    const p = pageClePlateforme();
    p.q('[data-portee="parc"]').click();
    p.rw('cle-panneau-confirmer').click();
    p.dernier('/deploy_platform_key').repond(reponse(502, '<html>bad gateway</html>', { type: 'text/html' }));
    await laisse();
    verifie('l\'incertitude est dite', journalCle(p).includes('geste_sans_verdict'), journalCle(p));
});

scenario('P2-04', 'cle de plateforme : la passerelle a coupe — issue inconnue, ni refus ni « reessayez »', async () => {
    const coupure = { success: false, incertain: true, message: 'Issue inconnue' };
    const p = pageClePlateforme();
    p.q('[data-portee="parc"]').click();
    p.rw('cle-panneau-confirmer').click();
    p.dernier('/deploy_platform_key').repond(reponse(504, coupure));
    await laisse();
    verifie('parc : l\'action est dite peut-etre en cours', /peut être encore en cours/.test(journalCle(p)), journalCle(p));
    verifie('parc : rien ne la dit echouee', ! /échoué/.test(journalCle(p)), journalCle(p));

    const q = pageClePlateforme();
    boutonLigne(q, 'effacer', 2).click();
    q.rw('cle-panneau-confirmer').click();
    q.dernier('/remove_ssh_password').repond(reponse(504, coupure));
    await laisse();
    verifie('une machine : meme verdict', /peut être encore en cours/.test(journalCle(q)) && ! /échoué/.test(journalCle(q)), journalCle(q));
});

/* ═══ Audit n°3, P5-16 — une date UTC s'affiche dans le fuseau du portail ═══ */

const DATES_UTC = {
    ete: { iso: '2026-07-01T10:00:00', paris: '2026-07-01 12:00:00', kiritimati: '2026-07-02 00:00:00' },
    hiver: { iso: '2026-12-01T10:00:00', paris: '2026-12-01 11:00:00', kiritimati: '2026-12-02 00:00:00' },
};

/** Joue `corps` avec un navigateur dans le fuseau `tz`, puis le rend. */
async function dansLeFuseau(tz, corps) {
    const avant = process.env.TZ;
    process.env.TZ = tz;
    try { await corps(); } finally {
        if (avant === undefined) { delete process.env.TZ; } else { process.env.TZ = avant; }
    }
}

/** Chaque ecran a dates : charge, repond avec la date `d`, rend le texte affiche. */
const ECRANS_A_DATES = {
    'taches': async (d) => {
        const p = page(FIXTURES_JS9['taches.js'](), 'taches.js');
        p.dernier('/tasks/list').repond(reponse(200, { success: true, tasks: [
            { id: 1, status: 'success', task_type: 'x', label: 't', started_at: d, finished_at: d }] }));
        p.dernier('/tasks/stats').repond(reponse(200, { success: true, last24h: {}, running: 0 }));
        await laisse();
        return p.q('#task-tbody').textContent;
    },
    'journal des commandes': async (d) => {
        const p = page(FIXTURES_JS9['journal-commandes.js'](), 'journal-commandes.js');
        p.dernier('/command_log').repond(reponse(200, { success: true, commands: [{ id: 1, command: 'ls', created_at: d }] }));
        await laisse();
        return p.q('#cmdlog-tbody').textContent;
    },
    'tickets': async (d) => {
        const p = pageTickets();
        p.dernier('/tickets').repond(reponse(200, { success: true, provider_enabled: false,
            tickets: [{ id: 1, source: 'manual', summary: 's', created_at: d }] }));
        await laisse();
        return p.q('#tickets-tbody').textContent;
    },
    'derive': async (d) => {
        const p = page(FIXTURES_JS9['derive-config.js'](), 'derive-config.js');
        p.dernier('/drift/results').repond(reponse(200, { success: true, machines: [
            { machine_id: 1, name: 'srv-a', categories: { sshd: { status: 'ok', detail: '' } }, drift_count: 0, checked_at: d }] }));
        await laisse();
        return p.q('#drift-tbody').textContent;
    },
    'docker': async (d) => {
        const p = pageDocker();
        p.dernier('/docker/results').repond(reponse(200, { success: true, containers: [
            { machine_id: 1, machine_name: 'srv-a', container_name: 'c', image: 'i', checked_at: d }] }));
        await laisse();
        return p.q('body').textContent;
    },
    'fail2ban, historique': async (d) => {
        const p = pageFail2ban();
        p.choisit(p.rw('f2b-serveur'), '1');
        p.dernier('/fail2ban/history').repond(reponse(200, { success: true, history: [
            { id: 1, jail: 'sshd', ip_address: '192.0.2.9', action: 'ban', performed_by: '1', created_at: d }] }));
        await laisse();
        return p.rw('f2b-historique-corps').textContent;
    },
    'sauvegardes': async (d) => {
        const p = page(FIXTURES_JS9['sauvegardes.js'](), ['step-up.js', 'sauvegardes.js']);
        p.dernier('/admin/backups').repond(reponse(200, { success: true, en_cours: null,
            backups: [{ filename: FICHIER, size_mb: 1, created_at: d }] }));
        await laisse();
        return p.q('#backup-tbody').textContent;
    },
    'mises a jour': async (d) => pageMajPlanif({ ...MACHINE_PLANIFIEE, last_checked: d }).q('.last-checked').textContent,
    'mises a jour, execution lue sur la machine': async (d) => {
        const p = pageMajPlanif(MACHINE_PLANIFIEE);
        p.rw('planifier-secu-5').click();
        p.dernier('/scheduled_updates').repond(planifsRendues({ le: d, code: 0 }));
        await laisse();
        return p.rw('planif-derniere-execution').textContent;
    },
    'graylog': async (d) => {
        const p = page(`
            ${ilot('graylog-libelles', libellesDe('graylog.js'))}
            <button data-onglet="deploy" data-rw="onglet-deploy">deployer</button><p data-rw="graylog-machines-etat"></p>
            ${fixtureParAncres('graylog.js', { 'graylog-gabarit-panneau': '<div data-rw="graylog-gabarit-panneau" hidden></div>' })}`,
        'graylog.js');
        p.rw('onglet-deploy').click();
        p.dernier('/graylog/servers').repond(reponse(200, { success: true, servers: [
            { id: 4, name: 'srv-g', ip: '192.0.2.4', last_deploy_at: d }] }));
        await laisse();
        return p.q('body').textContent;
    },
    'audit SSH, parc': async (d) => {
        const p = pageAuditSsh();
        p.dernier('/ssh-audit/fleet').repond(reponse(200, { success: true, results: [{ ...PARC_RENDU, last_scan: d }], total: 1 }));
        await laisse();
        return p.rw('audit-ssh-flotte').textContent;
    },
    'audit SSH, historique': async (d) => {
        const p = pageAuditSsh();
        p.choisit(p.rw('audit-ssh-serveur'), '1');
        p.dernier('/ssh-audit/results').repond(reponse(200, { success: true, results: [{ ...RELEVE_RENDU, audited_at: d }], total: 1 }));
        await laisse();
        return p.rw('audit-ssh-historique').textContent;
    },
    'audit SSH, planifications': async (d) => {
        const p = pageAuditSsh();
        p.dernier('/ssh-audit/schedules').repond(reponse(200, { success: true, schedules: [{ ...PLANIF_RENDUE, next_run: d }] }));
        await laisse();
        return p.rw('audit-ssh-planifs').textContent;
    },
    'pare-feu, historique': async (d) => {
        const p = pagePareFeu();
        p.choisit(p.rw('ipt-serveur'), '1');
        p.rw('ipt-histo-charger')?.click();
        p.appels.filter((a) => a.url.includes('historique')).forEach((h) => h.repond(reponse(200,
            { success: true, versions: [{ id: 7, date: d, auteur: 'x', motif: 'm' }], total: 1 })));
        await laisse();
        return p.rw('ipt-histo-corps').textContent;
    },
    'recherche, journal d\'audit': async (d) => {
        const p = pageRecherche('srv');
        p.dernier('/search?q=srv').repond(reponse(200, { success: true, total: 1,
            results: { audit: [{ id: 1, label: 'a', sub: 'alice', quand: d, link: '/adm/audit_log.php' }] } }));
        await laisse();
        return p.q('#search-results').textContent;
    },
};

for (const [ecran, texteAffiche] of Object.entries(ECRANS_A_DATES)) {
    scenario('P5-16', `${ecran} : une date UTC s'affiche dans le fuseau du portail, quel que soit le navigateur`, async () => {
        for (const tz of ['Europe/Paris', 'UTC', 'America/New_York']) {
            await dansLeFuseau(tz, async () => {
                for (const [saison, d] of Object.entries(DATES_UTC)) {
                    // Sans decalage (ancienne forme, base lue par le portail) et avec (backend).
                    for (const forme of [d.iso, d.iso.replace('T', ' '), d.iso + '+00:00']) {
                        const texte = await texteAffiche(forme);
                        verifie(`${saison}, navigateur ${tz}, forme ${forme}`, texte.includes(d.paris), texte.trim().slice(0, 160));
                    }
                }
            });
        }
    });
}

scenario('P5-16', 'taches : une tache lancee depuis une minute dure une minute', async () => {
    for (const tz of ['Europe/Paris', 'UTC']) {
        await dansLeFuseau(tz, async () => {
            const p = page(FIXTURES_JS9['taches.js'](), 'taches.js');
            const debut = new Date(Date.now() - 61000).toISOString().slice(0, 19);
            p.dernier('/tasks/list').repond(reponse(200, { success: true, tasks: [
                { id: 1, status: 'running', task_type: 'x', label: 't', started_at: debut, finished_at: null },
                { id: 2, status: 'success', task_type: 'x', label: 't', started_at: '2026-10-25T00:59:30+00:00',
                    finished_at: '2026-10-25T01:00:30+00:00' }] }));
            p.dernier('/tasks/stats').repond(reponse(200, { success: true, last24h: {}, running: 1 }));
            await laisse();
            const durees = p.q('#task-tbody').querySelectorAll('tr').map((tr) => tr.children[4].textContent);
            verifie(`en cours, navigateur ${tz}`, /^1m[1-5]s$/.test(durees[0]), durees[0]);
            verifie(`a cheval sur le changement d'heure, navigateur ${tz}`, durees[1] === '1m', durees[1]);
        });
    }
});

scenario('P5-16', 'mises a jour : l\'heure planifiee reste celle de la machine, et le dit', async () => {
    for (const forme of ['2026-12-22 02:30:00', '2026-12-22T02:30:00']) {
        const p = pageMajPlanif({ ...MACHINE_PLANIFIEE, maj_secu_date: forme });
        const cellule = p.q('.maj-secu-date');
        verifie('aucune conversion', cellule.textContent === '2026-12-22 02:30:00', cellule.textContent);
        verifie('l\'horloge est nommee', cellule.parentElement.textContent.includes('heure_machine'), cellule.parentElement.textContent);
    }
    const sans = pageMajPlanif({ ...MACHINE_PLANIFIEE, maj_secu_date: null });
    verifie('temoin : sans planification, aucune horloge', ! sans.q('.maj-secu-date').parentElement.textContent.includes('heure_machine'));
});

scenario('P5-16', 'planification CVE : une date deja mise dans le fuseau par le portail n\'est pas decalee', async () => {
    const p = pagePlanification();
    p.dernier('/scan-cve/planifications').repond(reponse(200, { success: true, planifications: [
        { id: 1, name: 'n', cron_expression: '0 3 * * *', enabled: 1, target_type: 'all', next_run: '2026-07-01 05:00:00', last_run: null }] }));
    await laisse();
    const texte = p.q('#schedules-list').textContent;
    verifie('la date est celle du serveur', texte.includes('2026-07-01 05:00:00'), texte);
    verifie('« jamais » pour la derniere', texte.includes('jamais'), texte);
});

scenario('P5-16', 'liste blanche : l\'echeance est un jour, juge au jour du serveur', async () => {
    const jourUtc = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);
    for (const tz of ['Pacific/Kiritimati', 'Pacific/Pago_Pago']) {
        await dansLeFuseau(tz, async () => {
            const p = pageListeBlanche();
            p.dernier('/scan-cve/liste-blanche').repond(reponse(200, { success: true, entrees: [
                { id: 1, cve_id: 'CVE-2024-0001', reason: 'r', expires_at: jourUtc(0), created_at: '2026-06-30 23:30:00' },
                { id: 2, cve_id: 'CVE-2024-0002', reason: 'r', expires_at: jourUtc(-1), created_at: '2026-06-30 23:30:00' }] }));
            await laisse();
            const [active, echue] = p.rw('lb-corps').querySelectorAll('tr').map((tr) => tr.textContent);
            verifie(`encore valable le jour meme (${tz})`, active.includes(jourUtc(0)) && ! active.includes('echue'), active);
            verifie(`echue le lendemain (${tz})`, echue.includes(jourUtc(-1)) && echue.includes('echue'), echue);
            verifie(`le jour de pose suit le fuseau du portail (${tz})`, active.includes('2026-07-01'), active);
        });
    }
});

scenario('P5-16', 'aucun script ne formate une date sans passer par le socle', async () => {
    const fautifs = readdirSync(JS).filter((n) => n.endsWith('.js') && n !== 'socle.js')
        .filter((n) => /\.toLocale(Time)?String\(/.test(readFileSync(join(JS, n), 'utf8')));
    verifie('chacun appelle RW.date, RW.jour ou RW.heure', fautifs.length === 0, fautifs.join(', '));
});

scenario('P5-16', 'RW.date : un autre fuseau, la forme anglaise, et ce qui n\'est pas un instant', async () => {
    const avec = (fuseau) => page('', [], { fuseau }).fenetre.RW;
    for (const d of Object.values(DATES_UTC)) {
        verifie('fuseau transmis par la vue', avec('Pacific/Kiritimati').date(d.iso) === d.kiritimati, avec('Pacific/Kiritimati').date(d.iso));
    }
    const rw = avec('Europe/Paris');
    for (const [entree, attendu] of [
        ['Wed, 01 Jul 2026 10:00:00 GMT', '2026-07-01 12:00:00'],
        ['2026-07-01T12:00:00+02:00', '2026-07-01 12:00:00'],
        ['2026-07-01T10:00:00.123456+0000', '2026-07-01 12:00:00'],
        ['2026-07-01T10:00:00Z', '2026-07-01 12:00:00'],
        ['2026-07-01', '2026-07-01'], ['pas une date', 'pas une date'], ['', ''], [null, ''], [undefined, ''],
    ]) {
        verifie(`RW.date(${JSON.stringify(entree)})`, rw.date(entree) === attendu, rw.date(entree));
    }
    verifie('minuit s\'ecrit 00', rw.date('2026-06-30T22:00:00') === '2026-07-01 00:00:00', rw.date('2026-06-30T22:00:00'));
    verifie('sans fuseau transmis, l\'heure est dite UTC', avec(null).date('2026-07-01T10:00:00') === '2026-07-01 10:00:00 UTC',
        avec(null).date('2026-07-01T10:00:00'));
});


/* ═══ P2-06 — la rotation dit quelles machines restent, et quoi en faire ═════ */

const tourneCle = async (rep) => {
    const p = pageClePlateforme();
    p.q('[data-portee="flotte"]').click();
    p.rw('cle-panneau-recopie-valeur').value = '3';
    p.rw('cle-panneau-recopie-valeur').dispatchEvent(new p.fenetre.Event('input', { bubbles: true }));
    p.rw('cle-panneau-confirmer').click();
    p.dernier('/regenerate_platform_key').repond(rep);
    await laisse();
    return journalCle(p);
};

scenario('P2-06', 'rotation refusee : chaque machine est nommee, avec son motif et la suite', async () => {
    const j = await tourneCle(reponse(409, { success: false, rotation_refusee: true, message: 'brut',
        machines: [{ id: 1, name: 'srv-a', motif: 'injoignable' }, { id: 2, name: 'srv-b', motif: null }] }));
    verifie('le refus est dit, avec le compte', /Rotation refusée[^]*2 machine/.test(j), j);
    verifie('srv-a, son motif et la suite', /srv-a : ne répond pas\. [^]*relancez/.test(j), j);
    verifie('un motif absent ne laisse pas de trou', /srv-b : n'a pas reçu la clé/.test(j), j);
    verifie('rien n\'annonce une nouvelle cle', ! j.includes('Nouvelle clé'), j);
});

scenario('P2-06', 'rotation faite : ce qui reste a redeployer, et l\'ancienne cle encore posee', async () => {
    const j = await tourneCle(reponse(200, { success: true, message: 'brut', machines_pretes: 1,
        a_redeployer: [{ id: 2, name: 'srv-b', motif: 'injoignable' }, { id: 3, name: 'srv-c', motif: 'archivee' }],
        ancienne_cle_restante: ['srv-a'] }));
    verifie('la nouvelle cle est en service', /Nouvelle clé en service[^]*1 machine/.test(j), j);
    verifie('srv-b est a redeployer', /srv-b : ne répond pas\. [^]*Déployer/.test(j), j);
    verifie('srv-c est dite archivee', /srv-c est archivée/.test(j), j);
    verifie('l\'ancienne cle de srv-a est dite', /srv-a : l'ancienne clé/.test(j), j);
    const propre = await tourneCle(reponse(200, { success: true, machines_pretes: 3, a_redeployer: [], ancienne_cle_restante: [] }));
    verifie('temoin : rien a dire quand tout est passe', ! /redéployez|ancienne clé|Déployer/.test(propre), propre);
});

/* ═══ P2-10 — la verification dit ce que le deploiement laissera en place ════ */

scenario('P2-10', 'verification avant deploiement : les politiques sudo conservees sont nommees', async () => {
    const rapport = async (r) => {
        const p = page(`${ilot('ssh-libelles', libellesDe('cles-ssh.js', { url_preflight: '/api/gateway/preflight_check' }))}
            <div class="machine-item"><input type="checkbox" name="selected_machines[]" value="1" checked><span data-rw="ssh-nom">srv-a</span></div>
            <button id="verifier-btn">v</button><div id="preflight-rapport" hidden><p id="preflight-cles"></p><div id="preflight-machines"></div></div>`,
        'cles-ssh.js');
        p.q('#verifier-btn').click();
        await laisse();
        p.dernier('/preflight_check').repond(reponse(200, { success: true, users_with_keys: 1,
            results: [{ machine_id: 1, name: 'srv-a', ssh_ok: true, errors: [], audit_inventaire: true, users_revoked: [], ...r }] }));
        await laisse();
        return p.q('#preflight-machines').textContent;
    };
    const avec = await rapport({ politiques_conservees: ['alice'] });
    verifie('le compte est nomme sous son motif', /politiques_conservees[^]*alice/.test(avec), avec);
    verifie('temoin : sans politique, rien n\'est annonce', ! (await rapport({ politiques_conservees: [] })).includes('politiques_conservees'));
});

/* ═══ L6-25 — toute classe posee par un script a sa regle CSS ════════════════ */

scenario('L6-25', 'toute classe `rw-*` posee par un script existe dans rw.css', async () => {
    const { readdirSync } = await import('node:fs');
    const classes = new Map();
    for (const f of readdirSync(JS).filter((x) => x.endsWith('.js'))) {
        readFileSync(join(JS, f), 'utf8').split('\n').forEach((l, i) => {
            if (! /className|classList|class=/.test(l)) { return; }
            for (const lit of l.matchAll(/'([^'\\]*)'/g)) {
                for (const m of lit[1].matchAll(/(?:^|\s)(rw-[a-z0-9]+(?:(?:-|--|__)[a-z0-9]+)*)(?=\s|$)/g)) {
                    if (! classes.has(m[1])) { classes.set(m[1], f + ':' + (i + 1)); }
                }
            }
        });
    }
    // TEMOIN : l'extraction trouve des classes connues, sinon « rien ne manque » ne voudrait rien dire.
    verifie('temoin : l\'extraction voit des classes (rw-annonce--ok, rw-bouton)', classes.has('rw-annonce--ok') && classes.has('rw-bouton')
        && classes.size > 50, classes.size);
    const sansRegle = [...classes].filter(([c]) => ! new RegExp('\\.' + c.replace(/-/g, '\\-') + '(?![a-z0-9_-])').test(FEUILLE));
    verifie('aucune classe posee sans regle', sansRegle.length === 0, sansRegle.map(([c, ou]) => c + ' (' + ou + ')').join(', '));
});

/* ═══ L'execution ══════════════════════════════════════════════════════════ */

/*
 * ══ CHAQUE SCENARIO EST ISOLE ═════════════════════════════════════════════
 *
 * Audit n°2 : une exception levee dans un `.then` du script (le faux DOM
 * refuse un `innerHTML` non vide, par exemple) devenait un rejet non
 * rattrape, et Node ARRETAIT tout le banc — sans resume, sans nommer le
 * scenario, les suivants jamais joues. Les rejets et exceptions echappes sont
 * desormais RATTACHES au scenario en cours, qui rougit, et le banc continue.
 *
 * ══ ET CHAQUE ECRITURE PORTE LE JETON CSRF ═══════════════════════════════
 *
 * Verifie sur TOUS les scenarios, a la sortie : toute requete autre que
 * GET/HEAD partie d'une page doit porter `X-CSRF-TOKEN` egal au jeton de la
 * page (`jeton-de-test`). C'est `socle.js` qui le pose, une fois pour tous.
 */
let echappees = [];
const surEchappee = (e) => { echappees.push(e); };
process.on('unhandledRejection', surEchappee);
process.on('uncaughtException', surEchappee);

function enteteCsrf(entetes) {
    if (! entetes) { return null; }
    if (typeof entetes.get === 'function') { return entetes.get('X-CSRF-TOKEN'); }
    const k = Object.keys(entetes).find((x) => x.toLowerCase() === 'x-csrf-token');
    return k === undefined ? null : entetes[k];
}

const parConstat = new Map();
let rouges = 0;
for (const s of scenarios) {
    if (SEUL && s.constat !== SEUL) { continue; }
    verifications = [];
    pagesDuScenario = [];
    echappees = [];
    let exception = null;
    try { await s.corps(); } catch (e) { exception = e; }
    await laisse(5);
    const ecritures = pagesDuScenario.flatMap((p) => p.appels).filter((a) => ! ['GET', 'HEAD'].includes(a.methode));
    const sansJeton = ecritures.filter((a) => enteteCsrf(a.entetes) !== 'jeton-de-test');
    if (ecritures.length > 0) {
        verifie('chaque ecriture porte le jeton CSRF', sansJeton.length === 0,
            sansJeton.map((a) => a.methode + ' ' + a.url).join(', '));
    }
    const echecs = verifications.filter((v) => ! v.ok);
    const ok = ! exception && echappees.length === 0 && echecs.length === 0 && verifications.length > 0;
    if (! ok) { rouges += 1; }
    if (! parConstat.has(s.constat)) { parConstat.set(s.constat, { ok: 0, ko: 0 }); }
    parConstat.get(s.constat)[ok ? 'ok' : 'ko'] += 1;
    console.log(`${ok ? '  VERT ' : '  ROUGE'} ${s.constat.padEnd(5)} ${s.nom}`);
    for (const v of verifications) {
        if (! v.ok) { console.log(`           ✗ ${v.libelle}${v.detail ? ' — ' + v.detail : ''}`); }
    }
    if (exception) { console.log('           ✗ exception : ' + (exception.stack || exception).toString().split('\n').slice(0, 3).join(' | ')); }
    for (const e of echappees) {
        console.log('           ✗ exception ECHAPPEE (rejet ou minuterie) : '
            + String((e && e.stack) || e).split('\n').slice(0, 3).join(' | '));
    }
    if (verifications.length === 0 && ! exception) { console.log('           ✗ aucune verification : le scenario ne mesure rien'); }
}

console.log('\n  par constat :');
for (const [c, n] of parConstat) {
    console.log(`    ${c.padEnd(6)} ${n.ko === 0 ? 'VERT ' : 'ROUGE'}  ${n.ok} vert(s), ${n.ko} rouge(s)`);
}
console.log(`\n  ${scenarios.filter((s) => ! SEUL || s.constat === SEUL).length} scenario(s), ${rouges} rouge(s)`);
process.exit(rouges === 0 ? 0 : 1);
