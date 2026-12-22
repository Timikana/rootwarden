/**
 * analyse-appelants.mjs — QUI, DANS LE PORTAGE, APPELLE LE BACKEND, ET TESTE-T-IL
 * LE VERDICT QU'IL REND ?
 *
 * QA-005. Ne dit rien de la garde d'une route — c'est le travail de
 * `InventaireDesGardesTest`. Dit ce que chaque APPELANT SUPPOSE.
 *
 * ── POURQUOI UN ANALYSEUR ET PAS UNE EXPRESSION REGULIERE ────────────────────
 *
 * Un appelant peut consulter `success` de trois facons au moins :
 *   d.success === true            acces par membre
 *   const { success } = await …   destructuration
 *   if (!r.success) …             negation
 *
 * Un motif sur `data.success` manquerait les deux dernieres, et la premiere
 * est justement celle qu'un helper bien ecrit n'emploie pas. Une entree libre de
 * motif se trompe DANS LES DEUX SENS : elle accuse un appelant correct et
 * dedouane un appelant fautif.
 *
 * Ce fichier lit donc le JavaScript avec `acorn`, le meme analyseur que Node.
 * *Compter une structure, c'est la faire lire par son propre langage.*
 *
 * ── CE QU'IL MESURE, ET CE QU'IL NE MESURE PAS ───────────────────────────────
 *
 * Pour chaque appel a `fetch(...)` : la fonction qui l'englobe consulte-t-elle
 * `success` ? consulte-t-elle `.ok` ? Il ne suit PAS la valeur de retour a
 * travers les fonctions — un appelant qui delegue son controle a un helper est
 * donc juge sur le helper, ce qui est le comportement voulu : c'est bien le
 * helper qui decide.
 *
 * Son verdict n'est pas un jugement : `success: false` sur une route de LECTURE
 * pure n'est pas un defaut. Le document QA le tranche cas par cas.
 *
 * Usage : NODE_PATH=/usr/share/nodejs node analyse-appelants.mjs [dossier]
 */

import { readFileSync, readdirSync } from 'node:fs';
import { join, basename } from 'node:path';
import { createRequire } from 'node:module';

const require_ = createRequire(import.meta.url);
let acorn;
try {
    acorn = require_('acorn');
} catch {
    // ECHOUER FORT PLUTOT QUE RENDRE UN RESULTAT VIDE. Un analyseur qui ne
    // trouve pas son analyseur doit le DIRE : un relevé vide se lit comme
    // « aucun appelant fautif », qui est la conclusion la plus dangereuse.
    console.error("acorn introuvable. NODE_PATH=/usr/share/nodejs, ou `npm i acorn`.");
    process.exit(2);
}

const dossier = process.argv[2] || 'laravel/public/js';

/** Parcourt un arbre acorn en appelant `visite(noeud, parents)`. */
function parcours(noeud, visite, parents = []) {
    if (!noeud || typeof noeud.type !== 'string') return;
    visite(noeud, parents);
    const suite = [...parents, noeud];
    for (const cle of Object.keys(noeud)) {
        if (cle === 'type' || cle === 'start' || cle === 'end' || cle === 'loc') continue;
        const valeur = noeud[cle];
        if (Array.isArray(valeur)) valeur.forEach((v) => parcours(v, visite, suite));
        else if (valeur && typeof valeur.type === 'string') parcours(valeur, visite, suite);
    }
}

const EST_FONCTION = new Set([
    'FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression',
]);

/** Le nom lisible de la fonction englobante la plus proche. */
function nomDeFonction(parents) {
    for (let i = parents.length - 1; i >= 0; i--) {
        const n = parents[i];
        if (!EST_FONCTION.has(n.type)) continue;
        if (n.id?.name) return n.id.name;
        const p = parents[i - 1];
        if (p?.type === 'VariableDeclarator' && p.id?.name) return p.id.name;
        if (p?.type === 'Property' && p.key?.name) return p.key.name;
        return '(anonyme)';
    }
    return '(module)';
}

/** La fonction englobante la plus proche, ou le programme. */
function fonctionEnglobante(parents, programme) {
    for (let i = parents.length - 1; i >= 0; i--) {
        if (EST_FONCTION.has(parents[i].type)) return parents[i];
    }
    return programme;
}

/** `success` est-il consulte quelque part sous ce noeud ? */
function consulte(noeud, nom) {
    let vu = false;
    parcours(noeud, (n) => {
        if (vu) return;
        // r.success
        if (n.type === 'MemberExpression' && !n.computed && n.property?.name === nom) vu = true;
        // r['success']
        if (n.type === 'MemberExpression' && n.computed && n.property?.value === nom) vu = true;
        // const { success } = ...
        if (n.type === 'Property' && n.key?.name === nom
            && (n.value?.type === 'Identifier' || n.value?.type === 'AssignmentPattern')) vu = true;
        // 'success' in r
        if (n.type === 'BinaryExpression' && n.operator === 'in' && n.left?.value === nom) vu = true;
    });
    return vu;
}

/**
 * Audit n°2 (P10) : `success` est-il lu STRICTEMENT partout sous ce noeud ?
 *
 * `consulte()` dit qu'une lecture EXISTE ; il classait donc « verifie » un
 * `rep.ok || d.success`, qui prend `"oui"`, `1` ou un objet pour un succes.
 * Ici chaque lecture doit etre comparee a un booleen par `===` ou `!==`
 * (`d.success === true`, `d.success !== true`, `d.success === false`). Une
 * destructuration (`const { success }`) n'est pas suivie : elle compte comme
 * lache — mieux vaut une accusation a examiner qu'un dedouanement.
 *
 * Rend la liste des lectures laches (vide = toutes strictes).
 */
/*
 * Les champs NOMMES `success` qui ne sont PAS un verdict : une donnee du
 * backend portee par ce nom. Exemptes par leur SOURCE exacte (pas par
 * ligne), chacune avec sa raison. Toute autre lecture lache accuse.
 */
const DONNEES_NOMMEES_SUCCESS = {
    'taches.js': { 'j.success': 'compte de taches reussies (un NOMBRE, lu avec `|| 0`)' },
    'journal-commandes.js': { 'c.success': 'resultat d\'UNE commande du journal, donnee affichee' },
};

function lecturesLaches(noeud, nom, code, fichier) {
    const laches = [];
    const exemptes = (fichier && DONNEES_NOMMEES_SUCCESS[fichier]) || {};
    parcours(noeud, (n, parents) => {
        const parent = parents[parents.length - 1];
        const estMembre = n.type === 'MemberExpression'
            && ((!n.computed && n.property?.name === nom) || (n.computed && n.property?.value === nom));
        if (estMembre) {
            // Le membre a GAUCHE d'une affectation est une ecriture, pas une lecture.
            if (parent && parent.type === 'AssignmentExpression' && parent.left === n) return;
            // `typeof d.success !== 'boolean'` teste le TYPE : c'est une garde, pas une lecture.
            if (parent && parent.type === 'UnaryExpression' && parent.operator === 'typeof') return;
            if (code && Object.prototype.hasOwnProperty.call(exemptes, code.slice(n.start, n.end))) return;
            const strict = parent && parent.type === 'BinaryExpression'
                && (parent.operator === '===' || parent.operator === '!==')
                && [parent.left, parent.right].some((c) => c !== n && c.type === 'Literal' && typeof c.value === 'boolean');
            if (!strict) laches.push(n.loc ? n.loc.start.line : 0);
        }
        if (n.type === 'Property' && n.key?.name === nom && parent?.type === 'ObjectPattern') {
            laches.push(n.loc ? n.loc.start.line : 0);
        }
    }, []);
    return laches;
}

/**
 * La fonction REND-ELLE le corps analyse a son appelant ?
 *
 * Distinction decisive, et la premiere version ne la faisait pas : un helper qui
 * transmet le corps ne « manque » pas le controle de `success`, il le DELEGUE.
 * Le compter comme fautif serait la faute que ce chantier paie le plus souvent —
 * un motif plus LARGE que la propriete, qui accuse un appelant correct.
 *
 * ── ET LA PREMIERE VERSION DE CETTE FONCTION ETAIT DEJA TROP ETROITE ─────────
 *
 * Elle cherchait un `return` contenant litteralement un appel `.json()`. Or
 * `approbations.js` fait :
 *
 *     let corpsJson = null;
 *     try { corpsJson = await r.json(); } catch (e) {}
 *     return { ok: r.ok, statut: r.status, corps: corpsJson };
 *
 * — le corps est bien transmis, par une VARIABLE. Le motif etroit rendait donc
 * « ignore » sur un helper correct : une accusation. Corrige en suivant les noms
 * lies a `.json()` jusqu'aux `return`. *Un motif qui suppose une forme d'ecriture
 * ne mesure que cette forme.*
 */
function rendLeCorps(fonction) {
    // 1. les noms lies au corps analyse
    //
    // LA BRANCHE JUMELLE, et elle a ete oubliee au premier passage. `litUnFlux`
    // venait d'apprendre a reconnaitre `JSON.parse` ; celle-ci ne le savait pas,
    // si bien que `pare-feu.js` passait de « flux » a « ignore » — d'un faux
    // dedouanement a une fausse accusation, sans jamais etre juste.
    // *Chercher la branche jumelle est une regle de ce chantier.*
    const noms = new Set();
    parcours(fonction, (n) => {
        const estJson = (e) => {
            let vu = false;
            parcours(e, (m) => {
                if (m.type !== 'CallExpression' || m.callee?.type !== 'MemberExpression') return;
                if (m.callee.property?.name === 'json') vu = true;
                if (m.callee.object?.name === 'JSON' && m.callee.property?.name === 'parse') vu = true;
            });
            return vu;
        };
        if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier'
            && n.init && estJson(n.init)) noms.add(n.id.name);
        if (n.type === 'AssignmentExpression' && n.left?.type === 'Identifier'
            && estJson(n.right)) noms.add(n.left.name);
    });

    // 2. un `return` qui transmet, soit le corps directement, soit l'un de ces noms
    let vu = false;
    parcours(fonction, (n) => {
        if (vu || n.type !== 'ReturnStatement' || !n.argument) return;
        parcours(n.argument, (m) => {
            if (m.type === 'CallExpression' && m.callee?.type === 'MemberExpression') {
                if (m.callee.property?.name === 'json') vu = true;
                if (m.callee.object?.name === 'JSON' && m.callee.property?.name === 'parse') vu = true;
            }
            if (m.type === 'Identifier' && noms.has(m.name)) vu = true;
        });
    });
    return vu;
}

/**
 * La reponse est-elle lue comme un FLUX de texte plutot que comme du JSON ?
 *
 * Troisieme resserrement de cet analyseur, et le troisieme faux positif qu'il
 * ecarte. Plusieurs routes du backend rendent `text/plain` tenu ouvert pendant
 * que la commande tourne : desinstallation, reconfiguration, deploiement,
 * mises a jour, journal de deploiement. `success` n'y existe pas — le verdict
 * se lit DANS le flux, puis se verifie sur la machine (c'est le correctif
 * d'E-90, « une reussite verifiee, pas annoncee »).
 *
 * Les compter comme « ne lit pas le verdict » serait accuser precisement le
 * code qui a ete ecrit pour ne plus croire une annonce.
 *
 * ── ET CE RESSERREMENT A D'ABORD ETE TROP LARGE ──────────────────────────────
 *
 * Sa premiere version cherchait un appel a `.text()` n'importe ou dans la
 * fonction. Or `cles-ssh.js` lit `rep.text()` dans sa branche d'ERREUR, pour
 * afficher le message d'un refus — la reponse normale, elle, est du JSON. Le
 * preflight de deploiement de cles etait donc classe « flux », c'est-a-dire
 * DEDOUANE, alors qu'il est justement le cas le plus interessant du relevé.
 *
 * Le premier motif accusait des appelants corrects ; celui-ci en dedouanait un
 * fautif. **Un motif trop large se trompe dans les deux sens, et la seconde
 * erreur est la plus couteuse : un vert ne se relit pas.**
 *
 * ── ET UNE TROISIEME FORME, QUE NI L'UN NI L'AUTRE NE VOYAIT ─────────────────
 *
 * Un flux se lit aussi — et surtout — par `reponse.body.getReader()`. Deux
 * appelants le font, et ils lisent en plus du JSON dans leur branche d'ERREUR
 * (un 423 hors fenetre de maintenance, par exemple). Ni « du texte et jamais de
 * JSON » ni « du JSON » ne les classait juste.
 *
 * ── ET UNE QUATRIEME FORME, TROUVEE LE 2026-08-27 PAR LE DECLENCHEUR ────────
 *
 * `pare-feu.js` lit `r.text()` puis `JSON.parse(brut)` — deliberement, pour
 * distinguer « la reponse n'est pas du JSON » de « elle l'est ». Ce n'est PAS un
 * flux : c'est une lecture JSON par un autre chemin. La regle « du texte et
 * jamais de `.json()` » le classait donc `flux`, c'est-a-dire DEDOUANE.
 *
 * **Deuxieme faux NEGATIF de cette fonction, et le plus instructif** : il n'est
 * pas venu d'une relecture mais du declencheur, qui a signale un fichier neuf et
 * m'a fait regarder. Un instrument se corrige par ce qu'il rencontre, pas par ce
 * qu'on imagine.
 *
 * Regle finale, et elle se lit dans cet ordre :
 *   1. un `getReader()`               -> c'est un flux, quoi que fasse la branche d'erreur ;
 *   2. sinon, un `.json()` OU un `JSON.parse` -> ce n'est PAS un flux ;
 *   3. sinon, du texte -> c'est un flux ;
 *   4. sinon -> ce n'est pas un flux.
 *
 * UN CRAN PLUS HAUT, comme `cheminsDesAppelants` (2026-10-27). `supervision.js`
 * a confie sa lecture a un helper, `litEnDirect(reponse, journal)`, qui lit par
 * `getReader()` pour afficher le journal au fil de l'eau. La fonction englobante
 * ne contenait plus ni `.text()` ni `getReader()` : trois sites classes `flux`
 * passaient a `ignore` — une fausse accusation, sans que rien n'ait change dans
 * ce qu'ils verifient. Un appel a une fonction DECLAREE DANS LE MEME FICHIER
 * compte donc comme sa lecture, a un seul niveau ; un helper importe d'ailleurs
 * reste non suivi, comme pour les chemins.
 *
 * ⚠ ET SEULEMENT S'IL LIT LE FLUX D'UN DE SES PARAMETRES. La premiere version
 * comptait tout helper qui lisait UN flux : `cles-ssh.js` `declenche()` passait
 * alors d'`ignore` a `flux`, parce qu'il appelle une fonction qui lit le flux du
 * JOURNAL — un autre `fetch` —, pas la reponse du deploiement. Un faux
 * dedouanement, celui que cet instrument existe pour refuser.
 */
function litLeFluxDeSonParametre(d) {
    const params = new Set((d.params || []).filter(x => x.type === 'Identifier').map(x => x.name));
    let lu = false;
    parcours(d, (n) => {
        if (lu || n.type !== 'CallExpression' || n.callee?.type !== 'MemberExpression') return;
        const nom = n.callee.property?.name;
        if (nom !== 'getReader' && nom !== 'text') return;
        let racine = n.callee.object;
        while (racine?.type === 'MemberExpression') racine = racine.object;
        if (racine?.type === 'Identifier' && params.has(racine.name)) lu = true;
    });
    return lu;
}

function litUnFlux(fonction, arbre = null) {
    let texte = false;
    let json = false;
    let lecteur = false;
    parcours(fonction, (n) => {
        if (n.type !== 'CallExpression') return;
        // `JSON.parse(...)` : une lecture JSON qui ne passe pas par `.json()`.
        if (n.callee?.type === 'MemberExpression'
            && n.callee.object?.name === 'JSON'
            && n.callee.property?.name === 'parse') json = true;
        if (n.callee?.type !== 'MemberExpression') return;
        const nom = n.callee.property?.name;
        if (nom === 'text') texte = true;
        if (nom === 'json') json = true;
        if (nom === 'getReader') lecteur = true;
    });
    if (arbre && !lecteur) {
        parcours(fonction, (n) => {
            if (lecteur || n.type !== 'CallExpression' || n.callee?.type !== 'Identifier'
                || n.arguments.length === 0) return;
            parcours(arbre, (d) => {
                if (!lecteur && d.type === 'FunctionDeclaration' && d.id?.name === n.callee.name
                    && d !== fonction && litLeFluxDeSonParametre(d)) lecteur = true;
            });
        });
    }
    return lecteur || (texte && !json);
}

/**
 * Les CHEMINS que les appelants locaux passent a cette fonction.
 *
 * ── POURQUOI CETTE PASSE EXISTE ─────────────────────────────────────────────
 *
 * La jointure « appelant -> route du backend » ne resolvait que **22 %** des
 * sites d'appel. La raison n'est pas une faiblesse de l'analyseur, elle est
 * STRUCTURELLE : presque chaque fichier route ses appels par un helper —
 * `lit(chemin)`, `appelle(chemin)`, `agit(chemin)` — si bien que la cible du
 * `fetch` est une VARIABLE a l'endroit ou on la lit.
 *
 * Le chemin litteral existe, mais un cran plus haut : chez les appelants du
 * helper. On remonte donc d'un niveau — c'est la meme discipline que « remonter
 * du CHAMP a son `form` » plutot que de prendre le premier bouton.
 *
 * On ne suit pas la valeur a travers les fichiers : un helper importe d'ailleurs
 * reste non resolu, et **c'est un silence qui se dit** plutot qu'un chemin
 * devine.
 */
function cheminsDesAppelants(arbre, fonction, expressionCible) {
    // Quel PARAMETRE de la fonction porte la cible ?
    const params = (fonction.params || [])
        .filter((p) => p.type === 'Identifier')
        .map((p) => p.name);
    const nommes = new Set();
    parcours(expressionCible, (n) => {
        if (n.type === 'Identifier' && params.includes(n.name)) nommes.add(n.name);
    });
    if (nommes.size !== 1) return [];          // ni un parametre, ou plusieurs : on ne devine pas
    const index = params.indexOf([...nommes][0]);

    // Le nom sous lequel la fonction est appelee dans CE fichier.
    let nom = fonction.id?.name || null;
    if (!nom) {
        parcours(arbre, (n, parents) => {
            if (nom) return;
            if (n === fonction) {
                const p = parents[parents.length - 1];
                if (p?.type === 'VariableDeclarator' && p.id?.type === 'Identifier') nom = p.id.name;
            }
        });
    }
    if (!nom) return [];

    const chemins = [];
    parcours(arbre, (n) => {
        if (n.type !== 'CallExpression') return;
        if (!(n.callee.type === 'Identifier' && n.callee.name === nom)) return;
        const arg = n.arguments[index];
        if (!arg) return;
        if (arg.type === 'Literal' && typeof arg.value === 'string') chemins.push(arg.value);
        // `'/fail2ban/' + jail` : le PREFIXE litteral suffit a nommer la route.
        else if (arg.type === 'BinaryExpression' && arg.operator === '+'
                 && arg.left.type === 'Literal' && typeof arg.left.value === 'string') {
            chemins.push(arg.left.value);
        }
    });
    return [...new Set(chemins)].sort();
}

/**
 * D'OU VIENT LA CIBLE quand ce n'est ni un litteral ni un parametre du helper ?
 *
 * ── POURQUOI CETTE PASSE EXISTE ─────────────────────────────────────────────
 *
 * La jointure comptait **13 « silences par incapacite »** : la cible est une
 * variable, et on ne devine pas. C'etait vrai de l'outil, pas du code — deux
 * formes tres regulieres s'y cachaient, et les compter comme de l'ignorance
 * melangeait « je ne peux pas savoir » avec « je n'ai pas regarde » :
 *
 *   `var PORTEE = '/fail2ban/portee'; … fetch(PORTEE)`
 *        une CONSTANTE de module. Le chemin est litteral, une ligne plus haut ;
 *
 *   `var route = routeCourante('version'); … fetch(route)`
 *        une CLE INDIRECTE. Le chemin n'est pas ici, mais l'ARGUMENT l'est, et
 *        c'est lui qui nomme l'entree cote PHP.
 *
 * ── LA CONDITION QUI REND CE PLIAGE SUR ─────────────────────────────────────
 *
 * On ne plie QUE les noms lies **une seule fois** et **jamais reaffectes**. Un
 * nom reaffecte ailleurs rendrait un chemin qui n'est pas celui du site mesure —
 * et une resolution fausse est pire qu'un silence, parce qu'elle sort du tableau
 * des choses a verifier.
 */
function origineDeLaCible(arbre, englobante, cible) {
    if (cible.type === 'Literal' && typeof cible.value === 'string') {
        return { forme: 'litteral', valeur: cible.value };
    }
    if (cible.type !== 'Identifier') return null;

    // ── LA PORTEE DE RECHERCHE, ET ELLE A COUTE CINQ SITES ──────────────────
    //
    // Premier jet : je cherchais la liaison dans TOUT le fichier, et
    // `supervision.js` declare CINQ fois `var route = routeCourante(…)`, une par
    // gestionnaire. Cinq liaisons -> ambigu -> rejete : l'outil rendait 2 des 7
    // sites et j'aurais pu conclure que les cinq autres etaient hors de portee.
    //
    // Ils ne l'etaient pas : chaque liaison est SEULE dans sa fonction. On
    // cherche donc d'abord dans la fonction englobante, et on ne retombe sur le
    // fichier entier que pour les constantes de module (`var PORTEE = …`).
    // *Une ambiguite mesuree a la mauvaise echelle ressemble a une incapacite.*
    const liaisonsDe = (racine) => {
        const trouvees = [];
        let reaffecte = 0;
        parcours(racine, (n) => {
            if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier'
                && n.id.name === cible.name && n.init) {
                trouvees.push(n.init);
            }
            if (n.type === 'AssignmentExpression' && n.left?.type === 'Identifier'
                && n.left.name === cible.name) {
                reaffecte++;
            }
        });
        return (trouvees.length === 1 && reaffecte === 0) ? trouvees[0] : null;
    };

    const init = (englobante && liaisonsDe(englobante)) || liaisonsDe(arbre);
    if (!init) return null;
    if (init.type === 'Literal' && typeof init.value === 'string') {
        return { forme: 'constante', nom: cible.name, valeur: init.value };
    }
    // `routeCourante('version')` : l'argument litteral EST la cle.
    if (init.type === 'CallExpression' && init.callee.type === 'Identifier'
        && init.arguments.length >= 1
        && init.arguments[0].type === 'Literal'
        && typeof init.arguments[0].value === 'string') {
        return { forme: 'cle_indirecte', helper: init.callee.name,
                 cle: init.arguments[0].value };
    }
    return null;
}


/**
 * LE PREFIXE de la cible : ce que le site d'appel ajoute DEVANT le chemin.
 *
 * ── POURQUOI UN PREFIXE, ET PAS UNE LISTE DE HELPERS ────────────────────────
 *
 * E-246 demande de croiser les chemins appelES contre les routes declarEES. Le
 * discriminant n'est PAS la forme du chemin — un premier tri « francais =
 * portage, anglais = backend » a rendu 28 orphelins pour zero, et `graylog`,
 * `docker`, `services`, `maintenance` s'ecrivent pareil des deux cotes.
 *
 * Le discriminant est le HELPER : `appelle()` prefixe la passerelle,
 * `appellePortage()` ne prefixe rien. Mais **une liste de noms de helpers se
 * perimerait au premier module qui nomme le sien autrement**, et un helper non
 * liste rendrait « zero orphelin » sur un module entier — c'est-a-dire la plus
 * rassurante des sorties, par omission.
 *
 * On DERIVE donc, et par la VALEUR jamais par le nom :
 *
 *     fetch(X + chemin)  ou X vaut '/api/gateway'  ->  prefixe '/api/gateway'
 *     fetch(chemin)      chemin etant un PARAMETRE ->  prefixe '' (l'appelant
 *                                                      fournit l'URL entiere)
 *     fetch('/x/y')                                ->  prefixe '/x/y'
 *
 * `PASSERELLE` s'appelle ainsi dans les 31 fichiers, et c'est precisement ce qui
 * rendrait un tri par nom confortable et faux : ce qui compte est que la
 * constante VAILLE `/api/gateway`.
 *
 * `null` = non derivable, et se dit.
 */
function prefixeDeLaCible(arbre, englobante, cible) {
    const litteralDe = (noeud) => {
        if (noeud.type === 'Literal' && typeof noeud.value === 'string') return noeud.value;
        if (noeud.type !== 'Identifier') return null;
        const o = origineDeLaCible(arbre, englobante, noeud);
        return (o && (o.forme === 'litteral' || o.forme === 'constante')) ? o.valeur : null;
    };

    // `A + B + chemin` : acorn imbrique a gauche, donc on descend a gauche.
    let gauche = cible;
    while (gauche.type === 'BinaryExpression' && gauche.operator === '+') gauche = gauche.left;

    const litteral = litteralDe(gauche);
    if (litteral !== null) return litteral;

    // La cible est le PARAMETRE du helper : l'appelant fournit l'URL entiere,
    // donc le prefixe est vide — ce n'est PAS une absence de mesure.
    const params = (englobante?.params || [])
        .filter((x) => x.type === 'Identifier').map((x) => x.name);
    if (gauche.type === 'Identifier' && params.includes(gauche.name)) return '';

    return null;
}


/** Le texte source d'un noeud, tronque. */
function source(code, noeud, max = 70) {
    const t = code.slice(noeud.start, noeud.end).replace(/\s+/g, ' ');
    return t.length > max ? t.slice(0, max - 1) + '…' : t;
}

const appels = [];
const fichiers = readdirSync(dossier).filter((f) => f.endsWith('.js')).sort();

for (const nom of fichiers) {
    const chemin = join(dossier, nom);
    const code = readFileSync(chemin, 'utf8');
    let arbre;
    try {
        arbre = acorn.parse(code, { ecmaVersion: 2022, locations: true, sourceType: 'script' });
    } catch (e) {
        // ── UN FICHIER ILLISIBLE SE DIT — ET IL NE SE DISAIT PAS ────────────
        //
        // Ce commentaire affirmait deja cette propriete, et elle etait FAUSSE :
        // l'entree partait sans `verdict`, donc elle n'entrait ni dans
        // `a_examiner` ni dans aucun total. Un fichier qui cesse d'etre analysable
        // voyait donc TOUS ses appelants disparaitre du releve en silence —
        // c'est-a-dire etre EXONERES.
        //
        // Une affirmation de commentaire n'est pas une propriete. Celle-ci en est
        // une maintenant : le verdict `illisible` entre dans la liste a examiner,
        // donc il fait rougir le declencheur PHPUnit, qui la fige.
        //
        // Trouve le 2026-08-28 en appliquant a mon propre instrument la question
        // que la session 7 s'est posee sur le sien : *avais-je mute ce qu'il
        // attrape, ou aussi ce qu'il laisse passer ?*
        appels.push({ fichier: nom, ligne: 0, fonction: '(ILLISIBLE)', cible: e.message,
                      success: false, ok: false, verdict: 'illisible' });
        continue;
    }

    parcours(arbre, (n, parents) => {
        const estFetch = n.type === 'CallExpression'
            && ((n.callee.type === 'Identifier' && n.callee.name === 'fetch')
                || (n.callee.type === 'MemberExpression' && n.callee.property?.name === 'fetch'));
        if (!estFetch) return;

        const englobante = fonctionEnglobante(parents, arbre);
        const lit = consulte(englobante, 'success');
        const laches = lit ? lecturesLaches(englobante, 'success', code, nom) : [];
        // P10 : « verifie » exige une lecture STRICTE ; une lecture lache est
        // un verdict a part, qui entre dans la liste a examiner.
        const verifie = lit && laches.length === 0;
        const lache = lit && laches.length > 0;
        const flux = !lit && litUnFlux(englobante, arbre);
        const delegue = !lit && !flux && rendLeCorps(englobante);
        appels.push({
            fichier: nom,
            ligne: n.loc.start.line,
            fonction: nomDeFonction(parents),
            cible: n.arguments[0] ? source(code, n.arguments[0]) : '(sans argument)',
            success: verifie,
            ok: consulte(englobante, 'ok'),
            // `verifie`  : cette fonction lit le verdict elle-meme
            // `delegue`  : elle rend le corps analyse, son appelant decidera
            // `ignore`   : ni l'un ni l'autre — personne ne lit le verdict ici
            // `lache`    : elle lit `success` sans le comparer a un booleen
            verdict: verifie ? 'verifie' : (lache ? 'lache' : (flux ? 'flux' : (delegue ? 'delegue' : 'ignore'))),
            lectures_laches: laches,
            // Les chemins litteraux passes par les appelants LOCAUX du helper.
            // Vide quand la cible est deja litterale, ou quand rien ne se resout.
            chemins_appelants: n.arguments[0]
                ? cheminsDesAppelants(arbre, englobante, n.arguments[0]) : [],
            // Ce que la cible est VRAIMENT quand elle n'est pas litterale sur
            // place : une constante du fichier, ou une cle passee a un helper.
            // `null` = ni l'une ni l'autre, et c'est alors un vrai silence.
            origine: n.arguments[0] ? origineDeLaCible(arbre, englobante, n.arguments[0]) : null,
            // Ce que le site d'appel ajoute DEVANT le chemin. `''` = l'appelant
            // fournit l'URL entiere ; `null` = non derivable, et se dit.
            prefixe: n.arguments[0]
                ? prefixeDeLaCible(arbre, englobante, n.arguments[0]) : null,
        });
    });
}

// Un fichier qui ne prononce JAMAIS `success` ne peut pas avoir delegue a
// quelqu'un qui le lit : la delegation y est une impasse. On le mesure a part.
const consultePar = {};
const lachesPar = {};
for (const nom of fichiers) {
    const code = readFileSync(join(dossier, nom), 'utf8');
    try {
        const arbre = acorn.parse(code, { ecmaVersion: 2022, sourceType: 'script' });
        consultePar[nom] = consulte(arbre, 'success');
        lachesPar[nom] = lecturesLaches(arbre, 'success', code, nom);
    } catch { consultePar[nom] = false; lachesPar[nom] = []; }
}
for (const a of appels) {
    a.fichier_consulte_success = !!consultePar[a.fichier];
    if (a.verdict === 'delegue' && !a.fichier_consulte_success) a.verdict = 'delegue_sans_lecteur';
    // P10 : le lecteur a qui l'on delegue doit lire STRICTEMENT, lui aussi.
    else if (a.verdict === 'delegue' && (lachesPar[a.fichier] || []).length) {
        a.verdict = 'delegue_lache';
        a.lectures_laches = lachesPar[a.fichier];
    }
}

const parVerdict = (v) => appels.filter((a) => a.verdict === v);

// ── LE PLANCHER : en dessous, c'est l'INSTRUMENT qui est casse ──────────────
//
// Une enumeration qui rend le vide satisfait toutes les proprietes universelles.
// Si l'analyseur ne trouve presque plus d'appels — chemin change, acorn absent,
// `glob` qui ne voit plus rien — il doit ECHOUER, pas rendre un releve rassurant.
//
// La valeur est un PLANCHER, pas un compte : elle ne se remesure pas a chaque
// portage. Elle vaut environ la moitie de ce qui est mesure aujourd'hui, de sorte
// qu'une baisse legitime ne la touche jamais et qu'une panne la traverse.
const PLANCHER_APPELS = 30;
if (appels.length < PLANCHER_APPELS) {
    console.error(`analyse-appelants : ${appels.length} appels trouves, sous le `
        + `plancher de ${PLANCHER_APPELS}. L'analyseur ne voit plus le portage — `
        + `ce n'est pas un releve, c'est une panne.`);
    process.exit(3);
}
const sortie = {
    fichiers: fichiers.length,
    appels: appels.length,
    verifie: parVerdict('verifie').length,
    lache: parVerdict('lache').length,
    delegue_lache: parVerdict('delegue_lache').length,
    flux: parVerdict('flux').length,
    delegue: parVerdict('delegue').length,
    delegue_sans_lecteur: parVerdict('delegue_sans_lecteur').length,
    ignore: parVerdict('ignore').length,
    detail: appels,
};

// ── L'INSTANTANE ────────────────────────────────────────────────────────────
//
// Ecrit ce que l'analyseur a compris, PLUS l'empreinte de chaque fichier lu.
// C'est cette empreinte que le test PHPUnit compare : PHP ne sait pas analyser
// du JavaScript, et lui faire deviner la syntaxe reviendrait a reecrire un
// analyseur — la faute meme que ce fichier existe pour eviter.
//
// Le test ne dit donc jamais « cet appelant est fautif ». Il dit « ce fichier a
// change depuis le dernier examen » et nomme la commande a rejouer. Le verdict
// vient de l'analyseur ; le test n'est qu'un declencheur d'examen.
if (process.argv.includes('--instantane')) {
    const { createHash } = await import('node:crypto');
    const empreintes = {};
    for (const nom of fichiers) {
        empreintes[nom] = createHash('sha256')
            .update(readFileSync(join(dossier, nom))).digest('hex').slice(0, 16);
    }
    console.log(JSON.stringify({
        genere_par: 'laravel/tests/Outils/analyse-appelants.mjs --instantane',
        dossier,
        totaux: {
            fichiers: sortie.fichiers, appels: sortie.appels,
            verifie: sortie.verifie, lache: sortie.lache, delegue_lache: sortie.delegue_lache, flux: sortie.flux, delegue: sortie.delegue,
            delegue_sans_lecteur: sortie.delegue_sans_lecteur, ignore: sortie.ignore,
            illisible: parVerdict('illisible').length,
        },
        empreintes,
        // `illisible` en fait partie : un fichier qu'on ne sait plus lire est le
        // cas le plus urgent a regarder, pas le plus discret.
        a_examiner: appels.filter((a) => a.verdict === 'ignore'
                                      || a.verdict === 'lache'
                                      || a.verdict === 'delegue_lache'
                                      || a.verdict === 'delegue_sans_lecteur'
                                      || a.verdict === 'illisible'),
    }, null, 2));
} else if (process.argv.includes('--json')) {
    console.log(JSON.stringify(sortie, null, 2));
} else {
    console.log(`${fichiers.length} fichiers, ${appels.length} appels a fetch`);
    console.log(`  verifie              ${sortie.verifie}  (lit le verdict lui-meme, en === / !== booleen)`);
    console.log(`  lache                ${sortie.lache}  (lit \`success\` sans le comparer a un booleen)`);
    console.log(`  delegue_lache        ${sortie.delegue_lache}  (rend le corps, et le fichier le lit sans le comparer a un booleen)`);
    console.log(`  flux                 ${sortie.flux}  (reponse text/plain : \`success\` n'y existe pas)`);
    console.log(`  delegue              ${sortie.delegue}  (rend le corps, un appelant du fichier lit \`success\`)`);
    console.log(`  delegue_sans_lecteur ${sortie.delegue_sans_lecteur}  (rend le corps, et PERSONNE dans le fichier ne lit \`success\`)`);
    console.log(`  ignore               ${sortie.ignore}  (ne lit ni le verdict ni ne le transmet)\n`);
    for (const a of appels) {
        console.log(`[${a.verdict.padEnd(20)}] ${a.fichier}:${a.ligne} ${a.fonction}() -> ${a.cible}`);
    }
}
