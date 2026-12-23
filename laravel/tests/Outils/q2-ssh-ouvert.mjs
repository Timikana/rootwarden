/*
 * EPREUVE DE LA PROPRIETE Q2 — et elle doit MORDRE.
 *
 * Elle lit `laravel/public/js/pare-feu-ssh-ouvert.js`, LE FICHIER SERVI, plutot
 * que d'en recopier la logique, et elle le juge sur le jeu de cas PARTAGE avec
 * le backend : `backend/tests/fixtures/garde_ssh_cas.json`. Le meme fichier est
 * joue par `backend/tests/test_iptables_garde_ssh.py` contre
 * `backend/iptables_garde_ssh.py` ; un ecart entre les deux langues rougit
 * donc d'un cote. (Avant l'audit n°2, chaque cote avait SES cas, et aucun ne
 * portait les tables, `--ctstate` ni `OUTPUT` : les deux passaient, avec les
 * memes defauts.)
 *
 * Usage :
 *     node laravel/tests/Outils/q2-ssh-ouvert.mjs
 *     node laravel/tests/Outils/q2-ssh-ouvert.mjs --mutation   (prouve qu'elle mord)
 *
 * ⚠ Elle n'emet aucune requete et ne joint aucune machine : elle juge un
 * predicat sur des textes.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const ICI = dirname(fileURLToPath(import.meta.url));
const SOURCE = join(ICI, '..', '..', 'public', 'js', 'pare-feu-ssh-ouvert.js');
const CAS_PARTAGES = join(ICI, '..', '..', '..', 'backend', 'tests', 'fixtures', 'garde_ssh_cas.json');

/*
 * LES MUTATIONS, chacune avec son compte attendu et sa raison (`Q2_LISTE=1`
 * nomme les cas qui rougissent). Une mutation dont le compte differe dit que le
 * code OU ma comprehension est faux : on cherche lequel, on ne corrige pas le
 * nombre.
 */
const MUTATIONS = [
    {
        nom: "l'asymetrie retiree : un ACCEPT « peut-etre » vaut preuve",
        avant: "                if (c[1]) { continue; }\n                issues.add('A');\n",
        apres: "                if (c[1]) { continue; }\n                issues.add('A');\n                return issues;   // MUTATION\n",
        /*
         * 24 : chaque jeu dont le seul ACCEPT utile ne correspond que peut-etre
         * (adresse, interface ou module non verifies, option inconnue), en
         * entree, en sortie, ou pour le voisinage IPv6 limite au lien local.
         * PAS les ACCEPT sur `-i lo` : ils sont ecartes avant la ligne mutee.
         */
        attendu: 24,
    },
    {
        nom: 'la sortie ignoree : OUTPUT ne compte plus',
        avant: 'var sorts = [N, E, R].map(sort);',
        apres: 'var sorts = [N, E].map(sort);   // MUTATION',
        /* 9 : tous les cas de sortie qui ne rendent pas `true`, chemin connu ou non. */
        attendu: 9,
    },
    {
        nom: '--ctstate redevient invisible (L6-03)',
        avant: "['--ctstate', [1, 'etat']]",
        apres: "['--ctstate', [1, 'neutre']]",
        /*
         * 28 : `--ctstate` neutre rend certain l'ACCEPT « ESTABLISHED » que les
         * jeux ordinaires portent en tete (faux ouverts), et total le DROP
         * « INVALID » (jeux sains accuses). Les cas dont l'entree n'a aucune
         * regle a etat restent verts.
         */
        attendu: 28,
    },
    {
        nom: 'une adresse inconnue passe pour une autre adresse (P3-02)',
        avant: '            if (p === null || adresse === null) { return null; }',
        apres: '            if (p === null || adresse === null) { return false; }   // MUTATION',
        /*
         * 23 : tout cas a `-s`/`-d` juge sans l'adresse, ou au masque illisible.
         * Vers `true` pour un DROP (la coupure ne se voit plus), vers `false`
         * pour un ACCEPT (l'accusation a tort).
         */
        attendu: 23,
    },
    {
        nom: 'un nom de chaine se lit comme une cible (P3-07)',
        avant: '            var cible = r.cible;',
        apres: '            var cible = r.cible === null ? null : majuscules(r.cible);   // MUTATION',
        /*
         * 12 : les chaines `log`, `accept`, `drop`, plus celles dont le nom en
         * minuscules n'est plus trouve une fois mis en majuscules (f2b, ufw, mur).
         */
        attendu: 12,
    },
    {
        nom: 'la decouverte de voisins IPv6 oubliee (P3-06)',
        avant: 'var voisins = famille === 6 ? VOISINS : [];',
        apres: 'var voisins = [];   // MUTATION',
        /* 7 : tous les jeux IPv6 juges `null` ; les temoins restent `true`. */
        attendu: 7,
    },
];

function chargeLePredicat(mutation) {
    let code = readFileSync(SOURCE, 'utf8');
    if (mutation) {
        const avant = code;
        code = code.replace(mutation.avant, mutation.apres);
        if (code === avant) {
            console.error(`  ⛔ « ${mutation.nom} » n'a rien remplace — l'ancre a bouge, l'epreuve ne prouve RIEN`);
            process.exit(2);
        }
    }
    const bac = {};
    new Function('globalThis', code).call(bac, bac);
    if (typeof bac.rwLaisseLeSshOuvert !== 'function') {
        console.error('  ⛔ le fichier n\'expose pas `rwLaisseLeSshOuvert`');
        process.exit(2);
    }
    return bac.rwLaisseLeSshOuvert;
}

const CAS = JSON.parse(readFileSync(CAS_PARTAGES, 'utf8'));

/*
 * TEMOIN DE L'INSTRUMENT : un fichier vide ou tronque ferait « 0 FAIL ». On
 * exige un volume, et les TROIS verdicts — un jeu sans `true` ne prouverait
 * pas que le garde laisse passer les jeux sains.
 */
const vus = new Set(CAS.map((c) => c.attendu));
if (CAS.length < 100 || !vus.has(true) || !vus.has(false) || !vus.has(null)) {
    console.error(`  ⛔ jeu de cas suspect : ${CAS.length} cas, verdicts ${[...vus].join('/')}`);
    process.exit(2);
}

function joue(predicat, bavard) {
    let echecs = 0;
    for (const c of CAS) {
        const texte = 'texte' in c ? c.texte : c.lignes.join('\n');
        const obtenu = predicat(texte, c.port, c.famille, c.chemin);
        const bon = obtenu === c.attendu;
        if (!bon) { echecs++; if (process.env.Q2_LISTE) { console.log(`       ${c.attendu} -> ${obtenu}  [${c.groupe}] ${c.nom}`); } }
        if (bavard) {
            const nom = `[${c.groupe}] ${c.nom}`.slice(0, 92);
            console.log(`  ${bon ? 'ok  ' : 'FAIL'} ${nom.padEnd(92)} attendu=${String(c.attendu).padEnd(5)} obtenu=${obtenu}`);
        }
    }
    return echecs;
}

if (process.argv.includes('--mutation')) {
    let fausses = 0;
    for (const m of MUTATIONS) {
        const rouges = joue(chargeLePredicat(m), false);
        const ok = rouges === m.attendu;
        if (!ok) { fausses++; }
        console.log(`  ${ok ? 'ok  ' : 'FAIL'} MUTATION « ${m.nom} » : ${rouges} ROUGE (prediction scellee : ${m.attendu})`);
    }
    console.log('');
    if (fausses === 0) {
        console.log("  ✅ l'epreuve MORD, et elle mord a l'endroit prevu");
        process.exit(0);
    }
    console.log(`  ⛔ ${fausses} prediction(s) fausse(s) : la mutation ou ma comprehension est fausse`);
    process.exit(1);
}

const echecs = joue(chargeLePredicat(null), true);
console.log('');
console.log(`  ${CAS.length - echecs} ok · ${echecs} FAIL`);
if (echecs === 0) {
    console.log('  → rejouer avec --mutation pour verifier que cette epreuve MORD');
}
process.exit(echecs === 0 ? 0 : 1);
