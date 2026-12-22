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
 * LES MUTATIONS, chacune avec sa PREDICTION SCELLEE — ecrite avant d'avoir
 * joue, et qui porte sa raison. Une mutation dont le compte differe dit que le
 * code OU ma comprehension est faux : on cherche lequel, on ne corrige pas le
 * nombre.
 */
const MUTATIONS = [
    {
        nom: "l'asymetrie retiree : un ACCEPT « peut-etre » vaut preuve",
        avant: "                issues.add('A');\n                if (valeur === true) { return [issues, doute]; }",
        apres: "                issues.add('A');\n                if (valeur !== false) { return [issues, doute]; }   // MUTATION",
        /*
         * 13 : chaque ACCEPT qui NOMME le port et ne correspond que peut-etre —
         * `-i eth0`, `-s` (x2 avec le cas reel), `-d`, `--destination`,
         * iprange, set, `--in-interface`, `--source`, `! -s`, `-m limit`,
         * option inconnue — plus la reponse OUTPUT limitee par `-d`.
         * PAS les ACCEPT sans port (`-i lo`) : la convention heritee les
         * ecarte AVANT la ligne mutee. PAS les sauts sous condition : leur
         * ACCEPT est sur dans la chaine.
         */
        attendu: 13,
    },
    {
        nom: 'la sortie ignoree : OUTPUT ne compte plus',
        avant: "            sortDuPaquet(filtre, 'OUTPUT', R, port, cache)",
        apres: "            true   // MUTATION",
        /*
         * 5 : les cinq cas de sortie qui ne rendent pas `true` (politique DROP
         * nue, DROP du port source, loopback seul, reponse limitee a une
         * destination, politique OUTPUT non declaree). Les deux TEMOINS de
         * sortie rendent deja `true` : ils restent verts.
         */
        attendu: 5,
    },
    {
        nom: '--ctstate redevient invisible (L6-03)',
        avant: "['--ctstate', [1, 'etat']]",
        apres: "['--ctstate', [1, 'neutre']]",
        /*
         * 7 : ESTABLISHED sur le port, NEW seul, DROP INVALID (filter, et
         * mangle), NEW sans SYN (mangle), et les deux jeux commentes (le DROP
         * INVALID devient un DROP total ; l'ACCEPT ESTABLISHED, un ACCEPT
         * total). PAS « ! --ctstate » : le `!` porte alors sur une option
         * neutre et le DROP devient total — il rend toujours `false`.
         */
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
        const obtenu = predicat(texte, c.port);
        const bon = obtenu === c.attendu;
        if (!bon) { echecs++; }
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
