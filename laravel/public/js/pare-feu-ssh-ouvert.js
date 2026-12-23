/*
 * LA PROPRIETE Q2 — « ce jeu de regles laisse-t-il le port SSH ouvert ? »
 *
 * ══ POURQUOI CE FICHIER EXISTE, ET AVANT TOUT GESTE ═══════════════════════
 *
 * `iptables-restore` REMPLACE ATOMIQUEMENT les tables. Un jeu portant
 * `INPUT DROP` sans `ACCEPT` sur le port SSH ferme la session en cours **et
 * toutes les suivantes**. Le seul canal de RootWarden vers une machine est SSH,
 * et `/iptables-rollback` passe AUSSI par SSH : la reprise exige une console
 * physique. Q2 refuse un tel jeu AVANT l'envoi.
 *
 * ══ FAIL-CLOSED, ET LE COUT EST ASYMETRIQUE ══════════════════════════════
 *
 * Rend `null` — « je ne sais pas » — plutot que `true` des que la lecture est
 * incertaine. L'appelant traite `null` comme un REFUS.
 *
 *     refuser un jeu sain        un clic de plus
 *     accepter un jeu qui coupe  un deplacement physique jusqu'a la machine
 *
 * Mais un garde qui refuse TOUT se contourne : les jeux sains ordinaires
 * (politique DROP + ACCEPT du port, fail2ban, conntrack, hote Docker) passent,
 * et le jeu de cas porte un TEMOIN pour chacun.
 *
 * ══ DEUX IMPLEMENTATIONS, UN SEUL JEU DE CAS ══════════════════════════════
 *
 * Ce fichier sert l'ECRAN. Le backend juge le meme jeu AVANT d'appliquer
 * (`backend/iptables_garde_ssh.py`), parce qu'une requete forgee ne passe pas
 * par l'ecran. Les deux sont la traduction l'une de l'autre, fonction pour
 * fonction ; ce qui les tient egales est le jeu de cas PARTAGE
 * `backend/tests/fixtures/garde_ssh_cas.json`, joue par
 * `laravel/tests/Outils/q2-ssh-ouvert.mjs` et par
 * `backend/tests/test_iptables_garde_ssh.py`. **Changer l'un sans l'autre
 * rougit un des deux.**
 *
 * ══ LE MODELE (audit n°2 : L2-01, L6-01, L6-03, L6-04) ════════════════════
 *
 * La version precedente cherchait des motifs dans des lignes : elle
 * confondait les tables (`:INPUT ACCEPT` d'une table `*nat` ecrasait la
 * politique de `*filter`), prenait le premier `-j` meme dans un `--comment`,
 * ignorait `--ctstate`, `-d`, `-m set`, `--sport`, les formes longues, et
 * `OUTPUT`. Celle-ci LIT le texte, puis SIMULE trois paquets de la connexion
 * de RootWarden dans la table `filter` :
 *
 *     N  la connexion NEUVE   tcp, dport = port SSH, etat NEW, drapeau SYN
 *     E  la suite entrante    tcp, dport = port SSH, etat ESTABLISHED
 *     R  la reponse sortante  tcp, sport = port SSH, etat ESTABLISHED (OUTPUT)
 *
 * SSH reste ouvert si les trois sont ACCEPTES de facon prouvee. Le port du
 * client est inconnu ; on le sait seulement dans [1024, 65535].
 *
 * 1. LECTURE STRICTE : sections `*filter|nat|mangle|raw|security` fermees par
 *    `COMMIT`, declarations `:CHAINE POLITIQUE`, lignes `-A` (avec ou sans
 *    compteurs `[p:o]`). Toute autre ligne — `-I` (l'ordre du fichier ne
 *    serait plus l'ordre d'evaluation), `-D`, texte etranger —, une section
 *    `*filter` absente ou double, un guillemet non ferme : `null`.
 * 2. LISTE BLANCHE D'OPTIONS : une regle est decoupee comme le fait
 *    `iptables-restore` (guillemets doubles). Une option INCONNUE rend la
 *    regle illisible : elle ne prouve jamais une ouverture, et si elle bloque,
 *    le verdict est `null`.
 * 3. TROIS VALEURS PAR REGLE : pour un paquet, une regle correspond surement,
 *    surement pas, ou peut-etre (`-m set`, `-m limit`..., et `-s`, `-d`, `-i`,
 *    `-o` tant que le CHEMIN n'est pas connu). Un ACCEPT « peut-etre » ne
 *    prouve rien et interdit ensuite d'accuser ; un DROP « peut-etre » interdit
 *    de prouver, dans une chaine personnalisee comme dans INPUT.
 * 4. LES AUTRES TABLES ne decident pas du filtrage mais peuvent couper : un
 *    DROP ou un NOTRACK de `raw`/`mangle`/`security` qui peut toucher la
 *    connexion, une politique autre qu'ACCEPT, un DNAT/REDIRECT de `nat` sur
 *    le port SSH. Chacun rend `null` au mieux.
 *
 * 5. LE CHEMIN : adresse source, adresse locale et interface de la session,
 *    lues sur la machine par le backend (`lit_chemin`) et rendues avec le
 *    releve. Chaque element absent laisse « peut-etre ».
 * 6. EN IPv6, la decouverte de voisins (ICMPv6 135 et 136) doit passer dans les
 *    deux sens, sinon `null`. Un jeu d'une AUTRE famille que celle de notre
 *    connexion, quand celle-ci est connue, ne peut pas la couper : `true`.
 *
 * Conventions :
 * - un ACCEPT sur `-i lo` ne prouve rien et ne fait pas douter : nous ne venons
 *   pas par le bouclage ;
 * - au-dela de deux niveaux de chaines personnalisees, on ne suit pas.
 *
 * Un port NOMME (`--dport ssh`) vaut son numero ; un nom inconnu rend `null`.
 * (Avant : `Number('ssh')` valait NaN, et un `DROP` sur `ssh` passait inapercu.)
 *
 * ⛔ Elle n'emet RIEN : aucune requete, aucun effet. Elle ne remplace pas
 *    `iptables-restore --test`, qui juge la SYNTAXE.
 */
(function (racine) {
    'use strict';

    var PORTS_NOMMES = new Map([
        ['ssh', 22], ['http', 80], ['https', 443], ['domain', 53],
        ['smtp', 25], ['ftp', 21], ['ntp', 123]
    ]);

    var TABLES = ['filter', 'nat', 'mangle', 'raw', 'security'];

    var CLIENT_BAS = 1024;
    var CLIENT_HAUT = 65535;

    var PROFONDEUR_MAX = 2;

    /* Une chaine ne peut pas porter sans ambiguite le nom d'une cible. */
    var TERMINALES = ['ACCEPT', 'DROP', 'REJECT', 'RETURN'];

    var NON_TERMINALES = ['LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
        'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT'];

    var INOFFENSIVES = ['LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS', 'CHECKSUM',
        'TOS', 'DSCP', 'TTL', 'HL', 'CLASSIFY', 'SECMARK', 'CONNSECMARK', 'TRACE'];

    var NAT_INOFFENSIVES = ['LOG', 'NFLOG', 'MARK', 'CONNMARK', 'SNAT', 'MASQUERADE'];

    var MODULES_LUS = ['tcp', 'udp', 'multiport', 'state', 'conntrack', 'comment', 'icmp', 'icmp6',
        'addrtype', 'pkttype', 'hl'];

    /* Modules qui exigent un en-tete que nos paquets ne portent jamais. */
    var MODULES_JAMAIS = ['rt'];

    /* LA LISTE BLANCHE : option -> [arite, genre]. Voir le pendant Python. */
    var OPTIONS = new Map([
        ['-p', [1, 'proto']], ['--protocol', [1, 'proto']],
        ['-s', [1, 'source']], ['--source', [1, 'source']], ['--src', [1, 'source']],
        ['-d', [1, 'dest']], ['--destination', [1, 'dest']], ['--dst', [1, 'dest']],
        ['-i', [1, 'entree']], ['--in-interface', [1, 'entree']],
        ['-o', [1, 'sortie']], ['--out-interface', [1, 'sortie']],
        ['-m', [1, 'module']], ['--match', [1, 'module']],
        ['-j', [1, 'cible']], ['--jump', [1, 'cible']],
        ['-g', [1, 'goto']], ['--goto', [1, 'goto']],
        ['-c', [2, 'neutre']], ['--set-counters', [2, 'neutre']],
        ['-f', [0, 'autre']], ['--fragment', [0, 'autre']],
        ['-4', [0, 'autre']], ['--ipv4', [0, 'autre']], ['-6', [0, 'autre']], ['--ipv6', [0, 'autre']],
        // tcp / udp / multiport
        ['--dport', [1, 'dport']], ['--destination-port', [1, 'dport']],
        ['--dports', [1, 'dport']], ['--destination-ports', [1, 'dport']],
        ['--sport', [1, 'sport']], ['--source-port', [1, 'sport']],
        ['--sports', [1, 'sport']], ['--source-ports', [1, 'sport']],
        ['--ports', [1, 'ports']],
        ['--syn', [0, 'syn']],
        ['--tcp-flags', [2, 'drapeaux']], ['--tcp-option', [1, 'autre']],
        // state / conntrack
        ['--state', [1, 'etat']], ['--ctstate', [1, 'etat']],
        ['--ctstatus', [1, 'autre']], ['--ctproto', [1, 'autre']], ['--ctdir', [1, 'autre']],
        ['--ctorigsrc', [1, 'autre']], ['--ctorigdst', [1, 'autre']],
        ['--ctreplsrc', [1, 'autre']], ['--ctrepldst', [1, 'autre']],
        ['--ctorigsrcport', [1, 'autre']], ['--ctorigdstport', [1, 'autre']],
        ['--ctreplsrcport', [1, 'autre']], ['--ctrepldstport', [1, 'autre']],
        ['--ctexpire', [1, 'autre']],
        ['--comment', [1, 'neutre']],
        ['--icmp-type', [1, 'autre']], ['--icmpv6-type', [1, 'icmpv6']],
        ['--hl-eq', [1, 'hl']], ['--hl-lt', [1, 'hl']], ['--hl-gt', [1, 'hl']],
        ['--ttl-eq', [1, 'autre']], ['--ttl-lt', [1, 'autre']], ['--ttl-gt', [1, 'autre']],
        ['--rt-type', [1, 'autre']], ['--rt-segsleft', [1, 'autre']], ['--rt-len', [1, 'autre']],
        // modules restrictifs dont l'effet sur notre connexion est inconnu
        ['--limit', [1, 'autre']], ['--limit-burst', [1, 'autre']],
        ['--name', [1, 'autre']], ['--set', [0, 'autre']], ['--rcheck', [0, 'autre']],
        ['--update', [0, 'autre']], ['--remove', [0, 'autre']], ['--seconds', [1, 'autre']],
        ['--hitcount', [1, 'autre']], ['--rttl', [0, 'autre']], ['--reap', [0, 'autre']],
        ['--rsource', [0, 'autre']], ['--rdest', [0, 'autre']], ['--mask', [1, 'autre']],
        ['--connlimit-above', [1, 'autre']], ['--connlimit-upto', [1, 'autre']],
        ['--connlimit-mask', [1, 'autre']], ['--connlimit-saddr', [0, 'autre']],
        ['--connlimit-daddr', [0, 'autre']],
        ['--hashlimit', [1, 'autre']], ['--hashlimit-upto', [1, 'autre']],
        ['--hashlimit-above', [1, 'autre']], ['--hashlimit-burst', [1, 'autre']],
        ['--hashlimit-mode', [1, 'autre']], ['--hashlimit-name', [1, 'autre']],
        ['--hashlimit-srcmask', [1, 'autre']], ['--hashlimit-dstmask', [1, 'autre']],
        ['--hashlimit-htable-size', [1, 'autre']], ['--hashlimit-htable-max', [1, 'autre']],
        ['--hashlimit-htable-expire', [1, 'autre']], ['--hashlimit-htable-gcinterval', [1, 'autre']],
        ['--match-set', [2, 'autre']],
        ['--src-range', [1, 'autre']], ['--dst-range', [1, 'autre']],
        ['--src-type', [1, 'autre']], ['--dst-type', [1, 'dst_type']],
        ['--limit-iface-in', [0, 'autre']], ['--limit-iface-out', [0, 'autre']],
        ['--mac-source', [1, 'autre']],
        ['--uid-owner', [1, 'autre']], ['--gid-owner', [1, 'autre']], ['--socket-exists', [0, 'autre']],
        ['--pkt-type', [1, 'paquet_type']], ['--length', [1, 'autre']], ['--mark', [1, 'autre']],
        ['--physdev-in', [1, 'autre']], ['--physdev-out', [1, 'autre']],
        ['--physdev-is-in', [0, 'autre']], ['--physdev-is-out', [0, 'autre']],
        ['--physdev-is-bridged', [0, 'autre']],
        // options de CIBLE : elles ne changent pas la correspondance
        ['--reject-with', [1, 'neutre']],
        ['--log-prefix', [1, 'neutre']], ['--log-level', [1, 'neutre']],
        ['--log-tcp-sequence', [0, 'neutre']], ['--log-tcp-options', [0, 'neutre']],
        ['--log-ip-options', [0, 'neutre']], ['--log-uid', [0, 'neutre']],
        ['--log-macdecode', [0, 'neutre']],
        ['--nflog-group', [1, 'neutre']], ['--nflog-prefix', [1, 'neutre']],
        ['--nflog-range', [1, 'neutre']], ['--nflog-size', [1, 'neutre']],
        ['--nflog-threshold', [1, 'neutre']],
        ['--to-destination', [1, 'neutre']], ['--to-source', [1, 'neutre']],
        ['--to-ports', [1, 'neutre']], ['--to', [1, 'neutre']],
        ['--random', [0, 'neutre']], ['--random-fully', [0, 'neutre']], ['--persistent', [0, 'neutre']],
        ['--set-mark', [1, 'neutre']], ['--set-xmark', [1, 'neutre']],
        ['--save-mark', [0, 'neutre']], ['--restore-mark', [0, 'neutre']],
        ['--and-mark', [1, 'neutre']], ['--or-mark', [1, 'neutre']], ['--xor-mark', [1, 'neutre']],
        ['--nfmask', [1, 'neutre']], ['--ctmask', [1, 'neutre']],
        ['--notrack', [0, 'neutre']], ['--zone', [1, 'neutre']], ['--helper', [1, 'neutre']],
        ['--clamp-mss-to-pmtu', [0, 'neutre']], ['--set-mss', [1, 'neutre']],
        ['--checksum-fill', [0, 'neutre']]
    ]);

    /* Les paquets simules. `drapeaux` : tous ceux que porte une connexion
     * ordinaire dans ce sens ; `voisin` : le type ICMPv6. */
    var N = { entrant: true, etat: 'NEW', syn: true, voisin: null, drapeaux: [['SYN']] };
    var E = { entrant: true, etat: 'ESTABLISHED', syn: false, voisin: null,
        drapeaux: [['ACK'], ['ACK', 'PSH'], ['ACK', 'FIN']] };
    var R = { entrant: false, etat: 'ESTABLISHED', syn: false, voisin: null,
        drapeaux: [['ACK', 'SYN'], ['ACK'], ['ACK', 'PSH'], ['ACK', 'FIN']] };
    /* Le noyau ne suit pas la decouverte de voisins : son etat est UNTRACKED. */
    var VOISINS = [];
    [true, false].forEach(function (entrant) {
        [135, 136].forEach(function (genre) {
            VOISINS.push({ entrant: entrant, etat: 'UNTRACKED', syn: false, voisin: genre, drapeaux: [] });
        });
    });

    var DRAPEAUX = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG'];

    var NOMS_ICMPV6 = new Map([
        ['neighbour-solicitation', 135], ['neighbor-solicitation', 135],
        ['neighbour-advertisement', 136], ['neighbor-advertisement', 136]
    ]);

    /** Leve pour « le texte ne se lit pas avec certitude ». */
    var INDECIDABLE = { indecidable: true };

    function indecidable() { throw INDECIDABLE; }

    /* ── Logique a trois valeurs ───────────────────────────────────────── */

    function et(valeurs) {
        if (valeurs.some(function (v) { return v === false; })) { return false; }
        if (valeurs.some(function (v) { return v === null; })) { return null; }
        return true;
    }

    function ou(valeurs) {
        if (valeurs.some(function (v) { return v === true; })) { return true; }
        if (valeurs.some(function (v) { return v === null; })) { return null; }
        return false;
    }

    function non(v, nie) {
        if (v === null || !nie) { return v; }
        return !v;
    }

    /* Casse ASCII seulement : la meme transformation que le Python. */
    function majuscules(s) { return s.replace(/[a-z]/g, function (c) { return c.toUpperCase(); }); }
    function minuscules(s) { return s.replace(/[A-Z]/g, function (c) { return c.toLowerCase(); }); }
    function rogne(s) { return s.replace(/^[ \t\r\n\f\v]+|[ \t\r\n\f\v]+$/g, ''); }

    /* ── Lecture ───────────────────────────────────────────────────────── */

    /** Decoupe comme `iptables-restore` : guillemets doubles, `\` dedans. */
    function jetons(texte) {
        var liste = [];
        var courant = '';
        var enCours = false;
        var guillemet = false;
        var echappe = false;
        for (var i = 0; i < texte.length; i++) {
            var car = texte.charAt(i);
            if (guillemet) {
                if (echappe) { courant += car; echappe = false; }
                else if (car === '\\') { echappe = true; }
                else if (car === '"') { guillemet = false; }
                else { courant += car; }
                continue;
            }
            if (car === '"') {
                guillemet = true;
                enCours = true;
            } else if (car === ' ' || car === '\t') {
                if (enCours) { liste.push(courant); courant = ''; enCours = false; }
            } else {
                courant += car;
                enCours = true;
            }
        }
        if (guillemet) { indecidable(); }
        if (enCours) { liste.push(courant); }
        return liste;
    }

    function numero(jeton, defaut) {
        if (jeton === '') {
            if (defaut === null) { indecidable(); }
            return defaut;
        }
        if (/^[0-9]+$/.test(jeton)) {
            var n = parseInt(jeton, 10);
            if (n > 65535) { indecidable(); }
            return n;
        }
        var nom = minuscules(jeton);
        if (PORTS_NOMMES.has(nom)) { return PORTS_NOMMES.get(nom); }
        return indecidable();
    }

    /** `22`, `ssh`, `20:30`, `:1024`, `80,443,1000:2000` -> [[bas, haut], ...]. */
    function plages(valeur) {
        return valeur.split(',').map(function (morceau) {
            var i = morceau.indexOf(':');
            if (i === -1) {
                var n = numero(morceau, null);
                return [n, n];
            }
            var b = numero(morceau.slice(0, i), 0);
            var h = numero(morceau.slice(i + 1), 65535);
            if (b > h) { indecidable(); }
            return [b, h];
        });
    }

    function entier(jeton) {
        if (!/^[0-9]{1,3}$/.test(jeton)) { indecidable(); }
        return parseInt(jeton, 10);
    }

    function listeDrapeaux(valeur) {
        if (valeur === 'ALL') { return DRAPEAUX; }
        if (valeur === 'NONE') { return []; }
        var noms = valeur.split(',');
        if (noms.some(function (n) { return DRAPEAUX.indexOf(n) === -1; })) { indecidable(); }
        return noms;
    }

    /** Le type ICMPv6 vise, ou null si un code le restreint ou s'il est inconnu. */
    function typeIcmpv6(valeur) {
        if (NOMS_ICMPV6.has(valeur)) { return NOMS_ICMPV6.get(valeur); }
        return /^[0-9]{1,3}$/.test(valeur) ? parseInt(valeur, 10) : null;
    }

    /** Analyse le corps d'une regle (`-A CHAINE` retire). */
    function regle(texte) {
        var r = {
            cible: null, goto: false,
            proto: [], dport: [], sport: [], ports: [], etat: [], syn: [],
            source: [], dest: [], entree: [], sortie: [],
            drapeaux: [], icmpv6: [], hl: [], dst_type: [], paquet_type: [],
            autre: false, inconnu: false, jamais: false
        };
        var j = jetons(texte);
        var i = 0;
        var nie = false;
        while (i < j.length) {
            var jeton = j[i];
            if (jeton === '!') {
                if (nie) { r.inconnu = true; }
                nie = true;
                i += 1;
                continue;
            }
            if (!OPTIONS.has(jeton)) {
                // Arite inconnue : la suite de la regle ne se lit plus surement.
                r.inconnu = true;
                nie = false;
                i += 1;
                continue;
            }
            var def = OPTIONS.get(jeton);
            var arite = def[0];
            var genre = def[1];
            if (i + arite >= j.length && arite) { indecidable(); }
            var args = j.slice(i + 1, i + 1 + arite);
            i += 1 + arite;
            if (genre === 'cible' || genre === 'goto') {
                if (r.cible !== null || nie) { indecidable(); }
                r.cible = args[0];
                r.goto = genre === 'goto';
            } else if (genre === 'proto') {
                r.proto.push([minuscules(args[0]), nie]);
            } else if (genre === 'dport' || genre === 'sport' || genre === 'ports') {
                r[genre].push([plages(args[0]), nie]);
            } else if (genre === 'etat') {
                r.etat.push([args[0].split(',').map(majuscules), nie]);
            } else if (genre === 'syn') {
                r.syn.push(nie);
            } else if (genre === 'module') {
                if (nie) { r.inconnu = true; }
                else if (MODULES_JAMAIS.indexOf(args[0]) !== -1) { r.jamais = true; }
                else if (MODULES_LUS.indexOf(args[0]) === -1) { r.autre = true; }
            } else if (genre === 'source' || genre === 'dest') {
                r[genre].push([args[0].split(','), nie]);
            } else if (genre === 'entree' || genre === 'sortie') {
                r[genre].push([args[0], nie]);
            } else if (genre === 'drapeaux') {
                r.drapeaux.push([listeDrapeaux(args[0]), listeDrapeaux(args[1]), nie]);
            } else if (genre === 'icmpv6') {
                r.icmpv6.push([typeIcmpv6(args[0]), nie]);
            } else if (genre === 'hl') {
                r.hl.push([jeton.slice(-2), entier(args[0]), nie]);
            } else if (genre === 'dst_type' || genre === 'paquet_type') {
                r[genre].push([args[0].split(',').map(majuscules), nie]);
            } else if (genre === 'autre') {
                r.autre = true;
            }
            nie = false;
        }
        if (nie) { r.inconnu = true; }
        return r;
    }

    function lisTables(texte) {
        var tables = new Map();
        var courante = null;
        var lignes = texte.split('\n');
        for (var k = 0; k < lignes.length; k++) {
            var ligne = rogne(lignes[k]);
            if (ligne === '' || ligne.charAt(0) === '#') { continue; }
            if (ligne.charAt(0) === '*') {
                var nom = rogne(ligne.slice(1));
                if (courante !== null || TABLES.indexOf(nom) === -1 || tables.has(nom)) { indecidable(); }
                courante = { politiques: new Map(), chaines: new Map() };
                tables.set(nom, courante);
                continue;
            }
            if (courante === null) { indecidable(); }
            if (ligne === 'COMMIT') { courante = null; continue; }
            var decl = ligne.match(/^:([^ \t]+)[ \t]+([^ \t]+)(?:[ \t]+\[[0-9]+:[0-9]+\])?$/);
            if (decl) {
                if (courante.chaines.has(decl[1])) { indecidable(); }
                courante.chaines.set(decl[1], []);
                if (decl[2] !== '-') { courante.politiques.set(decl[1], decl[2]); }
                continue;
            }
            ligne = ligne.replace(/^\[[0-9]+:[0-9]+\][ \t]+/, '');
            var ajout = ligne.match(/^(?:-A|--append)[ \t]+([^ \t]+)(?:[ \t]+([^]*))?$/);
            if (!ajout) {
                // `-I`, `-D`, `-N`, `-P`, `-F`... et tout texte etranger.
                indecidable();
            }
            if (!courante.chaines.has(ajout[1])) { courante.chaines.set(ajout[1], []); }
            courante.chaines.get(ajout[1]).push(ajout[2] || '');
        }
        if (courante !== null) { indecidable(); }
        return tables;
    }

    /* ── Correspondance d'une regle et d'un paquet ─────────────────────── */

    function contiennent(liste, port) {
        return liste.some(function (p) { return p[0] <= port && port <= p[1]; });
    }

    /** Le port du client (inconnu, dans [1024, 65535]) est-il couvert ? */
    function client(liste) {
        if (!liste.some(function (p) { return p[0] <= CLIENT_HAUT && p[1] >= CLIENT_BAS; })) {
            return false;
        }
        var tries = liste.slice().sort(function (a, b) { return (a[0] - b[0]) || (a[1] - b[1]); });
        var couvert = CLIENT_BAS;
        for (var i = 0; i < tries.length; i++) {
            if (tries[i][0] > couvert) { break; }
            couvert = Math.max(couvert, tries[i][1] + 1);
        }
        return couvert > CLIENT_HAUT ? true : null;
    }

    function cote(liste, local, port) {
        return local ? contiennent(liste, port) : client(liste);
    }

    /* ── Adresses et interfaces ────────────────────────────────────────── */

    function binaire(n, taille) {
        var b = n.toString(2);
        while (b.length < taille) { b = '0' + b; }
        return b;
    }

    /** L'adresse en chaine de 32 ou 128 chiffres binaires, ou null. */
    function bitsDe(adresse) {
        if (/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(adresse)) {
            var octets = adresse.split('.');
            // Un zero en tete se lit en octal ou en decimal selon l'outil.
            if (octets.some(function (o) {
                return o.length > 3 || parseInt(o, 10) > 255 || (o.length > 1 && o.charAt(0) === '0');
            })) { return null; }
            return octets.map(function (o) { return binaire(parseInt(o, 10), 8); }).join('');
        }
        if (adresse.indexOf(':') === -1 || !/^[0-9A-Fa-f:]+$/.test(adresse)) { return null; }
        var moities = adresse.split('::');
        if (moities.length > 2) { return null; }
        var groupes = moities.map(function (m) { return m === '' ? [] : m.split(':'); });
        var plat = groupes.reduce(function (a, g) { return a.concat(g); }, []);
        if (plat.some(function (g) { return g.length < 1 || g.length > 4; })) { return null; }
        var tous = plat;
        if (moities.length === 1) {
            if (plat.length !== 8) { return null; }
        } else {
            if (plat.length > 7) { return null; }
            tous = groupes[0].slice();
            for (var k = plat.length; k < 8; k++) { tous.push('0'); }
            tous = tous.concat(groupes[1]);
        }
        return tous.map(function (g) { return binaire(parseInt(g, 16), 16); }).join('');
    }

    /**
     * Les premiers bits communs a tout le reseau `valeur`, ou null (illisible).
     * `longueur` : 32 en IPv4, 128 en IPv6. Un nom d'hote est illisible.
     */
    function prefixe(valeur, longueur) {
        var i = valeur.indexOf('/');
        var bits = bitsDe(i === -1 ? valeur : valeur.slice(0, i));
        if (bits === null || bits.length !== longueur) { return null; }
        if (i === -1) { return bits; }
        var masque = valeur.slice(i + 1);
        if (/^[0-9]{1,3}$/.test(masque)) {
            var n = parseInt(masque, 10);
            return n <= longueur ? bits.slice(0, n) : null;
        }
        var etendu = longueur === 32 ? bitsDe(masque) : null;
        if (etendu === null || etendu.length !== 32 || etendu.indexOf('01') !== -1) { return null; }
        return bits.slice(0, etendu.split('1').length - 1);
    }

    /** L'adresse (en bits, ou null : inconnue) est-elle dans l'un des reseaux ? */
    function dans(reseaux, adresse, longueur) {
        return ou(reseaux.map(function (reseau) {
            var p = prefixe(reseau, longueur);
            if (p === '') { return true; }
            if (p === null || adresse === null) { return null; }
            return adresse.slice(0, p.length) === p;
        }));
    }

    function interfaceVue(motif, nom) {
        if (motif === '+') { return true; }
        if (nom === null || motif === '') { return null; }
        if (motif.charAt(motif.length - 1) !== '+') { return nom === motif; }
        return nom.slice(0, motif.length - 1) === motif.slice(0, -1);
    }

    function memesDrapeaux(portes, masque, exiges) {
        var vus = portes.filter(function (d) { return masque.indexOf(d) !== -1; }).sort();
        return vus.join(',') === exiges.slice().sort().join(',');
    }

    /**
     * [valeur, boucle] : la regle correspond-elle a ce paquet ?
     * valeur : true surement, false surement pas, null peut-etre.
     * boucle : la regle vise le bouclage (`-i lo`), interface inconnue.
     */
    function correspond(r, paquet, ctx) {
        if (r.inconnu) { return [null, false]; }
        if (r.jamais) { return [false, false]; }
        var entrant = paquet.entrant;
        var voisin = paquet.voisin;
        var port = ctx.port;
        // Les adresses d'un paquet de voisinage ne sont pas celles de la connexion.
        var distante = voisin ? null : ctx.source;
        var locale = voisin ? null : ctx.destination;
        var valeurs = r.autre ? [null] : [];
        r.proto.forEach(function (x) {
            var v;
            if (x[0] === 'all' || x[0] === '0') { v = true; }
            else if (voisin) { v = x[0] === 'ipv6-icmp' || x[0] === 'icmpv6' || x[0] === '58'; }
            else { v = x[0] === 'tcp' || x[0] === '6'; }
            valeurs.push(non(v, x[1]));
        });
        if (voisin) {
            if (r.dport.length || r.sport.length || r.ports.length || r.syn.length || r.drapeaux.length) {
                valeurs.push(null);
            }
            r.icmpv6.forEach(function (x) {
                valeurs.push(x[0] === null ? null : non(x[0] === voisin, x[1]));
            });
            r.hl.forEach(function (x) {
                // Un paquet de voisinage dont la limite n'est pas 255 est jete.
                var v = x[0] === 'eq' ? x[1] === 255 : (x[0] === 'lt' ? x[1] > 255 : x[1] < 255);
                valeurs.push(non(v, x[2]));
            });
        } else {
            if (r.icmpv6.length || r.hl.length) { valeurs.push(null); }
            r.dport.forEach(function (x) { valeurs.push(non(cote(x[0], entrant, port), x[1])); });
            r.sport.forEach(function (x) { valeurs.push(non(cote(x[0], !entrant, port), x[1])); });
            r.ports.forEach(function (x) {
                valeurs.push(non(ou([contiennent(x[0], port), client(x[0])]), x[1]));
            });
            r.syn.forEach(function (nie) { valeurs.push(non(paquet.syn, nie)); });
            r.drapeaux.forEach(function (x) {
                var vus = paquet.drapeaux.map(function (p) { return memesDrapeaux(p, x[0], x[1]); });
                var pareils = vus.every(function (v) { return v === vus[0]; });
                valeurs.push(pareils ? non(vus[0], x[2]) : null);
            });
        }
        r.etat.forEach(function (x) {
            var v;
            if (x[0].indexOf(paquet.etat) !== -1) { v = true; }
            else if (x[0].indexOf('SNAT') !== -1 || x[0].indexOf('DNAT') !== -1) { v = null; }
            else { v = false; }
            valeurs.push(non(v, x[1]));
        });
        r.source.forEach(function (x) {
            valeurs.push(non(dans(x[0], entrant ? distante : locale, ctx.longueur), x[1]));
        });
        r.dest.forEach(function (x) {
            valeurs.push(non(dans(x[0], entrant ? locale : distante, ctx.longueur), x[1]));
        });
        r.dst_type.forEach(function (x) {
            // Ce qui entre par INPUT nous est destine : le noyau classe l'adresse LOCAL.
            var sur = entrant && !voisin && ctx.arrivee && x[0].indexOf('UNSPEC') === -1;
            valeurs.push(sur ? non(x[0].indexOf('LOCAL') !== -1, x[1]) : null);
        });
        r.paquet_type.forEach(function (x) {
            // TCP ignore ce qui n'arrive pas en unicast.
            valeurs.push(entrant && !voisin ? non(x[0].indexOf('UNICAST') !== -1, x[1]) : null);
        });
        var boucle = false;
        (entrant ? r.entree : r.sortie).forEach(function (x) {
            var v = interfaceVue(x[0], ctx.interface);
            boucle = boucle || (v === null && x[0] === 'lo' && !x[1]);
            valeurs.push(non(v, x[1]));
        });
        if ((entrant ? r.sortie : r.entree).length) { valeurs.push(null); }
        return [et(valeurs), boucle];
    }

    /* ── Parcours d'une table ──────────────────────────────────────────── */

    function lue(ctx, brute) {
        if (!ctx.cache.has(brute)) { ctx.cache.set(brute, regle(brute)); }
        return ctx.cache.get(brute);
    }

    /**
     * L'ensemble des sorts POSSIBLES du paquet dans cette chaine : 'A' accepte,
     * 'D' jete, 'C' ressort (fin, ou RETURN). Ce qui ne se suit pas (chaine
     * absente, trop profonde, cible inconnue, `-g`) rend possibles 'A' ET 'D' :
     * plus rien ne se prouve ni ne s'accuse.
     */
    function parcours(table, nom, paquet, ctx, profondeur, neutres) {
        if (profondeur > PROFONDEUR_MAX || !table.chaines.has(nom)) { return new Set(['A', 'D']); }
        var issues = new Set();
        var lignes = table.chaines.get(nom);
        for (var i = 0; i < lignes.length; i++) {
            var r = lue(ctx, lignes[i]);
            var cible = r.cible;
            if (cible === null) { continue; }   // regle de comptage
            var c = correspond(r, paquet, ctx);
            var valeur = c[0];
            if (valeur === false) { continue; }
            // Le nom exact d'une chaine declaree passe avant celui d'une cible,
            // et la casse compte : `log` est une chaine, `LOG` une cible.
            var estChaine = table.chaines.has(cible);
            var connue = TERMINALES.indexOf(cible) !== -1 || neutres.indexOf(cible) !== -1;
            if (estChaine && !connue && !r.goto) {
                var sous = parcours(table, cible, paquet, ctx, profondeur + 1, neutres);
                sous.forEach(function (x) { if (x !== 'C') { issues.add(x); } });
                if (valeur === true && !sous.has('C')) { return issues; }
                continue;
            }
            if (!connue || r.goto || estChaine) {
                issues.add('A');
                issues.add('D');
            } else if (neutres.indexOf(cible) !== -1) {
                continue;
            } else if (cible === 'ACCEPT') {
                if (c[1]) { continue; }
                issues.add('A');
            } else if (cible === 'RETURN') {
                issues.add('C');
            } else {
                issues.add('D');
            }
            if (valeur === true) { return issues; }
        }
        issues.add('C');
        return issues;
    }

    /** true : accepte, prouve. false : jete, prouve. null : rien de prouve. */
    function sortDuPaquet(table, chaine, paquet, ctx) {
        var issues = parcours(table, chaine, paquet, ctx, 0, NON_TERMINALES);
        if (issues.has('C')) {
            issues.delete('C');
            var politique = table.politiques.get(chaine);
            if (politique === 'ACCEPT') { issues.add('A'); }
            else if (politique === 'DROP') { issues.add('D'); }
            else { return null; }   // politique absente : celle EN PLACE decide
        }
        if (issues.size === 1 && issues.has('A')) { return true; }
        if (issues.size === 1 && issues.has('D')) { return false; }
        return null;
    }

    /* ── Les autres tables : peuvent-elles couper ? ────────────────────── */

    /**
     * Le contexte vu AVANT une traduction d'adresse faite par la machine :
     * PREROUTING passe avant le DNAT. Si l'adresse ou le port ont ete traduits
     * entre nous et sshd, on ne sait pas ce que le paquet y portait.
     */
    function avantTraduction(ctx) {
        var vu = Object.assign({}, ctx);
        if (ctx.traduite) { vu.destination = null; }
        vu.arrivee = vu.destination !== null;
        return vu;
    }

    function politiqueAutre(table, ignoree) {
        return Array.from(table.politiques.entries()).some(function (p) {
            return p[0] !== ignoree && p[1] !== 'ACCEPT';
        });
    }

    function peutCouper(table, ctx, paquets) {
        if (politiqueAutre(table, 'FORWARD')) { return true; }
        return ['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'].some(function (chaine) {
            if (!table.chaines.has(chaine)) { return false; }
            var vu = chaine === 'PREROUTING' ? avantTraduction(ctx) : ctx;
            var entree = chaine === 'PREROUTING' || chaine === 'INPUT';
            return paquets.some(function (paquet) {
                return paquet.entrant === entree
                    && parcours(table, chaine, paquet, vu, 0, INOFFENSIVES).has('D');
            });
        });
    }

    /** `nat` : la connexion entrante peut-elle etre detournee ? */
    function detourne(table, ctx) {
        if (politiqueAutre(table, null)) { return true; }
        return [['PREROUTING', avantTraduction(ctx)], ['INPUT', ctx]].some(function (x) {
            return table.chaines.has(x[0]) && parcours(table, x[0], N, x[1], 0, NAT_INOFFENSIVES).has('D');
        });
    }

    function verdict(texte, port, famille, chemin) {
        var tables = lisTables(texte);
        var filtre = tables.get('filter');
        if (filtre === undefined) { return null; }   // le filtrage EN PLACE resterait
        var longueur = famille === 4 ? 32 : 128;
        function connue(valeur) {
            var bits = bitsDe(String(valeur || ''));
            return bits !== null && bits.length === longueur ? bits : null;
        }
        var ctx = {
            port: port, longueur: longueur, cache: new Map(), arrivee: true,
            source: connue(chemin.source), destination: connue(chemin.destination),
            interface: chemin.interface || null,
            traduite: chemin.traduite !== false
        };
        function sort(paquet) {
            return sortDuPaquet(filtre, paquet.entrant ? 'INPUT' : 'OUTPUT', paquet, ctx);
        }
        var voisins = famille === 6 ? VOISINS : [];
        var sorts = [N, E, R].map(sort);
        var devie = tables.has('nat') && detourne(tables.get('nat'), ctx);
        // Un detournement change le port que `filter` voit : on n'accuse plus.
        if (sorts.indexOf(false) !== -1) { return devie ? null : false; }
        if (devie || sorts.indexOf(null) !== -1) { return null; }
        if (voisins.some(function (p) { return sort(p) !== true; })) { return null; }
        var coupe = ['raw', 'mangle', 'security'].some(function (nom) {
            return tables.has(nom) && peutCouper(tables.get(nom), ctx, [N, E, R].concat(voisins));
        });
        return coupe ? null : true;
    }

    function portValide(port) {
        return typeof port === 'number' && Number.isInteger(port) && port >= 1 && port <= 65535;
    }

    /**
     * Ce jeu laisse-t-il ouverte la connexion SSH de RootWarden ?
     *
     * @param  {string} texte    un jeu au format `iptables-save` (ou ip6tables-save)
     * @param  {number} port     le port SSH DE CETTE MACHINE, lu en base
     * @param  {number} [famille]  4 (defaut) ou 6
     * @param  {object} [chemin]   ce que le backend a lu de la session, ou rien
     * @return {boolean|null}  true = ouvert · false = coupe · null = indecidable
     */
    function laisseLeSshOuvert(texte, port, famille, chemin) {
        var f = famille === undefined ? 4 : famille;
        var ch = chemin || {};
        if (!portValide(port) || (f !== 4 && f !== 6)) { return null; }
        // Ce jeu ne filtre pas la famille de notre connexion.
        if ((ch.famille === 4 || ch.famille === 6) && ch.famille !== f) { return true; }
        function juge(p) {
            try {
                return verdict(String(texte || ''), p, f, ch);
            } catch (e) {
                if (e === INDECIDABLE) { return null; }
                throw e;
            }
        }
        var declare = juge(port);
        if (!portValide(ch.port) || ch.port === port) { return declare; }
        // Une redirection separe le port joint de celui que sshd ecoute : `filter`
        // voit le second, une table lue avant la redirection voit le premier.
        var reel = juge(ch.port);
        return reel === false || declare === true ? reel : null;
    }

    racine.rwLaisseLeSshOuvert = laisseLeSshOuvert;
}(typeof globalThis !== 'undefined' ? globalThis : this));
