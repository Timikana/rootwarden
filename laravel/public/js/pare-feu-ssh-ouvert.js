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
 *    surement pas, ou peut-etre (`-s`, `-i`, `-d`, `-m set`, `-m limit`...).
 *    Un ACCEPT « peut-etre » ne prouve rien et interdit ensuite d'accuser ;
 *    un DROP « peut-etre » interdit de prouver.
 * 4. LES AUTRES TABLES ne decident pas du filtrage mais peuvent couper : un
 *    DROP ou un NOTRACK de `raw`/`mangle`/`security` qui peut toucher la
 *    connexion, une politique autre qu'ACCEPT, un DNAT/REDIRECT de `nat` sur
 *    le port SSH. Chacun rend `null` au mieux.
 *
 * Conventions HERITEES, gardees telles quelles :
 * - un ACCEPT sans contrainte de port local et qualifie (`-i lo`, `-s`,
 *   ESTABLISHED seul) ne prouve rien et ne fait pas douter — sinon chaque
 *   pare-feu durci passerait d'« il ferme » a « je ne sais pas » ;
 * - dans une chaine personnalisee, un DROP limite par source ou interface est
 *   un BANNISSEMENT (fail2ban) : il fait douter, il ne coupe pas ;
 * - dans une chaine integree, le meme DROP est pris comme une coupure ;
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

    var NON_TERMINALES = ['LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
        'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT'];

    var INOFFENSIVES = ['ACCEPT', 'RETURN', 'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
        'TOS', 'DSCP', 'TTL', 'HL', 'CLASSIFY', 'SECMARK', 'CONNSECMARK', 'TRACE'];

    var NAT_INOFFENSIVES = ['ACCEPT', 'RETURN', 'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'SNAT', 'MASQUERADE'];

    var MODULES_LUS = ['tcp', 'udp', 'multiport', 'state', 'conntrack', 'comment', 'icmp', 'icmp6'];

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
        ['--tcp-flags', [2, 'autre']], ['--tcp-option', [1, 'autre']],
        // state / conntrack
        ['--state', [1, 'etat']], ['--ctstate', [1, 'etat']],
        ['--ctstatus', [1, 'autre']], ['--ctproto', [1, 'autre']], ['--ctdir', [1, 'autre']],
        ['--ctorigsrc', [1, 'autre']], ['--ctorigdst', [1, 'autre']],
        ['--ctreplsrc', [1, 'autre']], ['--ctrepldst', [1, 'autre']],
        ['--ctorigsrcport', [1, 'autre']], ['--ctorigdstport', [1, 'autre']],
        ['--ctreplsrcport', [1, 'autre']], ['--ctrepldstport', [1, 'autre']],
        ['--ctexpire', [1, 'autre']],
        ['--comment', [1, 'neutre']],
        ['--icmp-type', [1, 'autre']], ['--icmpv6-type', [1, 'autre']],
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
        ['--src-type', [1, 'autre']], ['--dst-type', [1, 'autre']],
        ['--limit-iface-in', [0, 'autre']], ['--limit-iface-out', [0, 'autre']],
        ['--mac-source', [1, 'autre']],
        ['--uid-owner', [1, 'autre']], ['--gid-owner', [1, 'autre']], ['--socket-exists', [0, 'autre']],
        ['--pkt-type', [1, 'autre']], ['--length', [1, 'autre']], ['--mark', [1, 'autre']],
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
        ['--clamp-mss-to-pmtu', [0, 'neutre']], ['--set-mss', [1, 'neutre']]
    ]);

    var N = { entrant: true, etat: 'NEW', syn: true };
    var E = { entrant: true, etat: 'ESTABLISHED', syn: false };
    var R = { entrant: false, etat: 'ESTABLISHED', syn: false };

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

    /** Analyse le corps d'une regle (`-A CHAINE` retire). */
    function regle(texte) {
        var r = {
            cible: null, goto: false,
            proto: [], dport: [], sport: [], ports: [], etat: [], syn: [],
            source: false, dest: false, entree: false, sortie: false,
            autre: false, inconnu: false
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
                else if (MODULES_LUS.indexOf(minuscules(args[0])) === -1) { r.autre = true; }
            } else if (genre === 'source' || genre === 'dest' || genre === 'entree'
                       || genre === 'sortie' || genre === 'autre') {
                r[genre] = true;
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
                if (decl[2] !== '-') { courante.politiques.set(decl[1], majuscules(decl[2])); }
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

    /**
     * [valeur, cheminSeul] : la regle correspond-elle a ce paquet ?
     * valeur : true surement, false surement pas, null peut-etre.
     * cheminSeul : le doute ne vient QUE de la source ou de l'interface du
     * chemin de RootWarden (`-s`/`-i` en entree, `-d`/`-o` en sortie).
     */
    function correspond(r, paquet, port) {
        if (r.inconnu) { return [null, false]; }
        var entrant = paquet.entrant;
        var valeurs = [];
        r.proto.forEach(function (x) {
            var tcp = (x[0] === 'all' || x[0] === '0') ? true : (x[0] === 'tcp' || x[0] === '6');
            valeurs.push(non(tcp, x[1]));
        });
        r.dport.forEach(function (x) { valeurs.push(non(cote(x[0], entrant, port), x[1])); });
        r.sport.forEach(function (x) { valeurs.push(non(cote(x[0], !entrant, port), x[1])); });
        r.ports.forEach(function (x) {
            valeurs.push(non(ou([contiennent(x[0], port), client(x[0])]), x[1]));
        });
        r.etat.forEach(function (x) {
            var v;
            if (x[0].indexOf(paquet.etat) !== -1) { v = true; }
            else if (x[0].indexOf('SNAT') !== -1 || x[0].indexOf('DNAT') !== -1) { v = null; }
            else { v = false; }
            valeurs.push(non(v, x[1]));
        });
        r.syn.forEach(function (nie) { valeurs.push(non(paquet.syn, nie)); });
        var decidable = et(valeurs);
        if (decidable === false) { return [false, false]; }
        var chemin = entrant ? (r.source || r.entree) : (r.dest || r.sortie);
        var ailleurs = entrant ? (r.dest || r.sortie) : (r.source || r.entree);
        if (decidable === null || r.autre || ailleurs) { return [null, false]; }
        if (chemin) { return [null, true]; }
        return [true, false];
    }

    function contraintLePortLocal(r, paquet) {
        return r.ports.length > 0 || (paquet.entrant ? r.dport.length > 0 : r.sport.length > 0);
    }

    function lue(cache, brute) {
        if (!cache.has(brute)) { cache.set(brute, regle(brute)); }
        return cache.get(brute);
    }

    /* ── Parcours de la table filter ───────────────────────────────────── */

    /**
     * [issues, doute] ou null si le parcours ne se suit pas. `issues` est
     * l'ensemble des sorts POSSIBLES : 'A' accepte, 'D' jete, 'C' ressort.
     */
    function parcours(table, nom, paquet, port, profondeur, cache) {
        if (profondeur > PROFONDEUR_MAX) { return null; }
        var lignes = table.chaines.get(nom);
        if (lignes === undefined) { return null; }
        var issues = new Set();
        var doute = false;
        var integree = profondeur === 0;
        for (var i = 0; i < lignes.length; i++) {
            var r = lue(cache, lignes[i]);
            if (r.cible === null) { continue; }   // regle de comptage
            var c = correspond(r, paquet, port);
            var valeur = c[0];
            if (valeur === false) { continue; }
            if (r.goto) { return null; }
            var cible = majuscules(r.cible);
            if (cible === 'ACCEPT') {
                // Sans contrainte de port local, un ACCEPT qualifie ne prouve
                // rien et ne fait pas douter : convention heritee.
                if (valeur === null && !contraintLePortLocal(r, paquet)) { continue; }
                issues.add('A');
                if (valeur === true) { return [issues, doute]; }
                continue;
            }
            if (cible === 'DROP' || cible === 'REJECT') {
                if (valeur === null && c[1]) {
                    if (!integree) { doute = true; continue; }   // bannissement
                    valeur = true;                                // coupure
                }
                issues.add('D');
                if (valeur === true) { return [issues, doute]; }
                continue;
            }
            if (cible === 'RETURN') {
                issues.add('C');
                if (valeur === true) { return [issues, doute]; }
                continue;
            }
            if (NON_TERMINALES.indexOf(cible) !== -1) { continue; }
            var sous = parcours(table, r.cible, paquet, port, profondeur + 1, cache);
            if (sous === null) { return null; }
            doute = doute || sous[1];
            sous[0].forEach(function (s) { if (s !== 'C') { issues.add(s); } });
            if (valeur === true && !sous[0].has('C')) { return [issues, doute]; }
        }
        issues.add('C');
        return [issues, doute];
    }

    function sortDuPaquet(table, chaine, paquet, port, cache) {
        var res = parcours(table, chaine, paquet, port, 0, cache);
        if (res === null) { return null; }
        var issues = res[0];
        if (issues.has('C')) {
            issues.delete('C');
            var politique = table.politiques.get(chaine);
            if (politique === 'ACCEPT') { issues.add('A'); }
            else if (politique === 'DROP') { issues.add('D'); }
            else { return null; }   // politique absente : celle EN PLACE decide
        }
        if (issues.size === 1 && issues.has('A')) { return true; }
        if (issues.size === 1 && issues.has('D')) { return res[1] ? null : false; }
        return null;
    }

    /* ── Les autres tables : peuvent-elles couper ? ────────────────────── */

    function peutCouper(table, port, cache) {
        var coupe = false;
        table.politiques.forEach(function (politique, chaine) {
            if (chaine !== 'FORWARD' && politique !== 'ACCEPT') { coupe = true; }
        });
        if (coupe) { return true; }
        var entrees = Array.from(table.chaines.entries());
        for (var k = 0; k < entrees.length; k++) {
            var chaine = entrees[k][0];
            if (chaine === 'FORWARD') { continue; }
            var paquets;
            if (chaine === 'PREROUTING' || chaine === 'INPUT') { paquets = [N, E]; }
            else if (chaine === 'OUTPUT' || chaine === 'POSTROUTING') { paquets = [R]; }
            else { paquets = [N, E, R]; }
            var lignes = entrees[k][1];
            for (var i = 0; i < lignes.length; i++) {
                var r = lue(cache, lignes[i]);
                if (r.cible === null) { continue; }
                if (INOFFENSIVES.indexOf(majuscules(r.cible)) !== -1 || table.chaines.has(r.cible)) { continue; }
                for (var p = 0; p < paquets.length; p++) {
                    if (correspond(r, paquets[p], port)[0] !== false) { return true; }
                }
            }
        }
        return false;
    }

    function detourne(table, port, cache) {
        var coupe = false;
        table.politiques.forEach(function (politique) {
            if (politique !== 'ACCEPT') { coupe = true; }
        });
        if (coupe) { return true; }
        var entrees = Array.from(table.chaines.entries());
        for (var k = 0; k < entrees.length; k++) {
            var chaine = entrees[k][0];
            if (chaine === 'INPUT' || chaine === 'OUTPUT' || chaine === 'POSTROUTING') { continue; }
            var lignes = entrees[k][1];
            for (var i = 0; i < lignes.length; i++) {
                var r = lue(cache, lignes[i]);
                if (r.cible === null) { continue; }
                if (NAT_INOFFENSIVES.indexOf(majuscules(r.cible)) !== -1 || table.chaines.has(r.cible)) { continue; }
                if (correspond(r, N, port)[0] !== false) { return true; }
            }
        }
        return false;
    }

    function verdict(texte, port) {
        var tables = lisTables(texte);
        var filtre = tables.get('filter');
        if (filtre === undefined) { return null; }   // le filtrage EN PLACE resterait
        var cache = new Map();
        var sorts = [
            sortDuPaquet(filtre, 'INPUT', N, port, cache),
            sortDuPaquet(filtre, 'INPUT', E, port, cache),
            sortDuPaquet(filtre, 'OUTPUT', R, port, cache)
        ];
        if (sorts.indexOf(false) !== -1) { return false; }
        if (sorts.indexOf(null) !== -1) { return null; }
        var autres = ['raw', 'mangle', 'security'];
        for (var k = 0; k < autres.length; k++) {
            if (tables.has(autres[k]) && peutCouper(tables.get(autres[k]), port, cache)) { return null; }
        }
        if (tables.has('nat') && detourne(tables.get('nat'), port, cache)) { return null; }
        return true;
    }

    /**
     * @param  {string} texte  un jeu de regles au format `iptables-save`
     *                         (ou `ip6tables-save`)
     * @param  {number} port   le port SSH DE CETTE MACHINE, lu en base
     * @return {boolean|null}  true = ouvert · false = coupe · null = indecidable
     */
    function laisseLeSshOuvert(texte, port) {
        if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
            return null;
        }
        try {
            return verdict(String(texte || ''), port);
        } catch (e) {
            if (e === INDECIDABLE) { return null; }
            throw e;
        }
    }

    racine.rwLaisseLeSshOuvert = laisseLeSshOuvert;
}(typeof globalThis !== 'undefined' ? globalThis : this));
