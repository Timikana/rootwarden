"""
iptables_garde_ssh.py - « Ce jeu de regles laisse-t-il le port SSH ouvert ? »,
cote backend.

══ POURQUOI DEUX IMPLEMENTATIONS, ET CE QUI LES TIENT EGALES ═════════════════

La propriete Q2 est jugee deux fois : a l'ecran
(`laravel/public/js/pare-feu-ssh-ouvert.js`), pour griser le bouton, et ICI,
dans le seul chemin d'application du backend (`routes/iptables.py`), parce
qu'une requete forgee ou une cle d'API ne passe pas par l'ecran.
`iptables-restore` remplace atomiquement les tables, et le seul canal de
RootWarden vers une machine est SSH, `/iptables-rollback` compris : un jeu qui
coupe SSH exige une console physique pour revenir en arriere.

Les deux fonctions sont la TRADUCTION l'une de l'autre, fonction pour
fonction, et rendent les memes trois valeurs (True ouvert, False coupe, None
indecidable). Ce qui les tient egales n'est pas la relecture : c'est le jeu de
cas PARTAGE `backend/tests/fixtures/garde_ssh_cas.json`, joue a l'identique
par `backend/tests/test_iptables_garde_ssh.py` et par
`laravel/tests/Outils/q2-ssh-ouvert.mjs`. Un ecart entre les deux langues y
rougit d'un cote.

══ LE CONTRAT : FAIL-CLOSED ═════════════════════════════════════════════════

Seule une PREUVE d'ouverture rend True. Des que la lecture est incertaine, la
reponse est None, et l'appelant traite None comme un refus.

    refuser un jeu sain         un clic de plus
    accepter un jeu qui coupe   un deplacement physique jusqu'a la machine

Mais un garde qui refuse TOUT se contourne : les jeux sains ordinaires (politique
DROP + ACCEPT du port, fail2ban, conntrack, hote Docker) doivent passer, et le
jeu de cas porte des TEMOINS pour chacun.

══ LE MODELE (audit n°2 : L2-01, L6-01, L6-03, L6-04) ═══════════════════════

La version precedente cherchait des motifs dans des lignes. Elle confondait les
tables (`:INPUT ACCEPT` d'une table `*nat` ecrasait la politique de `*filter`),
prenait le premier `-j` de la ligne meme dans un `--comment`, ignorait
`--ctstate`, `-d`, `-m set`, `--sport`, les formes longues, et `OUTPUT`.

Celle-ci LIT le texte, puis SIMULE le parcours de trois paquets de la
connexion de RootWarden dans la table `filter` :

    N  la connexion NEUVE   tcp, dport = port SSH, etat NEW, drapeau SYN
    E  la suite entrante    tcp, dport = port SSH, etat ESTABLISHED
    R  la reponse sortante  tcp, sport = port SSH, etat ESTABLISHED (OUTPUT)

SSH reste ouvert si les trois sont ACCEPTES de facon prouvee. Le port du client
est inconnu ; on le sait seulement dans [1024, 65535] (port ephemere, que la
traduction d'adresse Linux maintient dans sa classe).

1. LECTURE STRICTE. Seules sont comprises : les sections `*filter`, `*nat`,
   `*mangle`, `*raw`, `*security` fermees par `COMMIT`, les declarations
   `:CHAINE POLITIQUE`, et les lignes `-A` (eventuellement prefixees de
   compteurs `[p:o]`). Toute autre ligne (`-I`, `-D`, `-N`, texte etranger),
   une section `*filter` absente ou double, un guillemet non ferme : None.
2. LISTE BLANCHE D'OPTIONS. Une regle est decoupee en jetons comme le fait
   `iptables-restore` (guillemets doubles, `\\` dedans). Chaque option connue a
   son arite et son sens ; une option INCONNUE rend la regle illisible : elle
   ne prouve jamais une ouverture, et si elle bloque, le verdict est None.
3. TROIS VALEURS PAR REGLE. Pour un paquet donne, une regle correspond
   surement, surement pas, ou peut-etre (`-s`, `-i`, `-d`, `-m set`, `-m
   limit`...). Un ACCEPT « peut-etre » ne prouve rien et interdit ensuite
   d'accuser ; un DROP « peut-etre » interdit de prouver.
4. LES AUTRES TABLES ne decident pas du filtrage, mais elles peuvent couper :
   un DROP ou un NOTRACK de `*raw`/`*mangle`/`*security` qui peut toucher la
   connexion, une politique autre qu'ACCEPT, un DNAT/REDIRECT de `*nat` sur le
   port SSH. Chacun rend None (au mieux). Le reste de ces tables est ignore.

Les conventions HERITEES, gardees telles quelles :
- un ACCEPT sans contrainte de port local et qualifie (`-i lo`, `-s`, etat
  ESTABLISHED seul...) ne prouve rien et ne fait pas douter ;
- dans une chaine personnalisee, un DROP limite par source ou interface est un
  BANNISSEMENT (fail2ban) : il ne prouve pas la coupure, il fait douter ;
- dans une chaine integree, le meme DROP est pris comme une coupure ;
- au-dela de deux niveaux de chaines personnalisees, on ne pretend pas suivre.

Un port NOMME (`--dport ssh`) vaut son numero ; un nom inconnu rend None.
"""

import re

# `iptables-save` ecrit toujours des numeros. Un nom n'apparait que dans un jeu
# ecrit a la main ; ceux-ci sont les noms de /etc/services les plus courants.
_PORTS_NOMMES = {
    'ssh': 22, 'http': 80, 'https': 443, 'domain': 53,
    'smtp': 25, 'ftp': 21, 'ntp': 123,
}

_TABLES = ('filter', 'nat', 'mangle', 'raw', 'security')

# Le port du client : ephemere, donc dans cette plage (voir l'en-tete).
_CLIENT_BAS = 1024
_CLIENT_HAUT = 65535

# Au-dela, on ne pretend pas suivre (chaine integree = 0).
_PROFONDEUR_MAX = 2

# Cibles qui ne decident pas du sort du paquet dans `filter`.
_NON_TERMINALES = (
    'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
    'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT',
)

# Cibles de `raw` / `mangle` / `security` qui ne coupent pas.
_INOFFENSIVES = (
    'ACCEPT', 'RETURN', 'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
    'TOS', 'DSCP', 'TTL', 'HL', 'CLASSIFY', 'SECMARK', 'CONNSECMARK', 'TRACE',
)

# Cibles de `nat` qui ne detournent pas une connexion entrante.
_NAT_INOFFENSIVES = ('ACCEPT', 'RETURN', 'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'SNAT', 'MASQUERADE')

# Modules dont les options sont LUES : ils ne restreignent que par elles.
_MODULES_LUS = ('tcp', 'udp', 'multiport', 'state', 'conntrack', 'comment', 'icmp', 'icmp6')

# LA LISTE BLANCHE : option -> (arite, genre).
#   proto, source, dest, entree, sortie : lues
#   dport, sport, ports, etat, syn      : lues, et decidables pour un paquet
#   module, cible, goto                 : structure de la regle
#   neutre                              : sans effet sur la correspondance
#   autre                               : comprise, mais son effet sur NOTRE
#                                         connexion est inconnu (peut-etre)
_OPTIONS = {
    '-p': (1, 'proto'), '--protocol': (1, 'proto'),
    '-s': (1, 'source'), '--source': (1, 'source'), '--src': (1, 'source'),
    '-d': (1, 'dest'), '--destination': (1, 'dest'), '--dst': (1, 'dest'),
    '-i': (1, 'entree'), '--in-interface': (1, 'entree'),
    '-o': (1, 'sortie'), '--out-interface': (1, 'sortie'),
    '-m': (1, 'module'), '--match': (1, 'module'),
    '-j': (1, 'cible'), '--jump': (1, 'cible'),
    '-g': (1, 'goto'), '--goto': (1, 'goto'),
    '-c': (2, 'neutre'), '--set-counters': (2, 'neutre'),
    '-f': (0, 'autre'), '--fragment': (0, 'autre'),
    '-4': (0, 'autre'), '--ipv4': (0, 'autre'), '-6': (0, 'autre'), '--ipv6': (0, 'autre'),
    # tcp / udp / multiport
    '--dport': (1, 'dport'), '--destination-port': (1, 'dport'),
    '--dports': (1, 'dport'), '--destination-ports': (1, 'dport'),
    '--sport': (1, 'sport'), '--source-port': (1, 'sport'),
    '--sports': (1, 'sport'), '--source-ports': (1, 'sport'),
    '--ports': (1, 'ports'),
    '--syn': (0, 'syn'),
    '--tcp-flags': (2, 'autre'), '--tcp-option': (1, 'autre'),
    # state / conntrack
    '--state': (1, 'etat'), '--ctstate': (1, 'etat'),
    '--ctstatus': (1, 'autre'), '--ctproto': (1, 'autre'), '--ctdir': (1, 'autre'),
    '--ctorigsrc': (1, 'autre'), '--ctorigdst': (1, 'autre'),
    '--ctreplsrc': (1, 'autre'), '--ctrepldst': (1, 'autre'),
    '--ctorigsrcport': (1, 'autre'), '--ctorigdstport': (1, 'autre'),
    '--ctreplsrcport': (1, 'autre'), '--ctrepldstport': (1, 'autre'),
    '--ctexpire': (1, 'autre'),
    '--comment': (1, 'neutre'),
    '--icmp-type': (1, 'autre'), '--icmpv6-type': (1, 'autre'),
    # modules restrictifs dont l'effet sur notre connexion est inconnu
    '--limit': (1, 'autre'), '--limit-burst': (1, 'autre'),
    '--name': (1, 'autre'), '--set': (0, 'autre'), '--rcheck': (0, 'autre'),
    '--update': (0, 'autre'), '--remove': (0, 'autre'), '--seconds': (1, 'autre'),
    '--hitcount': (1, 'autre'), '--rttl': (0, 'autre'), '--reap': (0, 'autre'),
    '--rsource': (0, 'autre'), '--rdest': (0, 'autre'), '--mask': (1, 'autre'),
    '--connlimit-above': (1, 'autre'), '--connlimit-upto': (1, 'autre'),
    '--connlimit-mask': (1, 'autre'), '--connlimit-saddr': (0, 'autre'),
    '--connlimit-daddr': (0, 'autre'),
    '--hashlimit': (1, 'autre'), '--hashlimit-upto': (1, 'autre'),
    '--hashlimit-above': (1, 'autre'), '--hashlimit-burst': (1, 'autre'),
    '--hashlimit-mode': (1, 'autre'), '--hashlimit-name': (1, 'autre'),
    '--hashlimit-srcmask': (1, 'autre'), '--hashlimit-dstmask': (1, 'autre'),
    '--hashlimit-htable-size': (1, 'autre'), '--hashlimit-htable-max': (1, 'autre'),
    '--hashlimit-htable-expire': (1, 'autre'), '--hashlimit-htable-gcinterval': (1, 'autre'),
    '--match-set': (2, 'autre'),
    '--src-range': (1, 'autre'), '--dst-range': (1, 'autre'),
    '--src-type': (1, 'autre'), '--dst-type': (1, 'autre'),
    '--limit-iface-in': (0, 'autre'), '--limit-iface-out': (0, 'autre'),
    '--mac-source': (1, 'autre'),
    '--uid-owner': (1, 'autre'), '--gid-owner': (1, 'autre'), '--socket-exists': (0, 'autre'),
    '--pkt-type': (1, 'autre'), '--length': (1, 'autre'), '--mark': (1, 'autre'),
    '--physdev-in': (1, 'autre'), '--physdev-out': (1, 'autre'),
    '--physdev-is-in': (0, 'autre'), '--physdev-is-out': (0, 'autre'),
    '--physdev-is-bridged': (0, 'autre'),
    # options de CIBLE : elles ne changent pas la correspondance
    '--reject-with': (1, 'neutre'),
    '--log-prefix': (1, 'neutre'), '--log-level': (1, 'neutre'),
    '--log-tcp-sequence': (0, 'neutre'), '--log-tcp-options': (0, 'neutre'),
    '--log-ip-options': (0, 'neutre'), '--log-uid': (0, 'neutre'),
    '--log-macdecode': (0, 'neutre'),
    '--nflog-group': (1, 'neutre'), '--nflog-prefix': (1, 'neutre'),
    '--nflog-range': (1, 'neutre'), '--nflog-size': (1, 'neutre'),
    '--nflog-threshold': (1, 'neutre'),
    '--to-destination': (1, 'neutre'), '--to-source': (1, 'neutre'),
    '--to-ports': (1, 'neutre'), '--to': (1, 'neutre'),
    '--random': (0, 'neutre'), '--random-fully': (0, 'neutre'), '--persistent': (0, 'neutre'),
    '--set-mark': (1, 'neutre'), '--set-xmark': (1, 'neutre'),
    '--save-mark': (0, 'neutre'), '--restore-mark': (0, 'neutre'),
    '--and-mark': (1, 'neutre'), '--or-mark': (1, 'neutre'), '--xor-mark': (1, 'neutre'),
    '--nfmask': (1, 'neutre'), '--ctmask': (1, 'neutre'),
    '--notrack': (0, 'neutre'), '--zone': (1, 'neutre'), '--helper': (1, 'neutre'),
    '--clamp-mss-to-pmtu': (0, 'neutre'), '--set-mss': (1, 'neutre'),
}

# Les trois paquets simules (voir l'en-tete).
_N = {'entrant': True, 'etat': 'NEW', 'syn': True}
_E = {'entrant': True, 'etat': 'ESTABLISHED', 'syn': False}
_R = {'entrant': False, 'etat': 'ESTABLISHED', 'syn': False}


class _Indecidable(Exception):
    """Le texte ne se lit pas avec certitude : le verdict est None."""


# ── Logique a trois valeurs (True / False / None = inconnu) ──────────────────

def _et(valeurs):
    if any(v is False for v in valeurs):
        return False
    if any(v is None for v in valeurs):
        return None
    return True


def _ou(valeurs):
    if any(v is True for v in valeurs):
        return True
    if any(v is None for v in valeurs):
        return None
    return False


def _non(v, nie):
    if v is None or not nie:
        return v
    return not v


# Casse ASCII et blancs explicites : la MEME transformation qu'en JS, ou
# `toUpperCase`, `trim` et `\s` ne couvrent pas les memes caracteres que
# `upper`, `strip` et `\s` de Python.
_MAJ = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
_MIN = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')


def _majuscules(s):
    return s.translate(_MAJ)


def _minuscules(s):
    return s.translate(_MIN)


def _rogne(s):
    return s.strip(' \t\r\n\f\v')


# ── Lecture ──────────────────────────────────────────────────────────────────

def _jetons(texte):
    """Decoupe comme `iptables-restore` : guillemets doubles, `\\` dedans."""
    jetons = []
    courant = ''
    en_cours = False
    guillemet = False
    echappe = False
    for car in texte:
        if guillemet:
            if echappe:
                courant += car
                echappe = False
            elif car == '\\':
                echappe = True
            elif car == '"':
                guillemet = False
            else:
                courant += car
            continue
        if car == '"':
            guillemet = True
            en_cours = True
        elif car in (' ', '\t'):
            if en_cours:
                jetons.append(courant)
                courant = ''
                en_cours = False
        else:
            courant += car
            en_cours = True
    if guillemet:
        raise _Indecidable('guillemet non ferme')
    if en_cours:
        jetons.append(courant)
    return jetons


def _numero(jeton, defaut):
    if jeton == '':
        if defaut is None:
            raise _Indecidable('port vide')
        return defaut
    if re.fullmatch(r'[0-9]+', jeton):
        n = int(jeton)
        if n > 65535:
            raise _Indecidable(jeton)
        return n
    nom = _minuscules(jeton)
    if nom in _PORTS_NOMMES:
        return _PORTS_NOMMES[nom]
    raise _Indecidable(jeton)


def _plages(valeur):
    """`22`, `ssh`, `20:30`, `:1024`, `80,443,1000:2000` -> [(bas, haut), ...]."""
    plages = []
    for morceau in valeur.split(','):
        if ':' not in morceau:
            n = _numero(morceau, None)
            plages.append((n, n))
            continue
        bas, haut = morceau.split(':', 1)
        b = _numero(bas, 0)
        h = _numero(haut, 65535)
        if b > h:
            raise _Indecidable(morceau)
        plages.append((b, h))
    return plages


def _regle(texte):
    """Analyse le corps d'une regle (`-A CHAINE` retire) ; leve `_Indecidable`."""
    r = {
        'cible': None, 'goto': False,
        'proto': [], 'dport': [], 'sport': [], 'ports': [], 'etat': [], 'syn': [],
        'source': False, 'dest': False, 'entree': False, 'sortie': False,
        'autre': False, 'inconnu': False,
    }
    jetons = _jetons(texte)
    i = 0
    nie = False
    while i < len(jetons):
        jeton = jetons[i]
        if jeton == '!':
            if nie:
                r['inconnu'] = True
            nie = True
            i += 1
            continue
        if jeton not in _OPTIONS:
            # Arite inconnue : la suite de la regle ne se lit plus surement.
            r['inconnu'] = True
            nie = False
            i += 1
            continue
        arite, genre = _OPTIONS[jeton]
        if i + arite >= len(jetons) and arite:
            raise _Indecidable('argument manquant : %s' % jeton)
        args = jetons[i + 1:i + 1 + arite]
        i += 1 + arite
        if genre in ('cible', 'goto'):
            if r['cible'] is not None or nie:
                raise _Indecidable('cible double ou niee')
            r['cible'] = args[0]
            r['goto'] = genre == 'goto'
        elif genre == 'proto':
            r['proto'].append((_minuscules(args[0]), nie))
        elif genre in ('dport', 'sport', 'ports'):
            r[genre].append((_plages(args[0]), nie))
        elif genre == 'etat':
            r['etat'].append(([_majuscules(e) for e in args[0].split(',')], nie))
        elif genre == 'syn':
            r['syn'].append(nie)
        elif genre == 'module':
            if nie:
                r['inconnu'] = True
            elif _minuscules(args[0]) not in _MODULES_LUS:
                r['autre'] = True
        elif genre in ('source', 'dest', 'entree', 'sortie', 'autre'):
            r[genre] = True
        nie = False
    if nie:
        r['inconnu'] = True
    return r


def _lis_tables(texte):
    """Rend {table: {'politiques': {}, 'chaines': {nom: [lignes brutes]}}}."""
    tables = {}
    courante = None
    for brute in texte.split('\n'):
        ligne = _rogne(brute)
        if ligne == '' or ligne.startswith('#'):
            continue
        if ligne.startswith('*'):
            nom = _rogne(ligne[1:])
            if courante is not None or nom not in _TABLES or nom in tables:
                raise _Indecidable('section %r' % ligne)
            courante = tables[nom] = {'politiques': {}, 'chaines': {}}
            continue
        if courante is None:
            raise _Indecidable('ligne hors section')
        if ligne == 'COMMIT':
            courante = None
            continue
        decl = re.fullmatch(r':([^ \t]+)[ \t]+([^ \t]+)(?:[ \t]+\[[0-9]+:[0-9]+\])?', ligne)
        if decl:
            chaine, politique = decl.group(1), decl.group(2)
            if chaine in courante['chaines']:
                raise _Indecidable('chaine declaree deux fois')
            courante['chaines'][chaine] = []
            if politique != '-':
                courante['politiques'][chaine] = _majuscules(politique)
            continue
        ligne = re.sub(r'^\[[0-9]+:[0-9]+\][ \t]+', '', ligne)
        ajout = re.fullmatch(r'(?:-A|--append)[ \t]+([^ \t]+)(?:[ \t]+(.*))?', ligne, re.DOTALL)
        if not ajout:
            # `-I` (l'ordre du fichier ne serait plus l'ordre d'evaluation),
            # `-D`, `-N`, `-P`, `-F`... et tout texte etranger.
            raise _Indecidable('ligne non comprise')
        courante['chaines'].setdefault(ajout.group(1), []).append(ajout.group(2) or '')
    if courante is not None:
        raise _Indecidable('COMMIT manquant')
    return tables


# ── Correspondance d'une regle et d'un paquet ────────────────────────────────

def _plages_contiennent(plages, port):
    return any(b <= port <= h for b, h in plages)


def _plages_client(plages):
    """Le port du client (inconnu, dans [1024, 65535]) est-il couvert ?"""
    if not any(b <= _CLIENT_HAUT and h >= _CLIENT_BAS for b, h in plages):
        return False
    couvert = _CLIENT_BAS
    for b, h in sorted(plages):
        if b > couvert:
            break
        couvert = max(couvert, h + 1)
    return True if couvert > _CLIENT_HAUT else None


def _cote(plages, local, port):
    return _plages_contiennent(plages, port) if local else _plages_client(plages)


def _correspond(r, paquet, port):
    """(valeur, chemin_seul) : la regle correspond-elle a ce paquet ?

    valeur : True surement, False surement pas, None peut-etre.
    chemin_seul : le doute ne vient QUE de la source ou de l'interface du
    chemin de RootWarden (`-s`/`-i` en entree, `-d`/`-o` en sortie).
    """
    if r['inconnu']:
        return None, False
    entrant = paquet['entrant']
    valeurs = []
    for proto, nie in r['proto']:
        tcp = True if proto in ('all', '0') else proto in ('tcp', '6')
        valeurs.append(_non(tcp, nie))
    for plages, nie in r['dport']:
        valeurs.append(_non(_cote(plages, entrant, port), nie))
    for plages, nie in r['sport']:
        valeurs.append(_non(_cote(plages, not entrant, port), nie))
    for plages, nie in r['ports']:
        valeurs.append(_non(_ou([_plages_contiennent(plages, port), _plages_client(plages)]), nie))
    for etats, nie in r['etat']:
        if paquet['etat'] in etats:
            v = True
        elif 'SNAT' in etats or 'DNAT' in etats:
            v = None
        else:
            v = False
        valeurs.append(_non(v, nie))
    for nie in r['syn']:
        valeurs.append(_non(paquet['syn'], nie))
    decidable = _et(valeurs)
    if decidable is False:
        return False, False
    if entrant:
        chemin = r['source'] or r['entree']
        ailleurs = r['dest'] or r['sortie']
    else:
        chemin = r['dest'] or r['sortie']
        ailleurs = r['source'] or r['entree']
    if decidable is None or r['autre'] or ailleurs:
        return None, False
    if chemin:
        return None, True
    return True, False


def _contraint_le_port_local(r, paquet):
    """La regle nomme-t-elle le port SSH du cote de la machine ?"""
    return bool(r['ports'] or (r['dport'] if paquet['entrant'] else r['sport']))


# ── Parcours de la table filter ──────────────────────────────────────────────

def _parcours(table, nom, paquet, port, profondeur, cache):
    """(issues, doute) ou None si le parcours ne se suit pas.

    issues est l'ensemble des sorts POSSIBLES du paquet : 'A' accepte,
    'D' jete, 'C' ressort de la chaine (fin, ou RETURN).
    """
    if profondeur > _PROFONDEUR_MAX:
        return None
    lignes = table['chaines'].get(nom)
    if lignes is None:
        return None
    issues = set()
    doute = False
    integree = profondeur == 0
    for brute in lignes:
        if brute not in cache:
            cache[brute] = _regle(brute)
        r = cache[brute]
        if r['cible'] is None:
            continue    # regle de comptage
        valeur, chemin_seul = _correspond(r, paquet, port)
        if valeur is False:
            continue
        if r['goto']:
            return None
        cible = _majuscules(r['cible'])
        if cible == 'ACCEPT':
            # Sans contrainte de port local, un ACCEPT qualifie ne prouve rien
            # et ne fait pas douter (`-i lo`, `-s` seul...) : convention heritee.
            if valeur is None and not _contraint_le_port_local(r, paquet):
                continue
            issues.add('A')
            if valeur is True:
                return issues, doute
            continue
        if cible in ('DROP', 'REJECT'):
            if valeur is None and chemin_seul:
                if not integree:
                    doute = True        # bannissement (fail2ban)
                    continue
                valeur = True           # convention heritee : coupure
            issues.add('D')
            if valeur is True:
                return issues, doute
            continue
        if cible == 'RETURN':
            issues.add('C')
            if valeur is True:
                return issues, doute
            continue
        if cible in _NON_TERMINALES:
            continue
        sous = _parcours(table, r['cible'], paquet, port, profondeur + 1, cache)
        if sous is None:
            return None
        sous_issues, sous_doute = sous
        doute = doute or sous_doute
        issues |= sous_issues - {'C'}
        if valeur is True and 'C' not in sous_issues:
            return issues, doute
    issues.add('C')
    return issues, doute


def _sort_du_paquet(table, chaine, paquet, port, cache):
    res = _parcours(table, chaine, paquet, port, 0, cache)
    if res is None:
        return None
    issues, doute = res
    if 'C' in issues:
        issues.discard('C')
        politique = table['politiques'].get(chaine)
        if politique == 'ACCEPT':
            issues.add('A')
        elif politique == 'DROP':
            issues.add('D')
        else:
            return None     # politique absente ou illisible : celle EN PLACE decide
    if issues == {'A'}:
        return True
    if issues == {'D'}:
        return None if doute else False
    return None


# ── Les autres tables : peuvent-elles couper ? ───────────────────────────────

def _peut_couper(table, port, cache):
    """`raw` / `mangle` / `security` : une regle peut-elle toucher la connexion ?"""
    for chaine, politique in table['politiques'].items():
        if chaine != 'FORWARD' and politique != 'ACCEPT':
            return True
    for chaine, lignes in table['chaines'].items():
        if chaine == 'FORWARD':
            continue
        if chaine in ('PREROUTING', 'INPUT'):
            paquets = (_N, _E)
        elif chaine in ('OUTPUT', 'POSTROUTING'):
            paquets = (_R,)
        else:
            paquets = (_N, _E, _R)
        for brute in lignes:
            if brute not in cache:
                cache[brute] = _regle(brute)
            r = cache[brute]
            if r['cible'] is None:
                continue
            if _majuscules(r['cible']) in _INOFFENSIVES or r['cible'] in table['chaines']:
                continue
            for paquet in paquets:
                if _correspond(r, paquet, port)[0] is not False:
                    return True
    return False


def _detourne(table, port, cache):
    """`nat` : la connexion entrante peut-elle etre detournee ?"""
    for politique in table['politiques'].values():
        if politique != 'ACCEPT':
            return True
    for chaine, lignes in table['chaines'].items():
        if chaine in ('INPUT', 'OUTPUT', 'POSTROUTING'):
            continue
        for brute in lignes:
            if brute not in cache:
                cache[brute] = _regle(brute)
            r = cache[brute]
            if r['cible'] is None:
                continue
            if _majuscules(r['cible']) in _NAT_INOFFENSIVES or r['cible'] in table['chaines']:
                continue
            if _correspond(r, _N, port)[0] is not False:
                return True
    return False


def _verdict(texte, port):
    tables = _lis_tables(texte)
    filtre = tables.get('filter')
    if filtre is None:
        return None     # le filtrage EN PLACE resterait, et on ne le connait pas
    cache = {}
    sorts = [
        _sort_du_paquet(filtre, 'INPUT', _N, port, cache),
        _sort_du_paquet(filtre, 'INPUT', _E, port, cache),
        _sort_du_paquet(filtre, 'OUTPUT', _R, port, cache),
    ]
    if any(s is False for s in sorts):
        return False
    if any(s is None for s in sorts):
        return None
    for nom in ('raw', 'mangle', 'security'):
        if nom in tables and _peut_couper(tables[nom], port, cache):
            return None
    if 'nat' in tables and _detourne(tables['nat'], port, cache):
        return None
    return True


def laisse_le_ssh_ouvert(texte, port):
    """
    Un jeu au format `iptables-save` laisse-t-il ce port SSH ouvert ?

    Rend True (ouvert, prouve), False (coupe) ou None (indecidable). L'appelant
    traite False ET None comme un REFUS. Vaut pour `ip6tables-save` aussi.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    try:
        return _verdict(str(texte or ''), port)
    except _Indecidable:
        return None
