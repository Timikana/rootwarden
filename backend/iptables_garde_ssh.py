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
   surement, surement pas, ou peut-etre (`-m set`, `-m limit`..., et `-s`,
   `-d`, `-i`, `-o` tant que le CHEMIN n'est pas connu). Un ACCEPT « peut-etre »
   ne prouve rien et interdit ensuite d'accuser ; un DROP « peut-etre »
   interdit de prouver, dans une chaine personnalisee comme dans INPUT.
4. LES AUTRES TABLES ne decident pas du filtrage, mais elles peuvent couper :
   un DROP ou un NOTRACK de `*raw`/`*mangle`/`*security` qui peut toucher la
   connexion, une politique autre qu'ACCEPT, un DNAT/REDIRECT de `*nat` sur le
   port SSH. Chacun rend None (au mieux). Elles sont parcourues comme `filter`.
5. LE CHEMIN (`lit_chemin`) : l'adresse source, l'adresse locale et
   l'interface de la session en cours, LUES sur la machine. Avec elles, `-s`,
   `-d`, `-i`, `-o` se jugent pour de vrai : un ban d'une adresse tierce ou un
   ACCEPT limite a notre reseau se prouvent. Chaque element absent laisse
   « peut-etre » : l'ignorance n'elargit jamais.
6. EN IPv6, la decouverte de voisins (ICMPv6 135 et 136) doit passer dans les
   deux sens : sans elle, plus aucun paquet n'arrive des que le cache expire.
   Sinon None. Un jeu d'une AUTRE famille que celle de notre connexion,
   quand celle-ci est connue, ne peut pas la couper : True.

Conventions :
- un ACCEPT sur `-i lo` ne prouve rien et ne fait pas douter : nous ne venons
  pas par le bouclage. Sans quoi aucun pare-feu durci ne serait jamais accuse ;
- au-dela de deux niveaux de chaines personnalisees, on ne pretend pas suivre.

Un port NOMME (`--dport ssh`) vaut son numero ; un nom inconnu rend None.
"""

import ipaddress
import logging
import re

_log = logging.getLogger(__name__)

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

# Une chaine ne peut pas porter sans ambiguite le nom d'une cible.
_TERMINALES = ('ACCEPT', 'DROP', 'REJECT', 'RETURN')

# Cibles qui ne decident pas du sort du paquet dans `filter`.
_NON_TERMINALES = (
    'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS',
    'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT',
)

# Cibles de `raw` / `mangle` / `security` qui ne coupent pas.
_INOFFENSIVES = (
    'LOG', 'NFLOG', 'MARK', 'CONNMARK', 'TCPMSS', 'CHECKSUM',
    'TOS', 'DSCP', 'TTL', 'HL', 'CLASSIFY', 'SECMARK', 'CONNSECMARK', 'TRACE',
)

# Cibles de `nat` qui ne detournent pas une connexion entrante.
_NAT_INOFFENSIVES = ('LOG', 'NFLOG', 'MARK', 'CONNMARK', 'SNAT', 'MASQUERADE')

# Modules dont les options sont LUES : ils ne restreignent que par elles.
_MODULES_LUS = ('tcp', 'udp', 'multiport', 'state', 'conntrack', 'comment', 'icmp', 'icmp6',
                'addrtype', 'pkttype', 'hl')

# Modules qui exigent un en-tete que nos paquets ne portent jamais.
_MODULES_JAMAIS = ('rt',)

# LA LISTE BLANCHE : option -> (arite, genre).
#   proto, source, dest, entree, sortie : lues
#   dport, sport, ports, etat, syn,
#   drapeaux, icmpv6, hl, dst_type,
#   paquet_type                         : lues, et decidables pour un paquet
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
    '--tcp-flags': (2, 'drapeaux'), '--tcp-option': (1, 'autre'),
    # state / conntrack
    '--state': (1, 'etat'), '--ctstate': (1, 'etat'),
    '--ctstatus': (1, 'autre'), '--ctproto': (1, 'autre'), '--ctdir': (1, 'autre'),
    '--ctorigsrc': (1, 'autre'), '--ctorigdst': (1, 'autre'),
    '--ctreplsrc': (1, 'autre'), '--ctrepldst': (1, 'autre'),
    '--ctorigsrcport': (1, 'autre'), '--ctorigdstport': (1, 'autre'),
    '--ctreplsrcport': (1, 'autre'), '--ctrepldstport': (1, 'autre'),
    '--ctexpire': (1, 'autre'),
    '--comment': (1, 'neutre'),
    '--icmp-type': (1, 'autre'), '--icmpv6-type': (1, 'icmpv6'),
    '--hl-eq': (1, 'hl'), '--hl-lt': (1, 'hl'), '--hl-gt': (1, 'hl'),
    '--ttl-eq': (1, 'autre'), '--ttl-lt': (1, 'autre'), '--ttl-gt': (1, 'autre'),
    '--rt-type': (1, 'autre'), '--rt-segsleft': (1, 'autre'), '--rt-len': (1, 'autre'),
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
    '--src-type': (1, 'autre'), '--dst-type': (1, 'dst_type'),
    '--limit-iface-in': (0, 'autre'), '--limit-iface-out': (0, 'autre'),
    '--mac-source': (1, 'autre'),
    '--uid-owner': (1, 'autre'), '--gid-owner': (1, 'autre'), '--socket-exists': (0, 'autre'),
    '--pkt-type': (1, 'paquet_type'), '--length': (1, 'autre'), '--mark': (1, 'autre'),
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
    '--checksum-fill': (0, 'neutre'),
}

# Les paquets simules (voir l'en-tete). `drapeaux` : tous ceux que porte une
# connexion ordinaire dans ce sens ; `voisin` : le type ICMPv6.
_N = {'entrant': True, 'etat': 'NEW', 'syn': True, 'voisin': None, 'drapeaux': (('SYN',),)}
_E = {'entrant': True, 'etat': 'ESTABLISHED', 'syn': False, 'voisin': None,
      'drapeaux': (('ACK',), ('ACK', 'PSH'), ('ACK', 'FIN'))}
_R = {'entrant': False, 'etat': 'ESTABLISHED', 'syn': False, 'voisin': None,
      'drapeaux': (('ACK', 'SYN'), ('ACK',), ('ACK', 'PSH'), ('ACK', 'FIN'))}
# Le noyau ne suit pas la decouverte de voisins : son etat est UNTRACKED.
_VOISINS = tuple({'entrant': entrant, 'etat': 'UNTRACKED', 'syn': False, 'voisin': genre,
                  'drapeaux': ()} for entrant in (True, False) for genre in (135, 136))

_DRAPEAUX = ('FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG')

_NOMS_ICMPV6 = {
    'neighbour-solicitation': 135, 'neighbor-solicitation': 135,
    'neighbour-advertisement': 136, 'neighbor-advertisement': 136,
}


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


def _entier(jeton):
    if not re.fullmatch(r'[0-9]{1,3}', jeton):
        raise _Indecidable(jeton)
    return int(jeton)


def _liste_drapeaux(valeur):
    if valeur == 'ALL':
        return _DRAPEAUX
    if valeur == 'NONE':
        return ()
    noms = tuple(valeur.split(','))
    if any(n not in _DRAPEAUX for n in noms):
        raise _Indecidable(valeur)
    return noms


def _type_icmpv6(valeur):
    """Le type ICMPv6 vise, ou None si un code le restreint ou s'il est inconnu."""
    if valeur in _NOMS_ICMPV6:
        return _NOMS_ICMPV6[valeur]
    return int(valeur) if re.fullmatch(r'[0-9]{1,3}', valeur) else None


def _regle(texte):
    """Analyse le corps d'une regle (`-A CHAINE` retire) ; leve `_Indecidable`."""
    r = {
        'cible': None, 'goto': False,
        'proto': [], 'dport': [], 'sport': [], 'ports': [], 'etat': [], 'syn': [],
        'source': [], 'dest': [], 'entree': [], 'sortie': [],
        'drapeaux': [], 'icmpv6': [], 'hl': [], 'dst_type': [], 'paquet_type': [],
        'autre': False, 'inconnu': False, 'jamais': False,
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
            elif args[0] in _MODULES_JAMAIS:
                r['jamais'] = True
            elif args[0] not in _MODULES_LUS:
                r['autre'] = True
        elif genre in ('source', 'dest'):
            r[genre].append((args[0].split(','), nie))
        elif genre in ('entree', 'sortie'):
            r[genre].append((args[0], nie))
        elif genre == 'drapeaux':
            r['drapeaux'].append((_liste_drapeaux(args[0]), _liste_drapeaux(args[1]), nie))
        elif genre == 'icmpv6':
            r['icmpv6'].append((_type_icmpv6(args[0]), nie))
        elif genre == 'hl':
            r['hl'].append((jeton[-2:], _entier(args[0]), nie))
        elif genre in ('dst_type', 'paquet_type'):
            r[genre].append(([_majuscules(e) for e in args[0].split(',')], nie))
        elif genre == 'autre':
            r['autre'] = True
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
                courante['politiques'][chaine] = politique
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


# ── Adresses et interfaces ───────────────────────────────────────────────────

def _bits(adresse):
    """L'adresse en chaine de 32 ou 128 chiffres binaires, ou None."""
    if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+', adresse):
        octets = adresse.split('.')
        # Un zero en tete se lit en octal ou en decimal selon l'outil.
        if any(len(o) > 3 or int(o) > 255 or (len(o) > 1 and o[0] == '0') for o in octets):
            return None
        return ''.join(format(int(o), '08b') for o in octets)
    if ':' not in adresse or not re.fullmatch(r'[0-9A-Fa-f:]+', adresse):
        return None
    moities = adresse.split('::')
    if len(moities) > 2:
        return None
    groupes = [m.split(':') if m else [] for m in moities]
    total = sum(len(g) for g in groupes)
    if any(not 1 <= len(g) <= 4 for moitie in groupes for g in moitie):
        return None
    if len(moities) == 1:
        if total != 8:
            return None
        tous = groupes[0]
    else:
        if total > 7:
            return None
        tous = groupes[0] + ['0'] * (8 - total) + groupes[1]
    return ''.join(format(int(g, 16), '016b') for g in tous)


def _prefixe(valeur, longueur):
    """Les premiers bits communs a tout le reseau `valeur`, ou None (illisible).

    `longueur` : 32 en IPv4, 128 en IPv6. Un nom d'hote est illisible.
    """
    adresse, barre, masque = valeur.partition('/')
    bits = _bits(adresse)
    if bits is None or len(bits) != longueur:
        return None
    if not barre:
        return bits
    if re.fullmatch(r'[0-9]{1,3}', masque):
        n = int(masque)
        return bits[:n] if n <= longueur else None
    etendu = _bits(masque) if longueur == 32 else None
    if etendu is None or len(etendu) != 32 or '01' in etendu:
        return None
    return bits[:etendu.count('1')]


def _dans(reseaux, adresse, longueur):
    """L'adresse (en bits, ou None : inconnue) est-elle dans l'un des reseaux ?"""
    valeurs = []
    for reseau in reseaux:
        prefixe = _prefixe(reseau, longueur)
        if prefixe == '':
            valeurs.append(True)
        elif prefixe is None or adresse is None:
            valeurs.append(None)
        else:
            valeurs.append(adresse.startswith(prefixe))
    return _ou(valeurs)


def _interface(motif, nom):
    if motif == '+':
        return True
    if nom is None or motif == '':
        return None
    return nom.startswith(motif[:-1]) if motif.endswith('+') else nom == motif


def _correspond(r, paquet, ctx):
    """(valeur, boucle) : la regle correspond-elle a ce paquet ?

    valeur : True surement, False surement pas, None peut-etre.
    boucle : la regle vise le bouclage (`-i lo`) et l'interface est inconnue.
    """
    if r['inconnu']:
        return None, False
    if r['jamais']:
        return False, False
    entrant = paquet['entrant']
    voisin = paquet['voisin']
    port = ctx['port']
    # Les adresses d'un paquet de voisinage ne sont pas celles de la connexion.
    distante = None if voisin else ctx['source']
    locale = None if voisin else ctx['destination']
    valeurs = [None] if r['autre'] else []
    for proto, nie in r['proto']:
        if proto in ('all', '0'):
            v = True
        elif voisin:
            v = proto in ('ipv6-icmp', 'icmpv6', '58')
        else:
            v = proto in ('tcp', '6')
        valeurs.append(_non(v, nie))
    if voisin:
        if r['dport'] or r['sport'] or r['ports'] or r['syn'] or r['drapeaux']:
            valeurs.append(None)
        for genre, nie in r['icmpv6']:
            valeurs.append(None if genre is None else _non(genre == voisin, nie))
        for sens, n, nie in r['hl']:
            # Un paquet de voisinage dont la limite n'est pas 255 est jete.
            v = n == 255 if sens == 'eq' else n > 255 if sens == 'lt' else n < 255
            valeurs.append(_non(v, nie))
    else:
        if r['icmpv6'] or r['hl']:
            valeurs.append(None)
        for plages, nie in r['dport']:
            valeurs.append(_non(_cote(plages, entrant, port), nie))
        for plages, nie in r['sport']:
            valeurs.append(_non(_cote(plages, not entrant, port), nie))
        for plages, nie in r['ports']:
            valeurs.append(_non(_ou([_plages_contiennent(plages, port), _plages_client(plages)]), nie))
        for nie in r['syn']:
            valeurs.append(_non(paquet['syn'], nie))
        for masque, exiges, nie in r['drapeaux']:
            vus = {sorted(d for d in p if d in masque) == sorted(exiges) for p in paquet['drapeaux']}
            valeurs.append(_non(vus.pop(), nie) if len(vus) == 1 else None)
    for etats, nie in r['etat']:
        if paquet['etat'] in etats:
            v = True
        elif 'SNAT' in etats or 'DNAT' in etats:
            v = None
        else:
            v = False
        valeurs.append(_non(v, nie))
    for reseaux, nie in r['source']:
        valeurs.append(_non(_dans(reseaux, distante if entrant else locale, ctx['longueur']), nie))
    for reseaux, nie in r['dest']:
        valeurs.append(_non(_dans(reseaux, locale if entrant else distante, ctx['longueur']), nie))
    for types, nie in r['dst_type']:
        # Ce qui entre par INPUT nous est destine : le noyau classe l'adresse LOCAL.
        sur = entrant and not voisin and ctx['arrivee'] and 'UNSPEC' not in types
        valeurs.append(_non('LOCAL' in types, nie) if sur else None)
    for types, nie in r['paquet_type']:
        # TCP ignore ce qui n'arrive pas en unicast.
        valeurs.append(_non('UNICAST' in types, nie) if entrant and not voisin else None)
    boucle = False
    for motif, nie in r['entree'] if entrant else r['sortie']:
        v = _interface(motif, ctx['interface'])
        boucle = boucle or (v is None and motif == 'lo' and not nie)
        valeurs.append(_non(v, nie))
    if r['sortie'] if entrant else r['entree']:
        valeurs.append(None)
    return _et(valeurs), boucle


# ── Parcours d'une table ─────────────────────────────────────────────────────

def _lue(ctx, brute):
    if brute not in ctx['cache']:
        ctx['cache'][brute] = _regle(brute)
    return ctx['cache'][brute]


def _parcours(table, nom, paquet, ctx, profondeur, neutres):
    """L'ensemble des sorts POSSIBLES du paquet dans cette chaine.

    'A' accepte, 'D' jete, 'C' ressort de la chaine (fin, ou RETURN). Ce qui ne
    se suit pas (chaine absente, trop profonde, cible inconnue, `-g`) rend
    possibles 'A' ET 'D' : plus rien ne se prouve ni ne s'accuse.
    """
    if profondeur > _PROFONDEUR_MAX or nom not in table['chaines']:
        return {'A', 'D'}
    issues = set()
    for brute in table['chaines'][nom]:
        r = _lue(ctx, brute)
        cible = r['cible']
        if cible is None:
            continue    # regle de comptage
        valeur, boucle = _correspond(r, paquet, ctx)
        if valeur is False:
            continue
        # Le nom exact d'une chaine declaree passe avant celui d'une cible, et
        # la casse compte : `log` est une chaine, `LOG` une cible.
        connue = cible in _TERMINALES or cible in neutres
        if cible in table['chaines'] and not connue and not r['goto']:
            sous = _parcours(table, cible, paquet, ctx, profondeur + 1, neutres)
            issues |= sous - {'C'}
            if valeur is True and 'C' not in sous:
                return issues
            continue
        if not connue or r['goto'] or cible in table['chaines']:
            issues |= {'A', 'D'}
        elif cible in neutres:
            continue
        elif cible == 'ACCEPT':
            if boucle:
                continue
            issues.add('A')
        elif cible == 'RETURN':
            issues.add('C')
        else:
            issues.add('D')
        if valeur is True:
            return issues
    issues.add('C')
    return issues


def _sort_du_paquet(table, chaine, paquet, ctx):
    """True : accepte, prouve. False : jete, prouve. None : rien de prouve."""
    issues = _parcours(table, chaine, paquet, ctx, 0, _NON_TERMINALES)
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
        return False
    return None


# ── Les autres tables : peuvent-elles couper ? ───────────────────────────────

def _avant_traduction(ctx):
    """Le contexte vu AVANT une traduction d'adresse faite par la machine.

    PREROUTING passe avant le DNAT : si l'adresse ou le port ont ete traduits
    entre nous et sshd, on ne sait pas ce que le paquet y portait.
    """
    if not ctx['traduite']:
        return dict(ctx, arrivee=ctx['destination'] is not None)
    return dict(ctx, destination=None, arrivee=False)


def _peut_couper(table, ctx, paquets):
    """`raw` / `mangle` / `security` : une regle peut-elle toucher la connexion ?"""
    if any(p != 'ACCEPT' for c, p in table['politiques'].items() if c != 'FORWARD'):
        return True
    for chaine in ('PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING'):
        if chaine not in table['chaines']:
            continue
        vu = _avant_traduction(ctx) if chaine == 'PREROUTING' else ctx
        for paquet in paquets:
            if paquet['entrant'] == (chaine in ('PREROUTING', 'INPUT')) \
                    and 'D' in _parcours(table, chaine, paquet, vu, 0, _INOFFENSIVES):
                return True
    return False


def _detourne(table, ctx):
    """`nat` : la connexion entrante peut-elle etre detournee ?"""
    if any(p != 'ACCEPT' for p in table['politiques'].values()):
        return True
    return any('D' in _parcours(table, chaine, _N, vu, 0, _NAT_INOFFENSIVES)
               for chaine, vu in (('PREROUTING', _avant_traduction(ctx)), ('INPUT', ctx))
               if chaine in table['chaines'])


def _verdict(texte, port, famille, chemin):
    tables = _lis_tables(texte)
    filtre = tables.get('filter')
    if filtre is None:
        return None     # le filtrage EN PLACE resterait, et on ne le connait pas
    longueur = 32 if famille == 4 else 128
    connues = {}
    for cle in ('source', 'destination'):
        bits = _bits(str(chemin.get(cle) or ''))
        connues[cle] = bits if bits is not None and len(bits) == longueur else None
    ctx = {
        'port': port, 'longueur': longueur, 'cache': {}, 'arrivee': True,
        'source': connues['source'], 'destination': connues['destination'],
        'interface': chemin.get('interface') or None,
        'traduite': chemin.get('traduite') is not False,
    }
    voisins = _VOISINS if famille == 6 else ()
    sorts = [_sort_du_paquet(filtre, 'INPUT' if p['entrant'] else 'OUTPUT', p, ctx)
             for p in (_N, _E, _R)]
    detourne = 'nat' in tables and _detourne(tables['nat'], ctx)
    if any(s is False for s in sorts):
        # Un detournement change le port que `filter` voit : on n'accuse plus.
        return None if detourne else False
    if detourne or any(s is None for s in sorts):
        return None
    if any(_sort_du_paquet(filtre, 'INPUT' if p['entrant'] else 'OUTPUT', p, ctx) is not True
           for p in voisins):
        return None
    for nom in ('raw', 'mangle', 'security'):
        if nom in tables and _peut_couper(tables[nom], ctx, (_N, _E, _R) + voisins):
            return None
    return True


def _port_valide(port):
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def laisse_le_ssh_ouvert(texte, port, famille=4, chemin=None):
    """
    Un jeu au format `iptables-save` laisse-t-il ouverte la connexion SSH de
    RootWarden vers cette machine ?

    `port` : celui de la machine en base. `famille` : 4 (`iptables-save`) ou 6
    (`ip6tables-save`). `chemin` : ce que `lit_chemin` a lu, ou None.

    Rend True (ouvert, prouve), False (coupe) ou None (indecidable). L'appelant
    traite False ET None comme un REFUS.
    """
    if not _port_valide(port) or famille not in (4, 6):
        return None
    chemin = chemin or {}
    if chemin.get('famille') in (4, 6) and chemin['famille'] != famille:
        return True     # ce jeu ne filtre pas la famille de notre connexion
    texte = str(texte or '')

    def juge(p):
        try:
            return _verdict(texte, p, famille, chemin)
        except _Indecidable:
            return None

    declare = juge(port)
    recu = chemin.get('port')
    if not _port_valide(recu) or recu == port:
        return declare
    # Une redirection separe le port joint de celui que sshd ecoute : `filter`
    # voit le second, une table lue avant la redirection voit le premier.
    reel = juge(recu)
    return reel if reel is False or declare is True else None


# ── Le chemin reel de la session ─────────────────────────────────────────────

# Interfaces internes a l'hote : aucun paquet venu du reseau n'y entre.
_INTERFACE_INTERNE = re.compile(r'lo|docker[0-9]+|br-[0-9a-f]{12}|virbr[0-9]+|lxcbr[0-9]+|lxdbr[0-9]+|podman[0-9]+')

# Rien n'est interpole : la machine lit sa propre variable de session.
_COMMANDE_CHEMIN = (
    """sh -c 'PATH="$PATH:/usr/sbin:/sbin"; export LC_ALL=C; set -- $SSH_CONNECTION; """
    """echo "RW_SESSION $*"; """
    """echo "RW_ROUTE $(ip -o route get "$1" from "$3" 2>/dev/null | head -n 1)"; """
    """ip -o addr show 2>/dev/null | sed "s/^/RW_ADRESSE /"; """
    """grep -H . /proc/sys/net/ipv4/conf/*/rp_filter 2>/dev/null | sed "s/^/RW_RETOUR /"'"""
)


def _adresse(valeur):
    try:
        adresse = ipaddress.ip_address(str(valeur).strip().split('%', 1)[0])
    except ValueError:
        return None
    return getattr(adresse, 'ipv4_mapped', None) or adresse


def _interface_du_chemin(source, destination, lignes):
    """Le nom de l'interface par laquelle la session entre ET sort, ou None.

    Prouve seulement si la route du retour et l'adresse jointe designent la
    meme interface, et si aucune autre ne peut recevoir nos paquets : les autres
    sont internes a l'hote, ou le noyau refuse ce qui n'arrive pas par la route
    du retour (`rp_filter` strict, IPv4 seulement).
    """
    route = next((l.split() for l in lignes if l.startswith('RW_ROUTE ')), [])
    # `table` : routage par regles, la route affichee n'est pas la seule.
    if route.count('dev') != 1 or 'table' in route or route[-1] == 'dev':
        return None
    sortie = route[route.index('dev') + 1]
    porteuses, autres = set(), set()
    for ligne in lignes:
        champs = ligne.split()
        if champs[:1] != ['RW_ADRESSE'] or len(champs) < 5 or champs[3] not in ('inet', 'inet6'):
            continue
        nom = champs[2].split('@', 1)[0]
        if _adresse(champs[4].split('/', 1)[0]) == destination:
            porteuses.add(nom)
        if (champs[3] == 'inet') == (source.version == 4) and nom != sortie \
                and not _INTERFACE_INTERNE.fullmatch(nom):
            autres.add(nom)
    if porteuses != {sortie} or sortie == 'lo':
        return None
    if autres:
        # `RW_RETOUR /proc/sys/net/ipv4/conf/<nom>/rp_filter:<valeur>`. Le noyau
        # retient la plus grande de `all` et de l'interface ; 1 = strict.
        filtres = {l.split('/')[-2]: l.rsplit(':', 1)[1].strip() for l in lignes
                   if re.fullmatch(r'RW_RETOUR /.*/rp_filter:[0-2]\s*', l)}
        if source.version != 4 or any(
                max(filtres.get('all', '2'), filtres.get(nom, '2')) != '1' for nom in autres):
            return None
    return sortie


def lit_chemin(client, adresse_jointe, port_joint):
    """Comment CETTE session SSH atteint la machine, vu par la machine.

    Rend {'source', 'destination', 'interface', 'port', 'famille', 'traduite'},
    chaque element valant None quand il n'a pas pu etre lu. Ne leve jamais :
    un chemin inconnu laisse la garde dans le doute, il n'empeche rien d'autre.
    """
    inconnu = {'source': None, 'destination': None, 'interface': None,
               'port': None, 'famille': None, 'traduite': True}
    try:
        _entree, sortie, _erreur = client.exec_command(_COMMANDE_CHEMIN, timeout=10)
        lignes = sortie.read().decode('utf-8', 'replace').splitlines()
        session = next(l.split()[1:] for l in lignes if l.startswith('RW_SESSION '))
        source, destination = _adresse(session[0]), _adresse(session[2])
        port = int(session[3])
        if source is None or destination is None or source.version != destination.version \
                or not _port_valide(port):
            return inconnu
        jointe = _adresse(adresse_jointe)
        return {
            'source': str(source), 'destination': str(destination), 'port': port,
            'interface': _interface_du_chemin(source, destination, lignes),
            # Un nom d'hote peut mener ailleurs demain : la famille n'est sure
            # que si l'adresse jointe est ecrite en chiffres.
            'famille': source.version if jointe is not None and jointe.version == source.version else None,
            'traduite': jointe != destination or str(port_joint) != str(port),
        }
    except Exception as e:
        _log.warning("garde anti-coupure : chemin de la session illisible (%s)", type(e).__name__)
        return inconnu
