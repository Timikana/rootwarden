"""
iptables_garde_ssh.py - « Ce jeu de regles laisse-t-il le port SSH ouvert ? »,
cote backend.

══ POURQUOI UNE SECONDE IMPLEMENTATION ═══════════════════════════════════════

La propriete Q2 vivait UNIQUEMENT dans le navigateur
(`laravel/public/js/pare-feu-ssh-ouvert.js`), et ce fichier le dit lui-meme :
« C'est un garde d'INTERFACE. Une requete forgee vers la passerelle ne le
rencontre pas, et le backend n'inspecte pas les regles. » Or
`iptables-restore` remplace atomiquement les tables, et le seul canal de
RootWarden vers une machine est SSH, `/iptables-rollback` compris : un jeu qui
coupe SSH exige une console physique pour revenir en arriere.

Cette fonction est la TRADUCTION de la fonction JS, regle pour regle, avec les
memes trois valeurs (True ouvert, False coupe, None indecidable) et la meme
asymetrie : seule une PREUVE d'ouverture ouvre, et le doute vaut refus. Les
commentaires de raisonnement (ordre d'evaluation, `-I`, chaines
personnalisees, ACCEPT qualifie par source ou interface) sont dans le fichier
JS ; ils ne sont pas recopies ici pour ne pas diverger.

Un seul ecart, volontaire (audit du 2026-11-24) : un NOM de service
(`--dport ssh`) est resolu. Cote JS, `Number('ssh')` vaut NaN, donc
`--dport ssh` ne couvrait JAMAIS le port : un `ACCEPT` sur `ssh` etait ignore
(refus a tort) et, pire, un `DROP` sur `ssh` aussi (le jeu passait pour
ouvert alors qu'il coupe). Ici un nom connu vaut son numero, et un nom inconnu
rend le verdict indecidable — donc un refus.

Pas de parametre de forcage : le JS n'en a pas.
"""

import re

# `iptables-save` ecrit toujours des numeros. Un nom n'apparait que dans un jeu
# ecrit a la main ; ceux-ci sont les noms de /etc/services les plus courants.
_PORTS_NOMMES = {
    'ssh': 22, 'http': 80, 'https': 443, 'domain': 53,
    'smtp': 25, 'ftp': 21, 'ntp': 123,
}

_REGLEMENTAIRES = {
    'ACCEPT', 'DROP', 'REJECT', 'LOG', 'RETURN',
    'MARK', 'DNAT', 'SNAT', 'MASQUERADE', 'REDIRECT', 'TCPMSS',
}

_SANS_PORT = 'sans_port'   # la regle ne contraint pas le port : elle les couvre tous


class _Indecidable(Exception):
    """Un jeton de port illisible : le verdict ne peut pas etre rendu."""


def _numero(jeton, defaut):
    if jeton == '':
        return defaut
    if jeton.isdigit():
        return int(jeton)
    nom = jeton.lower()
    if nom in _PORTS_NOMMES:
        return _PORTS_NOMMES[nom]
    raise _Indecidable(jeton)


def _couvre(jeton, port):
    """Le jeton `--dport` couvre-t-il ce port ? Gere `N`, un nom, et `A:B`."""
    if ':' not in jeton:
        return _numero(jeton, None) == port
    bas, haut = jeton.split(':', 1)
    return _numero(bas, 0) <= port <= _numero(haut, 65535)


def _couvre_le_port(ligne, port):
    """True couvre · False exclut · `_SANS_PORT` aucune contrainte de port."""
    if re.search(r'!\s*--dports?\s', ligne):
        return False
    un = re.search(r'(?:^|\s)--dport\s+(\S+)', ligne)
    if un:
        return _couvre(un.group(1), port)
    plusieurs = re.search(r'(?:^|\s)--dports\s+(\S+)', ligne)
    if plusieurs:
        return any(_couvre(p, port) for p in plusieurs.group(1).split(','))
    return _SANS_PORT


def _ouvre_le_port(ligne, couvert):
    """Cet ACCEPT ouvre-t-il le port a une connexion NEUVE ? True / False / None."""
    if couvert is not True:
        return False
    proto = re.search(r'(?:^|\s)-p\s+(\S+)', ligne)
    if proto and proto.group(1).lower() != 'tcp':
        return False
    etats = re.search(r'--c?state\s+(\S+)', ligne)
    if etats and not re.search(r'\bNEW\b', etats.group(1), re.IGNORECASE):
        return False
    if re.search(r'(?:^|\s)!?\s*-i\s+\S+', ligne):
        return None
    if re.search(r'(?:^|\s)!?\s*-s\s+\S+', ligne):
        return None
    return True


def _cible(ligne):
    m = re.search(r'-j\s+([\w.-]+)', ligne)
    return m.group(1) if m else ''


def _analyse_chaine(nom, port, chaines, profondeur):
    """'ouvre' | 'ferme' | 'peut-etre' | 'traverse' | None (inconnue, trop imbriquee)."""
    if profondeur > 1:
        return None
    regles = chaines.get(nom)
    if regles is None:
        return None
    peut_etre = False
    for ligne in regles:
        brute = _cible(ligne)
        cible = brute.upper()
        if cible in ('RETURN', ''):
            continue
        if cible not in ('ACCEPT', 'DROP', 'REJECT'):
            sous = _analyse_chaine(brute, port, chaines, profondeur + 1)
            if sous is None:
                return None
            if sous in ('ouvre', 'ferme'):
                return sous
            if sous == 'peut-etre':
                peut_etre = True
            continue
        couvert = _couvre_le_port(ligne, port)
        if couvert is False:
            continue
        if cible == 'ACCEPT':
            ouvre = _ouvre_le_port(ligne, True if couvert == _SANS_PORT else couvert)
            if ouvre is True:
                return 'ouvre'
            if ouvre is None:
                peut_etre = True
            continue
        if re.search(r'(?:^|\s)!?\s*-[is]\s+\S+', ligne):
            peut_etre = True
            continue
        return 'ferme'
    return 'peut-etre' if peut_etre else 'traverse'


def laisse_le_ssh_ouvert(texte, port):
    """
    Un jeu au format `iptables-save` laisse-t-il ce port SSH ouvert ?

    Rend True (ouvert, prouve), False (coupe) ou None (indecidable). L'appelant
    traite False ET None comme un REFUS.
    """
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    try:
        return _verdict(str(texte or '').split('\n'), port)
    except _Indecidable:
        return None


def _verdict(lignes, port):
    chaines = {}
    for brute in lignes:
        ligne = brute.strip()
        if re.match(r'^-I\s+INPUT\b', ligne):
            return None
        decl = re.match(r'^:([\w.-]+)\s', ligne)
        if decl and decl.group(1) != 'INPUT':
            chaines.setdefault(decl.group(1), [])
        defn = re.match(r'^-A\s+(\w[\w.-]*)\s', ligne)
        if defn and defn.group(1) != 'INPUT':
            chaines.setdefault(defn.group(1), []).append(ligne)

    politique = None
    vu_une_regle = False
    indecidable = False

    for brute in lignes:
        ligne = brute.strip()
        if ligne == '' or ligne.startswith('#'):
            continue
        pol = re.match(r'^:INPUT\s+(\w+)', ligne)
        if pol:
            politique = pol.group(1).upper()
            continue
        if not re.match(r'^-A\s+INPUT\b', ligne):
            continue
        vu_une_regle = True

        cible_brute = _cible(ligne)
        cible = cible_brute.upper()

        if cible != '' and cible not in _REGLEMENTAIRES:
            if _couvre_le_port(ligne, port) is False:
                continue
            sort = _analyse_chaine(cible_brute, port, chaines, 0)
            if sort is None:
                return None
            if sort == 'ouvre':
                return True
            if sort == 'ferme':
                return None if indecidable else False
            if sort == 'peut-etre':
                indecidable = True
            continue

        if cible not in ('ACCEPT', 'DROP', 'REJECT'):
            continue

        couvert = _couvre_le_port(ligne, port)
        if cible == 'ACCEPT':
            # Comme en JS : une regle SANS contrainte de port ne prouve pas
            # l'ouverture (`-i lo`, `--state ESTABLISHED`...) ; seule une regle
            # qui nomme le port le peut.
            ouvre = _ouvre_le_port(ligne, couvert)
            if ouvre is True:
                return True
            if ouvre is None:
                indecidable = True
            continue

        if couvert is not False:
            return None if indecidable else False

    if politique == 'ACCEPT':
        return True
    if indecidable:
        return None
    if politique in ('DROP', 'REJECT'):
        return False
    return False if vu_une_regle else None
