"""
debian_securite.py - Ce que Debian dit d'une CVE pour un paquet installe.

Debian corrige une faille SANS changer la version amont : curl 7.88.1-10+deb12u5
contient des correctifs que curl 7.88.1 n'a pas. NVD ne connait que la version
amont : une machine a jour restait donc couverte de CVE deja corrigees.

Source : https://security-tracker.debian.org/tracker/data/json (public, sans cle).
Pour chaque paquet SOURCE, chaque CVE et chaque version de Debian, il donne
l'etat (`resolved`, `open`, `undetermined`) et la version qui corrige.

LA REGLE : on n'ecarte une CVE que si Debian dit EXPLICITEMENT que la version
installee n'est pas (ou plus) touchee, et que le paquet vient bien de Debian.
Tout le reste (Ubuntu, depot tiers, CVE inconnue de Debian, donnees absentes)
rend `None` : l'appelant garde son comportement d'avant.

Le fichier fait plus de 100 Mo une fois decompresse (400 Mo en objets Python,
pour un conteneur a 1 Go partage par 4 workers). Il est lu en flux, une CVE a la
fois, et sa forme reduite vit en base (table `debian_securite`, migration 083) :
un seul telechargement pour tous les workers, qui survit a un redemarrage.
"""

import codecs
import json
import logging
import re
import time
import zlib

import mysql.connector

from config import Config

_log = logging.getLogger(__name__)

CORRIGEE = 'corrigee'
VULNERABLE = 'vulnerable'

# Etats reduits. Toute autre valeur est la version qui corrige.
_NON_TOUCHE = '0'      # convention de Debian : jamais touche
_OUVERTE = '!'
_INDECIS = '~'         # indetermine, ou ouvert mais juge sans importance

_OCTETS_MAX = 500 * 1024 * 1024      # decompresses ; mesure de 2026-12 : 105 Mo
_OBJET_MAX = 8 * 1024 * 1024         # une seule CVE ; mesure : quelques Ko
_DUREE_MAX_S = 300
_REPRISE_APRES_ECHEC_S = 900
_VERROU = 'rootwarden_debian_securite'
_META = ''


class DonneesDebianIndisponibles(Exception):
    """Les donnees de Debian n'ont jamais pu etre chargees."""


# ── Comparaison de versions, algorithme de dpkg ─────────────────────────────

def _ordre(c: str) -> int:
    if c == '~':
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _compare_partie(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            x = _ordre(a[i]) if i < len(a) and not a[i].isdigit() else 0
            y = _ordre(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if x != y:
                return -1 if x < y else 1
            i, j = i + 1, j + 1
        d, e = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        x, y = int(a[d:i] or 0), int(b[e:j] or 0)
        if x != y:
            return -1 if x < y else 1
    return 0


def _decoupe(version: str) -> tuple[int, str, str]:
    epoque, sep, reste = version.partition(':')
    if not sep or not epoque.isdigit():
        epoque, reste = '0', version
    amont, sep, revision = reste.rpartition('-')
    return (int(epoque), amont, revision) if sep else (int(epoque), reste, '')


def compare_versions(a: str, b: str) -> int:
    """-1, 0 ou 1, comme `dpkg --compare-versions`."""
    ea, aa, ra = _decoupe(a)
    eb, ab, rb = _decoupe(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _compare_partie(aa, ab) or _compare_partie(ra, rb)


# ── Lecture en flux ─────────────────────────────────────────────────────────

class _Lecteur:
    """Lit `{"source": {"CVE-...": {...}, ...}, ...}` sans garder plus d'une CVE."""

    _BLANCS = re.compile(r'[ \t\r\n]*')

    def __init__(self, morceaux):
        self._morceaux = iter(morceaux)
        self._texte = codecs.getincrementaldecoder('utf-8')()
        self._json = json.JSONDecoder()
        self._tampon, self._pos, self._octets = '', 0, 0
        self._fin = False
        self._echeance = time.monotonic() + _DUREE_MAX_S

    def _remplit(self) -> bool:
        if self._fin:
            return False
        morceau = next(self._morceaux, None)
        if morceau is None:
            self._fin = True
            return False
        self._octets += len(morceau)
        if self._octets > _OCTETS_MAX:
            raise ValueError(f"donnees Debian de plus de {_OCTETS_MAX} octets refusees")
        if time.monotonic() > self._echeance:
            raise ValueError(f"donnees Debian non recues en {_DUREE_MAX_S} s")
        self._tampon = self._tampon[self._pos:] + self._texte.decode(morceau)
        self._pos = 0
        if len(self._tampon) > _OBJET_MAX:
            raise ValueError("donnees Debian de forme inattendue (objet demesure)")
        return True

    def _caractere(self) -> str:
        """Le prochain caractere utile, sans le consommer ('' en fin de flux)."""
        while True:
            self._pos = self._BLANCS.match(self._tampon, self._pos).end()
            if self._pos < len(self._tampon):
                return self._tampon[self._pos]
            if not self._remplit():
                return ''

    def _attend(self, attendus: str) -> str:
        c = self._caractere()
        if not c or c not in attendus:
            raise ValueError(f"donnees Debian illisibles : {c or 'fin du flux'!r} "
                             f"au lieu de {attendus!r}")
        self._pos += 1
        return c

    def _valeur(self, type_attendu):
        self._caractere()
        while True:
            try:
                valeur, self._pos = self._json.raw_decode(self._tampon, self._pos)
                break
            except json.JSONDecodeError:
                if not self._remplit():
                    raise ValueError("donnees Debian tronquees") from None
        if not isinstance(valeur, type_attendu):
            raise ValueError("donnees Debian de forme inattendue")
        return valeur

    def _objet(self):
        """Rend chaque cle d'un objet ; l'appelant consomme la valeur."""
        self._attend('{')
        if self._caractere() == '}':
            self._pos += 1
            return
        while True:
            cle = self._valeur(str)
            self._attend(':')
            yield cle
            if self._attend(',}') == '}':
                return

    def sources(self):
        """Rend (source, iterateur de (cve, fiche)). L'iterateur est a epuiser."""
        for source in self._objet():
            yield source, ((cve, self._valeur(dict)) for cve in self._objet())
        if self._caractere():
            raise ValueError("donnees Debian suivies d'un contenu inattendu")


def _etat(fiche: dict) -> str:
    statut, corrige = fiche.get('status'), fiche.get('fixed_version')
    if statut == 'resolved' and isinstance(corrige, str) and corrige:
        return corrige
    if statut == 'open' and fiche.get('urgency') != 'unimportant':
        return _OUVERTE
    return _INDECIS


def reduit(fiches) -> dict:
    """{version de Debian: {'depots': [versions publiees], 'cve': {CVE: etat}}}"""
    versions: dict[str, dict] = {}
    for cve, fiche in fiches:
        for nom, f in (fiche.get('releases') or {}).items():
            if not isinstance(f, dict):
                continue
            v = versions.setdefault(nom, {'depots': set(), 'cve': {}})
            v['depots'].update(str(d) for d in (f.get('repositories') or {}).values())
            v['cve'][cve] = _etat(f)
    return {n: {'depots': sorted(v['depots']), 'cve': v['cve']} for n, v in versions.items()}


# ── Stockage ────────────────────────────────────────────────────────────────

def _emballe(objet) -> bytes:
    return zlib.compress(json.dumps(objet, separators=(',', ':')).encode())


def _deballe(octets):
    return json.loads(zlib.decompress(bytes(octets)))


def _telecharge() -> dict[str, bytes]:
    """Les lignes de la table, pretes a ecrire. Leve si la reponse est mauvaise."""
    from cve_scanner import _safe_get   # garde SSRF commune ; import tardif : cycle
    reponse = _safe_get(Config.DEBIAN_TRACKER_URL, timeout=30, stream=True)
    try:
        reponse.raise_for_status()
        lignes, connues = {}, set()
        for source, fiches in _Lecteur(reponse.iter_content(1 << 18)).sources():
            versions = reduit(fiches)
            for v in versions.values():
                connues.update(v['cve'])
            if source and source.isascii() and len(source) <= 191:
                lignes[source] = _emballe(versions)
    finally:
        reponse.close()
    if not connues:
        raise ValueError("donnees Debian recues vides")
    lignes[_META] = _emballe({'charge_a': time.time(), 'cves': sorted(connues)})
    return lignes


def _ecrit(conn, lignes: dict[str, bytes]) -> None:
    """Remplace tout, en une transaction : un lecteur voit l'ancien ou le nouveau."""
    cur = conn.cursor()
    try:
        cur.execute("DELETE FROM debian_securite")
        for source, donnees in lignes.items():
            cur.execute("INSERT INTO debian_securite (source, donnees) VALUES (%s, %s)",
                        (source, donnees))
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def _lit(conn, sources) -> dict[str, dict]:
    sources = sorted(set(sources))
    cur = conn.cursor()
    rendu = {}
    for i in range(0, len(sources), 500):
        lot = sources[i:i + 500]
        marques = ','.join(['%s'] * len(lot))
        # `marques` ne contient que des `%s` : les valeurs passent en parametres.
        # nosemgrep: rw-sql-fstring-execute
        cur.execute(f"SELECT source, donnees FROM debian_securite WHERE source IN ({marques})", lot)
        for source, donnees in cur.fetchall():
            nom = source.decode() if isinstance(source, (bytes, bytearray)) else source
            rendu[nom] = _deballe(donnees)
    return rendu


_prochain_essai = 0.0


def _rafraichit(conn, deja_la: bool) -> bool:
    """Telecharge et enregistre, un seul worker a la fois. Rend True si c'est fait."""
    global _prochain_essai
    cur = conn.cursor()
    # Des donnees perimees restent justes (ce qui etait corrige l'est toujours) :
    # on n'attend un autre worker que s'il n'y a encore RIEN.
    cur.execute("SELECT GET_LOCK(%s, %s)", (_VERROU, 0 if deja_la else _DUREE_MAX_S))
    ligne = cur.fetchone()
    if not ligne or ligne[0] != 1:
        return False
    try:
        if not deja_la:
            conn.commit()      # nouvelle lecture : un autre worker a pu charger
            if _lit(conn, [_META]):
                return True
        debut = time.monotonic()
        lignes = _telecharge()
        _ecrit(conn, lignes)
        _log.info("Donnees de securite Debian chargees : %d paquets source en %.1f s",
                  len(lignes) - 1, time.monotonic() - debut)
        return True
    except Exception as e:
        _prochain_essai = time.monotonic() + _REPRISE_APRES_ECHEC_S
        _log.warning("Donnees de securite Debian non rafraichies : %s", e)
        return False
    finally:
        cur.execute("SELECT RELEASE_LOCK(%s)", (_VERROU,))
        cur.fetchone()


def charge(sources) -> tuple[dict[str, dict], set[str]]:
    """(donnees des paquets source demandes, toutes les CVE connues de Debian).

    Des donnees anciennes sont servies si le rafraichissement echoue.
    Leve DonneesDebianIndisponibles s'il n'y en a aucune.
    """
    conn = mysql.connector.connect(**Config.DB_CONFIG)
    try:
        meta = _lit(conn, [_META]).get(_META)
        perime = not meta or time.time() - meta['charge_a'] >= Config.DEBIAN_TRACKER_TTL
        if perime and time.monotonic() >= _prochain_essai:
            conn.commit()
            _rafraichit(conn, deja_la=bool(meta))
        conn.commit()          # sort de l'instantane de lecture d'avant l'ecriture
        lu = _lit(conn, [_META, *sources])
        meta = lu.pop(_META, None)
        if not meta:
            raise DonneesDebianIndisponibles("jamais chargees")
        return lu, set(meta['cves'])
    finally:
        conn.close()


# ── Le jugement ─────────────────────────────────────────────────────────────

# Paquets d'un depot tiers qui portent le nom d'un paquet source de Debian. Leur
# numerotation n'est pas celle de Debian : la comparer ne prouverait rien.
_TIERS = re.compile(
    r'ubuntu|pgdg|nodesource|maria|percona|proxmox|pve|pmx|\+rp[ti]\d|debian[.\d]'
    r'|[~.+-](?:buster|bullseye|bookworm|trixie|forky|duke|focal|jammy|noble|resolute)', re.I)
_BPO = re.compile(r'~bpo\d+\+\d+$')
_MARQUE_VERSION = re.compile(r'[+~]deb(\d+)u\d')


class Juge:
    """Les donnees de Debian, pour UNE machine."""

    def __init__(self, version: str, numero: str, sources: dict, cves_connues: set):
        self.version, self.numero = version, numero
        self.sources, self.cves_connues = sources, cves_connues
        self._lignes: dict[tuple, tuple] = {}
        self._installes: list[dict] = []

    def suivie(self) -> bool:
        """Debian publie-t-elle encore l'etat de cette version ?"""
        return any(self.version in d for d in self.sources.values())

    def installes(self, paquets: list[dict]) -> None:
        """Les paquets de la machine, un par (source, version), pour `distribution`."""
        self._installes = list({(p['source'], p['source_version']): p for p in paquets
                                if p.get('source') in self.sources}.values())

    def _ligne(self, source, version, mainteneur) -> tuple[bool, bool]:
        """(le paquet vient de Debian, il vient de CETTE version de Debian)"""
        cle = (source, version, mainteneur)
        if cle not in self._lignes:
            donnees = self.sources[source]
            marque = _MARQUE_VERSION.search(version)
            publiee = any(version in d['depots'] for d in donnees.values())
            de_debian = publiee or (not _TIERS.search(version) and bool(
                marque or _BPO.search(version) or 'debian.org' in (mainteneur or '')))
            depots = donnees.get(self.version, {}).get('depots', [])
            ici = de_debian and not _BPO.search(version) and bool(depots) and (
                bool(marque and marque.group(1) == self.numero)
                or any(compare_versions(version, d) <= 0 for d in depots))
            self._lignes[cle] = (de_debian, ici)
        return self._lignes[cle]

    def paquet(self, source, version, mainteneur, cve: str) -> str | None:
        """CORRIGEE, VULNERABLE, ou None si Debian ne permet pas de conclure."""
        donnees = self.sources.get(source)
        if not donnees or not version:
            return None
        de_debian, ici = self._ligne(source, version, mainteneur)
        if not de_debian:
            return None

        if ici:
            etat = donnees[self.version]['cve'].get(cve)
            if etat == _OUVERTE:
                return VULNERABLE
            if etat == _INDECIS:
                return None
            if etat is not None:
                if etat == _NON_TOUCHE or compare_versions(version, etat) >= 0:
                    return CORRIGEE
                # Reste d'une version precedente de Debian (`+deb12u4` sur une
                # Debian 13) : le correctif y porte peut-etre un autre numero.
                marque = _MARQUE_VERSION.search(version)
                return None if marque and marque.group(1) != self.numero else VULNERABLE

        # Paquet retroporte (bpo), de testing, ou d'une version de Debian que le
        # suivi ne couvre plus : la correction de sid vaut pour tout ce qui en
        # descend. Elle ne sert qu'a ECARTER ; son absence ne prouve rien.
        etat = donnees.get('sid', {}).get('cve', {}).get(cve)
        if etat in (None, _NON_TOUCHE, _OUVERTE, _INDECIS):
            return None
        return CORRIGEE if compare_versions(_BPO.sub('', version), etat) >= 0 else None

    def distribution(self, cve: str) -> str | None:
        """Une CVE signalee contre « Debian » entiere, pas contre un paquet.

        Elle ne concerne la machine que par un paquet installe. CORRIGEE si Debian
        la connait et qu'aucun paquet source installe n'en reste touche.
        """
        if cve not in self.cves_connues:
            return None
        verdicts = {self.paquet(p['source'], p['source_version'], p.get('mainteneur'), cve)
                    for p in self._installes
                    if any(cve in d['cve'] for d in self.sources[p['source']].values())}
        if VULNERABLE in verdicts:
            return VULNERABLE
        return None if None in verdicts else CORRIGEE

    def verdict(self, element: dict, cve: str) -> str | None:
        """Pour un element du scan : paquet dpkg ou composant systeme."""
        if element.get('component_type') == 'distro':
            return self.distribution(cve)
        return self.paquet(element.get('source'), element.get('source_version'),
                           element.get('mainteneur'), cve)


# ── Le lien avec la machine ─────────────────────────────────────────────────

# Composant systeme -> paquets binaires qui le fournissent.
_PAQUETS_DU_COMPOSANT = {
    'openssh': ('openssh-client', 'openssh-server'),
    'openssl': ('openssl',),
    'apache_http_server': ('apache2-bin', 'apache2'),
    'nginx': ('nginx', 'nginx-common', 'nginx-core'),
    'docker': ('docker.io',),
}
_NOYAU_SIGNE = re.compile(r'linux-signed(-\d+\.\d+)?-[a-z0-9]+')


def source_debian(source: str, version: str) -> tuple[str, str]:
    """Le noyau signe est publie sous un autre nom que celui du suivi :
    `linux-signed-amd64 6.12.122+1` est `linux 6.12.122-1`."""
    m = _NOYAU_SIGNE.fullmatch(source)
    if m:
        return 'linux' + (m.group(1) or ''), version.replace('+', '-', 1)
    return source, version


def rattache_composants(composants, paquets, uname_r: str, uname_v: str) -> None:
    """Donne a chaque composant systeme le paquet source dont il vient.

    Rien si le lien n'est pas certain : un nginx compile a la main, ou un noyau
    dont le paquet a disparu, n'est pas juge sur la version d'un paquet voisin.
    """
    from cve_scanner import version_amont
    par_nom = {p['name']: p for p in paquets}
    for c in composants:
        if c['name'] == 'linux_kernel':
            # La version qui TOURNE, pas la derniere installee.
            m = re.search(r'\bDebian (\d\S*)', uname_v)
            p = par_nom.get(f'linux-image-{uname_r}')
            if m and p and p.get('source'):
                c.update(source=p['source'], source_version=m.group(1),
                         mainteneur=p.get('mainteneur'))
            continue
        for nom in _PAQUETS_DU_COMPOSANT.get(c['name'], ()):
            p = par_nom.get(nom)
            if p and p.get('source'):
                if version_amont(p['source_version']).startswith(c['clean_version']):
                    c.update(source=p['source'], source_version=p['source_version'],
                             mainteneur=p.get('mainteneur'))
                break


def _commande(ssh_client, commande: str) -> str:
    _, sortie, _ = ssh_client.exec_command(commande, timeout=10)
    return sortie.read().decode('utf-8', errors='replace')


def prepare(ssh_client, composants: list[dict], paquets: list[dict]) -> Juge | None:
    """Le juge de cette machine ; None si ce n'est pas une Debian.

    Leve DonneesDebianIndisponibles, ou l'erreur de la base.
    """
    os_release = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$',
                                 _commande(ssh_client, 'cat /etc/os-release 2>/dev/null'), re.M))
    # `ID` et rien d'autre : un derive (`ID_LIKE=debian`) a ses propres versions.
    if os_release.get('ID') != 'debian':
        return None
    noyau = _commande(ssh_client, 'uname -r 2>/dev/null; uname -v 2>/dev/null').splitlines()
    rattache_composants(composants, paquets, *(noyau + ['', ''])[:2])
    sources, cves = charge({e['source'] for e in [*composants, *paquets] if e.get('source')})
    juge = Juge(os_release.get('VERSION_CODENAME', ''), os_release.get('VERSION_ID', ''),
                sources, cves)
    juge.installes(paquets)
    return juge
