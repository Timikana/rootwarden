#!/usr/bin/env python3
"""
cve_scanner.py - Scan de vulnérabilités CVE via l'API REST OpenCVE pour RootWarden.

Rôle :
    Ce module interroge l'API OpenCVE pour détecter les CVE affectant les packages
    installés sur un serveur Linux distant (via SSH). Les résultats sont streamés
    sous forme de JSON-lines (générateur) et persistés dans la base de données MySQL.

Dépendances clés :
    - requests             : appels HTTP vers l'API OpenCVE (Basic Auth)
    - mysql.connector      : persistance des scans (tables cve_scans, cve_findings)
    - config.Config        : OPENCVE_URL, OPENCVE_USERNAME, OPENCVE_PASSWORD,
                             CVE_CACHE_TTL, DB_CONFIG
    - ssh_client (Paramiko): nécessaire pour get_installed_packages et detect_os_vendor

Stratégie de cache :
    OpenCVEClient maintient un cache mémoire TTL (durée configurable via CVE_CACHE_TTL)
    pour éviter de répéter des requêtes identiques au cours d'un même scan.

Note de sécurité :
    L'authentification auprès d'OpenCVE utilise HTTP Basic Auth sur HTTPS.
    Les credentials ne transitent pas en clair si OPENCVE_URL utilise https://.
"""
# cve_scanner.py - Intégration OpenCVE pour RootWarden
#
# Supporte :
#   - OpenCVE cloud   (https://app.opencve.io)
#   - OpenCVE on-prem (URL configurable via OPENCVE_URL)
# Auth : HTTP Basic (username / password)
# Stratégie : requête par package avec cache mémoire TTL-based

import re
import time
import json
import ipaddress
import socket
import logging
import threading
from collections import OrderedDict
from urllib.parse import urlparse

import mysql.connector
import requests
from datetime import datetime
from config import Config

_log = logging.getLogger(__name__)


# Patch A10-02 (OWASP A10 SSRF) : verifie qu'une URL externe ne pointe pas
# vers une IP loopback / link-local / multicast (metadata cloud). Les IPs
# privees RFC1918 restent autorisees (OpenCVE/Wazuh/Zabbix on-prem sur LAN
# = cas legitime). Si DNS echoue : fail-open temporaire pour ne pas casser
# les flows legitimes (FQDN public mal resolu) - le caller verra l'erreur.
_NAT64 = ipaddress.ip_network('64:ff9b::/96')


def _deballe(ip):
    """L'IPv4 embarquee d'une adresse NAT64 bien connue (64:ff9b::/96), sinon ip.

    Audit n°2, L3-22 : `64:ff9b::a9fe:a9fe` atteint 169.254.169.254 (metadonnees)
    a travers une passerelle NAT64, et passait la garde."""
    if ip.version == 6 and ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _url_is_safe_external(url: str) -> bool:
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https'):
            return False
        host = parsed.hostname or ''
        if not host:
            return False
        try:
            ip = _deballe(ipaddress.ip_address(host))
            return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
        except ValueError:
            pass
        try:
            addrs = socket.getaddrinfo(host, None)
            for fam, _, _, _, sockaddr in addrs:
                ip_str = sockaddr[0]
                try:
                    ip = _deballe(ipaddress.ip_address(ip_str))
                    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
                        return False
                except ValueError:
                    continue
            return True
        except socket.gaierror:
            return True
    except Exception:
        return False


# Entetes qui portent un identifiant : ils ne quittent jamais l'origine configuree.
_ENTETES_D_IDENTIFIANTS = frozenset({'authorization', 'proxy-authorization', 'cookie'})


def _origine(url: str):
    """(schema, hote, port) d'une URL ; None si elle est illisible."""
    try:
        p = urlparse(url)
        port = p.port or {'http': 80, 'https': 443}.get(p.scheme)
        return (p.scheme, (p.hostname or '').lower(), port)
    except ValueError:
        return None


def _safe_get(url: str, max_redirects: int = 5, **kwargs):
    """GET externe avec re-validation SSRF a CHAQUE saut de redirection.

    Patch A10 : avant, les appels utilisaient allow_redirects=True (defaut) ->
    le guard ne validait que l'URL initiale, et une reponse 302 Location
    pointant vers 169.254.169.254 (metadata cloud) ou un service interne etait
    suivie sans controle. Ici on desactive les redirections automatiques et on
    revalide manuellement chaque Location via _url_is_safe_external.

    SEC-PY-14 (audit 2026-11-24) : en suivant ces redirections a la main, on
    perdait le garde de `requests` (`rebuild_auth`) — les MEMES `headers`
    repartaient vers la cible, `Authorization: Bearer` compris. Un registre ou
    un serveur OpenCVE qui redirige (ou qu'on fait rediriger) vers un autre
    hote recevait le jeton. Des que la redirection quitte l'origine de `url`
    (schema, hote ou port differents), `Authorization`, `Proxy-Authorization`,
    `Cookie` et `auth=` sont retires — et ne reviennent pas. Le dict `headers`
    de l'appelant n'est pas modifie."""
    kwargs['allow_redirects'] = False
    origine = _origine(url)
    current = url
    for _ in range(max_redirects + 1):
        if not _url_is_safe_external(current):
            raise ValueError(f"URL refusee (SSRF guard) : {urlparse(current).hostname}")
        resp = requests.get(current, **kwargs)
        if resp.status_code in (301, 302, 303, 307, 308) and 'Location' in resp.headers:
            current = requests.compat.urljoin(current, resp.headers['Location'])
            # params ne doivent pas etre re-appliques sur la cible de redirection
            kwargs.pop('params', None)
            if origine is None or _origine(current) != origine:
                kwargs.pop('auth', None)
                if kwargs.get('headers'):
                    kwargs['headers'] = {k: v for k, v in kwargs['headers'].items()
                                         if str(k).lower() not in _ENTETES_D_IDENTIFIANTS}
            continue
        return resp
    raise ValueError("Trop de redirections (SSRF guard)")

# ────────────────────────────────────────────────────────────────────────────
# Utilitaires CVSS
# ────────────────────────────────────────────────────────────────────────────

SEVERITY_ORDER = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'NONE': 4}


class SourceCveIndisponible(Exception):
    """Une source CVE (OpenCVE, NVD) n'a pas repondu pour un composant.

    Le composant n'a PAS ete verifie : ce n'est pas « aucune CVE ».
    """


def cvss_to_severity(score: float) -> str:
    """
    Convertit un score CVSS numérique en niveau de sévérité textuel.

    Correspondance NVD standard :
        >= 9.0 → CRITICAL
        >= 7.0 → HIGH
        >= 4.0 → MEDIUM
        >  0.0 → LOW
        == 0.0 → NONE

    Args:
        score (float): Score CVSS (v2 ou v3), entre 0.0 et 10.0.

    Returns:
        Chaîne parmi : 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE'.
    """
    if score >= 9.0: return 'CRITICAL'
    if score >= 7.0: return 'HIGH'
    if score >= 4.0: return 'MEDIUM'
    if score > 0.0:  return 'LOW'
    return 'NONE'


def best_cvss(cvss_dict: dict) -> float:
    """
    Extrait le meilleur score CVSS disponible.

    Supporte :
      - OpenCVE v1 / mock : {'v3': 7.5, 'v2': 6.0}
      - OpenCVE v2 on-prem : {'cvssV3_1': {'data': {'score': 7.5}}, ...}
      - Absent : retourne 5.0 (medium par défaut, permet le filtrage)
    """
    if not cvss_dict:
        return 5.0  # Score par défaut si pas de CVSS (permet d'inclure dans les scans)

    # Format v1 / mock
    v3 = cvss_dict.get('v3') or 0.0
    v2 = cvss_dict.get('v2') or 0.0
    if v3 or v2:
        return float(v3 if v3 else v2)

    # Format v2 on-prem (metrics nested)
    for key in ('cvssV3_1', 'cvssV3_0', 'cvssV2_0'):
        metric = cvss_dict.get(key, {})
        if isinstance(metric, dict):
            data = metric.get('data', {})
            score = data.get('score') or data.get('baseScore') or 0.0
            if score:
                return float(score)

    return 5.0


# ────────────────────────────────────────────────────────────────────────────
# Cache memoire borne
# ────────────────────────────────────────────────────────────────────────────

class _CacheBorne:
    """Dictionnaire LRU de taille maximale, sur pour plusieurs threads.

    Audit 2026-11-24, BUG-PY-21 : les caches OpenCVE et NVD etaient des dict
    sans borne. Le TTL ne purge rien (une entree expiree n'est remplacee qu'a sa
    prochaine lecture) : sur un worker qui vit des semaines, le cache NVD
    (7 jours de TTL, une entree par CVE) et celui d'OpenCVE (une page JSON
    entiere par entree) ne faisaient que croitre. Au-dela de `maximum`, la
    moins recemment utilisee est retiree.
    """

    def __init__(self, maximum: int):
        self.maximum = max(1, int(maximum))
        self._d: OrderedDict = OrderedDict()
        self._verrou = threading.Lock()

    def get(self, cle, defaut=None):
        with self._verrou:
            if cle not in self._d:
                return defaut
            self._d.move_to_end(cle)
            return self._d[cle]

    def __contains__(self, cle):
        with self._verrou:
            return cle in self._d

    def __getitem__(self, cle):
        valeur = self.get(cle, _ABSENT)
        if valeur is _ABSENT:
            raise KeyError(cle)
        return valeur

    def __setitem__(self, cle, valeur):
        with self._verrou:
            self._d[cle] = valeur
            self._d.move_to_end(cle)
            while len(self._d) > self.maximum:
                self._d.popitem(last=False)

    def __len__(self):
        with self._verrou:
            return len(self._d)


_ABSENT = object()

# Une entree OpenCVE est une PAGE de resultats (jusqu'a CVE_PAGE_LIMIT CVE) :
# 2 000 pages couvrent largement un scan de parc dans le TTL d'une heure.
_CACHE_OPENCVE_MAX = 2000
# Une entree NVD est la liste des configurations CPE d'UNE CVE : 50 000 couvrent
# les CVE du noyau (plusieurs milliers) et celles des paquets du parc.
_CACHE_NVD_MAX = 50000


# ────────────────────────────────────────────────────────────────────────────
# Client OpenCVE
# ────────────────────────────────────────────────────────────────────────────

class OpenCVEClient:
    """
    Client REST pour OpenCVE (cloud opencve.io ou instance on-prem v2).

    Modes d'authentification (priorité) :
        1. Bearer token (OPENCVE_TOKEN) - OpenCVE v2 on-prem
        2. Basic Auth (OPENCVE_USERNAME + OPENCVE_PASSWORD) - opencve.io cloud / mock

    Configuration via variables d'environnement :
        OPENCVE_URL       → URL de base (ex: https://app.opencve.io)
        OPENCVE_TOKEN     → Bearer token pour on-prem v2 (prioritaire si défini)
        OPENCVE_USERNAME  → identifiant (Basic Auth, fallback)
        OPENCVE_PASSWORD  → mot de passe (Basic Auth, fallback)
        CVE_CACHE_TTL     → durée du cache en secondes (défaut 3600)
    """

    def __init__(self):
        self.base_url = Config.OPENCVE_URL.rstrip('/')
        self.token = Config.OPENCVE_TOKEN
        self.auth = (Config.OPENCVE_USERNAME, Config.OPENCVE_PASSWORD) if not self.token else None
        self._cache = _CacheBorne(_CACHE_OPENCVE_MAX)   # cle -> (ts, dict)
        self.cache_ttl: int = Config.CVE_CACHE_TTL
        self._auth_mode = 'bearer' if self.token else 'basic'

    def _get(self, path: str, params: dict = None) -> dict:
        """
        Effectue un GET authentifié vers l'API OpenCVE avec cache mémoire TTL.

        La clé de cache est construite à partir du ``path`` et des ``params``
        triés alphabétiquement pour garantir l'unicité. Si une entrée valide
        (non expirée selon cache_ttl) existe, elle est retournée directement
        sans appel réseau.

        Args:
            path   (str) : Chemin de l'API (ex: '/api/cve').
            params (dict): Paramètres de query string (optionnel).

        Returns:
            dict : Réponse JSON désérialisée.

        Raises:
            requests.HTTPError    : Si le serveur retourne un statut HTTP >= 400.
            requests.ConnectionError: Si l'URL est injoignable.
        """
        cache_key = f"{path}#{json.dumps(sorted((params or {}).items()))}"
        now = time.time()
        cached = self._cache.get(cache_key)
        if cached is not None:
            ts, data = cached
            if now - ts < self.cache_ttl:
                return data

        url = f"{self.base_url}{path}"
        # Patch A10-02/A10 : refuse loopback/link-local/multicast + revalide
        # chaque redirection (cf. _safe_get).
        kwargs = {'params': params, 'timeout': 15}
        if self.token:
            kwargs['headers'] = {'Authorization': f'Bearer {self.token}'}
        else:
            kwargs['auth'] = self.auth
        resp = _safe_get(url, **kwargs)
        resp.raise_for_status()
        data = resp.json()
        self._cache[cache_key] = (now, data)
        return data

    def test_connection(self) -> tuple[bool, str]:
        """
        Teste la connectivité et l'authentification auprès de l'instance OpenCVE.

        Effectue une requête minimale (limit=1) sur /api/cve pour vérifier que
        l'URL est joignable et que les credentials sont valides.

        Returns:
            tuple[bool, str] : (True, message_ok) ou (False, message_erreur).
            Cas d'erreur gérés : ConnectionError, HTTP 401 (auth refusée),
            autres HTTPError, exceptions génériques.
        """
        try:
            self._get('/api/cve', {'limit': 1})
            return True, f"Connexion OK ({self.base_url}, auth={self._auth_mode})"
        except requests.ConnectionError:
            return False, f"Impossible de joindre {self.base_url}"
        except requests.HTTPError as e:
            code = e.response.status_code if e.response is not None else '?'
            if code == 401:
                hint = "OPENCVE_TOKEN" if self._auth_mode == 'bearer' else "OPENCVE_USERNAME / OPENCVE_PASSWORD"
                return False, f"Authentification refusee (verifiez {hint})"
            if code == 403:
                return False, f"Acces interdit (token valide mais permissions insuffisantes)"
            return False, f"Erreur HTTP {code}"
        except Exception as e:
            return False, str(e)

    def get_cves_for_package(self, package: str, vendor: str) -> list[dict]:
        """
        Retourne les CVEs OpenCVE pour un package donné.
        Supporte deux modes :
          - OpenCVE v1 / cloud / mock : ?vendor=X&product=Y
          - OpenCVE v2 on-prem : ?search=package (vendor/product = 404)
        Pagine avec limit=CVE_PAGE_LIMIT (default 100) sur CVE_MAX_PAGES pages
        (default 20) -> jusqu'a 2000 CVE par composant. Necessaire pour kernel/
        openssl/glibc qui ont des milliers de CVE indexees.
        """
        results = []
        page = 1
        use_search = False  # On essaie d'abord vendor/product, fallback search
        limit = Config.CVE_PAGE_LIMIT
        max_pages = Config.CVE_MAX_PAGES

        while page <= max_pages:
            try:
                if use_search:
                    params = {'search': package, 'page': page, 'limit': limit}
                else:
                    params = {'vendor': vendor, 'product': package, 'page': page, 'limit': limit}

                data = self._get('/api/cve', params)
                # Audit n°2, L3-19 (API10) : la forme de la reponse est verifiee.
                # Un corps inattendu (page d'erreur d'un mandataire, autre API)
                # rendait « 0 CVE » ou levait plus loin sans le dire.
                if not isinstance(data, dict) or not isinstance(data.get('results', []), list):
                    raise ValueError("reponse OpenCVE de forme inattendue")
                batch = [c for c in data.get('results', []) if isinstance(c, dict)]
                if not batch:
                    break

                # Normalise les champs entre v1 et v2
                for cve in batch:
                    if 'cve_id' in cve and 'id' not in cve:
                        cve['id'] = cve['cve_id']
                    if 'description' in cve and 'summary' not in cve:
                        cve['summary'] = cve['description']
                    if 'cvss' not in cve:
                        cve['cvss'] = {}

                results.extend(batch)
                if not data.get('next'):
                    break
                page += 1
            except requests.HTTPError as e:
                if e.response is not None and e.response.status_code == 404:
                    if not use_search:
                        # v2 on-prem: vendor/product 404 → retry with search
                        use_search = True
                        continue
                    # Audit n°2, L3-19 : en mode recherche, un 404 en PAGE 1 n'est
                    # pas « aucun resultat » (la recherche rend alors 200 et une
                    # liste vide) : l'API elle-meme est absente. Il rendait
                    # « 0 CVE » et le scan passait pour complet. Au-dela de la
                    # page 1, c'est la fin de la pagination (« Invalid page »).
                    if page == 1:
                        raise SourceCveIndisponible(
                            f"OpenCVE {package} : recherche indisponible (HTTP 404)") from e
                    break
                # Audit 2026-11-24, BUG-PY-3 : on faisait `break` puis
                # `return results` — une panne d'OpenCVE rendait « 0 CVE » pour
                # le paquet, indiscernable d'un paquet sain. L'erreur remonte :
                # c'est le scan qui la compte et se declare incomplet.
                raise SourceCveIndisponible(
                    f"OpenCVE {package} : {e}") from e
            except Exception as e:
                raise SourceCveIndisponible(
                    f"OpenCVE {package} : {e}") from e
        return results


# Singleton partagé (chargé une seule fois au démarrage du worker)
_opencve: OpenCVEClient | None = None


def get_opencve_client() -> OpenCVEClient:
    """
    Retourne l'instance singleton d'OpenCVEClient, en la créant si nécessaire.

    Le singleton est initialisé une seule fois au premier appel (pattern lazy init).
    Partager une instance unique permet de réutiliser le cache entre les appels
    au sein d'un même worker Flask.

    Returns:
        OpenCVEClient : Instance partagée du client OpenCVE.
    """
    global _opencve
    if _opencve is None:
        _opencve = OpenCVEClient()
    return _opencve


# ────────────────────────────────────────────────────────────────────────────
# Enrichissement NVD : filtrage par version installee
# ────────────────────────────────────────────────────────────────────────────
#
# OpenCVE on-prem v2 n'expose pas les configurations CPE / version ranges via
# son API REST. Resultat : on recoit *toutes* les CVE d'un produit sans pouvoir
# filtrer par version installee -> faux positifs massifs (ex: kernel = 17797 CVE).
#
# Solution : on fetch chaque CVE retournee par OpenCVE depuis l'API NVD 2.0
# (gratuite, 5 req/30s sans cle / 50 req/30s avec cle) pour recuperer les
# configurations.nodes.cpeMatch puis on filtre par la version installee.
#
# Cache TTL 7 jours par defaut : les CPE d'une CVE bougent peu, on evite de
# bombarder NVD a chaque scan.

_EPOCH_RE = re.compile(r'^\d+:')
# Marques de reempaquetage Debian (`1.2.13.dfsg`, `4.13+dfsg1`, `1.0~ds2`) : le
# code amont est le meme, elles ne comptent pas dans la version.
_REEMPAQUETAGE_RE = re.compile(r'[.+~-](?:dfsg|ds|repack|debian)(?=[\d.+~-]|$).*$')
# Paquet natif reconstruit pour une version stable (`1.2~deb12u1`).
_RECONSTRUCTION_RE = re.compile(r'~(?:deb|bpo|ubuntu)\d.*$')
_PREVERSIONS = frozenset({'alpha', 'beta', 'rc', 'pre', 'preview', 'dev'})


def version_amont(version: str) -> str:
    """La version AMONT d'un paquet Debian (`[epoque:]amont[-revision]`).

    NVD ne connait que l'amont. Laisser la revision (`8.5.0-2`) faisait juger
    `8.5.0-2` superieur a `8.5.0` : une CVE « jusqu'a 8.5.0 inclus », ou donnee
    pour 8.5.0 exactement, etait ecartee.

        8.5.0-2                 -> 8.5.0
        1:9.2p1-2+deb12u3       -> 9.2p1
        1:1.2.13.dfsg-1         -> 1.2.13
        2.0.0~rc1-1             -> 2.0.0~rc1     (AVANT 2.0.0 : le ~ est garde)
        1:2.7.0+really2.6.1-1   -> 2.6.1         (la vraie version installee)
        12.4+deb12u5            -> 12.4          (paquet natif, sans revision)
    """
    v = _EPOCH_RE.sub('', (version or '').strip())
    if '-' in v:
        v = v.rsplit('-', 1)[0]
    reelle = re.search(r'\+really(\d.*)$', v)
    if reelle:
        v = reelle.group(1)
    v = _REEMPAQUETAGE_RE.sub('', v)
    v = _RECONSTRUCTION_RE.sub('', v)
    v = re.sub(r'\+.*$', '', v)
    return v or version


class _VersionTuple:
    """
    Parser de version "tolerant" pour comparaisons CPE.

    Les deux cotes sont des versions AMONT (voir `version_amont`), tres
    heterogenes : '6.1.76', '9.2p1', '2.31', '1.1.1n', '2.0.0~rc1'.

    On extrait la sequence numerique principale (entiers + suffixes alpha) et
    on compare champ par champ ; le plus court est complete par des zeros
    (`12` = `12.0`). Une preversion (`rc`, `beta`...) passe AVANT la version
    finale, un autre suffixe (`p1`, `n`) APRES. Approximatif mais robuste : si
    on peut pas parser, on retombe sur la comparaison string.
    """
    _SPLIT_RE = re.compile(r'(\d+|[A-Za-z]+|~)')
    _ZERO = (0, 0)

    def __init__(self, raw: str):
        self.raw = raw or ''
        cleaned = re.sub(r'\+.*$', '', _EPOCH_RE.sub('', self.raw))
        jetons = [j.lower() for j in self._SPLIT_RE.findall(cleaned)]
        parts = []
        for i, tok in enumerate(jetons):
            if tok == '~':
                # `~rc1` vaut `rc1` ; tout autre `~x` precede aussi la version.
                if i + 1 >= len(jetons) or jetons[i + 1] not in _PREVERSIONS:
                    parts.append((-2, ''))
            elif tok.isdigit():
                parts.append((0, int(tok)))
            else:
                parts.append((-1 if tok in _PREVERSIONS else 1, tok))
        self.parts = tuple(parts) if parts else ((1, cleaned.lower()),)

    def _compare(self, other) -> int:
        n = max(len(self.parts), len(other.parts))
        a = self.parts + (self._ZERO,) * (n - len(self.parts))
        b = other.parts + (self._ZERO,) * (n - len(other.parts))
        return (a > b) - (a < b)

    def __lt__(self, other): return self._compare(other) < 0
    def __le__(self, other): return self._compare(other) <= 0
    def __gt__(self, other): return self._compare(other) > 0
    def __ge__(self, other): return self._compare(other) >= 0
    def __eq__(self, other): return self._compare(other) == 0


def _version_exacte(installed: '_VersionTuple', version: str, maj: str) -> bool:
    """La version installee est-elle celle, EXACTE, d'un CPE (champs version et update) ?

    NVD range `9.2p1` en `9.2` + `p1`, et `2.0.0-rc1` en `2.0.0` + `rc1`. Une
    preversion ne vaut que pour elle : `2.0.0:rc1` ne dit rien de `2.0.0`.
    """
    maj = re.sub(r'^patch(?=\d)', 'p', (maj or '').replace('\\', '').lower())
    if maj in ('', '*', '-'):
        return installed == _VersionTuple(version)
    if installed == _VersionTuple(version + maj):
        return True
    preversion = re.match(r'[a-z]*', maj).group(0) in _PREVERSIONS
    return not preversion and installed == _VersionTuple(version)


def _version_matches_cpe_range(installed: str, cpe_match: dict) -> bool:
    """
    True si la version installee tombe dans la range vulnerable d'un cpeMatch NVD.

    cpeMatch peut avoir :
      - criteria : 'cpe:2.3:o:linux:linux_kernel:6.1.0:...'  (version exacte si != '*' et '-')
      - versionStartIncluding / versionStartExcluding
      - versionEndIncluding / versionEndExcluding

    Si le cpeMatch a 'vulnerable: false', on ignore (CPE non-vulnerable).
    """
    if not cpe_match.get('vulnerable', True):
        return False

    try:
        inst = _VersionTuple(installed)
    except Exception:
        return True  # En cas de doute, on garde la CVE (false-positive safe)

    # 1) Version exacte dans le CPE criteria
    criteria = cpe_match.get('criteria', '') or ''
    parts = criteria.split(':')
    # cpe:2.3:o:vendor:product:version:...
    if len(parts) >= 6:
        cpe_version = parts[5]
        if cpe_version not in ('*', '-', '', 'ANY'):
            return _version_exacte(inst, cpe_version, parts[6] if len(parts) > 6 else '')

    # 2) Range check
    has_range = False
    if 'versionStartIncluding' in cpe_match:
        has_range = True
        if inst < _VersionTuple(cpe_match['versionStartIncluding']):
            return False
    if 'versionStartExcluding' in cpe_match:
        has_range = True
        if inst <= _VersionTuple(cpe_match['versionStartExcluding']):
            return False
    if 'versionEndIncluding' in cpe_match:
        has_range = True
        if inst > _VersionTuple(cpe_match['versionEndIncluding']):
            return False
    if 'versionEndExcluding' in cpe_match:
        has_range = True
        if inst >= _VersionTuple(cpe_match['versionEndExcluding']):
            return False

    # Arrive ici : soit TOUTES les bornes presentes sont respectees (has_range),
    # soit le CPE est generique, sans borne ni version exacte, et couvre toutes
    # les versions (ex: cpe:2.3:o:linux:linux_kernel:*:*). Dans les deux cas la
    # version est vulnerable. L'ecriture `has_range or True` le disait de facon
    # trompeuse (audit n°2, L3-19) : elle valait toujours True.
    return True


class NVDClient:
    """
    Client REST pour l'API NVD 2.0 (https://services.nvd.nist.gov/rest/json/cves/2.0).

    But : recuperer les `configurations[].nodes[].cpeMatch[]` d'une CVE pour
    permettre le filtrage par version installee (info absente d'OpenCVE on-prem).

    Limites de l'API NVD (sans cle / avec cle) :
        - 5 req / 30s   sans cle
        - 50 req / 30s  avec NVD_API_KEY (gratuit sur https://nvd.nist.gov/developers)

    Cache memoire TTL (NVD_CACHE_TTL, default 7 jours) :
        Les CPE d'une CVE bougent peu, on evite les appels repetes.
        Le cache persiste tant que le worker Python tourne.
    """

    def __init__(self):
        self.url = Config.NVD_API_URL
        self.api_key = Config.NVD_API_KEY
        self.cache_ttl = Config.NVD_CACHE_TTL
        self._cache = _CacheBorne(_CACHE_NVD_MAX)   # cve_id -> (ts, list[dict])
        self._last_call = 0.0
        # Rate-limit : on espace au minimum 6s (sans cle) ou 0.6s (avec cle)
        self._min_interval = 0.6 if self.api_key else 6.0

    def get_configurations(self, cve_id: str) -> list[dict] | None:
        """
        Retourne la liste des configurations CPE pour une CVE.

        Returns:
            list[dict] : liste des `configurations` brutes (chaque entree contient
                des nodes -> cpeMatch). Vide si la CVE n'a pas de CPE.
            None : si l'API NVD est inaccessible ou la CVE introuvable.
                Dans ce cas l'appelant doit considerer la CVE comme "applicable"
                par defaut (failsafe : on prefere un faux positif a un faux negatif).
        """
        if not cve_id:
            return None
        now = time.time()
        cached = self._cache.get(cve_id)
        if cached and (now - cached[0] < self.cache_ttl):
            return cached[1]

        # Rate limiting simple
        wait = self._min_interval - (now - self._last_call)
        if wait > 0:
            time.sleep(wait)

        try:
            # Patch A10-SSRF-N1 : NVDClient doit aussi passer par le guard SSRF.
            # Sans ca, un admin modifiant NVD_API_URL en .env vers
            # http://169.254.169.254/... exfiltrait les creds cloud via les logs
            # de scan. Pareil pour le second appel paginate plus bas.
            headers = {}
            if self.api_key:
                headers['apiKey'] = self.api_key
            resp = _safe_get(self.url, params={'cveId': cve_id},
                             headers=headers, timeout=15)
            self._last_call = time.time()
            if resp.status_code == 404:
                self._cache[cve_id] = (now, [])
                return []
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get('vulnerabilities') or [], list):
                raise ValueError("reponse NVD de forme inattendue")   # L3-19 (API10)
            vulns = data.get('vulnerabilities') or []
            if not vulns:
                self._cache[cve_id] = (now, [])
                return []
            configs = vulns[0].get('cve', {}).get('configurations') or []
            self._cache[cve_id] = (now, configs)
            return configs
        except Exception as e:
            _log.debug("NVD fetch failed for %s : %s", cve_id, e)
            return None


_nvd: NVDClient | None = None


def get_nvd_client() -> NVDClient:
    global _nvd
    if _nvd is None:
        _nvd = NVDClient()
    return _nvd


# Mapping CPE pour les composants systeme : (part, vendor, product)
# part : 'o' = OS / 'a' = application / 'h' = hardware
# vendor/product : noms officiels CPE (souvent != nom paquet Debian)
_CPE_BY_COMPONENT = {
    'linux_kernel':       ('o', 'linux',     'linux_kernel'),
    'debian_linux':       ('o', 'debian',    'debian_linux'),
    'ubuntu_linux':       ('o', 'canonical', 'ubuntu_linux'),
    'openssh':            ('a', 'openbsd',   'openssh'),
    'openssl':            ('a', 'openssl',   'openssl'),
    'apache_http_server': ('a', 'apache',    'http_server'),
    'nginx':              ('a', 'f5',        'nginx'),
    'docker':             ('a', 'docker',    'docker'),
}


def scan_component_via_nvd(component_name: str, version: str,
                            nvd: NVDClient | None = None) -> list[dict]:
    """
    Scan d'un composant systeme directement via l'API NVD 2.0 avec cpeName.

    Pour les composants a fort volume CVE (kernel = 17000+ CVE), la pagination
    OpenCVE n'est pas pratique (10/page) ET ne retourne pas toujours les CVE
    attendues. NVD avec cpeName filtre cote serveur par version exacte.

    Args:
        component_name : nom logique (ex 'linux_kernel', 'openssh')
        version        : version installee nettoyee (ex '6.6.87')
        nvd            : NVDClient (singleton)

    Returns:
        Liste de CVE au format OpenCVE-compatible (id, summary, cvss dict).
        Liste vide s'il n'y a pas de mapping CPE pour ce composant.

    Raises:
        SourceCveIndisponible : NVD injoignable, en erreur, ou URL refusee.
    """
    cpe_tuple = _CPE_BY_COMPONENT.get(component_name)
    if not cpe_tuple:
        return []
    part, vendor, product = cpe_tuple
    cpe_name = f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"

    nvd = nvd or get_nvd_client()
    out: list[dict] = []
    start_index = 0
    per_page = 2000
    max_pages = 10  # 20000 CVE max -> couvre meme kernel (5000-6000)

    # Patch A10-SSRF-N1 : check URL avant pagination
    if not _url_is_safe_external(nvd.url):
        _log.warning("NVD URL refusee (SSRF guard) : %s", nvd.url)
        raise SourceCveIndisponible(f"NVD {component_name} : URL refusee (SSRF guard)")

    for page in range(max_pages):
        # Rate limiting via le client
        now = time.time()
        wait = nvd._min_interval - (now - nvd._last_call)
        if wait > 0:
            time.sleep(wait)
        try:
            headers = {}
            if nvd.api_key:
                headers['apiKey'] = nvd.api_key
            resp = _safe_get(nvd.url, params={
                'cpeName': cpe_name,
                'resultsPerPage': per_page,
                'startIndex': start_index,
            }, headers=headers, timeout=30)
            nvd._last_call = time.time()
            if resp.status_code == 404:
                break
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, dict) or not isinstance(data.get('vulnerabilities', []), list):
                raise ValueError("reponse NVD de forme inattendue")   # L3-19 (API10)
        except Exception as e:
            # BUG-PY-3 : `break` rendait les pages deja lues (ou rien) comme un
            # resultat complet. Le composant n'est pas verifie : on le dit.
            raise SourceCveIndisponible(
                f"NVD {component_name} {version} (page {page}) : {e}") from e

        vulns = data.get('vulnerabilities', [])
        if not vulns:
            break

        for item in vulns:
            cve = item.get('cve', {})
            cve_id = cve.get('id', '')
            if not cve_id:
                continue
            # Description en anglais (NVD propose plusieurs langues)
            desc = ''
            for d in cve.get('descriptions', []):
                if d.get('lang') == 'en':
                    desc = d.get('value', '')
                    break
            # CVSS : prefere v3.1, fallback v3.0, v2.0
            metrics = cve.get('metrics', {})
            cvss_score = 0.0
            for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
                items = metrics.get(key) or []
                if items:
                    cvss_score = items[0].get('cvssData', {}).get('baseScore', 0.0)
                    break
            out.append({
                'id': cve_id,
                'summary': desc,
                'cvss': {'v3': cvss_score},
            })
            # On peuple aussi le cache des configurations pour cette CVE
            configs = cve.get('configurations') or []
            nvd._cache[cve_id] = (time.time(), configs)

        total = data.get('totalResults', len(out))
        start_index += per_page
        if start_index >= total:
            break

    return out


def cve_applies_to_version(cve_id: str, product: str, installed_version: str,
                           nvd: NVDClient | None = None) -> bool:
    """
    Determine si une CVE concerne reellement la version installee, via NVD.

    Args:
        cve_id            : ex 'CVE-2026-31431'
        product           : nom CPE du produit (ex 'linux_kernel', 'openssl', 'curl')
        installed_version : version installee nettoyee (ex '6.1.0', '3.0.11')

    Returns:
        True si au moins un cpeMatch vulnerable du produit matche la version.
        True aussi si NVD est inaccessible ou la CVE n'a pas de configurations
        (failsafe : on prefere garder une CVE douteuse que la perdre).
        False uniquement si NVD nous dit explicitement que la version est hors range.
    """
    nvd = nvd or get_nvd_client()
    configs = nvd.get_configurations(cve_id)
    if configs is None:
        return True  # NVD indispo -> failsafe
    if not configs:
        return True  # Pas de CPE chez NVD -> on garde par defaut

    product_lc = (product or '').lower()
    found_product_match = False
    for cfg in configs:
        for node in cfg.get('nodes', []):
            for m in node.get('cpeMatch', []):
                criteria = (m.get('criteria') or '').lower()
                # cpe:2.3:<part>:<vendor>:<product>:...
                parts = criteria.split(':')
                if len(parts) < 5:
                    continue
                cpe_product = parts[4]
                if cpe_product != product_lc:
                    continue
                found_product_match = True
                if _version_matches_cpe_range(installed_version, m):
                    return True
    # Si le produit est mentionne dans NVD mais aucun range ne matche -> hors version
    if found_product_match:
        return False
    # Le produit n'apparait pas dans les CPE NVD -> on garde par defaut
    return True


# ────────────────────────────────────────────────────────────────────────────
# Récupération des packages via SSH
# ────────────────────────────────────────────────────────────────────────────

def get_installed_packages(ssh_client) -> list[dict]:
    """
    Liste les packages installés via dpkg-query (ne nécessite pas root).
    Retourne [{name, version, clean_version, source, source_version, mainteneur}]
    dédupliqués par nom. Les trois derniers servent à interroger Debian, qui suit
    ses correctifs par paquet SOURCE (`libcurl4` vient de `curl`).
    """
    from debian_securite import source_debian
    stdin, stdout, stderr = ssh_client.exec_command(
        "dpkg-query -W -f='${Package}\\t${Version}\\t${db:Status-Status}"
        "\\t${source:Package}\\t${source:Version}\\t${Maintainer}\\n'",
        timeout=30,
    )
    output = stdout.read().decode('utf-8', errors='replace')
    # Audit 2026-11-24, BUG-PY-3 : le code de sortie etait ignore (et stderr
    # jete par 2>/dev/null). Un dpkg-query en echec rendait « 0 paquet », donc
    # un scan « complet » sans aucun paquet — et l'auto-resolution de toutes
    # les remediations. Un echec ici fait echouer le scan.
    code = stdout.channel.recv_exit_status()
    if code != 0 or not output.strip():
        detail = stderr.read().decode('utf-8', errors='replace').strip()[:200]
        raise RuntimeError(
            f"dpkg-query a echoue (code {code}) : {detail or 'aucun paquet liste'}")
    seen = {}  # Déduplique par nom (ex: libc6:amd64 et libc6:i386 → un seul libc6)
    for line in output.strip().splitlines():
        parts = [p.strip() for p in line.split('\t')]
        if len(parts) < 2:
            continue
        name, version = parts[0], parts[1]
        # Un paquet desinstalle mais non purge (`config-files`) n'a plus que ses
        # fichiers de configuration. Tout autre etat, `unpacked` ou
        # `triggers-pending` compris, a son code sur le disque ; un etat vide
        # (dpkg trop ancien pour ce champ) ne fait rien disparaitre.
        if len(parts) > 2 and parts[2] in ('config-files', 'not-installed'):
            continue
        if not name or not version or version in ('<none>', ''):
            continue
        clean_name = name.split(':')[0]  # retirer :amd64 etc.
        if clean_name in seen:
            continue  # Déjà vu - skip le doublon multiarch
        source, source_version = source_debian(*(parts[3:5] + ['', ''])[:2])
        seen[clean_name] = {
            'name':          clean_name,
            'version':       version,
            'clean_version': version_amont(version),
            'source':         source,
            'source_version': source_version,
            'mainteneur':     parts[5] if len(parts) > 5 else '',
        }
    return list(seen.values())


def detect_os_vendor(ssh_client) -> str:
    """
    Détecte le vendor de l'OS Linux pour paramétrer les requêtes OpenCVE.

    Lit la clé ``ID`` de /etc/os-release via SSH et normalise en minuscules.
    Retourne 'debian' par défaut si la valeur est absente ou non reconnue,
    car la majorité des CVE de packages Debian/Ubuntu partagent le même vendor.

    Args:
        ssh_client: Client SSH Paramiko connecté au serveur cible.

    Returns:
        'debian' ou 'ubuntu' (str).
    """
    try:
        stdin, stdout, _ = ssh_client.exec_command(
            "grep -i '^ID=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"' | tr '[:upper:]' '[:lower:]'",
            timeout=10,
        )
        os_id = stdout.read().decode().strip()
        return os_id if os_id in ('debian', 'ubuntu') else 'debian'
    except Exception:
        return 'debian'


def _version_noyau(ssh_client, uname_r: str) -> str:
    """Version AMONT du noyau (x.y.z), pour la comparer aux plages NVD.

    Audit n°2, L3-19 : on gardait majeure.mineure (`6.1.0-18-amd64` -> `6.1`).
    Comparee a une plage NVD, `6.1` est AVANT toute version `6.1.z` : faux
    negatif pour une plage qui commence a `6.1.5`, faux positif pour toute plage
    qui finit en `6.1.z`. Et `uname -r` d'une distribution porte l'ABI, pas la
    version amont (Debian : `6.1.0-18` pour un noyau 6.1.76). Ordre :
      1. Debian : `uname -v` contient `Debian 6.1.76-1` ;
      2. Ubuntu : `/proc/version_signature` finit par la version amont ;
      3. a defaut, x.y.z de `uname -r`.
    """
    for commande, motif in (
            ("uname -v 2>/dev/null", r'Debian (\d+\.\d+\.\d+)'),
            ("cat /proc/version_signature 2>/dev/null", r'(\d+\.\d+\.\d+)\s*$')):
        try:
            _, stdout, _ = ssh_client.exec_command(commande, timeout=10)
            m = re.search(motif, stdout.read().decode(errors='replace').strip())
            if m:
                return m.group(1)
        except Exception as e:
            _log.debug("Version amont du noyau (%s) : %s", commande, e)
    m = re.match(r'(\d+\.\d+(?:\.\d+)?)', uname_r)
    return m.group(1) if m else uname_r


def get_system_components(ssh_client) -> list[dict]:
    """
    Collecte les composants systeme (kernel, distro, services) pour le scan CVE.
    Ces elements ne sont pas dans dpkg-query mais sont critiques pour la securite.

    Retourne une liste de dicts {name, version, clean_version, component_type}.
    """
    components = []

    # 1. Noyau Linux (uname -r → ex: 6.1.0-18-amd64)
    try:
        _, stdout, _ = ssh_client.exec_command("uname -r 2>/dev/null", timeout=10)
        kernel_full = stdout.read().decode().strip()
        if kernel_full:
            kernel_short = _version_noyau(ssh_client, kernel_full)
            components.append({
                'name': 'linux_kernel',
                'version': kernel_full,
                'clean_version': kernel_short,
                'component_type': 'kernel',
            })
    except Exception as e:
        _log.debug("Kernel detection failed: %s", e)

    # 2. Distribution Linux (os-release → ex: debian 12, ubuntu 22.04)
    try:
        _, stdout, _ = ssh_client.exec_command(
            "cat /etc/os-release 2>/dev/null", timeout=10
        )
        os_data = {}
        for line in stdout.read().decode().strip().splitlines():
            if '=' in line:
                k, v = line.split('=', 1)
                os_data[k.strip()] = v.strip().strip('"')

        os_id = os_data.get('ID', '').lower()
        os_version = os_data.get('VERSION_ID', '')
        os_name = os_data.get('PRETTY_NAME', '')

        if os_id and os_version:
            # Product name pour OpenCVE : debian_linux, ubuntu_linux
            product = f"{os_id}_linux" if os_id in ('debian', 'ubuntu') else os_id
            components.append({
                'name': product,
                'version': os_name or f"{os_id} {os_version}",
                'clean_version': os_version,
                'component_type': 'distro',
            })
    except Exception as e:
        _log.debug("Distro detection failed: %s", e)

    # 3. OpenSSH (version du serveur SSH - cible frequente de CVE)
    try:
        _, stdout, _ = ssh_client.exec_command(
            "ssh -V 2>&1 | head -1", timeout=10
        )
        ssh_version_raw = stdout.read().decode().strip()
        # OpenSSH_9.2p1 Debian-2+deb12u3 → 9.2
        if 'OpenSSH' in ssh_version_raw:
            import re as _re
            match = _re.search(r'OpenSSH[_ ](\d+\.\d+)', ssh_version_raw)
            if match:
                components.append({
                    'name': 'openssh',
                    'version': ssh_version_raw,
                    'clean_version': match.group(1),
                    'component_type': 'service',
                })
    except Exception as e:
        _log.debug("OpenSSH detection failed: %s", e)

    # 4. OpenSSL (librairie crypto - CVE critiques frequentes)
    try:
        _, stdout, _ = ssh_client.exec_command(
            "openssl version 2>/dev/null | head -1", timeout=10
        )
        ssl_raw = stdout.read().decode().strip()
        # OpenSSL 3.0.11 → 3.0.11 ; 1.1.1n → 1.1.1n (la lettre EST la version)
        if ssl_raw and 'OpenSSL' in ssl_raw:
            import re as _re
            match = _re.search(r'OpenSSL\s+(\d+\.\d+\.\d+[a-z]{0,2})\b', ssl_raw)
            if match:
                components.append({
                    'name': 'openssl',
                    'version': ssl_raw,
                    'clean_version': match.group(1),
                    'component_type': 'service',
                })
    except Exception as e:
        _log.debug("OpenSSL detection failed: %s", e)

    # 5. Apache / Nginx (si present)
    for svc_cmd, svc_name, svc_regex in [
        ("apache2 -v 2>/dev/null | head -1", "apache_http_server", r'Apache/(\d+\.\d+\.\d+)'),
        ("nginx -v 2>&1 | head -1", "nginx", r'nginx/(\d+\.\d+\.\d+)'),
        ("systemctl is-active docker 2>/dev/null && docker --version 2>/dev/null | head -1", "docker", r'(\d+\.\d+\.\d+)'),
    ]:
        try:
            _, stdout, _ = ssh_client.exec_command(svc_cmd, timeout=10)
            raw = stdout.read().decode().strip()
            if raw:
                import re as _re
                match = _re.search(svc_regex, raw)
                if match:
                    components.append({
                        'name': svc_name,
                        'version': raw,
                        'clean_version': match.group(1),
                        'component_type': 'service',
                    })
        except Exception:
            pass

    return components


# ────────────────────────────────────────────────────────────────────────────
# Scan complet (générateur → streaming)
# ────────────────────────────────────────────────────────────────────────────

SCAN_SOURCES = ('fast', 'hybrid', 'precise')

# Audit 2026-11-24, BUG-PY-3 : une source CVE muette (15 s de delai par appel)
# sur ~1 500 paquets bloquait le scheduler pres de 6 h, pour enregistrer un scan
# « complet » a 0 CVE. Apres ce nombre d'echecs CONSECUTIFS, la source est
# tenue pour indisponible : le scan s'arrete, incomplet.
_ERREURS_SOURCE_CONSECUTIVES_MAX = 5


def scan_server(ssh_client, machine_id: int, machine_name: str,
                min_cvss: float = 0.0, scan_source: str = 'hybrid', ip: str = '',
                nouvelles_seulement: bool = False):
    """
    Générateur qui scanne un serveur et yield des dicts d'événements.

    scan_source :
      - 'fast'    : OpenCVE seul, pas de filtre version (legacy, rapide, faux+).
      - 'hybrid'  : composants systeme via NVD direct, paquets dpkg via OpenCVE,
                    filtre version NVD applique partout. Defaut. Bon compromis.
      - 'precise' : NVD direct partout (tres lent sans cle, max precision).

    nouvelles_seulement : ne prevenir (courriel, notifications) que des CVE jamais
    vues sur cette machine. Pour le scan PLANIFIE, qui repeterait chaque nuit, pour
    chaque machine, un rapport identique.
    """
    if scan_source not in SCAN_SOURCES:
        scan_source = 'hybrid'
    opencve = get_opencve_client()
    # NVD utile pour hybrid+precise. En fast on bypasse.
    nvd = get_nvd_client() if (Config.NVD_ENRICHMENT_ENABLED
                                and scan_source != 'fast') else None
    try:
        # Etape 1 : detection OS
        yield {'type': 'progress', 'machine_id': machine_id,
               'step': 'detect_os', 'message': 'Detection du systeme d\'exploitation...'}
        vendor = detect_os_vendor(ssh_client)

        # Etape 2 : detection composants systeme (kernel, distro, services)
        yield {'type': 'progress', 'machine_id': machine_id,
               'step': 'system', 'message': 'Detection des composants systeme (kernel, services)...'}
        system_components = get_system_components(ssh_client)
        if system_components:
            comp_names = ', '.join(c['name'] for c in system_components)
            yield {'type': 'progress', 'machine_id': machine_id,
                   'step': 'system', 'message': f'{len(system_components)} composant(s) detecte(s) : {comp_names}'}

        # Etape 3 : recuperation des paquets installes
        yield {'type': 'progress', 'machine_id': machine_id,
               'step': 'packages', 'message': 'Recuperation des paquets installes (dpkg-query)...'}
        packages = get_installed_packages(ssh_client)

        # Ce que Debian dit de ses propres paquets : elle corrige une faille sans
        # changer la version amont, la seule que NVD compare. Sans ces donnees
        # (autre distribution, panne), le scan se fait comme avant.
        juge_debian, suivi_debian = None, None
        if Config.DEBIAN_TRACKER_ENABLED:
            try:
                import debian_securite
                juge_debian = debian_securite.prepare(ssh_client, system_components, packages)
                suivi_debian = juge_debian and ('ok' if juge_debian.suivie() else 'termine')
                if suivi_debian == 'termine':
                    yield {'type': 'progress', 'machine_id': machine_id, 'step': 'packages',
                           'message': 'Debian ne publie plus le suivi de cette version : '
                                      'des CVE déjà corrigées peuvent rester signalées'}
            except Exception as deb_err:
                suivi_debian = 'indisponible'
                _log.warning("Scan CVE %s : correctifs Debian non pris en compte : %s",
                             machine_name, deb_err)
                yield {'type': 'progress', 'machine_id': machine_id, 'step': 'packages',
                       'message': 'Correctifs Debian indisponibles : '
                                  'des CVE déjà corrigées peuvent être signalées'}

        # Fusionner : composants systeme + paquets dpkg
        all_items = system_components + packages
        total = len(all_items)

        yield {'type': 'start', 'machine_id': machine_id,
               'machine_name': machine_name, 'total': total, 'vendor': vendor,
               'system_components': len(system_components), 'dpkg_packages': len(packages)}

        yield {'type': 'progress', 'machine_id': machine_id,
               'step': 'scan', 'message': f'{len(system_components)} composant(s) + {len(packages)} paquet(s) - interrogation OpenCVE...',
               'total_packages': total}

        # Mapping vendor OpenCVE pour les composants systeme
        _SYSTEM_VENDORS = {
            'linux_kernel': 'linux',
            'debian_linux': 'debian',
            'ubuntu_linux': 'canonical',
            'openssh': 'openbsd',
            'openssl': 'openssl',
            'apache_http_server': 'apache',
            'nginx': 'f5',
            'docker': 'docker',
        }

        findings = []
        queried = 0
        skipped = 0
        total_cve_found = 0
        corrigees_debian = 0
        # BUG-PY-3 : un composant que la source n'a pas pu verifier est COMPTE.
        # Un scan qui en a un seul est INCOMPLET : il est enregistre 'failed'
        # (il ne devient pas « le dernier scan », cf. ScansCve::dernierScanComplet)
        # et ne resout AUCUNE remediation.
        erreurs_source = 0
        sources_ko = set()   # les sources a NOMMER a l'ecran
        delai_depasse = False
        consecutives = 0
        abandon = None
        plafond = Config.CVE_SCAN_MAX_SECONDS
        echeance = (time.monotonic() + plafond) if plafond > 0 else None

        def _hors_delai():
            return echeance is not None and time.monotonic() > echeance

        for i, pkg in enumerate(all_items):
            if _hors_delai():
                abandon = (f"plafond de duree atteint ({plafond} s) apres {i} "
                           f"composant(s) sur {total}")
                delai_depasse = True
                break
            pct = round(((i + 1) / total) * 100) if total > 0 else 0
            comp_type = pkg.get('component_type', 'package')
            label = f"[{comp_type.upper()}] {pkg['name']}" if comp_type != 'package' else pkg['name']
            yield {'type': 'progress', 'machine_id': machine_id,
                   'current': i + 1, 'total': total, 'percent': pct,
                   'package': label, 'step': 'scan',
                   'component_type': comp_type}

            # Vendor : specifique pour composants systeme, sinon vendor OS
            pkg_vendor = _SYSTEM_VENDORS.get(pkg['name'], vendor)

            # Routing selon scan_source :
            # - fast    : OpenCVE pour tout
            # - hybrid  : NVD direct pour system_components, OpenCVE pour dpkg
            # - precise : NVD direct pour tout ce qui a un mapping CPE
            if scan_source == 'fast':
                use_nvd_direct = False
            elif scan_source == 'precise':
                use_nvd_direct = (nvd is not None and pkg['name'] in _CPE_BY_COMPONENT)
            else:  # hybrid
                use_nvd_direct = (nvd is not None and comp_type != 'package'
                                  and pkg['name'] in _CPE_BY_COMPONENT)
            try:
                if use_nvd_direct:
                    cves = scan_component_via_nvd(pkg['name'],
                                                   pkg.get('clean_version', pkg['version']),
                                                   nvd=nvd)
                else:
                    cves = opencve.get_cves_for_package(pkg['name'], pkg_vendor)
                queried += 1
                consecutives = 0
            except Exception as pkg_err:
                _log.warning("Scan CVE %s : %s non verifie : %s",
                             machine_name, pkg['name'], pkg_err)
                skipped += 1
                erreurs_source += 1
                sources_ko.add('NVD' if use_nvd_direct else 'OpenCVE')
                consecutives += 1
                if consecutives >= _ERREURS_SOURCE_CONSECUTIVES_MAX:
                    abandon = (f"{consecutives} erreurs consecutives de la source CVE "
                               f"(derniere : {pkg_err})")
                    break
                continue
            pkg_cve_count = 0
            filtered_by_version = 0
            for cve in cves:
                if _hors_delai():
                    # Le filtre de version (NVD, 6 s par appel sans cle) peut a
                    # lui seul depasser le plafond sur un gros composant.
                    abandon = (f"plafond de duree atteint ({plafond} s) pendant "
                               f"{pkg['name']}")
                    delai_depasse = True
                    break
                score = best_cvss(cve.get('cvss') or cve.get('metrics') or {})
                if score < min_cvss:
                    continue

                cve_id = cve.get('id', '')

                # Debian d'abord : elle connait SES paquets, et sa reponse epargne
                # un appel a NVD (6 s sans cle).
                verdict = juge_debian.verdict(pkg, cve_id) if juge_debian and cve_id else None
                if verdict == 'corrigee':
                    corrigees_debian += 1
                    continue

                # Filtrage par version installee via NVD (si active).
                # Sans ca, OpenCVE renvoie TOUTES les CVE du produit, peu importe
                # la version : faux positifs massifs. Le filtre garde la CVE en
                # cas de doute (NVD indispo, CPE absent) -> failsafe. Une CVE que
                # Debian donne pour OUVERTE sur ce paquet ne s'y soumet pas.
                if nvd is not None and cve_id and verdict != 'vulnerable':
                    if not cve_applies_to_version(cve_id, pkg['name'],
                                                  pkg.get('clean_version', pkg['version']),
                                                  nvd=nvd):
                        filtered_by_version += 1
                        continue

                finding = {
                    'package':  pkg['name'],
                    'version':  pkg['version'],
                    'cve_id':   cve_id,
                    'cvss':     round(score, 1),
                    'severity': cvss_to_severity(score),
                    'summary':  (cve.get('summary') or '')[:300],
                    'component_type': comp_type,
                }
                findings.append(finding)
                pkg_cve_count += 1
                total_cve_found += 1
                yield {'type': 'finding', 'machine_id': machine_id, **finding}
            if filtered_by_version:
                _log.debug("NVD filter: %d CVE ecartees pour %s (version=%s)",
                           filtered_by_version, pkg['name'], pkg.get('clean_version'))
            # Emit cve_count for this package (even if 0) for UI tracking
            if pkg_cve_count == 0 and i % 10 == 0:
                # Only emit every 10 packages to avoid flooding for zero-CVE packages
                yield {'type': 'progress', 'machine_id': machine_id,
                       'current': i + 1, 'total': total, 'percent': pct,
                       'package': pkg['name'], 'cve_count': 0, 'step': 'scan',
                       'total_cve_found': total_cve_found}

        if corrigees_debian:
            _log.info("Scan CVE %s : %d signalement(s) ecarte(s), corriges par Debian",
                      machine_name, corrigees_debian)
            yield {'type': 'progress', 'machine_id': machine_id, 'step': 'scan',
                   'message': f"{corrigees_debian} signalement(s) écarté(s) : "
                              "déjà corrigés par Debian dans la version installée"}

        incomplet = bool(erreurs_source or abandon)
        if incomplet:
            raison = abandon or f"{erreurs_source} composant(s) non verifie(s)"
            _log.warning("Scan CVE %s INCOMPLET : %s", machine_name, raison)
            yield {'type': 'progress', 'machine_id': machine_id, 'step': 'scan',
                   'message': (f"Scan INCOMPLET ({raison}) : enregistre en echec, "
                               "aucune remediation ne sera resolue")}

        # LISTE BLANCHE. Les CVE blanchies restent ENREGISTREES (tracabilite, et la
        # remediation ne doit pas les croire corrigees), mais ne comptent plus :
        # ni dans les compteurs du scan, ni dans la notification, ni pour un
        # ticket automatique. Avant ce module, la table n'etait lue par personne.
        from liste_blanche_cve import cves_blanchies, marque, actifs
        n_blanchies = marque(findings, cves_blanchies(machine_id))
        if n_blanchies:
            yield {'type': 'progress', 'machine_id': machine_id, 'step': 'scan',
                   'message': f"{n_blanchies} CVE en liste blanche : enregistree(s), non comptee(s)"}

        # Enrichissement EPSS (FIRST.org) + CISA KEV : annote chaque finding
        # avec une probabilite d'exploitation et un score de priorite consolide.
        # Best-effort : si les API sont injoignables, on garde les findings tels
        # quels (priority_score base sur le CVSS seul via compute_priority).
        if Config.CVE_ENRICH_ENABLED and findings:
            try:
                yield {'type': 'progress', 'machine_id': machine_id,
                       'step': 'enrich',
                       'message': 'Enrichissement EPSS / CISA KEV...'}
                from cve_enrich import enrich_findings
                stats = enrich_findings(findings)
                if stats.get('kev_echoue') or stats.get('epss_echoue'):
                    # BUG-PY-2 : l'echec est desormais signale ; le dire au lieu
                    # de laisser croire qu'aucune CVE n'est exploitee.
                    sources = [n for n, k in (('CISA KEV', 'kev_echoue'), ('EPSS', 'epss_echoue'))
                               if stats.get(k)]
                    yield {'type': 'progress', 'machine_id': machine_id,
                           'step': 'enrich',
                           'message': 'Enrichissement incomplet (' + ', '.join(sources)
                                      + ' indisponible) : priorites calculees sans ce signal'}
                if stats.get('kev'):
                    yield {'type': 'progress', 'machine_id': machine_id,
                           'step': 'enrich',
                           'message': f"{stats['kev']} CVE activement exploitee(s) (CISA KEV)"}
            except Exception as enr_err:
                _log.debug("CVE enrichment skipped: %s", enr_err)

            # Auto-ticket pour les CVE activement exploitees (CISA KEV), opt-in.
            # Dedup par (cve_id, machine) -> pas de spam sur scans repetes.
            if Config.TICKETING_AUTO_KEV:
                try:
                    from routes.tickets import create_or_get_ticket
                    # Un fournisseur muet coute 15 s par ticket : au premier echec,
                    # les suivants restent locaux et seront retentes au prochain scan.
                    distant = True
                    for f in actifs(findings):
                        if f.get('kev'):
                            summ = f"[CVE/KEV] {f['cve_id']} sur {machine_name} ({f['package']})"
                            desc = (f"CVE {f['cve_id']} activement exploitee (CISA KEV). "
                                    f"Paquet {f['package']} {f.get('version')}, CVSS {f.get('cvss')}, "
                                    f"EPSS {f.get('epss_score')}.")
                            ticket = create_or_get_ticket('cve', f['cve_id'], machine_id, summ,
                                                          desc, None, distant=distant)
                            distant = distant and not ticket['repli']
                except Exception as tk_err:
                    _log.warning("Tickets automatiques KEV non crees (%s) : %s", machine_name, tk_err)

        # Tri final : KEV d'abord, puis priorite decroissante, puis severite/CVSS
        findings.sort(key=lambda x: (
            0 if x.get('kev') else 1,
            -(x.get('priority_score') or 0.0),
            SEVERITY_ORDER.get(x['severity'], 5),
            -x['cvss'],
        ))

        # Persistance en base (les CVE deja vues se lisent AVANT : ce scan en serait une)
        deja_vues = _cves_deja_vues(machine_id) if nouvelles_seulement and not incomplet else set()
        scan_id = _save_scan(machine_id, findings, total, min_cvss,
                             status='failed' if incomplet else 'completed')

        # Notification webhook — pas pour un scan incomplet : ses compteurs sont
        # partiels, et « 0 CVE » pendant une panne rassurerait a tort.
        if not incomplet:
            try:
                from webhooks import notify_cve_scan
                counts = {s: 0 for s in ('CRITICAL', 'HIGH', 'MEDIUM')}
                comptes = actifs(findings)
                for f in comptes:
                    if f.get('severity') in counts:
                        counts[f['severity']] += 1
                notify_cve_scan(machine_name, len(comptes), counts['CRITICAL'], counts['HIGH'], counts['MEDIUM'], total)
            except Exception as wh_err:
                _log.debug("Webhook notification skipped: %s", wh_err)
            try:
                from notify import previent_scan_cve
                previent_scan_cve(machine_id, machine_name, ip,
                                  [f for f in findings if f['cve_id'] not in deja_vues], min_cvss,
                                  nouvelles=nouvelles_seulement)
            except Exception as nt_err:
                _log.warning("Notification du scan CVE de %s non emise : %s", machine_name, nt_err)

        _suit_remediations(machine_id, machine_name, {f['cve_id'] for f in findings},
                           min_cvss, complet=not incomplet)

        yield {
            'type':             'done',
            'machine_id':       machine_id,
            'scan_id':          scan_id,
            'total_findings':   len(findings),
            'packages_scanned': total,
            'packages_queried': queried,
            'packages_skipped': skipped,
            'vendor':           vendor,
            'status':           'failed' if incomplet else 'completed',
            'incomplete':       incomplet,
            'source_errors':    erreurs_source,
            'sources_failed':   sorted(sources_ko),
            'timed_out':        delai_depasse,
            'debian_fixed':     corrigees_debian,
            # 'ok', 'termine' (version que Debian ne suit plus), 'indisponible',
            # ou None (pas une Debian, ou suivi desactive).
            'debian_status':    suivi_debian,
        }

    except Exception as e:
        _log.error("scan_server (%s) : %s", machine_name, e, exc_info=True)
        enregistre_tentative_echouee(machine_id, min_cvss)
        yield {'type': 'error', 'machine_id': machine_id, 'message': _message_public(e)}


def _cves_deja_vues(machine_id: int) -> set:
    """Les CVE des scans COMPLETS gardes de cette machine. Vide si la lecture echoue :
    mieux vaut prevenir une fois de trop que se taire. Un scan incomplet n'a prevenu
    personne : ce qu'il a vu reste a annoncer."""
    try:
        conn = mysql.connector.connect(**Config.DB_CONFIG)
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT DISTINCT f.cve_id FROM cve_scans s JOIN cve_findings f ON f.scan_id = s.id "
                        "WHERE s.machine_id = %s AND s.status = 'completed'", (machine_id,))
            return {r['cve_id'] for r in cur.fetchall()}
        finally:
            conn.close()
    except Exception as e:
        _log.warning("CVE deja vues illisibles (machine %s) : %s", machine_id, e)
        return set()


def _suit_remediations(machine_id: int, machine_name: str, detectees: set,
                       min_cvss: float, complet: bool) -> None:
    """Accorde `cve_remediation` avec ce que le scan vient de voir. Ne leve pas.

    ROUVRE toute remediation `resolved` dont la CVE est de nouveau detectee,
    meme par un scan incomplet : une CVE vue est vue. Sans cela elle gardait son
    badge « Resolu », sans suivi ni ticket possibles, et la conformite la
    comptait corrigee.

    RESOUT une remediation ouverte dont la CVE a disparu, seulement si le scan
    est COMPLET et pouvait la voir (audit 2026-11-24, BUG-PY-3) : une panne
    d'OpenCVE resolvait tout le parc, et un scan a 7.0 resolvait une remediation
    ouverte a 4.0. Le CVSS vient des findings deja enregistres pour la machine ;
    sans score connu, on ne sait pas si ce scan pouvait la voir : rien n'est resolu.
    """
    try:
        conn = mysql.connector.connect(**Config.DB_CONFIG)
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT id, cve_id, status FROM cve_remediation WHERE machine_id = %s "
                "AND status IN ('open','in_progress','resolved')", (machine_id,))
            suivies = cur.fetchall()

            a_rouvrir = [r['id'] for r in suivies
                         if r['status'] == 'resolved' and r['cve_id'] in detectees]
            for rid in a_rouvrir:
                cur.execute(
                    "UPDATE cve_remediation SET status = 'open', resolved_at = NULL, "
                    "resolution_note = CONCAT(IFNULL(resolution_note,''), ' [Rouverte : detectee de nouveau au scan du ', DATE_FORMAT(NOW(), '%%d/%%m/%%Y'), ']') "
                    "WHERE id = %s", (rid,))

            absentes = [r for r in suivies
                        if r['status'] != 'resolved' and r['cve_id'] not in detectees]
            a_resoudre = []
            if complet and absentes:
                noms = sorted({r['cve_id'] for r in absentes})
                fmt = ','.join(['%s'] * len(noms))
                # `fmt` ne contient que des placeholders `%s` : les valeurs
                # passent toutes en parametres.
                # nosemgrep: rw-sql-fstring-execute
                cur.execute(
                    "SELECT cve_id, MAX(cvss_score) AS cvss FROM cve_findings "
                    f"WHERE machine_id = %s AND cve_id IN ({fmt}) GROUP BY cve_id",
                    (machine_id, *noms))
                scores = {r['cve_id']: r['cvss'] for r in cur.fetchall()}
                a_resoudre = [r['id'] for r in absentes
                              if scores.get(r['cve_id']) is not None
                              and float(scores[r['cve_id']]) >= float(min_cvss)]
            for rid in a_resoudre:
                cur.execute(
                    "UPDATE cve_remediation SET status = 'resolved', resolved_at = NOW(), "
                    "resolution_note = CONCAT(IFNULL(resolution_note,''), ' [Auto-resolved: non detectee au scan du ', DATE_FORMAT(NOW(), '%%d/%%m/%%Y'), ']') "
                    "WHERE id = %s", (rid,))

            if a_rouvrir or a_resoudre:
                conn.commit()
                _log.info("Remediations CVE de %s : %d rouverte(s), %d resolue(s)",
                          machine_name, len(a_rouvrir), len(a_resoudre))
        finally:
            conn.close()
    except Exception as e:
        _log.warning("Suivi des remediations CVE non mis a jour (%s) : %s", machine_name, e)


# Causes rendues telles quelles au portail : connexion SSH (par NOM, comme
# routes.helpers : ssh_utils est simule dans les tests) et l'echec de dpkg-query
# que ce module formule lui-meme. Tout le reste reste au journal (audit n°2, L3-05).
_ERREURS_DITES = ('MachineInjoignable', 'CleHoteChangee', 'AuthenticationException',
                  'BadAuthenticationType', 'NoValidConnectionsError')


def _message_public(e) -> str:
    if type(e).__name__ in _ERREURS_DITES or str(e).startswith('dpkg-query a echoue'):
        return str(e)[:300]
    return 'Erreur interne pendant le scan (detail dans le journal du backend)'


# ────────────────────────────────────────────────────────────────────────────
# Persistance MySQL
# ────────────────────────────────────────────────────────────────────────────

def enregistre_tentative_echouee(machine_id: int, min_cvss: float) -> None:
    """Garde la trace d'un scan qui n'a RIEN pu lire (SSH, dpkg, erreur interne).

    Sans cette ligne, une machine dont tous les scans echouent restait « jamais
    scannee », ou gardait sa vieille date sans rien dire. Statut `failed` : elle
    ne devient jamais « le dernier scan ». Ne leve pas : l'echec d'origine prime.
    """
    try:
        _save_scan(machine_id, [], 0, min_cvss, status='failed')
    except Exception as e:
        _log.warning("Tentative de scan echouee non enregistree (machine %s) : %s",
                     machine_id, e)


def _save_scan(machine_id: int, findings: list[dict],
               packages_scanned: int, min_cvss: float,
               status: str = 'completed') -> int:
    """
    Persiste un scan CVE et ses findings dans la base de données MySQL.

    Insère une ligne dans ``cve_scans`` (compteurs par sévérité, statut 'completed' ou 'failed')
    puis insère tous les findings dans ``cve_findings`` via executemany.
    Les deux insertions sont commitées dans la même transaction.

    Args:
        machine_id       (int) : Identifiant de la machine scannée.
        findings         (list): Liste de dicts findings (package, version, cve_id,
                                 cvss, severity, summary).
        packages_scanned (int) : Nombre total de packages analysés.
        min_cvss         (float): Seuil CVSS utilisé lors du scan.
        status           (str)  : 'completed', ou 'failed' pour un scan
                                  INCOMPLET (source CVE en erreur, plafond de
                                  duree) : ses findings sont gardes, mais il ne
                                  devient pas « le dernier scan » de la machine.

    Returns:
        scan_id (int): Identifiant auto-incrémenté du scan inséré.

    Raises:
        mysql.connector.Error: En cas d'erreur d'insertion ou de connexion.
    """
    # Les compteurs du scan ignorent les CVE en liste blanche ; les lignes de
    # `cve_findings`, elles, sont toutes ecrites.
    from liste_blanche_cve import actifs
    comptes = actifs(findings)
    counts = {s: 0 for s in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')}
    for f in comptes:
        sev = f.get('severity', 'NONE')
        if sev in counts:
            counts[sev] += 1

    conn = mysql.connector.connect(**Config.DB_CONFIG)
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO cve_scans
                (machine_id, packages_scanned, cve_count,
                 critical_count, high_count, medium_count, low_count,
                 min_cvss, status)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, (machine_id, packages_scanned, len(comptes),
              counts['CRITICAL'], counts['HIGH'], counts['MEDIUM'], counts['LOW'],
              min_cvss, 'failed' if status == 'failed' else 'completed'))
        scan_id = cur.lastrowid

        if findings:
            insert_sql = """
                INSERT INTO cve_findings
                    (scan_id, machine_id, package_name, package_version,
                     cve_id, cvss_score, severity, summary,
                     epss_score, epss_percentile, kev, kev_date_added,
                     priority_score, priority_label)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            """
            for f in findings:
                cur.execute(insert_sql, (
                    scan_id, machine_id, f['package'], f['version'],
                    f['cve_id'], f['cvss'], f['severity'],
                    (f.get('summary') or '')[:300],
                    f.get('epss_score'), f.get('epss_percentile'),
                    1 if f.get('kev') else 0, f.get('kev_date_added'),
                    f.get('priority_score'), f.get('priority_label'),
                ))
        conn.commit()
        _log.info("Scan saved: scan_id=%s, machine_id=%s, findings=%d",
                  scan_id, machine_id, len(findings))
        return scan_id
    except Exception as e:
        _log.error("_save_scan FAILED machine_id=%s: %s", machine_id, e,
                   exc_info=True)
        raise
    finally:
        conn.close()


def get_last_scan_results(machine_id: int) -> dict | None:
    """
    Récupère les résultats du dernier scan CVE complété pour un serveur.

    Sélectionne le scan le plus récent avec status='completed' et charge
    tous ses findings triés par sévérité décroissante puis score CVSS décroissant.

    Args:
        machine_id (int): Identifiant de la machine en base.

    Returns:
        dict avec les clés :
            - scan     (dict) : Ligne de la table cve_scans.
            - findings (list) : Lignes de cve_findings pour ce scan.
        ou None si aucun scan complété n'existe pour cette machine.
    """
    conn = mysql.connector.connect(**Config.DB_CONFIG)
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT * FROM cve_scans
            WHERE machine_id = %s AND status = 'completed'
            ORDER BY scan_date DESC LIMIT 1
        """, (machine_id,))
        scan = cur.fetchone()
        if not scan:
            return None

        cur.execute("""
            SELECT package_name, package_version, cve_id,
                   cvss_score, severity, summary,
                   epss_score, epss_percentile, kev, kev_date_added,
                   priority_score, priority_label
            FROM cve_findings
            WHERE scan_id = %s
            ORDER BY
                kev DESC,
                priority_score DESC,
                FIELD(severity,'CRITICAL','HIGH','MEDIUM','LOW','NONE'),
                cvss_score DESC
        """, (scan['id'],))
        findings = cur.fetchall()

        return {
            'scan':     scan,
            'findings': findings,
        }
    finally:
        conn.close()


def get_scan_history(machine_id: int, limit: int = 10) -> list[dict]:
    """
    Retourne l'historique des scans CVE pour un serveur, du plus récent au plus ancien.

    Seules les colonnes résumées sont retournées (pas les findings individuels).

    Args:
        machine_id (int): Identifiant de la machine en base.
        limit      (int): Nombre maximum de scans à retourner (défaut : 10).

    Returns:
        list[dict] : Liste de dicts avec les colonnes id, scan_date, packages_scanned,
                     cve_count, critical_count, high_count, medium_count, low_count,
                     min_cvss, status. Vide si aucun scan trouvé.
    """
    conn = mysql.connector.connect(**Config.DB_CONFIG)
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT id, scan_date, packages_scanned, cve_count,
                   critical_count, high_count, medium_count, low_count,
                   min_cvss, status
            FROM cve_scans
            WHERE machine_id = %s
            ORDER BY scan_date DESC
            LIMIT %s
        """, (machine_id, limit))
        return cur.fetchall()
    finally:
        conn.close()
