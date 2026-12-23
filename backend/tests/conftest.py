"""
conftest.py - Banc partage de la suite backend.

══ GUIDE DE MIGRATION — A LIRE AVANT D'ECRIRE UN TEST ════════════════════════

Ce banc REFUSE PAR DEFAUT, comme la production. Rien n'est accorde
implicitement : un test declare ce qu'il accorde, et seulement cela.

1. LES COMPTES DU BANC. Trois comptes existent dans la base simulee :
       ADMIN_ID=1        role 2, actif, AUCUNE permission   (admin_headers)
       SUPERADMIN_ID=2   role 3, actif                      (superadmin_headers)
       UTILISATEUR_ID=10 role 1, actif, AUCUNE permission,  (user_headers)
                         AUCUNE machine
   Un `X-User-ID` inconnu est INTROUVABLE (identite (0, 0)) : tout refus suit.
   Le role 3 passe `require_permission` (contournement du code, pas du banc).

2. ACCORDER UNE PERMISSION, UNE MACHINE, UN ROLE.
       @pytest.mark.accorde('can_manage_fail2ban')            # a l'admin (defaut)
       @pytest.mark.accorde('can_scan_cve', a=UTILISATEUR_ID, machines=[3])
       @pytest.mark.accorde(a=UTILISATEUR_ID, machines=[3])   # machine seule
       pytestmark = pytest.mark.accorde('can_audit_ssh')     # tout le fichier
   ou, dans le corps du test, la fixture du meme nom :
       def test_x(client, admin_headers, mock_db, accorde):
           accorde('can_update_linux', temporaire=True)       # octroi temporaire
           accorde(a=UTILISATEUR_ID, role=2)                  # change le role
           accorde(a=UTILISATEUR_ID, actif=False)             # compte desactive
   Un nom de permission inconnu leve ValueError (pas de faute de frappe muette).
   Pour une GARDE, le temoin et la mutation doivent differer par UNE variable :
   meme compte, meme machine, avec puis sans `accorde(...)`.

3. LES CLES D'API. La table `api_keys` est VIDE par defaut : la cle du banc
   (`API_KEY`) passe par le repli d'amorcage (API_KEY_BOOTSTRAP=1, comme la CI).
   Pour eprouver la vraie validation :
       def test_y(client, mock_db, cle_api):
           cle_api('cle-revoquee', revoquee=True)
           cle_api('cle-etroite', portee=[r'^/cve'], createur=ADMIN_ID)
           cle_api(API_KEY, interne=True)      # la cle du portail, en base
   Des qu'une cle ACTIVE est en table, le repli est ferme : la cle du banc
   n'est acceptee que si elle y figure elle-meme.

4. LES MODULES NE SONT PLUS SIMULES. `ssh_utils`, `encryption`, `cve_scanner`,
   `webhooks`, `mail_utils`, `iptables_manager`, `db_backup`, `scheduler`,
   `ssh_key_manager`, `server_checks`, `db_migrate` sont les VRAIS modules.
   Seuls les effets de bord sont neutralises, a la FRONTIERE :
     - reseau : `socket.connect` vers IPv4/IPv6 leve `ReseauInterditEnTest`
       (OSError, errno ENETUNREACH : la meme chose qu'un conteneur sans reseau),
       la resolution DNS d'un NOM leve `socket.gaierror` (les litteraux IP
       restent resolus). Cela couvre paramiko (SSH), smtplib (courriel),
       requests/urllib (HTTP sortant). Chaque tentative est notee dans la
       fixture `tentatives_reseau` ;
     - MySQL : `mysql.connector.connect` leve InterfaceError 2003 hors
       `mock_db` (meme erreur qu'une base injoignable) ;
     - disque : `ssh_key_manager` pointe vers un dossier temporaire PROPRE A
       CHAQUE TEST, qui contient une vraie paire Ed25519 (fixture
       `cle_plateforme` = la cle publique) ; `db_backup.BACKUP_DIR` aussi ;
     - planificateur : `scheduler.start_scheduler` leve
       `PlanificateurInterditEnTest` (aucun fil d'arriere-plan en test).

5. SIMULER SSH. On ne simule pas paramiko : on remplace la SESSION au point
   ou la route l'a importee, comme avant :
       with patch('routes.fail2ban.ssh_session') as sess, \\
            patch('routes.fail2ban.execute_as_root', return_value=('', '', 0)):
   Un test qui oublie de simuler SSH ne part plus sur le reseau : il recoit
   l'erreur de connexion d'une machine injoignable.

6. TRANSITION. La fixture `acces_total_deprecie` rend EXACTEMENT l'ancien
   banc (toutes les permissions a tout le monde, acces machine lu dans
   `mock_cursor._results`, compte inconnu = role 1). Elle ne sert qu'a
   faire passer, le temps de les migrer, des tests ecrits contre l'ancien
   banc ; elle emet un DeprecationWarning. Ne pas l'employer dans un test neuf.
       pytestmark = pytest.mark.usefixtures('acces_total_deprecie')

7. PIEGE DES ANCIENS SIMULACRES. `sys.modules['db_backup'].list_backups
   .return_value = [...]` ne leve rien sur une VRAIE fonction : l'attribut est
   pose, sans effet, et le test passe pour une autre raison. Le banc le detecte
   et fait echouer le test (`ReglageDeSimulacreInerte`). Remplacer la fonction
   la ou elle est lue : `monkeypatch.setattr(routes.cve, 'scan_server', faux)`
   si la route l'a importee par son nom, `monkeypatch.setattr(db_backup,
   'list_backups', faux)` si elle l'importe a l'appel.
"""

import errno
import hashlib
import os
import shutil
import socket
import sys
import warnings
from collections import defaultdict

import pytest
from unittest.mock import patch

# ── Cle API de test ──────────────────────────────────────────────────────────
API_KEY = 'test-api-key-for-pytest'

# ── Variables d'environnement AVANT tout import du backend ───────────────────
os.environ['SECRET_KEY'] = 'a' * 64
os.environ['API_KEY'] = API_KEY
# La table `api_keys` est vide par defaut dans le banc : le repli d'amorcage
# (Config.API_KEY) doit etre ouvert, comme dans le job CI test-python. Un test
# qui veut eprouver la validation en base pose ses cles avec `cle_api`.
os.environ['API_KEY_BOOTSTRAP'] = '1'
os.environ.setdefault('DB_HOST', 'localhost')
os.environ.setdefault('DB_USER', 'test')
os.environ.setdefault('DB_PASSWORD', 'test')
os.environ.setdefault('DB_NAME', 'test_db')
os.environ.setdefault('DB_PORT', '3306')
os.environ.setdefault('ENCRYPTION_KEY', 'b' * 64)
os.environ.setdefault('DEBUG_MODE', 'false')

# Ajouter le dossier backend au path
backend_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)


# ══ FRONTIERE RESEAU ═════════════════════════════════════════════════════════
#
# Posee AVANT tout import du backend : aucun module ne peut ouvrir une
# connexion, meme a l'import. La CI a le reseau, le banc local non : sans
# cette barriere, un test qui oublie de simuler SSH attendrait 10 s une
# machine en CI et echouerait en 1 ms en local — deux verdicts pour un test.

class ReseauInterditEnTest(OSError):
    """Connexion IPv4/IPv6 tentee pendant un test (errno ENETUNREACH)."""


class PlanificateurInterditEnTest(RuntimeError):
    """`scheduler.start_scheduler` appele pendant un test."""


class ReglageDeSimulacreInerte(AssertionError):
    """Un test a pose `return_value` / `side_effect` sur une VRAIE fonction."""


# Les modules que l'ancien banc remplacait par des MagicMock : un test ecrit
# contre lui peut encore y poser des reglages de simulacre, sans effet.
_ANCIENS_SIMULACRES = ('db_migrate', 'ssh_key_manager', 'scheduler', 'encryption',
                       'ssh_utils', 'server_checks', 'db_backup', 'cve_scanner',
                       'mail_utils', 'webhooks', 'iptables_manager')
_ATTRIBUTS_DE_SIMULACRE = ('return_value', 'side_effect')


def _reglages_inertes():
    """Rend [(module.fonction, attribut)] et RETIRE ces attributs."""
    import types
    trouves = []
    for nom in _ANCIENS_SIMULACRES:
        module = sys.modules.get(nom)
        if module is None:
            continue
        for attr, valeur in list(vars(module).items()):
            if isinstance(valeur, types.FunctionType):
                for reglage in _ATTRIBUTS_DE_SIMULACRE:
                    if reglage in valeur.__dict__:
                        trouves.append((f'{nom}.{attr}', reglage))
                        del valeur.__dict__[reglage]
    return trouves


TENTATIVES_RESEAU = []

_connect_reel = socket.socket.connect
_connect_ex_reel = socket.socket.connect_ex
_getaddrinfo_reel = socket.getaddrinfo
_FAMILLES_RESEAU = (socket.AF_INET, socket.AF_INET6)


def _connect_garde(self, adresse):
    if self.family in _FAMILLES_RESEAU:
        TENTATIVES_RESEAU.append(('connect', adresse))
        raise ReseauInterditEnTest(errno.ENETUNREACH,
                                   f'connexion reseau interdite en test : {adresse!r}')
    return _connect_reel(self, adresse)


def _connect_ex_garde(self, adresse):
    if self.family in _FAMILLES_RESEAU:
        TENTATIVES_RESEAU.append(('connect_ex', adresse))
        return errno.ENETUNREACH
    return _connect_ex_reel(self, adresse)


def _getaddrinfo_garde(host, port, family=0, type=0, proto=0, flags=0):
    # Litteraux IP (y compris les formes que glibc lit comme des adresses :
    # « 2130706433 », « 0177.0.0.1 ») et localhost : resolus sans reseau,
    # exactement comme dans un conteneur `--network none`.
    if host is None or host in ('localhost', b'localhost'):
        return _getaddrinfo_reel(host, port, family, type, proto, flags)
    try:
        return _getaddrinfo_reel(host, port, family, type, proto,
                                 flags | socket.AI_NUMERICHOST)
    except socket.gaierror:
        TENTATIVES_RESEAU.append(('dns', host))
        raise socket.gaierror(socket.EAI_NONAME,
                              f'resolution DNS interdite en test : {host!r}')


socket.socket.connect = _connect_garde
socket.socket.connect_ex = _connect_ex_garde
socket.getaddrinfo = _getaddrinfo_garde

# ══ FRONTIERE MYSQL ══════════════════════════════════════════════════════════
#
# Hors `mock_db`, une connexion a la base echoue comme une base injoignable.
# (Le connecteur C ne passe pas par `socket` : il faut le garder ici aussi.)
import mysql.connector  # noqa: E402
from mysql.connector import errors as _mysql_errors  # noqa: E402


def _mysql_interdit(*args, **kwargs):
    TENTATIVES_RESEAU.append(('mysql', kwargs.get('host')))
    raise _mysql_errors.InterfaceError(
        msg="Can't connect to MySQL server (base reelle interdite en test)", errno=2003)


mysql.connector.connect = _mysql_interdit


# ── Forcer Config.API_KEY AVANT import des routes ────────────────────────────
from config import Config  # noqa: E402
Config.API_KEY = API_KEY


# ══ BASE D'IDENTITES SIMULEE ═════════════════════════════════════════════════

ADMIN_ID = 1
SUPERADMIN_ID = 2
UTILISATEUR_ID = 10
_NOMS_DE_COMPTES = {'admin': ADMIN_ID, 'superadmin': SUPERADMIN_ID,
                    'utilisateur': UTILISATEUR_ID, 'user': UTILISATEUR_ID}

# Colonnes de la table `permissions` (mysql/init.sql + migrations).
PERMISSIONS = (
    'can_deploy_keys', 'can_update_linux', 'can_manage_iptables',
    'can_admin_portal', 'can_scan_cve', 'can_manage_remote_users',
    'can_manage_platform_key', 'can_view_compliance', 'can_manage_backups',
    'can_schedule_cve', 'can_manage_fail2ban', 'can_manage_services',
    'can_audit_ssh', 'can_manage_supervision', 'can_manage_bashrc',
    'can_manage_graylog', 'can_manage_wazuh', 'can_manage_api_keys',
)


def _compte(a):
    if isinstance(a, str):
        if a not in _NOMS_DE_COMPTES:
            raise ValueError(f'compte inconnu du banc : {a!r}')
        return _NOMS_DE_COMPTES[a]
    return int(a)


class BaseSimulee:
    """Etat des tables d'identite que lit `MockCursor` : users, permissions,
    temporary_permissions, user_machine_access, api_keys.

    Par defaut : trois comptes, aucune permission, aucune machine, aucune cle.
    `laxiste=True` est l'ANCIEN banc (fixture `acces_total_deprecie`)."""

    def __init__(self):
        self.comptes = {
            ADMIN_ID: {'role_id': 2, 'active': 1},
            SUPERADMIN_ID: {'role_id': 3, 'active': 1},
            UTILISATEUR_ID: {'role_id': 1, 'active': 1},
        }
        self.permissions = defaultdict(set)
        self.temporaires = defaultdict(set)
        self.machines = defaultdict(set)
        self.cles_api = []
        self.laxiste = False

    def accorde(self, *permissions, a=ADMIN_ID, machines=(), role=None,
                actif=None, temporaire=False):
        """Accorde au compte `a` des permissions et/ou des machines, ou change
        son role / son etat. Cree le compte s'il n'existe pas (role 1 actif)."""
        uid = _compte(a)
        inconnues = [p for p in permissions if p not in PERMISSIONS]
        if inconnues:
            raise ValueError(f'permission(s) inconnue(s) du schema : {inconnues}')
        compte = self.comptes.setdefault(uid, {'role_id': 1, 'active': 1})
        if role is not None:
            compte['role_id'] = int(role)
        if actif is not None:
            compte['active'] = 1 if actif else 0
        (self.temporaires if temporaire else self.permissions)[uid].update(permissions)
        self.machines[uid].update(int(m) for m in machines)
        return uid

    def cle_api(self, valeur=API_KEY, *, revoquee=False, portee=None,
                createur=None, interne=False, nom=None):
        """Insere une ligne dans `api_keys`. `portee` : liste de motifs (regex)
        ou chaine brute deja serialisee (pour eprouver un scope corrompu)."""
        import json
        if portee is not None and not isinstance(portee, str):
            portee = json.dumps(list(portee))
        ligne = {
            'id': len(self.cles_api) + 1,
            'name': nom or f'cle-{len(self.cles_api) + 1}',
            'key_hash': hashlib.sha256(valeur.encode('utf-8')).hexdigest(),
            'scope_json': portee,
            'revoked_at': '2026-01-01 00:00:00' if revoquee else None,
            # Sans precision, une cle d'utilisateur a un createur vivant : c'est la
            # forme que l'ecran produit, et la seule que le backend accepte.
            'created_by': createur if createur is not None or interne else ADMIN_ID,
            'auto_generated': 1 if interne else 0,
        }
        self.cles_api.append(ligne)
        return ligne


_BASE = BaseSimulee()


class MockCursor:
    """Curseur MySQL factice configurable par test.

    Les requetes d'IDENTITE (users, permissions, temporary_permissions,
    user_machine_access, api_keys) sont repondues depuis la `BaseSimulee` du
    test : refus par defaut. Toute autre requete rend `_results` (fetchall) ou
    `_results[0]` (fetchone), comme avant. `requetes` retient TOUTES les
    requetes executees, `_last_query` la derniere (en minuscules)."""
    _USERS = {ADMIN_ID: 2, SUPERADMIN_ID: 3, UTILISATEUR_ID: 1}

    def __init__(self):
        self.rowcount = 1
        self._results = []
        self._description = None
        self._last_query = ''
        self._last_params = None
        self.requetes = []

    def execute(self, query, params=None):
        self._last_query = (query or '').lower()
        self._last_params = params
        self.requetes.append((query, params))

    def _param(self, i, defaut=0):
        try:
            return self._last_params[i]
        except (TypeError, IndexError, KeyError):
            return defaut

    def fetchone(self):
        q = self._last_query
        base = _BASE
        # Le journal d'audit relit sa tete en TUPLES : ici un journal vide, jamais
        # `_results`, dont les lignes sont des dictionnaires.
        if 'from audit_chain_settings' in q or 'from user_logs_anchors' in q \
                or ('self_hash' in q and 'from user_logs' in q):
            return None
        # ══ LE COMPTAGE DES APPROBATEURS PASSE EN PREMIER, ET IL LE FAUT ═════
        # `approvals.gate()` fait `SELECT COUNT(*) AS n FROM users u LEFT JOIN
        # permissions p ...` : la requete contient `from users` ET `role_id`, et
        # tomberait dans la branche d'identite juste en dessous, qui rend une
        # AUTRE reponse (sans 'n'). Ici le compte est CALCULE depuis la base :
        # comptes actifs, autres que le demandeur, role >= seuil ou portant
        # `can_admin_portal`. Un test du cas « aucun approbateur » pose son
        # propre curseur (test_approbation_quatre_yeux.py) ou desactive les
        # comptes avec `accorde(a=..., actif=False)`.
        if 'count(*) as n' in q and 'from users' in q:
            if base.laxiste:
                return {'n': 1}
            demandeur = int(self._param(0) or 0)
            seuil = int(self._param(1, 3) or 3)
            n = sum(1 for uid, c in base.comptes.items()
                    if c['active'] and uid != demandeur
                    and (c['role_id'] >= seuil or 'can_admin_portal' in base.permissions[uid]))
            return {'n': n}
        # SELECT id, role_id, active FROM users WHERE id = %s
        if 'from users' in q and 'role_id' in q:
            try:
                uid = int(self._param(0))
            except (TypeError, ValueError):
                uid = 0
            compte = base.comptes.get(uid)
            if compte is None:
                if not base.laxiste:
                    return None        # compte introuvable -> identite (0, 0)
                compte = {'role_id': 1, 'active': 1}
            return {'id': uid, 'role_id': compte['role_id'], 'active': compte['active']}
        # SELECT * FROM permissions WHERE user_id = %s
        if 'from permissions' in q:
            uid = self._param(0)
            try:
                uid = int(uid)
            except (TypeError, ValueError):
                uid = 0
            if base.laxiste:
                accordees = set(PERMISSIONS)
            else:
                accordees = base.permissions.get(uid, set())
            ligne = {'user_id': uid}
            ligne.update({p: (1 if p in accordees else 0) for p in PERMISSIONS})
            return ligne
        # SELECT 1 FROM user_machine_access WHERE user_id = %s AND machine_id = %s
        if 'from user_machine_access' in q and q.lstrip().startswith('select 1') \
                and not base.laxiste:
            try:
                uid, mid = int(self._param(0)), int(self._param(1))
            except (TypeError, ValueError):
                return None
            return (1,) if mid in base.machines.get(uid, ()) else None
        # api_keys : comptage des cles actives, puis recherche par empreinte
        if 'from api_keys' in q and 'count' in q:
            return {'cnt': sum(1 for c in base.cles_api if not c['revoked_at'])}
        if 'from api_keys' in q and 'key_hash' in q:
            empreinte = self._param(0)
            lignes = [c for c in base.cles_api if c['key_hash'] == empreinte]
            # ORDER BY (revoked_at IS NULL) ASC, id DESC : la revocation l'emporte
            lignes.sort(key=lambda c: (c['revoked_at'] is None, -c['id']))
            return dict(lignes[0]) if lignes else None
        return self._results[0] if self._results else None

    def fetchall(self):
        q = self._last_query
        if 'from temporary_permissions' in q and not _BASE.laxiste:
            try:
                uid = int(self._param(0))
            except (TypeError, ValueError):
                return []
            return [{'permission': p} for p in sorted(_BASE.temporaires.get(uid, ()))]
        return self._results

    def close(self):
        pass

    @property
    def lastrowid(self):
        return 1


class MockConnection:
    """Connexion MySQL factice."""
    def __init__(self):
        self._cursor = MockCursor()

    def cursor(self, dictionary=False):
        return self._cursor

    def start_transaction(self, **kwargs):
        pass

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def pytest_configure(config):
    config.addinivalue_line(
        'markers',
        "accorde(*permissions, a=ADMIN_ID, machines=(), role=None, actif=None, "
        "temporaire=False): accorde des droits dans la base simulee (voir conftest.py)")


# ══ FIXTURES DU BANC ═════════════════════════════════════════════════════════

@pytest.fixture(scope='session')
def _cle_plateforme_session(tmp_path_factory):
    """Une vraie paire Ed25519, generee une fois par le VRAI ssh_key_manager."""
    import ssh_key_manager as skm
    dossier = tmp_path_factory.mktemp('plateforme-session')
    with patch.multiple(skm, PLATFORM_SSH_DIR=dossier,
                        PRIVATE_KEY_PATH=dossier / 'rootwarden_ed25519',
                        PUBLIC_KEY_PATH=dossier / 'rootwarden_ed25519.pub',
                        ARCHIVE_DIR=dossier / 'archive'):
        skm.generate_platform_key()
    return dossier


@pytest.fixture(autouse=True)
def base_simulee(request, monkeypatch, tmp_path_factory, _cle_plateforme_session):
    """Base d'identites du test (refus par defaut) + frontieres disque et
    planificateur. Applique les marqueurs `accorde`."""
    global _BASE
    _BASE = BaseSimulee()
    for marqueur in reversed(list(request.node.iter_markers('accorde'))):
        _BASE.accorde(*marqueur.args, **marqueur.kwargs)
    del TENTATIVES_RESEAU[:]

    # Disque : la cle plateforme et les sauvegardes vivent dans un dossier
    # propre au test (une rotation ne fuit pas dans le test suivant).
    import ssh_key_manager as skm
    import db_backup
    import scheduler
    dossier = tmp_path_factory.mktemp('banc')
    plateforme = dossier / 'platform_ssh'
    shutil.copytree(_cle_plateforme_session, plateforme)
    monkeypatch.setattr(skm, 'PLATFORM_SSH_DIR', plateforme)
    monkeypatch.setattr(skm, 'PRIVATE_KEY_PATH', plateforme / 'rootwarden_ed25519')
    monkeypatch.setattr(skm, 'PUBLIC_KEY_PATH', plateforme / 'rootwarden_ed25519.pub')
    monkeypatch.setattr(skm, 'ARCHIVE_DIR', plateforme / 'archive')
    monkeypatch.setattr(db_backup, 'BACKUP_DIR', dossier / 'backups')

    def _planificateur_interdit(*a, **k):
        raise PlanificateurInterditEnTest('start_scheduler interdit en test')
    monkeypatch.setattr(scheduler, 'start_scheduler', _planificateur_interdit)
    yield _BASE
    _BASE = BaseSimulee()
    inertes = _reglages_inertes()
    if inertes:
        raise ReglageDeSimulacreInerte(
            f'reglage(s) de simulacre pose(s) sur de VRAIES fonctions, sans effet : {inertes}. '
            'Remplacer la fonction avec monkeypatch.setattr la ou la route la lit '
            '(voir le guide en tete de conftest.py, point 7).')


@pytest.fixture
def accorde(base_simulee):
    """`accorde('can_x', a=ADMIN_ID, machines=[...], role=..., actif=..., temporaire=...)`."""
    return base_simulee.accorde


@pytest.fixture
def cle_api(base_simulee):
    """`cle_api(valeur, revoquee=, portee=, createur=, interne=, nom=)` : une ligne api_keys."""
    return base_simulee.cle_api


@pytest.fixture
def cle_plateforme():
    """La cle publique plateforme du test (vraie paire Ed25519)."""
    import ssh_key_manager as skm
    return skm.get_platform_public_key()


@pytest.fixture
def tentatives_reseau():
    """Liste des connexions / resolutions bloquees pendant le test."""
    return TENTATIVES_RESEAU


@pytest.fixture
def acces_total_deprecie(base_simulee):
    """DEPRECIE — l'ancien banc : toutes les permissions a tous les comptes,
    acces machine lu dans `mock_cursor._results`, compte inconnu = role 1.
    Reserve a la transition de tests ecrits contre l'ancien banc."""
    warnings.warn("acces_total_deprecie : declarer les droits avec "
                  "@pytest.mark.accorde(...) (voir conftest.py)",
                  DeprecationWarning, stacklevel=2)
    base_simulee.laxiste = True
    return base_simulee


@pytest.fixture
def mock_db():
    """Retourne un MockConnection configurable.
    Patche mysql.connector.connect pour que get_db_connection() retourne le mock
    quel que soit le module qui l'a importe. Les requetes d'identite lisent la
    `BaseSimulee` du test (refus par defaut, voir le guide en tete)."""
    conn = MockConnection()
    with patch('mysql.connector.connect', return_value=conn):
        yield conn


@pytest.fixture
def mock_cursor(mock_db):
    """Raccourci pour acceder au curseur du mock_db."""
    return mock_db._cursor


# ── Application Flask ────────────────────────────────────────────────────────

@pytest.fixture(scope='session')
def app():
    """Cree l'application Flask de test avec tous les Blueprints."""
    from flask import Flask
    from routes.monitoring import bp as monitoring_bp
    from routes.admin import bp as admin_bp
    from routes.ssh import bp as ssh_bp
    from routes.cve import bp as cve_bp
    from routes.iptables import bp as iptables_bp
    from routes.updates import bp as updates_bp
    from routes.supervision import bp as supervision_bp
    # Blueprints des features v1.24+ (gouvernance/observabilite) : les enregistrer
    # permet de tester leurs routes (roles, validations) au niveau HTTP.
    from routes.tickets import bp as tickets_bp
    from routes.search import bp as search_bp
    from routes.approvals import bp as approvals_bp
    from routes.maintenance import bp as maintenance_bp
    from routes.groups import bp as groups_bp
    from routes.tasks import bp as tasks_bp
    from routes.commandlog import bp as commandlog_bp
    from routes.docker import bp as docker_bp
    from routes.drift import bp as drift_bp
    from routes.ssh_audit import bp as ssh_audit_bp
    from routes.graylog import bp as graylog_bp

    from dates_json import installe as installe_dates_json
    test_app = Flask(__name__)
    test_app.config['TESTING'] = True
    installe_dates_json(test_app)  # comme server.py

    for _bp in (monitoring_bp, admin_bp, ssh_bp, cve_bp, iptables_bp, updates_bp,
                supervision_bp, tickets_bp, search_bp, approvals_bp, maintenance_bp,
                groups_bp, tasks_bp, commandlog_bp, docker_bp, drift_bp, ssh_audit_bp,
                graylog_bp):
        test_app.register_blueprint(_bp)

    return test_app


@pytest.fixture
def client(app):
    """Client HTTP de test Flask."""
    return app.test_client()


# ── Headers pre-configures ───────────────────────────────────────────────────
# `X-User-Role` est IGNORE par le backend (le role est relu en base) : il reste
# dans les en-tetes pour la lisibilite, pas pour l'effet.

@pytest.fixture
def api_headers():
    """Headers avec API key uniquement (pas d'identite utilisateur)."""
    return {'X-API-KEY': API_KEY, 'Content-Type': 'application/json'}


@pytest.fixture
def user_headers():
    """Headers pour un utilisateur standard (role=1, user_id=10)."""
    return {
        'X-API-KEY': API_KEY,
        'Content-Type': 'application/json',
        'X-User-ID': str(UTILISATEUR_ID),
        'X-User-Role': '1',
    }


@pytest.fixture
def admin_headers():
    """Headers pour un admin (role=2, user_id=1)."""
    return {
        'X-API-KEY': API_KEY,
        'Content-Type': 'application/json',
        'X-User-ID': str(ADMIN_ID),
        'X-User-Role': '2',
    }


@pytest.fixture
def superadmin_headers():
    """Headers pour un superadmin (role=3, user_id=2)."""
    return {
        'X-API-KEY': API_KEY,
        'Content-Type': 'application/json',
        'X-User-ID': str(SUPERADMIN_ID),
        'X-User-Role': '3',
    }
