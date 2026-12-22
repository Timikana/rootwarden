"""
banc_droits.py - Une base factice dont les DROITS varient (audit n°2, L3-06 / TST-14).

Le `MockCursor` de conftest accorde TOUTES les permissions a tout le monde et voit
la table `api_keys` VIDE : une garde d'acces qui disparait n'y change rien. Ce banc
rend ce qu'on lui donne — un compte par role, des permissions choisies, des cles
d'API (revoquees ou non, a scope ou non), des acces machine — pour qu'un test
puisse faire varier UNE variable a la fois.

Il n'est pas un test (pas de prefixe `test_`) : les fichiers de test l'importent.
"""
import hashlib
from contextlib import contextmanager
from unittest.mock import patch

TOUTES = (
    'can_deploy_keys', 'can_update_linux', 'can_manage_iptables', 'can_admin_portal',
    'can_scan_cve', 'can_manage_remote_users', 'can_manage_platform_key',
    'can_view_compliance', 'can_manage_backups', 'can_schedule_cve',
    'can_manage_fail2ban', 'can_manage_services', 'can_audit_ssh',
    'can_manage_supervision', 'can_manage_bashrc', 'can_manage_graylog',
    'can_manage_wazuh', 'can_manage_api_keys',
)


def empreinte(cle):
    return hashlib.sha256(cle.encode('utf-8')).hexdigest()


class CurseurBanc:
    def __init__(self, banc):
        self.banc = banc
        self.rowcount = 1
        self.lastrowid = 1
        self._q, self._p = '', ()
        self.with_rows = False

    def execute(self, sql, params=None):
        self._q, self._p = ' '.join((sql or '').split()).lower(), tuple(params or ())
        self.banc.requetes.append((self._q, self._p))
        motif = self.banc.leve_sur
        exc = RuntimeError('panne simulee')
        if isinstance(motif, tuple):
            motif, exc = motif
        if motif and motif in self._q:
            raise exc

    def fetchone(self):
        q, p, b = self._q, self._p, self.banc
        if 'count(*) as n' in q:
            return {'n': 1}
        if 'from api_keys' in q and 'count' in q:
            return {'cnt': sum(1 for k in b.cles if not k.get('revoked_at'))}
        if 'from api_keys' in q and 'key_hash' in q:
            lignes = [k for k in b.cles if k['key_hash'] == p[0]]
            # ORDER BY (revoked_at IS NULL) ASC, id DESC : la revocation d'abord.
            lignes.sort(key=lambda k: (k.get('revoked_at') is None, -k['id']))
            return dict(lignes[0]) if lignes else None
        if 'from users' in q and 'role_id' in q:
            uid = int(p[0]) if p else 0
            if uid not in b.comptes:
                return None
            role, actif = b.comptes[uid]
            return {'id': uid, 'role_id': role, 'active': 1 if actif else 0}
        if 'from permissions' in q:
            uid = int(p[0]) if p else 0
            accordees = b.permissions.get(uid, ())
            return {'user_id': uid, **{n: (1 if n in accordees else 0) for n in TOUTES}}
        if 'from user_machine_access' in q:
            return (1,) if (int(p[0]), int(p[1])) in b.acces else None
        if 'from update_exec_tokens' in q:
            return b.jeton
        lignes = b.reponse(q)
        if lignes is not None:
            return lignes[0] if lignes else None
        return b.resultats[0] if b.resultats else None

    def fetchall(self):
        q, p, b = self._q, self._p, self.banc
        if 'from temporary_permissions' in q:
            return [{'permission': n} for n in b.temporaires.get(int(p[0]), ())]
        lignes = b.reponse(q)
        if lignes is not None:
            return list(lignes)
        return list(b.resultats)

    def close(self):
        pass


class Banc:
    """comptes {uid: (role, actif)}, permissions {uid: {noms}}, acces {(uid, mid)},
    cles [lignes api_keys], temporaires {uid: [noms]}, jeton (ligne update_exec_tokens),
    leve_sur : motif SQL (minuscules) qui leve, ou (motif, exception) ;
    reponses {motif SQL en minuscules: [lignes]} pour les autres requetes."""

    def __init__(self, comptes=None, permissions=None, acces=(), cles=(), temporaires=None,
                 resultats=(), jeton=None, leve_sur=None, reponses=None):
        self.comptes = dict(comptes or {})
        self.permissions = {k: set(v) for k, v in (permissions or {}).items()}
        self.acces = set(acces)
        self.cles = [dict(c) for c in cles]
        self.temporaires = dict(temporaires or {})
        self.resultats = list(resultats)
        self.jeton = jeton
        self.leve_sur = leve_sur
        self.reponses = dict(reponses or {})
        self.requetes = []
        self.commits = 0

    def reponse(self, q):
        """Lignes de la premiere entree de `reponses` dont le motif est dans q."""
        for motif, lignes in self.reponses.items():
            if motif in q:
                return lignes
        return None

    # connexion
    def cursor(self, dictionary=False, **k):
        return CurseurBanc(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    @contextmanager
    def branche(self):
        with patch('mysql.connector.connect', return_value=self):
            yield self


def cle(ident, valeur, revoquee=False, scope=None, createur=None, interne=False):
    return {'id': ident, 'name': f'cle-{ident}', 'key_hash': empreinte(valeur),
            'scope_json': scope, 'revoked_at': '2026-01-01' if revoquee else None,
            'created_by': createur, 'auto_generated': 1 if interne else 0}


def entetes(cle_api, uid=None):
    h = {'X-API-KEY': cle_api, 'Content-Type': 'application/json'}
    if uid is not None:
        h['X-User-ID'] = str(uid)
    return h
