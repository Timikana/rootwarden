"""
Fiabilite du scheduler — audit 2026-11-24 (BUG-PY-6, 13, 14, 15, 16, 17).

Le vrai module `scheduler` est importe (conftest.py le remplace par une
doublure) ; la base est un faux minimal qui repond selon la requete.
"""
import importlib
import importlib.util
import pathlib
import sys
import types
from datetime import date

import pytest

_BACKEND = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def sched():
    saved = sys.modules.pop('scheduler', None)
    try:
        real = importlib.import_module('scheduler')
        real._leader_conn = None
        yield real
    finally:
        sys.modules['scheduler'] = saved if saved is not None else real


class _Base:
    """Faux MySQL : `repond(sql, params)` decide de ce que rend la requete."""

    def __init__(self, repond):
        self.repond, self.requetes, self.commits = repond, [], 0

    def __call__(self):          # remplace _get_db
        return self

    def cursor(self, *a, **k):
        base = self

        class _Cur:
            rowcount = 0

            def execute(self, sql, params=None):
                sql = ' '.join(sql.split())
                base.requetes.append((sql, params))
                self._rendu = base.repond(sql, params) or []
                self.rowcount = len(self._rendu) if isinstance(self._rendu, list) else 0

            def fetchall(self):
                return self._rendu if isinstance(self._rendu, list) else []

            def fetchone(self):
                r = self.fetchall()
                return r[0] if r else None
        return _Cur()

    def commit(self):
        self.commits += 1

    def close(self):
        pass


# ── BUG-PY-6 : courriel d'expiration de mot de passe ────────────────────────

def _vrai_mail_utils():
    spec = importlib.util.spec_from_file_location('mail_utils', _BACKEND / 'mail_utils.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_courriel_d_expiration_envoye_une_fois_par_jour(sched, monkeypatch):
    mu = _vrai_mail_utils()
    envoyes = []
    monkeypatch.setattr(mu, '_envoie_smtp', lambda dest, msg: envoyes.append((dest, msg['Subject'])))
    for k, v in {'MAIL_ENABLED': True, 'MAIL_FROM': 'noreply@example.com',
                 'MAIL_SMTP_HOST': 'smtp.example.com'}.items():
        monkeypatch.setattr(mu.Config, k, v, raising=False)
    monkeypatch.setitem(sys.modules, 'mail_utils', mu)
    monkeypatch.setenv('MAIL_ENABLED', 'true')

    notifiees = set()   # (user_id, jour) : la table notifications du faux
    faux_notify = types.ModuleType('notify')
    faux_notify.notify = lambda user_id, type, title, message, link=None: \
        notifiees.add((user_id, date.today()))
    monkeypatch.setitem(sys.modules, 'notify', faux_notify)

    def repond(sql, params):
        if 'FROM users u' in sql and 'password_expires_at' in sql:
            return [{'id': 5, 'name': 'alice', 'email': 'alice@example.com',
                     'password_expires_at': '2026-12-20', 'days_left': 3}]
        if 'FROM notifications' in sql:
            return [(1,)] if (params[0], date.today()) in notifiees else []
        return []
    monkeypatch.setattr(sched, '_get_db', _Base(repond))

    # Une journee de passages horaires. Le bloc horaire appelait AUSSI
    # `_check_password_expiry_notifications` (le courriel) : on l'appelle s'il
    # existe encore, pour mesurer le comportement d'avant comme celui d'apres.
    for _ in range(24):
        for nom in ('_check_password_expiry_notifications', '_check_password_expiry_in_app'):
            if hasattr(sched, nom):
                getattr(sched, nom)()

    assert [d for d, _ in envoyes] == [['alice@example.com']], envoyes
    assert 'expire dans 3 jour' in envoyes[0][1]
