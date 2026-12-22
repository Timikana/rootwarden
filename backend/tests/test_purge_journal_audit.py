"""
`scheduler._purge_old_logs` ne rompt plus la chaine du journal d'audit.

Audit n°2, L8-04 : la purge supprimait les lignes anciennes de `user_logs`, et
la chaine etait declaree rompue pour toujours apres la premiere purge. Le meme
interrupteur (`LOG_RETENTION_DAYS`) commandait aussi les sessions et les jetons
de reinitialisation : on ne pouvait garder l'un sans l'autre. Et une valeur mal
formee (`'30j'`) levait hors de tout `try` (L3-03).

Le vrai `scheduler` est charge (conftest le remplace), sur la base SQLite de
`test_audit_chain.py`.
"""
import importlib
import sqlite3
import sys
from datetime import datetime, timedelta, timezone

import pytest

from tests.test_audit_chain import _CLE, _Connexion, _depuis_unix, _lignes, _verifie, base  # noqa: F401


@pytest.fixture
def sched(monkeypatch, base):  # noqa: F811
    monkeypatch.setenv('AUDIT_HMAC_KEY', _CLE)
    monkeypatch.delenv('SECRET_KEY', raising=False)
    for nom in ('LOG_RETENTION_DAYS', 'AUDIT_LOG_RETENTION_DAYS'):
        monkeypatch.delenv(nom, raising=False)
    sys.modules.pop('audit_chain', None)
    importlib.import_module('audit_chain')._cle_cache = None
    sauve = sys.modules.pop('scheduler', None)
    try:
        reel = importlib.import_module('scheduler')
        reel._leader_conn = None
        monkeypatch.setattr(reel, '_get_db', lambda: _Connexion(base))
        yield reel
    finally:
        sys.modules['scheduler'] = sauve if sauve is not None else reel
        sys.modules.pop('audit_chain', None)


def _remplit(chemin, monkeypatch):
    """Dix jours de journal (un geste par jour) et un historique de connexion."""
    import audit_chain
    maintenant = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
    for k in range(10, 0, -1):
        quand = int((maintenant - timedelta(days=k)).timestamp())
        monkeypatch.setattr(audit_chain.time, 'time', lambda q=quand: q)
        assert audit_chain.journalise(7, f'il y a {k} jours')
    c = sqlite3.connect(chemin)
    c.executemany('INSERT INTO login_history (created_at) VALUES (?)',
                  [((maintenant - timedelta(days=k)).strftime('%Y-%m-%d %H:%M:%S'),) for k in (9, 1)])
    c.commit()
    c.close()


def _compte(chemin, table):
    c = sqlite3.connect(chemin)
    try:
        return c.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0]
    finally:
        c.close()


def test_la_purge_garde_la_chaine_verifiable(sched, base, monkeypatch):  # noqa: F811
    _remplit(base, monkeypatch)
    monkeypatch.setenv('LOG_RETENTION_DAYS', '5')

    sched._purge_old_logs()

    restantes = _lignes(base)
    assert 3 <= len(restantes) <= 6, 'les lignes anciennes sont parties'
    assert _compte(base, 'user_logs_anchors') == 1
    assert _verifie(base) == (True, None), 'la chaine purgee reste integre'
    assert _compte(base, 'login_history') == 1


def test_AUDIT_LOG_RETENTION_DAYS_zero_garde_le_journal_et_purge_le_reste(sched, base, monkeypatch):  # noqa: F811
    _remplit(base, monkeypatch)
    monkeypatch.setenv('LOG_RETENTION_DAYS', '5')
    monkeypatch.setenv('AUDIT_LOG_RETENTION_DAYS', '0')

    sched._purge_old_logs()

    assert len(_lignes(base)) == 10, 'le journal d audit est garde'
    assert _compte(base, 'login_history') == 1, 'l historique de connexion est purge'


def test_une_retention_mal_formee_ne_leve_pas(sched, base, monkeypatch, caplog):  # noqa: F811
    _remplit(base, monkeypatch)
    monkeypatch.setenv('LOG_RETENTION_DAYS', '30j')

    sched._purge_old_logs()   # levait ValueError hors de tout try (L3-03)

    assert len(_lignes(base)) == 10
    assert any('illisible' in r.getMessage() for r in caplog.records)


def test_les_jetons_expires_sont_purges_meme_sans_retention(sched, monkeypatch):
    """Les etats perimes ne dependent plus de LOG_RETENTION_DAYS."""
    vus = []

    class _Cur:
        rowcount = 0

        def execute(self, sql, params=None):
            vus.append(' '.join(sql.split()))

        def fetchone(self):
            return None

    class _Base:
        def cursor(self, *a, **k):
            return _Cur()

        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(sched, '_get_db', lambda: _Base())
    sched._purge_old_logs()

    assert any(s.startswith('DELETE FROM password_reset_tokens') for s in vus)
    assert any(s.startswith('DELETE FROM active_sessions') for s in vus)
    assert not any('user_logs' in s for s in vus), 'retention 0 : le journal n est pas touche'
