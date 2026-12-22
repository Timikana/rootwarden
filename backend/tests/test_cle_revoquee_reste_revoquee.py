"""
test_cle_revoquee_reste_revoquee.py - FRT-9 (audit 2026-11-24).

1. `bootstrap_legacy_api_key` ne comptait que les cles ACTIVES : une cle
   d'environnement REVOQUEE etait reinseree a chaque redemarrage, contre la
   docstring du module (« on ne ressuscite jamais une cle revoquee »).
2. `_validate_api_key_from_db` faisait `WHERE key_hash=%s LIMIT 1` sans
   `ORDER BY` sur un index non unique : avec une ligne revoquee et une ligne
   active de meme hachage, le verdict dependait du plan d'execution.
"""
import sqlite3
from unittest.mock import patch

import pytest


class _Curseur:
    """Repond aux trois comptages du bootstrap selon leur clause."""

    def __init__(self, actives, revoquees):
        self.actives = actives
        self.revoquees = revoquees
        self.requetes = []
        self.rowcount = 1
        self._derniere = ''

    def execute(self, sql, params=None):
        self._derniere = ' '.join(sql.split())
        self.requetes.append(self._derniere)

    def fetchone(self):
        if 'revoked_at IS NULL' in self._derniere:
            return (self.actives,)
        if 'revoked_at IS NOT NULL' in self._derniere:
            return (self.revoquees,)
        return (self.actives + self.revoquees,)

    @property
    def insertions(self):
        return [r for r in self.requetes if r.startswith('INSERT')]


class _Connexion:
    def __init__(self, curseur):
        self.curseur = curseur

    def cursor(self, dictionary=False):
        return self.curseur

    def commit(self):
        pass

    def close(self):
        pass


def _amorce(actives, revoquees):
    import bootstrap_api_key
    curseur = _Curseur(actives, revoquees)
    with patch('routes.helpers.get_db_connection', return_value=_Connexion(curseur)):
        bootstrap_api_key.bootstrap_legacy_api_key()
    return curseur


def test_une_cle_REVOQUEE_n_est_pas_reinseree():
    assert _amorce(actives=0, revoquees=1).insertions == []


def test_une_cle_revoquee_le_dit_en_erreur(caplog):
    import logging
    with caplog.at_level(logging.ERROR, logger='rootwarden'):
        _amorce(actives=0, revoquees=1)
    assert any('REVOQUEE' in e.getMessage() for e in caplog.records)


def test_temoin_une_cle_jamais_vue_est_inseree():
    assert len(_amorce(actives=0, revoquees=0).insertions) == 1


def test_temoin_une_cle_active_ne_change_rien():
    assert _amorce(actives=1, revoquees=0).insertions == []


# ── La validation : la revocation l'emporte, dans les DEUX ordres d'insertion ──

class _CurseurReleve:
    """Releve la requete de recherche par hachage, puis la fait executer par un
    vrai moteur (SQLite) : c'est l'EFFET de l'ordre qui est mesure."""

    def __init__(self):
        self.recherche = None
        self._derniere = ''

    def execute(self, sql, params=None):
        self._derniere = sql
        if 'WHERE key_hash' in sql:
            self.recherche = (sql, params)

    def fetchone(self):
        if 'COUNT(*)' in self._derniere:
            return {'cnt': 1}
        return None


@pytest.mark.parametrize('lignes', [
    [(1, '2026-01-01 00:00:00'), (2, None)],     # revoquee puis reinseree
    [(1, None), (2, '2026-01-01 00:00:00')],     # active puis revoquee
])
def test_la_revocation_l_emporte(lignes, app):
    from routes import helpers
    curseur = _CurseurReleve()

    class _Conn(_Connexion):
        pass

    with app.test_request_context('/'), \
            patch.object(helpers, 'get_db_connection', return_value=_Conn(curseur)):
        helpers._validate_api_key_from_db('une-cle', '/test')

    sql, params = curseur.recherche
    base = sqlite3.connect(':memory:')
    base.execute('CREATE TABLE api_keys (id INT, name TEXT, scope_json TEXT, revoked_at TEXT, '
                 'created_by INT, auto_generated INT, key_hash TEXT)')
    for id_, revoque in lignes:
        base.execute('INSERT INTO api_keys VALUES (?,?,?,?,?,?,?)',
                     (id_, 'k', None, revoque, None, 1, params[0]))
    ligne = base.execute(sql.replace('%s', '?'), params).fetchone()

    assert ligne is not None and ligne[3] is not None, (
        f'une ligne ACTIVE a ete retenue alors que la meme valeur est revoquee : {ligne}')
