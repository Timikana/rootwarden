"""
base_sqlite.py - Une base SQLite en memoire qui EXECUTE les requetes des routes.

Le curseur simule de `conftest.py` rend la meme ligne quelle que soit la requete :
un test de filtrage qui s'y appuie mesure le simulacre, pas le filtre (audit n°2,
RAPPORT-L2 §3, mutations L43 a L45). Ici la requete REELLE de la route est
executee sur des tables remplies par le test : retirer une jointure ou une
condition change le resultat, et le test le voit.

Traductions MySQL -> SQLite, limitees a ce que les requetes du backend emploient :
  - `%s` -> `?` ;
  - `<=>` -> `IS` (egalite qui accepte NULL) ;
  - `INSERT IGNORE` -> `INSERT OR IGNORE` ;
  - `FOR UPDATE`, `FOR SHARE` retires (SQLite n'a qu'un ecrivain) ;
  - `DATE_SUB(NOW(), INTERVAL n DAY)` -> `datetime(NOW(), '-n days')` ;
  - `ON DUPLICATE KEY UPDATE c = VALUES(c)` -> `ON CONFLICT DO UPDATE SET
    c = excluded.c` (la table du test porte la cle unique) ;
  - `NOW()` est une fonction enregistree : l'horloge du test, reglable
    (`base.decalage`), pour mesurer un ecart entre deux horloges.
Les dates passees en parametre sont converties en texte `AAAA-MM-JJ HH:MM:SS`,
la forme que `NOW()` rend : les comparaisons restent lexicographiquement justes.
"""
import re
import sqlite3
from datetime import date, datetime, timedelta, timezone


_FORMAT = '%Y-%m-%d %H:%M:%S'
_INTERVALLE = re.compile(r"DATE_SUB\(\s*NOW\(\)\s*,\s*INTERVAL\s+(\?|\d+)\s+DAY\s*\)", re.I)
_DOUBLON = re.compile(r"ON\s+DUPLICATE\s+KEY\s+UPDATE", re.I)
_VALUES_COL = re.compile(r"VALUES\((\w+)\)")


def _traduit(sql):
    sql = sql.replace('%s', '?').replace('<=>', ' IS ')
    sql = sql.replace('INSERT IGNORE', 'INSERT OR IGNORE')
    sql = sql.replace(' FOR UPDATE', '').replace(' FOR SHARE', '')
    morceaux = _DOUBLON.split(sql, maxsplit=1)
    if len(morceaux) == 2:
        # `ON DUPLICATE KEY UPDATE c = VALUES(c)` -> `ON CONFLICT DO UPDATE SET
        # c = excluded.c` (SQLite >= 3.35, cible de conflit omise).
        sql = morceaux[0] + ' ON CONFLICT DO UPDATE SET ' + _VALUES_COL.sub(
            r'excluded.\1', morceaux[1])
    return _INTERVALLE.sub(
        lambda m: ("datetime(NOW(), '-' || ? || ' days')" if m.group(1) == '?'
                   else f"datetime(NOW(), '-{m.group(1)} days')"), sql)


def _valeur(v):
    if isinstance(v, datetime):
        return v.strftime(_FORMAT)
    if isinstance(v, date):
        return v.isoformat()
    if isinstance(v, bool):
        return int(v)
    return v


class Curseur:
    def __init__(self, base, dictionnaire):
        self._base = base
        self._dict = dictionnaire
        self._cur = base.sqlite.cursor()
        self.rowcount = -1
        self.lastrowid = None

    def execute(self, sql, params=None):
        self._base.requetes.append((sql, params))
        valeurs = [_valeur(v) for v in (params or ())]
        self._cur.execute(_traduit(sql), valeurs)
        self.rowcount = self._cur.rowcount
        self.lastrowid = self._cur.lastrowid

    def _ligne(self, brute):
        if brute is None:
            return None
        if self._dict:
            return {d[0]: brute[i] for i, d in enumerate(self._cur.description)}
        return tuple(brute)

    def fetchone(self):
        return self._ligne(self._cur.fetchone())

    def fetchall(self):
        return [self._ligne(r) for r in self._cur.fetchall()]

    def close(self):
        pass


class Connexion:
    """Connexion a la base partagee : `close()` ne detruit pas la base."""

    def __init__(self, base):
        self._base = base

    def cursor(self, dictionary=False):
        return Curseur(self._base, dictionary)

    def commit(self):
        self._base.sqlite.commit()

    def rollback(self):
        self._base.sqlite.rollback()

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


#: Les tables que `audit_chain.journalise` lit et ecrit, pour les tests qui
#: gardent le vrai journal.
DDL_JOURNAL = """
CREATE TABLE audit_chain_settings (name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE user_logs_anchors (id INTEGER PRIMARY KEY AUTOINCREMENT, purged_through_id INTEGER,
    head_hash TEXT, purged_rows INTEGER, anchor_hash TEXT);
CREATE TABLE user_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT,
    created_at TEXT, prev_hash TEXT, self_hash TEXT);
"""


class BaseSqlite:
    def __init__(self, ddl):
        self.sqlite = sqlite3.connect(':memory:', check_same_thread=False)
        self.decalage = timedelta(0)
        self.sqlite.create_function(
            'NOW', 0, lambda: (datetime.now() + self.decalage).strftime(_FORMAT))
        self.sqlite.create_function(
            'FROM_UNIXTIME', 1, lambda ts: datetime.fromtimestamp(int(ts), timezone.utc).strftime(_FORMAT))
        self.sqlite.executescript(ddl)
        self.requetes = []

    def connexion(self, *a, **k):
        return Connexion(self)

    def ecrit(self, sql, params=()):
        self.sqlite.execute(sql, [_valeur(v) for v in params])
        self.sqlite.commit()

    def lit(self, sql, params=()):
        cur = self.sqlite.execute(sql, [_valeur(v) for v in params])
        noms = [d[0] for d in cur.description]
        return [dict(zip(noms, r)) for r in cur.fetchall()]
