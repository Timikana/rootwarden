"""
test_migrations_audit2.py - Le moteur de migrations (audit n°2, L3-13).

- La decoupe ne coupe plus sur un `;` de commentaire ou de chaine, et rend
  EXACTEMENT les statements de l'ancienne decoupe sur les 75 migrations du
  depot (aux commentaires de fin de ligne pres, que MySQL ignore).
- G02 / G04 : seules les erreurs d'idempotence (1060, 1061, 1091, 1826) sont
  tolerees ; toute autre fait echouer la migration, non marquee appliquee.
- L'empreinte d'une migration appliquee est comparee au fichier.
- Un echec au demarrage est CRITICAL ; MIGRATIONS_STRICT=true le rend bloquant.
"""
import importlib.util
import logging
import os
import re
from pathlib import Path

import pytest

_RACINE = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location('db_migrate_reel_audit2', _RACINE / 'db_migrate.py')
dm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dm)

def _dossier_migrations():
    for parent in Path(__file__).resolve().parents:
        if (parent / 'mysql' / 'migrations').is_dir():
            return parent / 'mysql' / 'migrations'
    return None


_DOSSIER = _dossier_migrations()
MIGRATIONS = sorted(_DOSSIER.glob('*.sql')) if _DOSSIER else []


def _ancienne_decoupe(sql_clean):
    sortie = []
    for stmt in [s.strip() for s in sql_clean.split(';') if s.strip()]:
        lignes = [l for l in stmt.splitlines() if not l.strip().startswith('--')]
        propre = '\n'.join(lignes).strip()
        if propre:
            sortie.append(propre)
    return sortie


def _norme(stmt):
    sans_fin_de_ligne = re.sub(r'(?m)\s--\s.*$', '', stmt)
    return re.sub(r'\s+', ' ', sans_fin_de_ligne).strip()


def test_le_depot_porte_bien_ses_migrations():
    if _DOSSIER is None:
        if os.environ.get('GITHUB_ACTIONS'):
            pytest.fail('mysql/migrations INTROUVABLE alors que GITHUB_ACTIONS est defini')
        pytest.skip("SANS OBJET ICI : mysql/migrations n'est pas visible (seul backend/ "
                    "est copie) ; la comparaison des decoupes mord en CI.")
    assert len(MIGRATIONS) >= 70


@pytest.mark.parametrize('chemin', MIGRATIONS, ids=[m.name for m in MIGRATIONS])
def test_la_decoupe_rend_les_memes_statements_que_l_ancienne(chemin):
    sql = dm._clean_sql(chemin.read_text(encoding='utf-8'))
    assert [_norme(s) for s in dm._decoupe_sql(sql)] == [_norme(s) for s in _ancienne_decoupe(sql)]


def test_un_point_virgule_de_commentaire_ne_coupe_pas():
    sql = "CREATE TABLE t (a INT); -- fin ; vraiment\nINSERT INTO t VALUES (1)"
    assert dm._decoupe_sql(sql) == ['CREATE TABLE t (a INT)', 'INSERT INTO t VALUES (1)']


def test_un_point_virgule_de_chaine_ne_coupe_pas():
    sql = "INSERT INTO t VALUES ('a;b', \"c;d\", 'l\\'x;y');\n# commentaire ; diese\nSELECT `x;y` FROM t"
    assert dm._decoupe_sql(sql) == ["INSERT INTO t VALUES ('a;b', \"c;d\", 'l\\'x;y')",
                                    'SELECT `x;y` FROM t']


def test_une_apostrophe_de_commentaire_n_ouvre_pas_de_chaine():
    sql = "-- l'index du journal\nCREATE INDEX i ON t (a);\nCREATE INDEX j ON t (b)"
    assert dm._decoupe_sql(sql) == ['CREATE INDEX i ON t (a)', 'CREATE INDEX j ON t (b)']


# ── Erreurs tolerees (G02, G04) ─────────────────────────────────────────────

class _Erreur(dm.mysql.connector.Error):
    def __init__(self, errno):
        super().__init__(msg=f'erreur {errno}', errno=errno)


class _Curseur:
    def __init__(self, conn):
        self.conn = conn
        self.with_rows = False

    def execute(self, sql, params=None):
        self.conn.executees.append(sql)
        if sql.startswith('ALTER') and self.conn.errno:
            raise _Erreur(self.conn.errno)

    def fetchall(self):
        return []

    def close(self):
        pass


class _Conn:
    def __init__(self, errno):
        self.errno, self.executees, self.commits, self.rollbacks = errno, [], 0, 0

    def cursor(self, *a, **k):
        return _Curseur(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def _joue(tmp_path, errno):
    f = tmp_path / '099_essai.sql'
    f.write_text("ALTER TABLE t ADD COLUMN c INT;\nCREATE TABLE IF NOT EXISTS u (a INT);\n")
    conn = _Conn(errno)
    dm._execute_migration(conn, {'path': f, 'version': '099', 'filename': f.name,
                                 'description': 'essai'})
    return conn


@pytest.mark.parametrize('errno', [1064, 1146, 1054])
def test_G02_G04_une_erreur_non_idempotente_fait_echouer(tmp_path, errno, caplog):
    with pytest.raises(dm.mysql.connector.Error):
        _joue(tmp_path, errno)
    assert any('PAS marquee appliquee' in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize('errno', [1060, 1061, 1091, 1826])
def test_G02_temoin_une_erreur_d_idempotence_est_toleree(tmp_path, errno):
    conn = _joue(tmp_path, errno)
    assert any('INSERT INTO schema_migrations' in s for s in conn.executees)
    assert conn.commits == 1


# ── Empreintes ──────────────────────────────────────────────────────────────

class _ConnEmpreintes:
    def __init__(self, lignes):
        self.lignes = lignes

    def cursor(self, *a, **k):
        conn = self

        class C:
            def execute(self, *a):
                pass

            def fetchall(self):
                return conn.lignes

            def close(self):
                pass
        return C()


def test_une_migration_modifiee_apres_application_est_signalee(tmp_path, caplog):
    f = tmp_path / '001_a.sql'
    f.write_text('CREATE TABLE a (x INT);')
    conn = _ConnEmpreintes([('001', dm._compute_checksum('CREATE TABLE a (y INT);'))])
    assert dm._verifie_empreintes(conn, [{'version': '001', 'path': f}]) == ['001']
    assert any('001' in r.getMessage() and r.levelno == logging.WARNING for r in caplog.records)


def test_temoin_empreinte_identique_ou_absente_rien_a_signaler(tmp_path):
    f = tmp_path / '001_a.sql'
    f.write_text('CREATE TABLE a (x INT);')
    g = tmp_path / '002_b.sql'
    g.write_text('CREATE TABLE b (x INT);')
    conn = _ConnEmpreintes([('001', dm._compute_checksum('CREATE TABLE a (x INT);'))])
    assert dm._verifie_empreintes(conn, [{'version': '001', 'path': f},
                                         {'version': '002', 'path': g}]) == []


# ── Demarrage ───────────────────────────────────────────────────────────────

def test_un_echec_au_demarrage_est_critical(monkeypatch, caplog):
    monkeypatch.delenv('MIGRATIONS_STRICT', raising=False)
    vus = []
    monkeypatch.setattr(dm, 'run_migrations', lambda strict=False: (vus.append(strict), False)[1])
    assert dm.run_migrations_au_demarrage() is False
    assert vus == [False]
    assert any(r.levelno == logging.CRITICAL for r in caplog.records)


def test_migrations_strict_est_transmis(monkeypatch):
    monkeypatch.setenv('MIGRATIONS_STRICT', 'true')
    vus = []
    monkeypatch.setattr(dm, 'run_migrations', lambda strict=False: (vus.append(strict), True)[1])
    assert dm.run_migrations_au_demarrage() is True
    assert vus == [True]
