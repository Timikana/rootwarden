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
        self.lignes, self.ecrites, self.commits = lignes, [], 0

    def commit(self):
        self.commits += 1

    def cursor(self, *a, **k):
        conn = self

        class C:
            def execute(self, *a):
                pass

            def executemany(self, sql, lignes):
                conn.ecrites += lignes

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


def test_un_commentaire_retouche_n_est_pas_signale(tmp_path, caplog):
    f = tmp_path / '001_a.sql'
    f.write_text("-- redige autrement\nCREATE TABLE a (x INT); -- fin\n/* note */\nSELECT 'a -- b';")
    avant = dm._compute_checksum("CREATE TABLE a (x INT);\n-- ancienne note\n\nSELECT 'a -- b';")
    conn = _ConnEmpreintes([('001', avant)])
    assert dm._verifie_empreintes(conn, [{'version': '001', 'path': f}]) == []
    assert not caplog.records


@pytest.mark.parametrize('sql', ["CREATE TABLE a (y INT);\nSELECT 'a -- b';",
                                 "CREATE TABLE a (x INT);\nSELECT 'a -- c';",
                                 "CREATE TABLE a (x INT);\n/*!50100 SELECT 1 */;\nSELECT 'a -- b';"])
def test_un_sql_modifie_reste_signale(tmp_path, sql):
    f = tmp_path / '001_a.sql'
    f.write_text(sql)
    conn = _ConnEmpreintes([('001', dm._compute_checksum("CREATE TABLE a (x INT);\nSELECT 'a -- b';"))])
    assert dm._verifie_empreintes(conn, [{'version': '001', 'path': f}]) == ['001']


def test_une_ancienne_empreinte_reconnue_est_remplacee(tmp_path):
    f, g = tmp_path / '001_a.sql', tmp_path / '057_b.sql'
    f.write_text('-- note\nCREATE TABLE a (x INT);')
    g.write_text('CREATE TABLE b (x INT);')
    publiee = dm._EMPREINTES_CONNUES['057'][0]
    brute = dm._empreinte_brute(f.read_text())
    dispo = [{'version': '001', 'path': f}, {'version': '057', 'path': g}]
    conn = _ConnEmpreintes([('001', brute), ('057', publiee)])
    assert dm._verifie_empreintes(conn, dispo) == []
    assert conn.ecrites == [(dm._compute_checksum(f.read_text()), '001', brute),
                            (dm._compute_checksum(g.read_text()), '057', publiee)]
    assert conn.commits == 1
    simulation = _ConnEmpreintes([('001', brute)])
    assert dm._verifie_empreintes(simulation, dispo, enregistre=False) == []
    assert simulation.ecrites == []


def test_une_ancienne_empreinte_inconnue_reste_signalee_et_n_est_pas_remplacee(tmp_path):
    f = tmp_path / '057_a.sql'
    f.write_text('CREATE TABLE a (x INT);')
    conn = _ConnEmpreintes([('057', '0123456789abcdef')])
    assert dm._verifie_empreintes(conn, [{'version': '057', 'path': f}]) == ['057']
    assert conn.ecrites == []


# ── Droits manquants (audit n°3, P6-07) ─────────────────────────────────────

@pytest.mark.parametrize('errno,texte,attendu', [
    (1142, "REFERENCES command denied to user 'app'@'10.0.0.2' for table 'machines'", 'le droit REFERENCES'),
    (1142, "DROP command denied to user 'app'@'10.0.0.2' for table 't'", 'le droit DROP'),
    (1044, "Access denied for user 'app'@'%' to database 'rootwarden'", 'un droit'),
])
def test_un_refus_de_droit_nomme_le_droit_et_le_remede(errno, texte, attendu, monkeypatch):
    monkeypatch.setattr(dm.Config, 'DB_CONFIG', {'user': 'app', 'database': 'rootwarden'})
    phrase = dm._droit_manquant(dm.mysql.connector.Error(msg=texte, errno=errno))
    assert attendu in phrase
    assert "GRANT ALL PRIVILEGES ON `rootwarden`.* TO 'app'@'%'" in phrase


def test_un_privilege_de_serveur_n_invite_pas_a_l_accorder():
    e = dm.mysql.connector.Error(errno=1227, msg='Access denied; you need (at least one of) the '
                                                 'SYSTEM_VARIABLES_ADMIN privilege(s) for this operation')
    phrase = dm._droit_manquant(e)
    assert 'SYSTEM_VARIABLES_ADMIN' in phrase and 'GRANT' not in phrase


def test_temoin_une_faute_de_sql_n_est_pas_un_droit():
    assert dm._droit_manquant(dm.mysql.connector.Error(msg='Unknown column', errno=1054)) == ''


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
