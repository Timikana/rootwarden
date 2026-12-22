"""
Relire une sauvegarde en memoire bornee — `_iter_sql`, 2026-10-26.

`verify_backup` et `restore_backup` lisaient le dump decompresse EN ENTIER puis
construisaient la liste de tous ses statements : une base dont la sauvegarde
vient enfin de tenir en memoire n'aurait pas pu etre relue. Le decoupage se fait
desormais morceau par morceau.

L'ORACLE est un decoupage caractere par caractere, ecrit independamment : le
decoupage par morceaux doit rendre EXACTEMENT la meme liste, quel que soit
l'endroit ou les morceaux sont coupes — y compris entre un antislash et le
caractere qu'il echappe.

Audit 2026-11-24, BUG-PY-1 : l'oracle d'avant recopiait l'ancien `_split_sql`, qui
retirait toute ligne commencant par `--` MEME A L'INTERIEUR d'une chaine (et
normalisait les fins de ligne par `splitlines()`). Le test figeait donc le defaut.
L'oracle ne retire plus qu'une ligne qui commence HORS d'une chaine.
"""
import gzip
import importlib
import random
import re
import sys

import pytest


def _oracle_split_sql(text):
    """Decoupe caractere par caractere : chaines simples quotees, echappement
    backslash, `;` hors chaine. Puis retire les lignes de commentaire pures,
    c'est-a-dire celles qui COMMENCENT hors d'une chaine par `--`."""
    stmts, buf, in_str, esc = [], [], False, False
    for ch in text:
        if in_str:
            buf.append(ch)
            if esc:
                esc = False
            elif ch == '\\':
                esc = True
            elif ch == "'":
                in_str = False
        else:
            if ch == "'":
                in_str = True
                buf.append(ch)
            elif ch == ';':
                stmts.append(''.join(buf))
                buf = []
            else:
                buf.append(ch)
    stmts.append(''.join(buf))
    out = []
    for s in stmts:
        s = s.strip()
        # Second passage, par caractere : quelles lignes commencent hors chaine ?
        lignes, in_str, esc = [], False, False
        for ligne in s.split('\n'):
            if not in_str and ligne.lstrip().startswith('--'):
                continue   # commentaire : son contenu ne change pas l'etat
            lignes.append(ligne)
            for ch in ligne:
                if in_str:
                    if esc:
                        esc = False
                    elif ch == '\\':
                        esc = True
                    elif ch == "'":
                        in_str = False
                elif ch == "'":
                    in_str = True
            esc = False   # un antislash final echappe le \n lui-meme
        cleaned = '\n'.join(lignes).strip()
        if cleaned:
            out.append(cleaned)
    return out


@pytest.fixture
def db_backup_reel(tmp_path, monkeypatch):
    saved = sys.modules.pop('db_backup', None)
    try:
        mod = importlib.import_module('db_backup')
        monkeypatch.setattr(mod, 'BACKUP_DIR', tmp_path)
        yield mod
    finally:
        sys.modules['db_backup'] = saved if saved is not None else mod


def _coupe(texte, rng):
    """Coupe `texte` en morceaux de tailles aleatoires (1 a 7 caracteres)."""
    morceaux, i = [], 0
    while i < len(texte):
        n = rng.randint(1, 7)
        morceaux.append(texte[i:i + n])
        i += n
    return morceaux


_CAS_ECRITS = [
    "INSERT INTO `t` VALUES ('a;b');\nINSERT INTO `t` VALUES ('c');",
    "INSERT INTO `t` VALUES ('l\\'apostrophe;');",
    "INSERT INTO `t` VALUES ('fin\\\\');INSERT INTO `t` VALUES ('x');",
    "-- RootWarden backup\n-- Database: x\n\nDROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (`id` int);\n",
    "SELECT 1;;  ;\n-- seul\n;SELECT 2",
    "INSERT INTO `t` VALUES ('ligne\n-- dans une chaine');",
    "",
]


@pytest.mark.parametrize('texte', _CAS_ECRITS)
def test_cas_ecrits_identiques_a_l_oracle(db_backup_reel, texte):
    rng = random.Random(7)
    attendu = _oracle_split_sql(texte)
    assert db_backup_reel._split_sql(texte) == attendu
    for _ in range(50):
        assert list(db_backup_reel._iter_sql(_coupe(texte, rng))) == attendu


def test_textes_aleatoires_identiques_a_l_oracle(db_backup_reel):
    rng = random.Random(20261026)
    alphabet = "ab';\\\n- "
    for _ in range(3000):
        texte = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 60)))
        attendu = _oracle_split_sql(texte)
        coupe = _coupe(texte, rng)
        assert list(db_backup_reel._iter_sql(coupe)) == attendu, (texte, coupe)


def test_verify_backup_compte_sans_tout_lire(db_backup_reel, monkeypatch):
    dump = db_backup_reel.BACKUP_DIR / 'rootwarden_backup_20261026_020000.sql.gz'
    with gzip.open(dump, 'wt', encoding='utf-8') as f:
        f.write("-- RootWarden backup\n\nDROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (`id` int);\n\n")
        for i in range(5000):
            f.write(f"INSERT INTO `t` (`id`) VALUES ({i});\n")
    # Des morceaux minuscules : le resultat ne doit pas dependre de la coupe.
    lit = db_backup_reel._lit_par_morceaux
    monkeypatch.setattr(db_backup_reel, '_lit_par_morceaux', lambda p: lit(p, taille=13))

    r = db_backup_reel.verify_backup(dump.name)

    assert r['valid'] is True
    assert (r['tables'], r['statements']) == (1, 5002)


# ── Audit 2026-11-24, BUG-PY-1 : une valeur qui contient une ligne `--` ─────────

_NOTE = "Note\n---\nfin\n-- signature"


def test_ancien_dump_a_retours_bruts_garde_la_ligne_dans_la_chaine(db_backup_reel):
    """Les dumps EXISTANTS portent les retours a la ligne bruts : ils doivent se
    relire sans perdre la ligne `-- signature` de la valeur."""
    texte = ("-- RootWarden backup x\n\nINSERT INTO `t` (`note`) VALUES ('"
             + _NOTE + "');\n-- End of backup x\n")
    attendu = ["INSERT INTO `t` (`note`) VALUES ('" + _NOTE + "')"]
    assert db_backup_reel._split_sql(texte) == attendu
    rng = random.Random(11)
    for _ in range(50):
        assert list(db_backup_reel._iter_sql(_coupe(texte, rng))) == attendu


def test_ancien_dump_garde_les_fins_de_ligne_exactes(db_backup_reel):
    """`splitlines()` rendait « a\\r\\nb » en « a\\nb » et coupait sur \\u2028."""
    valeur = "a\r\nb c\x0bd"
    texte = "INSERT INTO `t` VALUES ('" + valeur + "');\n-- fin\n"
    assert db_backup_reel._split_sql(texte) == ["INSERT INTO `t` VALUES ('" + valeur + "')"]


_ECHAPPEMENTS_MYSQL = {'0': '\0', "'": "'", '"': '"', 'b': '\b', 'n': '\n',
                       'r': '\r', 't': '\t', 'Z': '\x1a', '\\': '\\'}


def _valeurs_mysql(stmt):
    """Les chaines d'un INSERT, decodees comme MySQL le ferait."""
    sortie = []
    for brut in re.findall(r"'((?:[^'\\]|\\.)*)'", stmt, flags=re.S):
        sortie.append(re.sub(r'\\(.)', lambda m: _ECHAPPEMENTS_MYSQL.get(m.group(1), m.group(1)),
                             brut, flags=re.S))
    return sortie


class _CurseurFactice:
    """Assez de curseur pour `create_backup` (une table) et `restore_backup`."""

    def __init__(self, lignes, executes):
        self.lignes, self.executes = lignes, executes
        self.description, self._rendu = None, []

    def execute(self, sql, *a):
        self.executes.append(sql)
        if sql == 'SHOW TABLES':
            self._rendu = [('notes',)]
        elif sql.startswith('SHOW CREATE TABLE'):
            self._rendu = [('notes', 'CREATE TABLE `notes` (`id` int, `note` text)')]
        elif sql.startswith('SELECT * FROM'):
            self.description = [('id',), ('note',)]
            self._rendu = list(self.lignes)
        else:
            self._rendu = []

    def fetchall(self):
        r, self._rendu = self._rendu, []
        return r

    def fetchone(self):
        return self._rendu.pop(0) if self._rendu else None

    def fetchmany(self, n):
        r, self._rendu = self._rendu[:n], self._rendu[n:]
        return r


class _ConnexionFactice:
    def __init__(self, lignes, executes):
        self.curseur = _CurseurFactice(lignes, executes)

    def start_transaction(self, **k):
        pass

    def cursor(self):
        return self.curseur

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


def test_aller_retour_sauvegarde_restauration_rend_la_valeur_exacte(db_backup_reel, monkeypatch):
    """Ecrire puis relire : chaque valeur revient a l'identique, et chaque INSERT
    tient sur une seule ligne du dump."""
    import mysql.connector
    valeurs = [_NOTE, "a\r\nb", "l'apostrophe \\ antislash ;", "nul\0 et \x1a", "-- tout seul"]
    lignes = [(i, v) for i, v in enumerate(valeurs)]
    executes = []
    monkeypatch.setattr(mysql.connector, 'connect',
                        lambda **k: _ConnexionFactice(lignes, executes))

    chemin = db_backup_reel.create_backup()

    with gzip.open(chemin, 'rt', encoding='utf-8') as f:
        inserts = [ln for ln in f.read().split('\n') if ln.startswith('INSERT')]
    assert len(inserts) == len(valeurs), 'un INSERT par ligne du dump'

    executes.clear()
    # La restauration refait une sauvegarde de securite : on la laisse se faire.
    r = db_backup_reel.restore_backup(chemin.rsplit('/', 1)[1])
    assert r['success'] is True, r
    rejoues = [s for s in executes if s.startswith('INSERT INTO `notes`')]
    # Les INSERT de la sauvegarde de securite passent par SELECT, pas par execute(INSERT)
    assert [_valeurs_mysql(s)[0] for s in rejoues] == valeurs


def test_restauration_abandonnee_si_la_sauvegarde_de_securite_echoue(db_backup_reel, monkeypatch):
    """BUG-PY-12 : sans filet, on n'ecrase rien (sauf demande explicite)."""
    import mysql.connector
    dump = db_backup_reel.BACKUP_DIR / 'rootwarden_backup_20261124_020000.sql.gz'
    with gzip.open(dump, 'wt', encoding='utf-8') as f:
        f.write("DROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (`id` int);\n")
    # Audit n°2, L3-14 : un dump sans empreinte n'est plus restaure ; ce test
    # porte sur la sauvegarde de securite, le dump a donc son empreinte.
    (db_backup_reel.BACKUP_DIR / (dump.name + '.sha256')).write_text(
        f"{db_backup_reel._sha256_file(dump)}  {dump.name}\n")

    def sauvegarde_impossible():
        raise OSError('disque plein')
    monkeypatch.setattr(db_backup_reel, 'create_backup', sauvegarde_impossible)
    connexions = []
    monkeypatch.setattr(mysql.connector, 'connect',
                        lambda **k: connexions.append(1) or _ConnexionFactice([], []))

    r = db_backup_reel.restore_backup(dump.name)
    assert r['success'] is False
    assert 'disque plein' in r['error']
    assert connexions == [], 'aucune connexion : rien ne doit etre DROPe'

    r = db_backup_reel.restore_backup(dump.name, sans_sauvegarde_securite=True)
    assert r['success'] is True and r['statements'] == 2
    assert connexions == [1]
