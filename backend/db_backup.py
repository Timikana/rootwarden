#!/usr/bin/env python3
"""
db_backup.py - Sauvegarde automatique de la base de donnees MySQL.

Cree un dump mysqldump compresse (.sql.gz) dans /app/backups/ avec
rotation automatique (suppression des anciens fichiers selon BACKUP_RETENTION_DAYS).

Peut etre lance manuellement :
    python db_backup.py

Ou automatiquement via le scheduler (scheduler.py) si BACKUP_ENABLED=true.

Variables d'environnement :
    BACKUP_ENABLED        - true/false (defaut: false)
    BACKUP_RETENTION_DAYS - jours de conservation (defaut: 30)
    DB_HOST, DB_USER, DB_PASSWORD, DB_NAME - credentials MySQL
"""

import os
import re
import sys
import errno
import fcntl
import gzip
import json
import time
import hashlib
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path

from config import Config

_log = logging.getLogger(__name__)

BACKUP_DIR = Path('/app/backups')

# Lignes lues a la fois par `create_backup` : la memoire ne depend plus de la
# taille des tables.
_LIGNES_PAR_PAQUET = 500

# Nom de backup valide : rootwarden_backup_YYYYMMDD_HHMMSS.sql.gz (anti path-traversal)
_BACKUP_NAME_RE = re.compile(r'^rootwarden_backup_\d{8}_\d{6}\.sql\.gz$')


# ══ UNE SEULE OPERATION A LA FOIS, POUR TOUS LES PROCESSUS ═════════════════
#
# Une restauration detruit et recree chaque table. Une seconde lancee en meme
# temps, ou une sauvegarde prise au milieu, laisse une base melangee ou un dump
# tronque. Hypercorn fait tourner quatre processus : un verrou en memoire n'en
# verrait qu'un. `flock` les voit tous, et le noyau le rend si le processus meurt.
_NOM_VERROU = '.operation-en-cours'
_verrou_du_fil = threading.local()


class OperationEnCours(Exception):
    """Une sauvegarde ou une restauration tourne deja."""


def _tente_flock(fd, mode):
    try:
        fcntl.flock(fd, mode | fcntl.LOCK_NB)
        return True
    except OSError as e:
        if e.errno in (errno.EWOULDBLOCK, errno.EACCES):
            return False
        # Un volume qui ne sait pas verrouiller (certains partages reseau) : les
        # sauvegardes continuent, sans la protection, et cela se dit.
        _log.error("Sauvegardes : verrou impossible sur %s (%s), deux operations "
                   "simultanees ne seront pas empechees", BACKUP_DIR, e)
        return True


@contextmanager
def _operation(quoi):
    """Reserve les sauvegardes a cette operation. Leve `OperationEnCours`.

    Reentrant dans un meme fil : la restauration cree sa sauvegarde de securite.
    """
    if getattr(_verrou_du_fil, 'tenu', False):
        yield
        return
    BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(BACKUP_DIR / _NOM_VERROU, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        # Quelques essais : `operation_en_cours()` prend ce verrou un instant.
        for _ in range(3):
            if _tente_flock(fd, fcntl.LOCK_EX):
                break
            time.sleep(0.05)
        else:
            raise OperationEnCours(
                f"Une {operation_en_cours() or 'operation'} est deja en cours sur la base. "
                "Attendez sa fin avant d'en lancer une autre.")
        os.ftruncate(fd, 0)
        os.pwrite(fd, quoi.encode('utf-8'), 0)
        _verrou_du_fil.tenu = True
        try:
            yield
        finally:
            _verrou_du_fil.tenu = False
    finally:
        os.close(fd)


def operation_en_cours():
    """'sauvegarde', 'restauration', ou None. Le nom vient du fichier, mais seul le
    verrou dit si l'operation tourne : un processus tue laisse le fichier."""
    try:
        fd = os.open(BACKUP_DIR / _NOM_VERROU, os.O_RDONLY)
    except OSError:
        return None
    try:
        if _tente_flock(fd, fcntl.LOCK_SH):
            return None
        return os.pread(fd, 32, 0).decode('utf-8', 'replace') or 'operation'
    finally:
        os.close(fd)


def _safe_backup_path(filename):
    """Valide le nom (pas de traversal) et retourne le Path, ou leve ValueError."""
    name = os.path.basename(filename or '')
    if not _BACKUP_NAME_RE.fullmatch(name):
        raise ValueError("Nom de backup invalide")
    path = BACKUP_DIR / name
    if not path.exists():
        raise ValueError("Backup introuvable")
    return path


def _sha256_file(path):
    sha = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            sha.update(chunk)
    return sha.hexdigest()


# Caracteres qui changent l'etat du decoupage ; tous les autres sont recopies.
_SPECIAUX_SQL = re.compile(r"[';\\]")


# Dans une ligne : ce qui ouvre/ferme une chaine ou echappe le caractere suivant.
_SPECIAUX_CHAINE = re.compile(r"['\\]")


def _nettoie_statement(brut):
    """Retire les lignes de commentaire pures ; rend None si rien ne reste.

    Audit 2026-11-24, BUG-PY-1 : une ligne n'est un commentaire que si elle
    COMMENCE HORS d'une chaine. L'ancien nettoyage retirait toute ligne dont le
    texte commencait par `--`, y compris au milieu d'une valeur entre
    apostrophes (les dumps d'avant le correctif y ecrivent les retours a la
    ligne BRUTS) : une note « Note\\n---\\nfin » perdait sa ligne, ou l'INSERT
    devenait invalide et la restauration s'arretait au milieu. Il recoupait aussi
    par `splitlines()`, qui coupe sur \\r, \\x0b, \\u2028... et les rendait en
    \\n : une valeur « a\\r\\nb » revenait « a\\nb ». On ne coupe plus que sur
    \\n, et le reste du texte est rendu octet pour octet.
    """
    stmt = brut.strip()
    if not stmt:
        return None
    if '--' not in stmt:
        # Le cas de presque toutes les lignes d'un dump : rien a retirer.
        return stmt
    gardees, in_str = [], False
    for ligne in stmt.split('\n'):
        if not in_str and ligne.lstrip().startswith('--'):
            continue   # commentaire : ses apostrophes ne comptent pas
        gardees.append(ligne)
        echappe = -1
        for m in _SPECIAUX_CHAINE.finditer(ligne):
            i, ch = m.start(), m.group()
            if in_str:
                if i == echappe:
                    continue
                if ch == '\\':
                    # Un antislash en fin de ligne echappe le \\n lui-meme.
                    echappe = i + 1
                else:
                    in_str = False
            elif ch == "'":
                in_str = True
    return '\n'.join(gardees).strip() or None


def _iter_sql(morceaux):
    """Decoupe un script SQL en statements, MORCEAU PAR MORCEAU.

    Memes regles que le decoupage d'avant (chaines simples quotees, echappement
    backslash, lignes `--` retirees), mais sans jamais tenir le script entier :
    `verify_backup` et `restore_backup` lisaient tout le dump decompresse puis
    construisaient la liste de TOUS ses statements. Une base dont la sauvegarde
    tient en memoire bornee doit aussi pouvoir se relire en memoire bornee.
    Un echappement coupe entre deux morceaux est reporte au suivant.
    """
    buf, in_str, report = [], False, False
    for texte in morceaux:
        if not texte:
            continue
        echappe = 0 if report else -1   # index du caractere echappe
        report = False
        debut = 0
        for m in _SPECIAUX_SQL.finditer(texte):
            i, ch = m.start(), m.group()
            if in_str:
                if i == echappe:
                    continue
                if ch == '\\':
                    if i + 1 < len(texte):
                        echappe = i + 1
                    else:
                        report = True
                elif ch == "'":
                    in_str = False
            elif ch == "'":
                in_str = True
            elif ch == ';':
                buf.append(texte[debut:i])
                stmt = _nettoie_statement(''.join(buf))
                buf, debut = [], i + 1
                if stmt:
                    yield stmt
        buf.append(texte[debut:])
    stmt = _nettoie_statement(''.join(buf))
    if stmt:
        yield stmt


def _split_sql(text):
    """Decoupe un script SQL complet en liste de statements (voir `_iter_sql`)."""
    return list(_iter_sql([text]))


def _lit_par_morceaux(path, taille=1 << 20):
    """Le dump decompresse, par morceaux de texte d'environ 1 Mo."""
    with gzip.open(path, 'rt', encoding='utf-8') as f:
        for morceau in iter(lambda: f.read(taille), ''):
            yield morceau


def verify_backup(filename):
    """'Test de restauration' non destructif : verifie l'integrite (sha256) et
    la lisibilite du dump, compte les tables/statements. N'applique rien.

    Retourne {valid, sha_ok, has_sidecar, tables, statements, error}.

    Audit n°2, L3-14 : sans fichier `.sha256`, `sha_ok` reste None — l'integrite
    n'est PAS prouvee. `verify` le dit (`has_sidecar` False) ; `restore_backup`
    refuse alors, sauf demande explicite (`sans_empreinte`)."""
    path = _safe_backup_path(filename)
    result = {'valid': False, 'sha_ok': None, 'has_sidecar': False,
              'tables': 0, 'statements': 0, 'error': None}
    sidecar = Path(str(path) + '.sha256')
    if sidecar.exists():
        result['has_sidecar'] = True
        try:
            expected = sidecar.read_text(encoding='utf-8').strip().split()[0]
            result['sha_ok'] = (expected == _sha256_file(path))
        except Exception:
            result['sha_ok'] = False
    if result['sha_ok'] is False:
        result['error'] = 'sha256 ne correspond pas (backup corrompu)'
        return result
    try:
        for stmt in _iter_sql(_lit_par_morceaux(path)):
            result['statements'] += 1
            if stmt.upper().startswith('CREATE TABLE'):
                result['tables'] += 1
        result['valid'] = result['tables'] > 0
        if not result['valid']:
            result['error'] = 'aucune table trouvee dans le dump'
    except Exception as e:
        _log.error("verify_backup(%s) : lecture impossible : %s", filename, e)
        result['error'] = 'lecture impossible (detail dans le journal du backend)'
    return result


def restore_backup(filename, sans_sauvegarde_securite=False, sans_empreinte=False):
    """Restaure la base depuis un backup, SEULE (voir `_operation`). DESTRUCTIF."""
    _safe_backup_path(filename)
    with _operation('restauration'):
        return _restaure(filename, sans_sauvegarde_securite, sans_empreinte)


def _restaure(filename, sans_sauvegarde_securite, sans_empreinte):
    """Le travail de `restore_backup`. DESTRUCTIF (DROP TABLE).

    Securite :
      - nom valide (anti path-traversal), sha256 verifie avant application ;
      - un backup de securite PRE-restauration est cree automatiquement ; s'il
        echoue, la restauration est abandonnee (sauf `sans_sauvegarde_securite`) ;
      - FOREIGN_KEY_CHECKS desactive pendant l'application puis reactive.

    Retourne {success, statements, safety_backup, error}."""
    path = _safe_backup_path(filename)

    # Verification d'integrite obligatoire avant toute application
    chk = verify_backup(filename)
    if not chk['valid'] or chk.get('sha_ok') is False:
        return {'success': False, 'error': chk.get('error') or 'backup invalide',
                'statements': 0, 'safety_backup': None}
    # L3-14 : un dump SANS empreinte n'a pas d'integrite prouvee. Il n'est plus
    # applique en silence ; un dump anterieur aux empreintes reste restaurable,
    # sur demande EXPLICITE (`sans_empreinte=True`).
    if chk.get('sha_ok') is not True and not sans_empreinte:
        return {'success': False, 'statements': 0, 'safety_backup': None,
                # L'ecran propose alors de restaurer quand meme, apres une seconde
                # confirmation.
                'empreinte_absente': True,
                'error': ("Empreinte sha256 absente : l'integrite de cette sauvegarde ne peut "
                          "pas etre verifiee. Rien n'a ete modifie.")}
    if chk.get('sha_ok') is not True:
        _log.warning("Restauration de %s SANS empreinte sha256, a la demande explicite "
                     "de l'appelant", filename)

    # Backup de securite avant ecrasement. Audit 2026-11-24, BUG-PY-12 : son
    # echec etait journalise puis la restauration DROPait quand meme — une
    # restauration ratee laissait alors une base a moitie restauree sans aucun
    # retour possible. Sans sauvegarde de securite, on n'ecrase rien, sauf
    # demande EXPLICITE (`sans_sauvegarde_securite`).
    safety = None
    try:
        safety = os.path.basename(create_backup())
        _log.info("Backup de securite pre-restauration cree: %s", safety)
    except Exception as e:
        if not sans_sauvegarde_securite:
            _log.error("Restauration abandonnee : backup de securite pre-restauration "
                       "echoue (%s). Rien n'a ete modifie.", e)
            return {'success': False, 'statements': 0, 'safety_backup': None,
                    'error': ("Sauvegarde de securite impossible, restauration abandonnee "
                              f"(rien n'a ete modifie) : {str(e)[:200]}")}
        _log.warning("Backup de securite pre-restauration echoue (%s) : restauration "
                     "poursuivie SANS filet, a la demande explicite de l'appelant", e)

    import mysql.connector

    conn = mysql.connector.connect(**Config.DB_CONFIG)
    applied = 0
    try:
        cur = conn.cursor()
        cur.execute("SET FOREIGN_KEY_CHECKS=0")
        for s in _iter_sql(_lit_par_morceaux(path)):
            cur.execute(s)
            # Consommer d'eventuels resultats (DDL n'en a pas, mais par securite)
            try:
                cur.fetchall()
            except Exception:
                pass
            applied += 1
        cur.execute("SET FOREIGN_KEY_CHECKS=1")
        conn.commit()
        _log.info("Restauration terminee depuis %s : %d statement(s)", filename, applied)
        return {'success': True, 'statements': applied, 'safety_backup': safety, 'error': None}
    except Exception as e:
        conn.rollback()
        _log.error("Restauration echouee (%s) apres %d statement(s): %s", filename, applied, e)
        # L3-14 / L3-05 : l'exception de la base n'est plus relayee a l'appelant.
        return {'success': False, 'statements': applied, 'safety_backup': safety,
                'error': (f"Restauration echouee apres {applied} statement(s) "
                          "(detail dans le journal du backend)")}
    finally:
        conn.close()


def _ferme_les_droits():
    """Dossier 0700, sauvegardes 0600 — y compris celles d'avant ce correctif.

    Audit du 2026-10-13, M-3 : un dump porte les empreintes des mots de passe,
    les mots de passe root des machines et les secrets TOTP. Mesure sur le poste
    de dev : 0644 dans un dossier 0755, lisibles par TOUS les comptes de l'hote.
    `mkdir(exist_ok=True)` ne corrige pas un dossier existant : on le resserre a
    chaque passage, et les dumps deja presents avec lui.
    """
    BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(BACKUP_DIR, 0o700)
    for f in BACKUP_DIR.glob('rootwarden_backup_*'):
        try:
            if f.is_file() and not f.is_symlink():
                os.chmod(f, 0o600)
        except OSError as e:
            _log.warning("Droits de %s non resserres : %s", f.name, e)


# Audit 2026-11-24, BUG-PY-1 : les retours a la ligne d'une valeur partaient
# BRUTS dans le dump. Une ligne de valeur commencant par `--` ressemblait alors a
# un commentaire. Echappes, ils ne peuvent plus ouvrir une ligne du dump :
# chaque INSERT tient sur UNE ligne, quelle que soit la donnee.
_ECHAPPEMENTS_SQL = str.maketrans({
    '\\': '\\\\', "'": "\\'", '\n': '\\n', '\r': '\\r', '\0': '\\0', '\x1a': '\\Z',
})


def _litteral_sql(v):
    """Une valeur texte en litteral MySQL entre apostrophes, sur une seule ligne."""
    return "'" + str(v).translate(_ECHAPPEMENTS_SQL) + "'"


def _ouvre_prive(chemin, mode_texte):
    """Ouvre en ecriture un fichier CREE en 0600 — jamais lisible, meme un instant.

    `os.open` avec un mode plutot qu'un `umask` : le processus est multi-thread,
    et l'umask est global au processus.
    """
    fd = os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)   # si le fichier existait deja avec d'autres droits
    return os.fdopen(fd, mode_texte)


def create_backup() -> str:
    """Cree un backup mysqldump compresse. Retourne le chemin du fichier.

    Leve `OperationEnCours` si une restauration ou une autre sauvegarde tourne."""
    with _operation('sauvegarde'):
        return _ecrit_dump()


def _ecrit_dump() -> str:
    """Le travail de `create_backup`.

    Patch (bug/A08) : ecriture atomique via un fichier .tmp renomme seulement
    apres succes complet (avant, un dump tronque par une exception restait sur
    disque et etait considere comme un backup valide). Un sidecar .sha256 est
    ecrit pour permettre de verifier l'integrite avant restauration.
    Note A02 : le volume /app/backups doit etre chiffre au repos (le dump
    contient hashes/secrets chiffres) - cf. OPERATIONS.md."""
    _ferme_les_droits()

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"rootwarden_backup_{timestamp}.sql.gz"
    filepath = BACKUP_DIR / filename
    tmppath = BACKUP_DIR / (filename + '.tmp')

    db = Config.DB_CONFIG

    _log.info("Backup MySQL en cours -> %s", filepath)

    conn = None
    try:
        import mysql.connector
        conn = mysql.connector.connect(**db)
        # Une vue COHERENTE de toute la base, comme `mysqldump --single-transaction` :
        # sans elle, une table lue a 00:01 et une autre a 00:04 peuvent se
        # contredire (un scan et ses findings ecrits entre les deux).
        conn.start_transaction(consistent_snapshot=True, readonly=True)
        cur = conn.cursor()

        with _ouvre_prive(tmppath, 'wb') as brut, \
                gzip.open(brut, 'wt', encoding='utf-8') as f:
            f.write(f"-- RootWarden backup {timestamp}\n")
            f.write(f"-- Database: {db['database']}\n\n")

            # ══ AUDIT n°2, L3-14 : LES VUES A PART, LE RESTE SIGNALE ═════════
            # `SHOW TABLES` liste aussi les VUES : elles etaient sauvegardees
            # comme des tables (DROP TABLE + leurs LIGNES en INSERT), ce qu'une
            # restauration ne sait pas rejouer. Elles sont desormais ecrites a la
            # fin, par leur definition seule. Triggers et routines ne sont pas
            # sauvegardes (leur corps BEGIN...END contient des `;` que la
            # restauration ne sait pas decouper) : leur presence est SIGNALEE.
            cur.execute("SELECT TABLE_NAME FROM information_schema.VIEWS "
                        "WHERE TABLE_SCHEMA = DATABASE()")
            vues = sorted(row[0] for row in cur.fetchall())
            _signale_non_sauvegardes(cur)

            # Get all tables
            cur.execute("SHOW TABLES")
            tables = [row[0] for row in cur.fetchall() if row[0] not in vues]

            for table in tables:
                # CREATE TABLE
                # `table` ne vient pas d'une entree : il vient de `SHOW TABLES` ci-dessus,
                # donc du CATALOGUE de la base. Un placeholder %s ne peut PAS porter un nom
                # de table ; la garde est ici que la liste est RENDUE DEPUIS SA SOURCE.
                # Injecter exigerait de pouvoir CREER une table au nom choisi — soit un
                # privilege DDL, soit une compromission deja totale.
                # nosemgrep: rw-sql-fstring-execute
                cur.execute(f"SHOW CREATE TABLE `{table}`")
                create_stmt = cur.fetchone()[1]
                f.write(f"\nDROP TABLE IF EXISTS `{table}`;\n")
                f.write(f"{create_stmt};\n\n")

                # INSERT rows
                # Meme `table`, meme raison qu'au SHOW CREATE ci-dessus.
                #
                # PAR PAQUETS, JAMAIS `fetchall()` (2026-10-26). La table entiere
                # etait chargee en memoire avant d'etre ecrite : le pic du
                # processus suivait la taille de la PLUS GROSSE table. Mesure sur
                # MySQL isole, lignes de 1 Ko : 50 000 lignes -> 85 Mo,
                # 200 000 -> 251 Mo. Dans un conteneur limite en memoire, une
                # base assez grosse fait tuer le backend par le noyau (OOM).
                # Par paquets : 31 Mo pour 50 000 lignes comme pour 800 000 (meme banc).
                # nosemgrep: rw-sql-fstring-execute
                cur.execute(f"SELECT * FROM `{table}`")
                cols = [desc[0] for desc in cur.description]
                col_names = ', '.join(f'`{c}`' for c in cols)
                while True:
                    rows = cur.fetchmany(_LIGNES_PAR_PAQUET)
                    if not rows:
                        break
                    for row in rows:
                        vals = []
                        for v in row:
                            if v is None:
                                vals.append('NULL')
                            elif isinstance(v, (int, float)):
                                vals.append(str(v))
                            elif isinstance(v, bytes):
                                vals.append(f"X'{v.hex()}'")
                            else:
                                vals.append(_litteral_sql(v))
                        f.write(f"INSERT INTO `{table}` ({col_names}) VALUES ({', '.join(vals)});\n")

            for vue in vues:
                # `vue` vient du catalogue (information_schema), meme raison que `table`.
                # nosemgrep: rw-sql-fstring-execute
                cur.execute(f"SHOW CREATE VIEW `{vue}`")
                definition = cur.fetchone()[1]
                f.write(f"\nDROP VIEW IF EXISTS `{vue}`;\n")
                f.write(f"{definition};\n")

            f.write(f"\n-- End of backup {timestamp}\n")

        conn.close()
        conn = None

        # Rename atomique : le backup n'existe sous son nom final que s'il est
        # complet. Puis sidecar .sha256 pour verification d'integrite.
        os.replace(tmppath, filepath)
        sha = hashlib.sha256()
        with open(filepath, 'rb') as fh:
            for chunk in iter(lambda: fh.read(65536), b''):
                sha.update(chunk)
        with _ouvre_prive(str(filepath) + '.sha256', 'w') as sf:
            sf.write(f"{sha.hexdigest()}  {filename}\n")

        size_mb = filepath.stat().st_size / (1024 * 1024)
        _log.info("Backup cree: %s (%.1f MB, sha256 %s...)", filename, size_mb, sha.hexdigest()[:12])
        return str(filepath)

    except Exception as e:
        _log.error("Backup echoue: %s", e)
        # Nettoyer le .tmp partiel pour ne pas laisser de fichier corrompu.
        try:
            if tmppath.exists():
                tmppath.unlink()
        except Exception:
            pass
        raise
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _signale_non_sauvegardes(cur):
    """Journalise les triggers et routines de la base, que le dump n'emporte pas."""
    absents = []
    for requete, quoi in (
            ("SELECT TRIGGER_NAME FROM information_schema.TRIGGERS "
             "WHERE TRIGGER_SCHEMA = DATABASE()", 'trigger'),
            ("SELECT ROUTINE_NAME FROM information_schema.ROUTINES "
             "WHERE ROUTINE_SCHEMA = DATABASE()", 'routine')):
        try:
            cur.execute(requete)
            absents += [f"{quoi} {row[0]}" for row in cur.fetchall()]
        except Exception as e:
            _log.warning("Sauvegarde : inventaire des %ss impossible (%s)", quoi, e)
    if absents:
        _log.warning("Sauvegarde INCOMPLETE : %s non sauvegarde(s) (a recreer a la main "
                     "apres une restauration)", ', '.join(absents))
    return absents


def cleanup_old_backups():
    """Supprime les backups plus anciens que BACKUP_RETENTION_DAYS."""
    retention = int(os.environ.get('BACKUP_RETENTION_DAYS', '30'))
    if retention <= 0:
        return

    cutoff = datetime.now() - timedelta(days=retention)
    deleted = 0

    for f in BACKUP_DIR.glob('rootwarden_backup_*.sql.gz'):
        try:
            mtime = datetime.fromtimestamp(f.stat().st_mtime)
            if mtime < cutoff:
                f.unlink()
                # Supprimer le sidecar .sha256 associe s'il existe.
                sidecar = Path(str(f) + '.sha256')
                if sidecar.exists():
                    sidecar.unlink()
                deleted += 1
                _log.debug("Backup supprime: %s", f.name)
        except Exception as e:
            _log.warning("Erreur suppression %s: %s", f.name, e)

    nettoie_tmp_orphelins()

    if deleted > 0:
        _log.info("Purge backups: %d fichier(s) supprime(s) (retention %d jours)", deleted, retention)


# ══ L'ETAT DE LA SAUVEGARDE AUTOMATIQUE ═══════════════════════════════════
#
# 2026-10-26, constat en production : la sauvegarde etait tuee par le noyau
# (memoire) a chaque tentative, toutes les heures, depuis deux mois et demi.
# AUCUNE trace : un processus tue n'ecrit pas « Backup echoue », et le seul
# reste etait un `.tmp` vide — 1 686 au total. Le dernier dump valide datait
# d'aout ; rien ne le signalait.
#
# Ce fichier est ecrit AVANT le dump. S'il dit encore « en_cours » au demarrage
# suivant, la sauvegarde a ete interrompue : c'est le redemarrage qui la
# declare en echec, puisque le processus tue ne le pourra jamais.
_NOM_ETAT = '.etat-sauvegarde.json'

# Un `.tmp` que personne n'a ecrit depuis une heure est orphelin. Un dump EN
# COURS (une sauvegarde manuelle dans un autre worker) l'ecrit sans cesse.
_TMP_ORPHELIN_APRES_S = 3600

# Au-dela, une sauvegarde quotidienne est en retard.
_RETARD_HEURES = 26


def _active() -> bool:
    return os.environ.get('BACKUP_ENABLED', '').lower() == 'true'


def _lit_etat() -> dict:
    try:
        with open(BACKUP_DIR / _NOM_ETAT, encoding='utf-8') as f:
            etat = json.load(f)
        return etat if isinstance(etat, dict) else {}
    except (OSError, ValueError):
        return {}


def _ecrit_etat(etat: dict) -> None:
    """Ecriture atomique : un etat a moitie ecrit vaudrait un etat perdu."""
    BACKUP_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    provisoire = BACKUP_DIR / (_NOM_ETAT + '.ecriture')
    with _ouvre_prive(provisoire, 'w') as f:
        json.dump(etat, f, ensure_ascii=False)
    os.replace(provisoire, BACKUP_DIR / _NOM_ETAT)


def sauvegarde_due(maintenant=None) -> bool:
    """Une sauvegarde automatique est-elle due aujourd'hui ?

    Le scheduler appelle `run_backup()` UNE FOIS PAR HEURE, et la sauvegarde
    tournait a chaque appel — alors que `BACKUP_ENABLED` est documente comme un
    « backup quotidien » (srv-docker.env.example). Desormais :
      - une sauvegarde du jour (automatique ou manuelle) suffit ;
      - UNE tentative automatique par jour, REUSSIE OU NON. Une tentative qui a
        echoue — ou qui a ete tuee — n'est pas relancee avant le lendemain : la
        relancer a l'heure suivante reproduirait l'echec, en boucle, comme en
        production. L'echec reste visible (`etat_sauvegarde`).
    """
    if not _active():
        return False
    jour = (maintenant or datetime.now()).strftime('%Y%m%d')
    # `*.sql.gz` exclut les `.tmp` (sauvegarde interrompue) et les `.sha256`.
    if any(BACKUP_DIR.glob(f'rootwarden_backup_{jour}_*.sql.gz')):
        return False
    tentee = str(_lit_etat().get('debut', ''))[:10].replace('-', '')
    return tentee != jour


def run_backup():
    """Point d'entree pour le scheduler : au plus une tentative par jour."""
    if not sauvegarde_due():
        return
    debut = _horodate(time.time())
    avant = _lit_etat()
    _ecrit_etat({'statut': 'en_cours', 'debut': debut})
    try:
        chemin = create_backup()
    except OperationEnCours as e:
        # Rien n'a ete tente : le prochain passage reessaie, le jour n'est pas use.
        _log.info("Sauvegarde automatique reportee : %s", e)
        _ecrit_etat(avant)
        return
    except Exception as e:
        # `create_backup` a deja journalise « Backup echoue » et retire son .tmp.
        _ecrit_etat({'statut': 'echec', 'debut': debut,
                     'fin': _horodate(time.time()),
                     'cause': str(e)[:300]})
        return
    _ecrit_etat({'statut': 'ok', 'debut': debut,
                 'fin': _horodate(time.time()),
                 'fichier': os.path.basename(chemin)})
    try:
        cleanup_old_backups()
    except Exception as e:
        _log.warning("Rotation des sauvegardes echouee : %s", e)


def signale_sauvegarde_interrompue() -> bool:
    """Au demarrage du scheduler : une tentative restee « en_cours » a ete tuee.

    Rend True si elle a ete declaree en echec (et journalisee comme telle).
    """
    etat = _lit_etat()
    if etat.get('statut') != 'en_cours':
        return False
    cause = ("interrompue : le processus s'est arrete pendant la sauvegarde "
             "(memoire insuffisante ou redemarrage)")
    _ecrit_etat({**etat, 'statut': 'echec', 'cause': cause})
    _log.error("Backup echoue: sauvegarde automatique commencee le %s %s",
               etat.get('debut', '?'), cause)
    return True


def nettoie_tmp_orphelins(maintenant=None) -> int:
    """Supprime les `.tmp` que personne n'ecrit plus ; rend leur nombre."""
    limite = (maintenant or time.time()) - _TMP_ORPHELIN_APRES_S
    retires = 0
    for tmp in BACKUP_DIR.glob('rootwarden_backup_*.sql.gz.tmp'):
        try:
            if tmp.stat().st_mtime < limite:
                tmp.unlink()
                retires += 1
        except OSError:
            pass
    if retires:
        _log.warning("Sauvegardes : %d fichier(s) .tmp orphelin(s) supprime(s) "
                     "(sauvegardes interrompues)", retires)
    return retires


def _horodate(epoque) -> str:
    """L'instant avec son decalage : sans lui, l'ecran le lisait comme local."""
    return datetime.fromtimestamp(epoque).astimezone().isoformat(timespec='seconds')


def _plus_recente(tentative, derniere_mtime) -> bool:
    """La tentative a-t-elle commence apres la derniere sauvegarde reussie ?"""
    if derniere_mtime is None:
        return True
    try:
        return datetime.fromisoformat(str(tentative.get('debut'))).timestamp() > derniere_mtime
    except ValueError:
        return True


def etat_sauvegarde(maintenant=None) -> dict:
    """L'etat de la sauvegarde automatique, pour la supervision.

    `niveau` : `desactivee`, `ok`, `en_cours`, `echec` (la derniere tentative a
    echoue), `en_retard` (aucune sauvegarde depuis plus de 26 h).
    """
    maintenant = maintenant or datetime.now()
    reussies = list(BACKUP_DIR.glob('rootwarden_backup_*.sql.gz')) if BACKUP_DIR.exists() else []
    derniere = max((f.stat().st_mtime for f in reussies), default=None)
    age_h = None if derniere is None else round(
        (maintenant.timestamp() - derniere) / 3600, 1)
    tentative = _lit_etat()
    orphelins = sum(1 for _ in BACKUP_DIR.glob('rootwarden_backup_*.sql.gz.tmp')) \
        if BACKUP_DIR.exists() else 0

    if not _active():
        niveau = 'desactivee'
    elif tentative.get('statut') == 'en_cours':
        niveau = 'en_cours'
    elif tentative.get('statut') == 'echec' and _plus_recente(tentative, derniere):
        # Un echec suivi d'une sauvegarde reussie (manuelle) n'est plus l'etat.
        niveau = 'echec'
    elif age_h is None or age_h > _RETARD_HEURES:
        niveau = 'en_retard'
    else:
        niveau = 'ok'

    return {
        'niveau': niveau,
        'active': _active(),
        'derniere_reussie': None if derniere is None
        else _horodate(derniere),
        'age_heures': age_h,
        'derniere_tentative': tentative or None,
        'tmp_orphelins': orphelins,
    }


def list_backups() -> list:
    """Liste les backups existants (pour l'API)."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    backups = []
    for f in sorted(BACKUP_DIR.glob('rootwarden_backup_*.sql.gz'), reverse=True):
        stat = f.stat()
        backups.append({
            'filename': f.name,
            'size_mb': round(stat.st_size / (1024 * 1024), 2),
            'created_at': _horodate(stat.st_mtime),
        })
    return backups


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    if '--etat' in sys.argv[1:]:
        # Pour une supervision sur l'hote :
        #   docker exec rootwarden_python python /app/db_backup.py --etat
        # Sortie 1 si la derniere tentative a echoue ou si la sauvegarde est en retard.
        etat = etat_sauvegarde()
        print(json.dumps(etat, ensure_ascii=False, indent=2))
        sys.exit(1 if etat['niveau'] in ('echec', 'en_retard') else 0)
    try:
        path = create_backup()
    except OperationEnCours as e:
        sys.exit(str(e))
    print(f"Backup cree: {path}")
    cleanup_old_backups()
