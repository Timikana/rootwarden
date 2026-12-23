"""
test_sauvegardes_audit2.py - Sauvegardes (audit n°2, L3-14).

- Un dump SANS empreinte sha256 n'est plus restaure, sauf demande explicite.
- B03 : une empreinte qui ne correspond pas rend le dump invalide.
- Les vues sont sauvegardees par leur definition, sans leurs lignes ; les
  triggers et routines, non sauvegardes, sont signales.
- L'erreur de la base n'est pas relayee par `restore_backup`.
- B11 : la rotation ne supprime que les dumps plus vieux que la retention.
"""
import gzip
import importlib
import logging
import os
import sys
import time

import pytest


@pytest.fixture
def db(tmp_path, monkeypatch):
    saved = sys.modules.pop('db_backup', None)
    try:
        mod = importlib.import_module('db_backup')
        monkeypatch.setattr(mod, 'BACKUP_DIR', tmp_path)
        yield mod
    finally:
        sys.modules['db_backup'] = saved if saved is not None else mod


def _dump(db, nom='rootwarden_backup_20261201_020000.sql.gz', empreinte=True, contenu=None):
    chemin = db.BACKUP_DIR / nom
    with gzip.open(chemin, 'wt', encoding='utf-8') as f:
        f.write(contenu or "DROP TABLE IF EXISTS `t`;\nCREATE TABLE `t` (`id` int);\n"
                           "INSERT INTO `t` (`id`) VALUES (1);\n")
    if empreinte is True:
        (db.BACKUP_DIR / (nom + '.sha256')).write_text(f"{db._sha256_file(chemin)}  {nom}\n")
    elif empreinte:
        (db.BACKUP_DIR / (nom + '.sha256')).write_text(f"{empreinte}  {nom}\n")
    return chemin


class _Curseur:
    def __init__(self, journal, panne=None, vues=(), triggers=()):
        self.j, self.panne = journal, panne
        self.vues, self.triggers = list(vues), list(triggers)
        self._rendu, self.description = [], None

    def execute(self, sql, *a):
        self.j.append(sql)
        if self.panne and sql.startswith('INSERT'):
            raise RuntimeError(self.panne)
        if 'information_schema.VIEWS' in sql:
            self._rendu = [(v,) for v in self.vues]
        elif 'information_schema.TRIGGERS' in sql:
            self._rendu = [(t,) for t in self.triggers]
        elif sql == 'SHOW TABLES':
            self._rendu = [('t',)] + [(v,) for v in self.vues]
        elif sql.startswith('SHOW CREATE TABLE'):
            self._rendu = [('t', 'CREATE TABLE `t` (`id` int)')]
        elif sql.startswith('SHOW CREATE VIEW'):
            self._rendu = [('v', 'CREATE VIEW `v` AS select `t`.`id` AS `id` from `t`')]
        elif sql.startswith('SELECT * FROM'):
            self.description = [('id',)]
            self._rendu = [(1,), (2,)]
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


class _Conn:
    def __init__(self, curseur):
        self.c = curseur

    def start_transaction(self, **k):
        pass

    def cursor(self):
        return self.c

    def commit(self):
        pass

    def rollback(self):
        pass

    def close(self):
        pass


@pytest.fixture
def base(monkeypatch):
    import mysql.connector
    etat = {'journal': [], 'kw': {}}

    def connecte(**k):
        return _Conn(_Curseur(etat['journal'], **etat['kw']))
    monkeypatch.setattr(mysql.connector, 'connect', connecte)
    return etat


# ── Empreinte ───────────────────────────────────────────────────────────────

def test_L3_14_un_dump_sans_empreinte_n_est_pas_restaure(db, base):
    chemin = _dump(db, empreinte=False)
    r = db.restore_backup(chemin.name, sans_sauvegarde_securite=True)
    assert r['success'] is False and 'Empreinte' in r['error'] and r['empreinte_absente'] is True
    assert not any(s.startswith('INSERT') for s in base['journal'])


def test_L3_14_temoin_demande_explicite_pour_un_dump_ancien(db, base):
    chemin = _dump(db, empreinte=False)
    r = db.restore_backup(chemin.name, sans_sauvegarde_securite=True, sans_empreinte=True)
    assert r['success'] is True


def test_L3_14_temoin_un_dump_avec_empreinte_est_restaure(db, base):
    chemin = _dump(db)
    r = db.restore_backup(chemin.name, sans_sauvegarde_securite=True)
    assert r['success'] is True and r['statements'] == 3


def test_B03_une_empreinte_fausse_rend_le_dump_invalide(db):
    chemin = _dump(db, empreinte='0' * 64)
    r = db.verify_backup(chemin.name)
    assert r['valid'] is False and r['sha_ok'] is False


def test_B03_temoin_empreinte_juste(db):
    chemin = _dump(db)
    r = db.verify_backup(chemin.name)
    assert r['valid'] is True and r['sha_ok'] is True


def test_L3_14_l_erreur_de_la_base_n_est_pas_relayee(db, base):
    chemin = _dump(db)
    base['kw'] = {'panne': "Access denied for user 'compte'@'base.example'"}
    r = db.restore_backup(chemin.name, sans_sauvegarde_securite=True)
    assert r['success'] is False
    assert 'Access denied' not in r['error'] and 'apres 2 statement' in r['error']


# ── Vues, triggers ──────────────────────────────────────────────────────────

def test_L3_14_une_vue_est_sauvegardee_par_sa_definition_sans_ses_lignes(db, base):
    base['kw'] = {'vues': ['v']}
    chemin = db.create_backup()
    with gzip.open(chemin, 'rt', encoding='utf-8') as f:
        texte = f.read()
    assert 'DROP VIEW IF EXISTS `v`;' in texte and 'CREATE VIEW `v`' in texte
    assert 'DROP TABLE IF EXISTS `v`' not in texte
    assert not any(s == 'SELECT * FROM `v`' for s in base['journal'])
    # la vue vient APRES la table dont elle depend
    assert texte.index('CREATE TABLE `t`') < texte.index('CREATE VIEW `v`')


def test_L3_14_temoin_sans_vue_le_dump_est_inchange(db, base):
    chemin = db.create_backup()
    with gzip.open(chemin, 'rt', encoding='utf-8') as f:
        texte = f.read()
    assert 'VIEW' not in texte
    assert texte.count('INSERT INTO `t`') == 2


def test_L3_14_un_trigger_non_sauvegarde_est_signale(db, base, caplog):
    base['kw'] = {'triggers': ['trg_audit']}
    db.create_backup()
    assert any('trg_audit' in r.getMessage() and r.levelno == logging.WARNING
               for r in caplog.records)


# ── Rotation (B11) ──────────────────────────────────────────────────────────

def test_B11_la_rotation_ne_supprime_que_les_dumps_perimes(db, monkeypatch):
    monkeypatch.setenv('BACKUP_RETENTION_DAYS', '30')
    vieux = _dump(db, 'rootwarden_backup_20250101_020000.sql.gz')
    recent = _dump(db, 'rootwarden_backup_20261201_020000.sql.gz')
    il_y_a_60_j = time.time() - 60 * 86400
    os.utime(vieux, (il_y_a_60_j, il_y_a_60_j))
    db.cleanup_old_backups()
    assert not vieux.exists() and not (db.BACKUP_DIR / (vieux.name + '.sha256')).exists()
    assert recent.exists() and (db.BACKUP_DIR / (recent.name + '.sha256')).exists()


@pytest.mark.accorde('can_admin_portal')
def test_la_route_dit_qu_il_manque_l_empreinte(db, base, client, superadmin_headers, mock_db):
    """Audit n°3, P5-17 : l'ecran s'en sert pour offrir la demande explicite."""
    chemin = _dump(db, empreinte=False)
    r = client.post('/admin/backups/restore', headers=superadmin_headers, json={'filename': chemin.name})
    assert r.status_code == 409 and r.get_json()['empreinte_absente'] is True
