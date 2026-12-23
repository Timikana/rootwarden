"""
test_sauvegardes_verrou.py - Audit n°3, P5-15 : une seule operation a la fois.

La passerelle coupe a 120 s, l'ecran invitait a recommencer, et rien n'empechait
une seconde restauration pendant la premiere. Le backend tourne sur quatre
PROCESSUS : l'exclusion est donc mesuree entre de vrais processus.
"""
import importlib
import pathlib
import subprocess
import sys
import threading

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


_AUTRE = """
import pathlib, sys
import db_backup
db_backup.BACKUP_DIR = pathlib.Path(sys.argv[1])
with db_backup._operation(sys.argv[2]):
    print('prete', flush=True)
    sys.stdin.readline()
"""


@pytest.fixture
def autre_processus(db):
    """Un autre processus tient `quoi` ; `finit()` le laisse terminer."""
    lances = []

    def lance(quoi):
        p = subprocess.Popen([sys.executable, '-c', _AUTRE, str(db.BACKUP_DIR), quoi],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                             cwd=pathlib.Path(db.__file__).parent)
        lances.append(p)
        assert p.stdout.readline().strip() == 'prete'

        def finit():
            p.communicate('\n', timeout=20)
        return p, finit
    yield lance
    for p in lances:
        p.kill()
        p.communicate()


@pytest.mark.parametrize('en_cours', ['restauration', 'sauvegarde'])
@pytest.mark.parametrize('demande', ['restauration', 'sauvegarde'])
def test_deux_operations_ne_se_croisent_pas(db, autre_processus, monkeypatch, en_cours, demande):
    faits = []
    monkeypatch.setattr(db, '_restaure', lambda *a: faits.append('restauration') or {'success': True})
    monkeypatch.setattr(db, '_ecrit_dump', lambda: faits.append('sauvegarde') or 'x')
    monkeypatch.setattr(db, '_safe_backup_path', lambda n: n)
    geste = (lambda: db.restore_backup('x')) if demande == 'restauration' else db.create_backup
    _, finit = autre_processus(en_cours)

    with pytest.raises(db.OperationEnCours, match=en_cours):
        geste()
    assert faits == [] and db.operation_en_cours() == en_cours

    finit()
    geste()
    assert faits == [demande], 'temoin : la premiere finie, la seconde passe'
    assert db.operation_en_cours() is None


def test_un_processus_tue_ne_bloque_pas_les_suivants(db, autre_processus, monkeypatch):
    monkeypatch.setattr(db, '_ecrit_dump', lambda: 'x')
    p, _ = autre_processus('restauration')
    p.kill()
    p.wait()
    assert db.operation_en_cours() is None
    assert db.create_backup() == 'x'


def test_deux_fils_d_un_meme_processus_s_excluent_aussi(db):
    dedans, sortir = threading.Event(), threading.Event()

    def tient():
        with db._operation('restauration'):
            dedans.set()
            sortir.wait(10)
    t = threading.Thread(target=tient)
    t.start()
    assert dedans.wait(5)
    with pytest.raises(db.OperationEnCours):
        db.create_backup()
    sortir.set()
    t.join()


def test_la_restauration_cree_sa_sauvegarde_de_securite_sous_son_propre_verrou(db, monkeypatch):
    monkeypatch.setattr(db, '_safe_backup_path', lambda n: n)
    monkeypatch.setattr(db, '_ecrit_dump', lambda: 'securite')
    monkeypatch.setattr(db, '_restaure', lambda *a: {'success': True, 'safety_backup': db.create_backup()})
    assert db.restore_backup('x')['safety_backup'] == 'securite'


def test_la_sauvegarde_automatique_reportee_n_use_pas_le_jour(db, autre_processus, monkeypatch):
    monkeypatch.setenv('BACKUP_ENABLED', 'true')
    monkeypatch.setattr(db, '_ecrit_dump', lambda: 'x')
    _, finit = autre_processus('restauration')
    db.run_backup()
    assert db.sauvegarde_due() is True
    finit()
    db.run_backup()
    assert db._lit_etat()['statut'] == 'ok'


@pytest.mark.accorde('can_admin_portal')
def test_les_routes_repondent_409_et_la_liste_dit_ce_qui_tourne(db, autre_processus, client, superadmin_headers, mock_db):
    (db.BACKUP_DIR / 'rootwarden_backup_20261201_020000.sql.gz').write_bytes(b'x')
    autre_processus('restauration')

    creation = client.post('/admin/backups', headers=superadmin_headers, json={})
    restauration = client.post('/admin/backups/restore', headers=superadmin_headers,
                               json={'filename': 'rootwarden_backup_20261201_020000.sql.gz'})
    for r in (creation, restauration):
        assert r.status_code == 409 and 'restauration est deja en cours' in r.get_json()['message']
    assert client.get('/admin/backups', headers=superadmin_headers).get_json()['en_cours'] == 'restauration'
