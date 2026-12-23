"""
ssh_audit_results : created_at ET audited_at sur les deux historiques de
schema — audit 2026-11-24, BUG-PY-7.

init.sql creait created_at sans audited_at ; la 041 ajoutait audited_at avec
un defaut NULL que AUCUN INSERT ne renseignait (historique et tendance 30 jours
aveugles aux nouveaux audits). La 021, elle, creait audited_at sans created_at,
sur lequel drift.py et le portail trient.

La migration 068 a ete rejouee sur un MySQL 9.7 jetable pour les trois
historiques (init.sql d'avant, 021, init.sql neuf) — voir le message du commit.
Ici on verrouille ce qui se lit sans base : les INSERT renseignent audited_at,
et la migration, decoupee comme le fait db_migrate.py, porte les gestes
attendus.
"""
import ast
import os
import pathlib
import re

import pytest

_BACKEND = pathlib.Path(__file__).resolve().parents[1]
_RELATIF = pathlib.Path('mysql') / 'migrations' / '068_ssh_audit_results_dates.sql'


@pytest.fixture(scope='module')
def migration():
    """Le texte de la migration 068, ou un skip qui NOMME sa fenetre."""
    for parent in pathlib.Path(__file__).resolve().parents:
        if (parent / _RELATIF).is_file():
            return (parent / _RELATIF).read_text(encoding='utf-8')
    if os.environ.get('GITHUB_ACTIONS'):
        pytest.fail(f"{_RELATIF} INTROUVABLE alors que GITHUB_ACTIONS est defini : "
                    "ce garde n'a rien pu mesurer. Verifier le checkout.")
    pytest.skip(f"SANS OBJET ICI : {_RELATIF} n'est pas visible (seul backend/ est "
                "copie). Ce garde mord en CI, sur un checkout complet ; ce skip ne "
                "vaut PAS « rien a signaler ».")


def _chaines_sql():
    """Les litteraux (concatenes) qui inserent dans ssh_audit_results."""
    for f in sorted(list(_BACKEND.glob('*.py')) + list(_BACKEND.glob('routes/*.py'))):
        for n in ast.walk(ast.parse(f.read_text(encoding='utf-8'))):
            if isinstance(n, ast.Call) and getattr(n.func, 'attr', '') == 'execute' and n.args:
                a = n.args[0]
                if isinstance(a, ast.Constant) and isinstance(a.value, str) \
                        and 'INSERT INTO ssh_audit_results' in a.value:
                    yield f"{f.relative_to(_BACKEND)}:{n.lineno}", a.value


def test_chaque_insert_renseigne_audited_at():
    inserts = list(_chaines_sql())
    # Audit n°3 : une seule ecriture, commune a la route et au planificateur.
    assert len(inserts) >= 1, f'temoin : une ecriture attendue, vu {inserts}'
    sans = [ou for ou, sql in inserts if 'audited_at' not in sql]
    assert sans == [], f"INSERT sans audited_at : {sans}"


def _instructions(sql_raw):
    """Decoupage FIDELE a db_migrate._clean_sql + _execute_migration."""
    lignes = [l for l in sql_raw.splitlines() if l.strip() not in ('SELECT 1;', 'SELECT 1')]
    out = []
    for s in '\n'.join(lignes).strip().split(';'):
        c = '\n'.join(l for l in s.strip().splitlines() if not l.strip().startswith('--')).strip()
        if c:
            out.append(' '.join(c.split()))
    return out


def test_la_migration_garantit_les_deux_colonnes(migration):
    inst = _instructions(migration)
    for col in ('created_at', 'audited_at'):
        # Ajoutee SANS defaut d'abord, pour etre remplie depuis sa jumelle.
        assert f"ALTER TABLE ssh_audit_results ADD COLUMN {col} TIMESTAMP NULL DEFAULT NULL" in inst
        assert f"ALTER TABLE ssh_audit_results MODIFY COLUMN {col} TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP" in inst
    assert any(i.startswith('UPDATE ssh_audit_results SET audited_at = created_at') for i in inst)
    assert any(i.startswith('UPDATE ssh_audit_results SET created_at = audited_at') for i in inst)
    # Le remplissage precede le defaut : sinon une colonne ajoutee prendrait
    # l'heure de la migration au lieu de celle de sa jumelle.
    premier_modify = min(i for i, s in enumerate(inst) if 'MODIFY COLUMN' in s)
    dernier_update = max(i for i, s in enumerate(inst) if s.startswith('UPDATE'))
    assert dernier_update < premier_modify


def test_aucun_point_virgule_dans_un_commentaire(migration):
    """Le lanceur coupe sur `;` AVANT de retirer les commentaires."""
    for ligne in migration.splitlines():
        if ligne.strip().startswith('--'):
            assert ';' not in ligne, ligne
    assert not re.search(r"--[^\n]*'", migration), \
        "pas d'apostrophe dans les commentaires (meme regle que les migrations voisines)"
