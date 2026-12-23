"""
test_audit3_bashrc.py - Audit n°3 : l'etat d'un .bashrc, sa sauvegarde, et un
deploiement refuse qui ne laisse aucune trace.

Les commandes s'executent POUR DE VRAI, sur un dossier personnel temporaire.
"""
import os
import subprocess

import pytest

import routes.bashrc as bb

MODELE = 'echo modele\n'
CUSTOM = 'echo ancien\n# >>> USER CUSTOM >>>\nalias ll="ls -l"\n# <<< USER CUSTOM <<<\n'


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / 'h'
    h.mkdir()

    def execute(client, *a, **k):
        cmd = next(x for x in a if x and ('bashrc' in x or 'passwd' in x))
        r = subprocess.run(['sh', '-c', cmd], capture_output=True, text=True, timeout=20)
        return r.stdout, r.stderr, r.returncode
    monkeypatch.setattr(bb, '_dans_le_home', execute)
    monkeypatch.setattr(bb, '_ssh_exec', execute)
    return h


def _deploie(home, modele=MODELE, ts='20260101_000000', mode='merge'):
    return bb._deploie_bashrc(None, 'pw', 'alice', {'home': str(home)}, modele, 'x', mode, False, ts)


def _fichiers(home):
    return {p.name: p.read_text() for p in home.iterdir() if p.is_file()}


# ── L'etat affiche ──────────────────────────────────────────────────────────

@pytest.mark.parametrize('contenu, attendu', [
    ('echo a\n', (True, 7, False)), (CUSTOM, (True, len(CUSTOM), True)), ('', (True, 0, False)),
    (None, (False, 0, False)),
])
def test_l_etat_d_un_bashrc(home, contenu, attendu):
    if contenu is not None:
        (home / '.bashrc').write_text(contenu)
    e = bb._inspect_bashrc(None, 'pw', str(home), 'alice')
    assert (e['exists'], e['size'], e['has_custom']) == attendu


def test_un_examen_en_echec_n_est_pas_absent(home, monkeypatch):
    monkeypatch.setattr(bb, '_dans_le_home', lambda *a, **k: ('', 'refuse', 1))
    assert bb._inspect_bashrc(None, 'pw', str(home), 'alice')['exists'] is None


def test_des_comptes_illisibles_ne_sont_pas_zero_compte(monkeypatch):
    monkeypatch.setattr(bb, '_ssh_exec', lambda *a, **k: ('', 'sudo: refuse', 1))
    with pytest.raises(bb.LectureEchouee):
        bb._list_users(None, 'pw')


# ── Le deploiement ──────────────────────────────────────────────────────────

@pytest.mark.parametrize('contenu', ['echo ancien\n', ''])
def test_un_fichier_existant_est_sauvegarde(home, contenu):
    (home / '.bashrc').write_text(contenu)
    r = _deploie(home)
    assert r['ok'] is True and r['backup'] == '.bashrc.bak.20260101_000000'
    assert _fichiers(home) == {'.bashrc': MODELE, '.bashrc.bak.20260101_000000': contenu}


def test_un_compte_vierge_n_a_pas_de_sauvegarde(home):
    r = _deploie(home)
    assert r['ok'] is True and r['backup'] is None
    assert _fichiers(home) == {'.bashrc': MODELE}


@pytest.mark.skipif(os.geteuid() == 0, reason='root lit tout')
@pytest.mark.parametrize('pose', ['illisible', 'lien_casse', 'dossier'])
def test_un_bashrc_illisible_n_est_pas_remplace(home, pose):
    b = home / '.bashrc'
    if pose == 'illisible':
        b.write_text('precieux\n')
        b.chmod(0)
    elif pose == 'lien_casse':
        b.symlink_to(home / 'nulle-part')
    else:
        b.mkdir()
    r = _deploie(home)
    assert r['ok'] is False and 'ne peut pas le lire' in r['error']
    assert [p.name for p in home.iterdir()] == ['.bashrc']
    if pose == 'illisible':
        b.chmod(0o600)
        assert b.read_text() == 'precieux\n'


def test_une_syntaxe_refusee_ne_touche_a_rien(home):
    (home / '.bashrc').write_text(CUSTOM)
    (home / '.bashrc.local').write_text('export A=1\n')
    avant = _fichiers(home)
    for i in range(3):
        r = _deploie(home, modele='if then\n', ts=f'20260101_00000{i}')
        assert r['ok'] is False and r['syntax_ok'] is False and r['syntax_err']
    assert _fichiers(home) == avant


def test_le_bloc_personnel_rejoint_bashrc_local(home):
    (home / '.bashrc').write_text(CUSTOM)
    (home / '.bashrc.local').write_text('export A=1\n')
    (home / '.bashrc.local').chmod(0o600)
    r = _deploie(home)
    assert r['ok'] is True and r['custom_migrated'] is True
    local = (home / '.bashrc.local').read_text()
    assert local.startswith('export A=1\n') and local.count('alias ll="ls -l"') == 1
    assert (home / '.bashrc.local').stat().st_mode & 0o777 == 0o600
    assert sorted(_fichiers(home)) == ['.bashrc', '.bashrc.bak.20260101_000000', '.bashrc.local']


@pytest.mark.parametrize('local', ['export A=1\n', None])
def test_un_remplacement_impossible_retire_le_bloc_copie(home, local, monkeypatch, tmp_path):
    """`mv` refuse (attribut immuable, par exemple) : .bashrc.local revient a l'identique."""
    (home / '.bashrc').write_text(CUSTOM)
    if local:
        (home / '.bashrc.local').write_text(local)
    faux = tmp_path / 'bin'
    faux.mkdir()
    (faux / 'mv').write_text('#!/bin/sh\necho "Operation not permitted" >&2\nexit 1\n')
    (faux / 'mv').chmod(0o755)
    monkeypatch.setenv('PATH', f"{faux}:{os.environ['PATH']}")
    r = _deploie(home)
    assert r['ok'] is False and 'Operation not permitted' in r['error']
    f = _fichiers(home)
    assert f['.bashrc'] == CUSTOM and f.get('.bashrc.local') == local
    assert not [n for n in f if '.rw.' in n]


# ── Les sauvegardes ─────────────────────────────────────────────────────────

def test_la_plus_recente_est_celle_du_nom(home):
    """`cp -a` garde la date du CONTENU : la derniere sauvegarde peut etre « vieille »."""
    for nom, date in (('.bashrc.bak.20260101_000000', 2_000_000_000),
                      ('.bashrc.bak.20260301_000000', 1_000_000_000), ('.bashrc.bak.x', 1)):
        (home / nom).write_text('x')
        os.utime(home / nom, (date, date))
    assert [b['name'] for b in bb._liste_backups(None, 'pw', str(home))] == [
        '.bashrc.bak.20260301_000000', '.bashrc.bak.20260101_000000']


def test_aucune_sauvegarde_et_lecture_impossible_se_distinguent(home):
    assert bb._liste_backups(None, 'pw', str(home)) == []
    with pytest.raises(bb.LectureEchouee):
        bb._liste_backups(None, 'pw', str(home / 'absent' / '.bashrc'))
