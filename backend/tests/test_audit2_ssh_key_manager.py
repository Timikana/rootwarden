"""
Audit n°2, L1-23 — la cle privee de la plateforme.

- creee DIRECTEMENT en 0600 (elle etait ecrite puis passee en 0600 : fenetre a
  l'umask) — mutation K02 (cle privee en 0644) ;
- repertoire en 0700 (etait 0755) ;
- l'archive garde 0600, la purge detruit le VIEUX et garde le RECENT ;
- `PLATFORM_KEY_ARCHIVE_DAYS` negatif ou illisible -> 30 ; `0` -> purge
  desactivee, comme documente, mais dit.

`conftest.py` remplace `ssh_key_manager` par un MagicMock : on charge le VRAI.
"""
import importlib.util
import logging
import os
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

_CHEMIN = Path(__file__).resolve().parents[1] / 'ssh_key_manager.py'


def _charge(nom='ssh_key_manager_reel_audit2'):
    spec = importlib.util.spec_from_file_location(nom, _CHEMIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


skm = _charge()


@pytest.fixture
def depot(tmp_path, monkeypatch):
    d = tmp_path / 'platform_ssh'
    monkeypatch.setattr(skm, 'PLATFORM_SSH_DIR', d)
    monkeypatch.setattr(skm, 'PRIVATE_KEY_PATH', d / 'rootwarden_ed25519')
    monkeypatch.setattr(skm, 'PUBLIC_KEY_PATH', d / 'rootwarden_ed25519.pub')
    monkeypatch.setattr(skm, 'ARCHIVE_DIR', d / 'archive')
    return d


def _mode(p):
    return stat.S_IMODE(os.stat(p).st_mode)


@pytest.mark.parametrize('umask', [0o022, 0o077])
def test_droits_finaux(depot, umask):
    """Les droits sont FIXES, quel que soit l'umask du processus."""
    ancien = os.umask(umask)
    try:
        skm.generate_platform_key()
    finally:
        os.umask(ancien)
    assert _mode(depot) == 0o700
    assert _mode(skm.PRIVATE_KEY_PATH) == 0o600
    assert _mode(skm.PUBLIC_KEY_PATH) == 0o644
    assert skm.get_platform_public_key().startswith('ssh-ed25519 ')      # temoin


def test_la_cle_privee_n_existe_jamais_avec_les_droits_de_l_umask(depot, monkeypatch):
    """On RETIRE tout `chmod` posterieur : ce qui reste est le mode de CREATION.
    Avec l'umask le plus large, une cle ecrite puis chmodee serait en 0666."""
    appels = []
    monkeypatch.setattr(skm.os, 'chmod', lambda p, m: appels.append((str(p), m)))
    ancien = os.umask(0)
    try:
        skm.generate_platform_key()
    finally:
        os.umask(ancien)
    assert _mode(skm.PRIVATE_KEY_PATH) == 0o600, oct(_mode(skm.PRIVATE_KEY_PATH))
    # aucun fichier temporaire laisse derriere
    assert sorted(p.name for p in depot.iterdir()) == ['rootwarden_ed25519', 'rootwarden_ed25519.pub']


def test_la_regeneration_archive_en_0600_et_change_la_cle(depot):
    skm.generate_platform_key()
    avant = skm.get_platform_public_key()
    skm.regenerate_platform_key()
    assert skm.get_platform_public_key() != avant
    archives = list((depot / 'archive').iterdir())
    assert len(archives) == 2
    assert _mode(depot / 'archive') == 0o700
    assert all(_mode(a) == 0o600 for a in archives), [oct(_mode(a)) for a in archives]
    assert _mode(skm.PRIVATE_KEY_PATH) == 0o600


def test_la_purge_detruit_le_vieux_et_garde_le_recent(depot, monkeypatch):
    monkeypatch.setattr(skm, 'ARCHIVE_RETENTION_DAYS', 30)
    archive = depot / 'archive'
    archive.mkdir(parents=True)
    vieux, recent = archive / 'vieux', archive / 'recent'
    vieux.write_text('x')
    recent.write_text('y')
    t = time.time() - 31 * 86400
    os.utime(vieux, (t, t))
    assert skm.purge_platform_key_archives() == 1
    assert not vieux.exists() and recent.exists()


def test_retention_zero_desactive_la_purge_et_le_dit(depot, monkeypatch, caplog):
    monkeypatch.setattr(skm, 'ARCHIVE_RETENTION_DAYS', 0)
    archive = depot / 'archive'
    archive.mkdir(parents=True)
    vieux = archive / 'vieux'
    vieux.write_text('x')
    t = time.time() - 400 * 86400
    os.utime(vieux, (t, t))
    caplog.set_level(logging.WARNING)
    assert skm.purge_platform_key_archives() == 0
    assert vieux.exists()
    assert 'DESACTIVEE' in caplog.text


@pytest.mark.parametrize('brut, attendu', [
    (None, 30), ('', 30), ('45', 45), (' 7 ', 7), ('0', 0),
    ('-1', 30), ('-90', 30), ('trente', 30), ('3.5', 30),
])
def test_lecture_de_la_retention(brut, attendu):
    assert skm._lire_retention(brut) == attendu


def test_une_retention_illisible_ne_casse_pas_le_demarrage(monkeypatch):
    monkeypatch.setenv('PLATFORM_KEY_ARCHIVE_DAYS', 'trente')
    assert _charge('ssh_key_manager_reel_audit2_illisible').ARCHIVE_RETENTION_DAYS == 30
    monkeypatch.setenv('PLATFORM_KEY_ARCHIVE_DAYS', '-5')
    m = _charge('ssh_key_manager_reel_audit2_negatif')
    assert m.ARCHIVE_RETENTION_DAYS == 30


def test_chmod_refuse_du_repertoire_n_empeche_pas_la_generation(depot, monkeypatch, caplog):
    """Sous K8s, un volume d'un autre proprietaire refuse le chmod du repertoire :
    la cle est quand meme generee (en 0600), et l'ecart est dit."""
    vrai_chmod = os.chmod

    def chmod_refuse(chemin, mode, *a, **k):
        if str(chemin) == str(depot):
            raise PermissionError(1, 'Operation not permitted')
        return vrai_chmod(chemin, mode, *a, **k)

    monkeypatch.setattr(skm.os, 'chmod', chmod_refuse)
    with caplog.at_level(logging.WARNING):
        skm.generate_platform_key()
    assert (depot / 'rootwarden_ed25519').exists()
    assert _mode(depot / 'rootwarden_ed25519') == 0o600
    assert 'Droits 0700 impossibles' in caplog.text
