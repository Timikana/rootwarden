"""
test_gardes_metier_audit2.py - Gardes metier dont le retrait passait inapercu
(audit n°2, L3-29, L3-25 (d), L8-12).

X03  : le contournement des fenetres de maintenance est reserve au superadmin.
U09  : /update exige can_update_linux (banc de droits, pas le MockCursor permissif).
SC01 : server_checks.decrypt_password echoue FERME (chaine vide, jamais le chiffre).
L8-12: un echec de command_logger se voit au niveau WARNING.
Y01  : task_tracker.track marque la tache en erreur ET relance l'exception.
L3-26: hypercorn_config, module sans test, fige ses reglages de production.
L7-12: Hypercorn n'envoie pas d'en-tete `server`.
"""
import importlib.util
import logging
import pathlib
from datetime import datetime
from unittest.mock import MagicMock, patch

import maintenance as mw
from tests.banc_droits import Banc

_RACINE = pathlib.Path(__file__).resolve().parent.parent
LUNDI_MIDI = datetime(2026, 1, 5, 12, 0, 0)          # lundi
FENETRE_NUIT = [{'days': '0,1,2,3,4,5,6', 'start_time': '02:00:00', 'end_time': '04:00:00'}]


# ── X03 : fenetre de maintenance ────────────────────────────────────────────

def test_X03_un_admin_de_role_2_ne_contourne_pas_la_fenetre(mock_cursor):
    mock_cursor._results = FENETRE_NUIT
    assert mw.is_allowed(2, role=2, now=LUNDI_MIDI) == (False, 'outside-window')


def test_X03_temoin_le_superadmin_contourne(mock_cursor):
    mock_cursor._results = FENETRE_NUIT
    assert mw.is_allowed(2, role=3, now=LUNDI_MIDI) == (True, 'superadmin-bypass')


# ── U09 : permission de /update ─────────────────────────────────────────────

def _update(client, permissions):
    banc = Banc(comptes={1: (1, True)}, permissions={1: permissions}, acces={(1, 5)},
                resultats=[])
    with banc.branche():
        r = client.post('/update', headers={'X-API-KEY': 'test-api-key-for-pytest', 'X-User-ID': '1'},
                        json={'machine_id': 5})
    return r.status_code, banc


def test_U09_update_sans_can_update_linux_est_refuse(client):
    code, banc = _update(client, set())
    assert code == 403
    assert not any('from machines' in q for q, _ in banc.requetes)


def test_U09_temoin_avec_la_permission_la_garde_laisse_passer(client):
    code, banc = _update(client, {'can_update_linux'})
    assert code == 404                          # machine absente du banc : la vue a tourne
    assert any('from machines' in q for q, _ in banc.requetes)


# ── SC01 : server_checks.decrypt_password ───────────────────────────────────

def _server_checks():
    spec = importlib.util.spec_from_file_location('server_checks_reel_audit2', _RACINE / 'server_checks.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_SC01_un_dechiffrement_en_echec_rend_une_chaine_vide():
    sc = _server_checks()
    sc.encryptor = MagicMock(decrypt_password=MagicMock(side_effect=ValueError('tag invalide')))
    journal = MagicMock()
    assert sc.decrypt_password('sodium:AAAA', logger=journal) == ''
    message = ' '.join(str(a) for a in journal.error.call_args.args)
    assert 'AAAA' not in message


def test_SC01_temoin_un_dechiffrement_reussi_rend_le_clair():
    sc = _server_checks()
    sc.encryptor = MagicMock(decrypt_password=MagicMock(return_value='clair'))
    assert sc.decrypt_password('sodium:AAAA') == 'clair'


# ── L8-12 : command_logger ──────────────────────────────────────────────────

def _command_logger():
    spec = importlib.util.spec_from_file_location('command_logger_reel_audit2', _RACINE / 'command_logger.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_L8_12_un_echec_de_journalisation_de_commande_se_voit(caplog):
    cl = _command_logger()
    with patch.object(cl.mysql.connector, 'connect', side_effect=RuntimeError('base muette')), \
            caplog.at_level(logging.INFO):
        cl.log_command(5, 1, 'echo secret-123', context='reboot', success=True)
    alertes = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert alertes, "l'echec n'est visible qu'en DEBUG"
    assert 'secret-123' not in alertes[0].getMessage()


def test_L8_12_temoin_une_journalisation_reussie_ne_dit_rien(caplog):
    cl = _command_logger()
    with patch.object(cl.mysql.connector, 'connect', return_value=MagicMock()), \
            caplog.at_level(logging.INFO):
        cl.log_command(5, 1, 'uptime', context='manual')
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


# ── Y01 : task_tracker.track ────────────────────────────────────────────────

def _charge(nom):
    spec = importlib.util.spec_from_file_location(f'{nom}_reel_audit2', _RACINE / f'{nom}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_Y01_track_relance_l_exception_apres_l_avoir_inscrite():
    tt = _charge('task_tracker')
    with patch.object(tt, 'create_task', return_value=42), \
            patch.object(tt, 'update_task') as maj:
        try:
            with tt.track('cve_scan', 'Scan planifie'):
                raise RuntimeError('source muette')
        except RuntimeError:
            pass
        else:
            raise AssertionError("track a avale l'exception : la tache planifiee passe pour reussie")
    assert maj.call_args.kwargs['status'] == 'error'


def test_Y01_temoin_une_sortie_normale_est_un_succes():
    tt = _charge('task_tracker')
    with patch.object(tt, 'create_task', return_value=42), \
            patch.object(tt, 'update_task') as maj:
        with tt.track('cve_scan', 'Scan planifie'):
            pass
    assert maj.call_args.kwargs['status'] == 'success'


# ── L3-26 : hypercorn_config ────────────────────────────────────────────────

def test_L3_26_hypercorn_reste_en_tls_sans_rechargement():
    hc = _charge('hypercorn_config')
    assert hc.use_reloader is False
    assert hc.certfile and hc.keyfile
    assert hc.bind == ['0.0.0.0:5000'] and hc.workers >= 1


def test_L7_12_hypercorn_n_annonce_pas_son_nom():
    """La config telle qu'HYPERCORN la charge (pas seulement le module Python)."""
    from hypercorn.config import Config as ConfigHypercorn
    defaut = ConfigHypercorn()
    assert defaut.include_server_header is True, 'temoin : le defaut annonce le serveur'
    chargee = ConfigHypercorn.from_pyfile(str(_RACINE / 'hypercorn_config.py'))
    assert chargee.include_server_header is False
    assert chargee.use_reloader is False
