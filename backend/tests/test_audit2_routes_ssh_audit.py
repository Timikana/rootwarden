"""
Audit n°2 — `routes/ssh_audit.py`.

L1-11  politique GLOBALE et audit de tout le parc journalises
L1-16  `/ssh-audit/toggle` : seul un booleen JSON est accepte
L1-28  notification (nom lu en base, echecs comptes), `limit` borne, toggle de
       planification sur un identifiant inexistant -> 404
L1-30  une valeur non textuelle est refusee (400), pas un 500
Gardes (mutations survivantes) : `@require_machine_access` sur
/ssh-audit/results, `@require_permission('can_audit_ssh')` sur /ssh-audit/config.
Une seule variable par paire : la meme requete, l'acces ou la permission
accorde puis refuse par le curseur du banc.
"""
import sys
import types
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import routes.ssh_audit as ra  # noqa: E402
from tests.conftest import UTILISATEUR_ID  # noqa: E402

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_audit_ssh'),
              pytest.mark.accorde('can_audit_ssh', a=UTILISATEUR_ID)]


@pytest.fixture
def banc(mock_cursor):
    """Interrupteurs : ligne `user_machine_access`, permission `can_audit_ssh`."""
    etat = {'acces': True, 'can_audit_ssh': True}
    origine = mock_cursor.fetchone

    def fetchone():
        q = mock_cursor._last_query
        if 'user_machine_access' in q:
            return {'1': 1} if etat['acces'] else None
        rep = origine()
        if 'from permissions' in q and rep:
            rep = dict(rep, can_audit_ssh=1 if etat['can_audit_ssh'] else 0)
        return rep

    mock_cursor.fetchone = fetchone
    return etat


@pytest.fixture
def journal(monkeypatch):
    import audit_chain
    lignes = []
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, texte, **k: lignes.append(texte))
    return lignes


# ── Gardes ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('acces, attendu', [(True, 200), (False, 403)])
def test_resultats_bornes_au_perimetre(client, user_headers, banc, acces, attendu):
    banc['acces'] = acces
    r = client.get('/ssh-audit/results?machine_id=7', headers=user_headers)
    assert r.status_code == attendu, r.get_json()


@pytest.mark.parametrize('permis, attendu', [(True, 400), (False, 403)])
def test_config_exige_la_permission(client, user_headers, banc, permis, attendu):
    banc['can_audit_ssh'] = permis
    with patch.object(ra, '_resolve_ssh_creds',
                      return_value=(None, None, None, None, None, None, 7, 'banc : arret ici')):
        r = client.post('/ssh-audit/config', headers=user_headers, json={'machine_id': 7})
    assert r.status_code == attendu, r.get_json()


# ── L1-11 ───────────────────────────────────────────────────────────────────

def test_une_politique_globale_est_journalisee(client, admin_headers, mock_db, journal):
    r = client.post('/ssh-audit/policies', headers=admin_headers,
                    json={'directive': 'PermitRootLogin', 'policy': 'ignore'})
    assert r.status_code == 200, r.get_json()
    assert any('PermitRootLogin=ignore' in l and 'tout le parc' in l for l in journal), journal


def test_temoin_une_politique_de_machine_nomme_la_machine(client, admin_headers, mock_db, journal):
    client.post('/ssh-audit/policies', headers=admin_headers,
                json={'directive': 'PermitRootLogin', 'policy': 'ignore', 'machine_id': 7})
    assert any('machine #7' in l for l in journal), journal


def test_l_audit_de_tout_le_parc_est_journalise(journal, monkeypatch):
    fake = types.ModuleType('task_tracker')
    fake.update_task = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, 'task_tracker', fake)
    ra._run_scan_all_background([], '1', 'tache')
    assert any('scan_all' in l and 'tout le parc' in l for l in journal), journal


# ── L1-16 ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('enable', ['false', 'true', 0, 1, None, []])
def test_toggle_refuse_ce_qui_n_est_pas_un_booleen(client, admin_headers, mock_db, enable):
    """Banc identique au temoin ci-dessous (session, identifiants) : seule la
    valeur d'`enable` change."""
    appels = []

    @contextmanager
    def session(*a, **k):
        yield object()

    with patch.object(ra, 'toggle_directive', lambda *a: appels.append(a) or (True, 'ok')), \
         patch.object(ra, '_resolve_ssh_creds', return_value=('192.0.2.10', 22, 'u', 'p', 'r', False, 7, None)), \
         patch.object(ra, 'ssh_session', session):
        r = client.post('/ssh-audit/toggle', headers=admin_headers,
                        json={'machine_id': 7, 'directive': 'X11Forwarding', 'enable': enable})
    assert r.status_code == 400
    assert appels == []


@pytest.mark.parametrize('enable', [True, False])
def test_temoin_toggle_transmet_le_booleen(client, admin_headers, mock_db, enable):
    appels = []

    @contextmanager
    def session(*a, **k):
        yield object()

    with patch.object(ra, 'toggle_directive', lambda c, p, d, e: appels.append(e) or (True, 'ok')), \
         patch.object(ra, '_resolve_ssh_creds', return_value=('192.0.2.10', 22, 'u', 'p', 'r', False, 7, None)), \
         patch.object(ra, 'ssh_session', session):
        r = client.post('/ssh-audit/toggle', headers=admin_headers,
                        json={'machine_id': 7, 'directive': 'X11Forwarding', 'enable': enable})
    assert r.status_code == 200, r.get_json()
    assert appels == [enable]


# ── L1-28 ───────────────────────────────────────────────────────────────────

def test_limit_illisible_est_refuse(client, admin_headers, mock_db):
    r = client.get('/ssh-audit/results?machine_id=7&limit=abc', headers=admin_headers)
    assert r.status_code == 400


def test_limit_negatif_est_borne(client, admin_headers, mock_cursor):
    requetes = []
    origine = mock_cursor.execute
    mock_cursor.execute = lambda q, p=None: requetes.append(p) or origine(q, p)
    r = client.get('/ssh-audit/results?machine_id=7&limit=-5', headers=admin_headers)
    assert r.status_code == 200
    assert (7, 1) in requetes, requetes


def test_toggle_d_une_planification_inexistante(client, admin_headers, mock_cursor):
    mock_cursor.rowcount = 0
    r = client.post('/ssh-audit/schedules/999/toggle', headers=admin_headers)
    assert r.status_code == 404
    assert r.get_json()['success'] is False


def test_la_notification_prend_le_nom_en_base_et_compte_les_echecs(client, admin_headers, mock_cursor,
                                                                  monkeypatch):
    notes = []
    fake = types.ModuleType('notify')
    fake.notify_subscribed = lambda **k: notes.append(k)
    monkeypatch.setitem(sys.modules, 'notify', fake)
    mock_cursor._results = [{'name': 'srv-prod'}]

    @contextmanager
    def session(*a, **k):
        yield object()

    with patch.object(ra, '_resolve_ssh_creds', return_value=('192.0.2.10', 22, 'u', 'p', 'r', False, 7, None)), \
         patch.object(ra, 'ssh_session', session), \
         patch.object(ra, 'get_sshd_config', return_value='PermitRootLogin yes\nX11Forwarding yes\n'), \
         patch.object(ra, 'get_ssh_version', return_value='OpenSSH_9.2'), \
         patch.object(ra, '_save_audit_result', return_value=(True, None)):
        r = client.post('/ssh-audit/scan', headers=admin_headers,
                        json={'machine_id': 7, 'machine_name': 'NOM-FOURNI-PAR-LE-CLIENT'})
    assert r.status_code == 200, r.get_json()
    note = notes[0]
    assert 'srv-prod' in note['title'] and 'NOM-FOURNI' not in note['title']
    attendu = sum(r.get_json()['counts'][k] for k in ('critical', 'high', 'medium', 'low'))
    assert attendu > 0 and f'{attendu} echec(s)' in note['message'], note['message']


# ── L1-30 ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('route, corps', [
    ('/ssh-audit/fix', {'directive': 5, 'value': 'no'}),
    ('/ssh-audit/policies', {'directive': ['PermitRootLogin'], 'policy': 'ignore'}),
    ('/ssh-audit/toggle', {'directive': {'a': 1}, 'enable': True}),
    ('/ssh-audit/save-config', {'config': 12}),
    ('/ssh-audit/restore', {'backup_name': 3}),
])
def test_une_valeur_non_textuelle_est_un_400(client, admin_headers, mock_db, route, corps):
    r = client.post(route, headers=admin_headers, json=dict({'machine_id': 7}, **corps))
    assert r.status_code == 400, (route, r.status_code)


def test_l_erreur_de_base_n_est_pas_rendue_au_client():
    class _Casse:
        def cursor(self, *a, **k):
            raise RuntimeError("Table 'rootwarden.ssh_audit_results' doesn't exist")

        def close(self):
            pass

    with patch.object(ra, 'get_db_connection', return_value=_Casse()):
        ok, err = ra._save_audit_result(7, {}, '', '', '1')
    assert ok is False and 'ssh_audit_results' not in err
