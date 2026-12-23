"""
test_audit2_services.py - Audit n°2 : gestion des services systemd.

L2-03 : `networking`, `NetworkManager`, `systemd-networkd`, `systemd-resolved`,
`rsyslog` restaient pilotables par un ROLE 1. Un `stop networking` coupe la
machine et RootWarden sans retour possible depuis le portail.

L2-37 : la route avait SA regex de nom, qui admettait un `-` en tete ; seule
celle du gestionnaire arretait une option, et aucun test ne l'eprouvait
(mutation L30). Les `systemctl` n'avaient pas de `--`.

RAPPORT-L2 §3 : les gardes de `/services/stop` et `/services/logs` n'etaient
testees qu'en administrateur (D10, D11, D37). Chaque test de garde ci-dessous
fait varier UNE variable : la permission, OU l'appartenance de la machine au
perimetre du compte.
"""
import contextlib
import shlex

import pytest

import services_manager as sm
import routes.services as rs
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_services'),
              pytest.mark.accorde('can_manage_services', a=UTILISATEUR_ID)]


RESEAU_ET_JOURNAL = ['networking', 'NetworkManager', 'NetworkManager.service',
                     'systemd-networkd', 'systemd-resolved.service', 'rsyslog', 'syslog-ng']


# ═════════════════════════════════════════════════════════════════════════════
# L2-03 : le predicat, selon le role
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('unite', RESEAU_ET_JOURNAL)
def test_un_role_1_ne_pilote_pas_le_reseau_ni_le_journal(unite):
    assert sm.motif_refus_unite(unite, 1)


@pytest.mark.parametrize('unite', RESEAU_ET_JOURNAL)
def test_un_appel_sans_role_est_traite_comme_un_role_1(unite):
    assert sm.motif_refus_unite(unite)


@pytest.mark.parametrize('unite', RESEAU_ET_JOURNAL)
def test_temoin_un_role_2_les_pilote(unite):
    assert sm.motif_refus_unite(unite, 2) is None


def test_temoin_une_unite_ordinaire_reste_pilotable_par_un_role_1():
    assert sm.motif_refus_unite('nginx', 1) is None


def test_le_gestionnaire_refuse_aussi_sans_le_role(monkeypatch):
    appels = []
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: appels.append(a) or (
        'Id=networking.service\nNames=networking.service', '', 0))
    with pytest.raises(ValueError):
        sm.stop_service(object(), 'pw', 'networking', role=1)
    assert appels == []
    sm.stop_service(object(), 'pw', 'networking', role=2)
    assert appels[-1][1] == 'systemctl stop -- networking'


def test_l_inventaire_marque_le_reseau_selon_le_role(monkeypatch):
    sortie = 'networking.service loaded active exited Raise network\n'
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: (sortie, '', 0))
    assert sm.list_services(object(), 'pw', role=1)[0]['protected'] is True
    assert sm.list_services(object(), 'pw', role=2)[0]['protected'] is False


# ═════════════════════════════════════════════════════════════════════════════
# L2-37 : un nom ne porte jamais une option
# ═════════════════════════════════════════════════════════════════════════════

OPTIONS = ['-H', '--host=192.0.2.9', '--now', '-.mount']


@pytest.mark.parametrize('nom', OPTIONS)
@pytest.mark.parametrize('fonction', ['start_service', 'stop_service', 'restart_service',
                                      'enable_service', 'disable_service'])
def test_le_gestionnaire_refuse_une_option_avant_tout_geste(fonction, nom, monkeypatch):
    appels = []
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: appels.append(a) or ('', '', 0))
    with pytest.raises(ValueError):
        getattr(sm, fonction)(object(), 'pw', nom, role=3)
    assert appels == []


@pytest.mark.parametrize('fonction, verbe', [('start_service', 'start'),
                                             ('stop_service', 'stop'),
                                             ('restart_service', 'restart'),
                                             ('enable_service', 'enable'),
                                             ('disable_service', 'disable')])
def test_le_nom_suit_un_separateur_d_options(fonction, verbe, monkeypatch):
    commandes = []
    monkeypatch.setattr(sm, 'execute_as_root',
                        lambda c, cmd, *a, **k: commandes.append(cmd) or (
                            'Id=nginx.service\nNames=nginx.service', '', 0))
    getattr(sm, fonction)(object(), 'pw', 'nginx', role=3)
    assert shlex.split(commandes[0])[-2:] == ['--', 'nginx']     # l'identite d'abord
    assert shlex.split(commandes[-1]) == ['systemctl', verbe, '--', 'nginx']


def test_le_statut_detaille_aussi(monkeypatch):
    commandes = []
    monkeypatch.setattr(sm, 'execute_as_root',
                        lambda c, cmd, *a, **k: commandes.append(cmd) or ('', '', 0))
    sm.get_service_status(object(), 'pw', 'nginx')
    argv = shlex.split(commandes[0])
    assert argv[-2:] == ['--', 'nginx']


# ═════════════════════════════════════════════════════════════════════════════
# Les routes : refus AVANT toute session, une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

ROLE_1 = {'X-User-ID': '10', 'X-User-Role': '1'}
ROLE_2 = {'X-User-ID': '1', 'X-User-Role': '2'}


@pytest.fixture
def appli():
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rs.bp)
    return a.test_client()


@pytest.fixture
def sessions(monkeypatch):
    ouvertes = []

    @contextlib.contextmanager
    def session(*a, **k):
        ouvertes.append(a)
        yield object()

    monkeypatch.setattr(rs, 'ssh_session', session)
    monkeypatch.setattr(rs, '_resolve_ssh_creds',
                        lambda data: ('192.0.2.5', 22, 'u', 'p', 'r', False, 5, None))
    monkeypatch.setattr(rs, '_log_service_action', lambda *a, **k: None)
    for nom in ('stop_service', 'start_service'):
        monkeypatch.setattr(rs, nom, lambda *a, **k: ('', '', 0))
    monkeypatch.setattr(rs, 'get_service_logs', lambda *a, **k: 'journal')
    return ouvertes


def _perimetre(mock_db, dedans=True, permissions=None):
    """La machine est-elle dans le perimetre du compte ? Quelles permissions
    lui retirer ? Rien d'autre ne change entre un test et son temoin."""
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,) if dedans else None
        ligne = original()
        if permissions and 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions}}
        return ligne
    curseur.fetchone = fetchone


def _poste(appli, api_headers, chemin, service, qui):
    r = appli.post(chemin, json={'machine_id': 5, 'service': service},
                   headers={**api_headers, **qui})
    return r.status_code, (r.get_json(silent=True) or {}).get('message')


@pytest.mark.parametrize('unite', ['networking', 'NetworkManager', 'rsyslog'])
def test_route_un_role_1_ne_stoppe_pas_le_reseau(unite, appli, api_headers, mock_db, sessions):
    _perimetre(mock_db, dedans=True)
    statut, _ = _poste(appli, api_headers, '/services/stop', unite, ROLE_1)
    assert statut == 403
    assert sessions == [], "une session SSH a ete ouverte pour stopper le reseau"


@pytest.mark.parametrize('unite', ['networking', 'NetworkManager', 'rsyslog'])
def test_route_temoin_un_role_2_stoppe_le_reseau(unite, appli, api_headers, mock_db, sessions):
    statut, _ = _poste(appli, api_headers, '/services/stop', unite, ROLE_2)
    assert statut == 200 and len(sessions) == 1


@pytest.mark.parametrize('nom', ['-H', '--host=192.0.2.9', '-.mount'])
@pytest.mark.parametrize('chemin', ['/services/stop', '/services/status', '/services/logs'])
def test_route_refuse_une_option_avant_toute_session(chemin, nom, appli, api_headers, mock_db,
                                                     sessions):
    statut, _ = _poste(appli, api_headers, chemin, nom, ROLE_2)
    assert statut == 400
    assert sessions == []


@pytest.mark.parametrize('chemin', ['/services/stop', '/services/logs'])
def test_route_machine_hors_perimetre_refusee(chemin, appli, api_headers, mock_db, sessions):
    _perimetre(mock_db, dedans=False)
    statut, _ = _poste(appli, api_headers, chemin, 'nginx', ROLE_1)
    assert statut == 403 and sessions == []


@pytest.mark.parametrize('chemin', ['/services/stop', '/services/logs'])
def test_route_temoin_machine_dans_le_perimetre(chemin, appli, api_headers, mock_db, sessions):
    _perimetre(mock_db, dedans=True)
    statut, _ = _poste(appli, api_headers, chemin, 'nginx', ROLE_1)
    assert statut == 200 and len(sessions) == 1


@pytest.mark.parametrize('chemin', ['/services/stop', '/services/logs'])
def test_route_sans_la_permission_refusee(chemin, appli, api_headers, mock_db, sessions):
    _perimetre(mock_db, dedans=True, permissions=('can_manage_services',))
    statut, message = _poste(appli, api_headers, chemin, 'nginx', ROLE_1)
    assert (statut, message) == (403, 'Permission insuffisante') and sessions == []
