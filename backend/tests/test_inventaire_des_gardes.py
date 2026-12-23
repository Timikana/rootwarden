"""
test_inventaire_des_gardes.py - CHAQUE ROUTE DU BACKEND REFUSE CE QUE SA GARDE
INTERDIT, ET LAISSE PASSER CE QU'ELLE PERMET.

Audit n°2, L8-07 : le portail a un inventaire exhaustif de ses gardes ; le
backend n'en avait pas, et l'ancien banc accordait TOUTES les permissions a
tout compte. Retirer `@require_permission`, `@require_role` ou
`@require_machine_access` d'une route ne faisait rougir aucun test (6 retraits
de decorateur tues sur 38).

LA TABLE EST LA REFERENCE, PAS LE SOURCE. `gardes_backend.json` dit, pour
chaque route, la garde ATTENDUE. Les cas de test sont tires de la TABLE : si
l'on retire un decorateur du source, la table l'exige encore et le test de
comportement rougit. Le test de completude compare en plus la table au releve
du source : une route ajoutee, retiree ou dont la garde change rougit tant que
la table n'est pas mise a jour — c'est un CLIQUET, revu en relecture de code.

    Mettre la table a jour (apres un changement VOULU de garde) :
        cd backend && python3 tests/releve_gardes.py > tests/gardes_backend.json

Pour chaque route, et chaque methode, quatre mesures qui different de leur
temoin par UNE seule variable :
  - sans `X-API-KEY`                                   -> 401
  - role suffisant, toutes les permissions SAUF celle(s) exigee(s) -> 403
  - role juste en dessous du role exige, toutes les permissions  -> 403
  - role 1 porteur de toutes les permissions et de la machine 4242, qui
    demande la machine 4243 (corps, query, chemin) -> 403 « Accès refusé à cette
    machine » (seulement si la route admet le role 1 : au-dessus, tout le parc
    est accorde et la borne ne peut pas refuser)
  - la meme chose avec une LISTE `machine_ids` [4242, 4243] seule -> 403 ;
  - TEMOIN : le compte qui a tout ce qu'exige la garde n'est PAS refuse par
    elle (le corps de la route peut ensuite rendre 400/404/500 : seule
    l'absence du refus des decorateurs est assertee).
"""
import json
import re
from pathlib import Path

import pytest

from tests.releve_gardes import releve

_TABLE = Path(__file__).with_name('gardes_backend.json')

REFUS_DE_GARDE = 'Permission insuffisante'
REFUS_MACHINE = 'Accès refusé à cette machine'
MACHINE_ACCORDEE = 4242
MACHINE_REFUSEE = 4243
_PARAMS_MACHINE = ('mid', 'machine_id', 'server_id')
_METHODES_IGNOREES = {'HEAD', 'OPTIONS'}


def _table():
    return json.loads(_TABLE.read_text(encoding='utf-8'))


# ── Application complete (les 25 blueprints de server.py) ────────────────────

_BLUEPRINTS = ('admin', 'approvals', 'bashrc', 'chatops', 'commandlog', 'cve', 'docker',
               'drift', 'fail2ban', 'graylog', 'groups', 'iptables', 'maintenance',
               'monitoring', 'policies', 'search', 'services', 'settings', 'ssh_audit',
               'ssh', 'supervision', 'tasks', 'tickets', 'updates', 'wazuh')


@pytest.fixture(scope='module')
def application():
    import importlib
    from flask import Flask
    app = Flask('inventaire_des_gardes')
    app.config['TESTING'] = True
    for nom in _BLUEPRINTS:
        app.register_blueprint(importlib.import_module(f'routes.{nom}').bp)
    return app


@pytest.fixture(autouse=True)
def journaux_absents(monkeypatch):
    """Les flux `/logs` et `/update-logs` suivent un fichier jusqu'a 30 s."""
    import routes.ssh
    import routes.updates
    monkeypatch.setattr(routes.ssh, 'deployment_log_file', '/inexistant/deployment.log')
    monkeypatch.setattr(routes.updates, 'update_log_file', '/inexistant/update_servers.log')


def _chemin(regle, machine):
    """Substitue les parametres de chemin : la machine pour les noms de machine,
    une valeur neutre sinon."""
    def sub(m):
        conv, nom = (m.group(1) or ''), m.group(2)
        if nom in _PARAMS_MACHINE:
            return str(machine)
        return str(machine) if conv.startswith('int') else 'x'
    return re.sub(r'<(?:([a-z]+):)?([a-zA-Z_]+)>', sub, regle)


def _appelle(application, methode, chemin, entetes, machine=None, corps=None):
    """Rend (statut, message). Une exception du CORPS signifie que la garde a
    laisse entrer : les decorateurs, eux, rendent 401/403 et ne levent pas."""
    from tests.conftest import API_KEY
    tetes = {'Content-Type': 'application/json'}
    tetes.update(entetes)
    if 'X-API-KEY' not in tetes:
        tetes['X-API-KEY'] = API_KEY
    elif tetes['X-API-KEY'] is None:
        del tetes['X-API-KEY']
    if corps is None:
        corps = {} if machine is None else {'machine_id': machine, 'server_id': machine}
        query = {} if machine is None else {'machine_id': machine}
    else:
        query = {}
    try:
        rep = application.test_client().open(
            chemin, method=methode, headers=tetes, query_string=query,
            data=json.dumps(corps), buffered=False)
    except Exception:
        return 500, None
    statut, message = rep.status_code, None
    if rep.mimetype == 'application/json':
        try:
            donnees = json.loads(rep.get_data(as_text=True) or 'null')
            message = donnees.get('message') if isinstance(donnees, dict) else None
        except ValueError:
            pass
    rep.close()
    return statut, message


def _refuse_par_la_garde(statut, message):
    return statut == 401 or (statut == 403 and message in (REFUS_DE_GARDE, REFUS_MACHINE))


_COMPTE_DU_ROLE = {1: 10, 2: 1, 3: 2}


def _entetes(role):
    return {} if role == 0 else {'X-User-ID': str(_COMPTE_DU_ROLE[role])}


def _cas(filtre):
    cas = []
    for ligne in _table():
        if not filtre(ligne):
            continue
        for regle, methodes in ligne['regles']:
            for methode in methodes:
                if methode in _METHODES_IGNOREES:
                    continue
                cas.append(pytest.param(ligne, methode, regle,
                                        id=f"{ligne['route']} {methode} {regle}"))
    return cas


def _accorde_tout(accorde, role, sauf=()):
    from tests.conftest import PERMISSIONS
    if role == 0:
        return
    accorde(*[p for p in PERMISSIONS if p not in sauf], a=_COMPTE_DU_ROLE[role],
            machines=[MACHINE_ACCORDEE])


# ── 1. La table dit ce que le source declare (cliquet) ──────────────────────

def test_la_table_correspond_au_source():
    attendu = {l['route']: l for l in _table()}
    vu = {l['route']: l for l in releve()}
    manquantes = sorted(vu.keys() - attendu.keys())
    disparues = sorted(attendu.keys() - vu.keys())
    differentes = sorted(r for r in vu.keys() & attendu.keys() if vu[r] != attendu[r])
    assert not (manquantes or disparues or differentes), (
        'La table des gardes ne correspond plus au source.\n'
        f'  routes absentes de la table : {manquantes}\n'
        f'  routes disparues du source  : {disparues}\n'
        f'  garde changee               : {differentes}\n'
        'Si le changement est VOULU : cd backend && python3 '
        'tests/releve_gardes.py > tests/gardes_backend.json')


def test_le_releve_voit_les_gardes():
    """Temoin du releve : il voit bien les quatre formes de garde, sur des
    routes connues, et assez de routes pour que la table ne soit pas vide."""
    vu = {l['route']: l for l in releve()}
    assert len(vu) >= 200
    f2b = vu['fail2ban.fail2ban_ban']
    assert f2b['cle_api'] and f2b['permissions'] == ['can_manage_fail2ban'] and f2b['machine']
    assert vu['approvals.approve']['role'] == 2


def test_les_routes_sans_cle_d_api_sont_connues():
    """Une route sans `require_api_key` est une porte ouverte : chacune est
    nommee ici, avec la raison pour laquelle elle l'est."""
    sans = sorted(l['route'] for l in _table() if not l['cle_api'])
    assert sans == [
        'chatops.chatops_command',          # signature du fournisseur de chat
        'monitoring.test',                  # sonde de vie, ne rend rien
        'updates.update_security_exec',     # jeton propre (constat U03 de l'audit)
    ]


# ── 2. Comportement : tire de la TABLE ───────────────────────────────────────

@pytest.mark.parametrize('ligne, methode, regle', _cas(lambda l: l['cle_api']))
def test_sans_cle_d_api_refuse(application, mock_db, accorde, ligne, methode, regle):
    _accorde_tout(accorde, 3)
    statut, _ = _appelle(application, methode, _chemin(regle, MACHINE_ACCORDEE),
                         {**_entetes(3), 'X-API-KEY': None}, MACHINE_ACCORDEE)
    assert statut == 401


def _role_eprouve_pour_la_permission(ligne):
    """Le role 3 contourne les permissions : on eprouve le role exige, au moins 2
    (le role 2 a tout le parc, donc le refus ne peut venir que de la permission)."""
    return max(ligne['role'] or 2, 2)


@pytest.mark.parametrize('ligne, methode, regle', _cas(
    lambda l: l['permissions'] and (l['role'] or 0) < 3))
def test_sans_la_permission_refuse(application, mock_db, accorde, ligne, methode, regle):
    role = _role_eprouve_pour_la_permission(ligne)
    _accorde_tout(accorde, role, sauf=ligne['permissions'])
    statut, message = _appelle(application, methode, _chemin(regle, MACHINE_ACCORDEE),
                               _entetes(role), MACHINE_ACCORDEE)
    assert (statut, message) == (403, REFUS_DE_GARDE), (
        f"{methode} {regle} : {statut} {message!r} sans {ligne['permissions']}")


@pytest.mark.parametrize('ligne, methode, regle', _cas(lambda l: l['role']))
def test_sous_le_role_exige_refuse(application, mock_db, accorde, ligne, methode, regle):
    role = ligne['role'] - 1
    _accorde_tout(accorde, role)
    statut, message = _appelle(application, methode, _chemin(regle, MACHINE_ACCORDEE),
                               _entetes(role), MACHINE_ACCORDEE)
    assert (statut, message) == (403, REFUS_DE_GARDE), (
        f'{methode} {regle} : {statut} {message!r} sous le role {role}')


@pytest.mark.parametrize('ligne, methode, regle', _cas(
    lambda l: l['machine'] and (l['role'] or 1) <= 1))
def test_hors_de_ses_machines_refuse(application, mock_db, accorde, ligne, methode, regle):
    _accorde_tout(accorde, 1)
    statut, message = _appelle(application, methode, _chemin(regle, MACHINE_REFUSEE),
                               _entetes(1), MACHINE_REFUSEE)
    assert (statut, message) == (403, REFUS_MACHINE), (
        f'{methode} {regle} : {statut} {message!r} pour une machine non attribuee')


@pytest.mark.parametrize('ligne, methode, regle', _cas(
    lambda l: l['machine'] and (l['role'] or 1) <= 1 and '<' not in l['regles'][0][0]))
def test_une_liste_de_machines_est_controlee_en_entier(application, mock_db, accorde,
                                                      ligne, methode, regle):
    """`machine_ids` / `server_ids` en liste : une seule machine non attribuee
    parmi des machines attribuees suffit a refuser (le corps ne porte QUE la
    liste, aucun identifiant au singulier)."""
    _accorde_tout(accorde, 1)
    liste = [MACHINE_ACCORDEE, MACHINE_REFUSEE]
    statut, message = _appelle(application, methode, regle, _entetes(1),
                               corps={'machine_ids': liste, 'server_ids': liste})
    assert (statut, message) == (403, REFUS_MACHINE), (
        f'{methode} {regle} : {statut} {message!r} pour une liste avec une machine non attribuee')


@pytest.mark.parametrize('ligne, methode, regle', _cas(lambda l: l['cle_api']))
def test_temoin_qui_a_ce_qu_exige_la_garde_n_est_pas_refuse(application, mock_db, accorde,
                                                           ligne, methode, regle):
    role = ligne['role'] or 1
    _accorde_tout(accorde, role)
    statut, message = _appelle(application, methode, _chemin(regle, MACHINE_ACCORDEE),
                               _entetes(role), MACHINE_ACCORDEE)
    assert not _refuse_par_la_garde(statut, message), (
        f'{methode} {regle} : refuse ({statut} {message!r}) a un compte role {role} '
        'porteur de tout ce qu exige la garde')
