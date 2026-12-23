"""
Inventaire Docker distant — `docker_monitor.collect` et `routes.docker._scan_machine`.

Audit 2026-11-24 :

SEC-PY-3 — root lancait `git -c safe.directory='*'` dans le dossier du projet
compose (lu dans les labels d'un conteneur distant). Le proprietaire du depot,
non root, pouvait poser `core.fsmonitor`, `core.sshCommand`... dans
`.git/config` : execution EN ROOT au premier `/docker/scan`. On verifie la
COMMANDE PRODUITE : git s'execute sous l'identite du proprietaire, sans
`safe.directory`, options executables neutralisees.

BUG-PY-8 — une elevation root ratee ou un demon arrete rendaient zero
conteneur, et `_persist(machine_id, [])` effacait l'inventaire. Un scan en
echec ne doit rien ecrire.

Aucune machine n'est jointe : `execute_as_root` est remplace par un faux qui
repond selon la commande et les enregistre.
"""
import json
import sys

import pytest

from tests.test_ecritures_sous_identite import deballe

# `conftest.py` ne remplace pas `docker_monitor`, mais `ssh_utils` (dont il
# importe `execute_as_root`) est un MagicMock : on remplace l'attribut du module.
import docker_monitor as dm


class _Distant:
    """Faux `execute_as_root` : un depot compose appartenant a `deploy`."""

    def __init__(self, docker='present', ps_code=0, proprios=('deploy', 'deploy')):
        self.commandes = []
        self._docker = docker
        self._ps_code = ps_code
        self._proprios = proprios

    def __call__(self, client, cmd, root_password, logger=None, timeout=120, **_k):
        self.commandes.append(cmd)
        if self._docker == 'elevation_ratee':
            return '', 'sudo: 3 incorrect password attempts', 1
        if 'command -v docker' in cmd:
            return ('__RW_DOCKER_OUI__\n' if self._docker == 'present' else '__RW_DOCKER_NON__\n'), '', 0
        if cmd.startswith('docker ps'):
            if self._ps_code:
                return '', 'Cannot connect to the Docker daemon', self._ps_code
            return 'web\tnginx:1.25\tUp 2 hours\n', '', 0
        if cmd.startswith('docker inspect'):
            return 'projet|;|/srv/projet\n', '', 0
        if cmd.startswith('docker image inspect'):
            return 'nginx@sha256:abc\n', '', 0
        if cmd.startswith('stat -c %U'):
            return '\n'.join(self._proprios) + '\n', '', 0
        if 'rev-list --count' in cmd:
            return '2\n', '', 0
        if ' log --oneline' in cmd:
            return 'a1 un\nb2 deux\n', '', 0
        return '', '', 0


def _collecte(monkeypatch, distant):
    monkeypatch.setattr(dm, 'execute_as_root', distant)
    return dm.collect(object(), 'mdp')


def _commandes_git(distant):
    return [c for c in distant.commandes if 'git -c ' in c]


# ═════════════════════════════════════════════════════════════════════════════
# SEC-PY-3 — git sous l'identite du proprietaire
# ═════════════════════════════════════════════════════════════════════════════

def test_git_s_execute_sous_l_identite_du_proprietaire_du_depot(monkeypatch):
    distant = _Distant()
    res = _collecte(monkeypatch, distant)

    gits = _commandes_git(distant)
    assert len(gits) == 4, gits      # rev-parse, fetch, rev-list, log
    for c in gits:
        compte_script = deballe(c)
        assert compte_script is not None and compte_script[0] == 'deploy', f'git en root : {c}'
        assert 'safe.directory' not in c, c
        for option in ('core.fsmonitor=false', 'core.hooksPath=/dev/null',
                       'protocol.ext.allow=never', 'protocol.file.allow=never'):
            assert option in compte_script[1], (option, c)
    # Le releve reste juste.
    assert res['containers'][0]['git_behind'] == 2


def test_un_depot_de_root_reste_en_root_mais_neutralise(monkeypatch):
    distant = _Distant(proprios=('root', 'root'))
    _collecte(monkeypatch, distant)

    gits = _commandes_git(distant)
    assert gits and all(deballe(c) is None for c in gits)
    assert all('safe.directory' not in c and 'core.fsmonitor=false' in c for c in gits), gits


@pytest.mark.parametrize('proprios', [('deploy', 'alice'), ('deploy',), ('-x', '-x'), ('a b', 'a b')])
def test_un_proprietaire_discordant_ou_douteux_ne_fait_lancer_aucun_git(monkeypatch, proprios):
    distant = _Distant(proprios=proprios)
    res = _collecte(monkeypatch, distant)

    assert _commandes_git(distant) == []
    assert res['containers'][0]['git_dir'] is None


# ═════════════════════════════════════════════════════════════════════════════
# BUG-PY-8 — un scan en echec n'ecrit rien
# ═════════════════════════════════════════════════════════════════════════════

def test_une_elevation_ratee_leve_au_lieu_de_dire_docker_absent(monkeypatch):
    with pytest.raises(dm.ScanDockerEchoue):
        _collecte(monkeypatch, _Distant(docker='elevation_ratee'))


def test_un_docker_ps_en_echec_leve(monkeypatch):
    with pytest.raises(dm.ScanDockerEchoue):
        _collecte(monkeypatch, _Distant(ps_code=1))


def test_temoin_docker_absent_reste_un_resultat(monkeypatch):
    assert _collecte(monkeypatch, _Distant(docker='absent')) == {'docker': False, 'containers': []}


class _Session:
    def __enter__(self):
        return object()

    def __exit__(self, *a):
        return False


@pytest.fixture
def scan(monkeypatch):
    import routes.docker as rd
    ecritures = []
    monkeypatch.setattr(rd, 'ssh_session', lambda *a, **k: _Session())
    monkeypatch.setattr(rd, 'server_decrypt_password', lambda v: v)
    monkeypatch.setattr(rd, '_persist', lambda mid, conteneurs: ecritures.append((mid, conteneurs)))
    monkeypatch.setitem(sys.modules, 'docker_registry',
                        type(sys)('docker_registry_factice'))
    sys.modules['docker_registry'].check_update = lambda img, local: (False, None)

    def joue(distant):
        monkeypatch.setattr(dm, 'execute_as_root', distant)
        m = {'id': 7, 'ip': '192.0.2.7', 'port': 22, 'user': 'u', 'password': '', 'root_password': ''}
        return rd._scan_machine(m)

    return joue, ecritures


@pytest.mark.parametrize('distant', [_Distant(docker='elevation_ratee'), _Distant(ps_code=1)],
                         ids=['elevation_ratee', 'demon_arrete'])
def test_un_scan_en_echec_n_efface_pas_l_inventaire(scan, distant):
    joue, ecritures = scan
    with pytest.raises(dm.ScanDockerEchoue):
        joue(distant)
    assert ecritures == [], f"un scan en echec a ecrit l'inventaire : {ecritures}"


def test_temoin_docker_absent_vide_l_inventaire(scan):
    joue, ecritures = scan
    joue(_Distant(docker='absent'))
    assert ecritures == [(7, [])]


def test_la_route_dit_l_echec_et_le_code_n_est_pas_200(monkeypatch, client, admin_headers, mock_db):
    import routes.docker as rd
    mock_db._cursor._results = [{'id': 7, 'name': 'm', 'ip': '192.0.2.7', 'port': 22, 'user': 'u',
                                 'password': '', 'root_password': '', 'service_account_deployed': 0}]
    monkeypatch.setattr(rd, '_scan_machine',
                        lambda m: (_ for _ in ()).throw(dm.ScanDockerEchoue('docker ps a echoue')))

    r = client.post('/docker/scan', headers=admin_headers, data=json.dumps({'machine_id': 7}))

    assert r.status_code == 502, r.get_json()
    assert 'inventaire conservé' in r.get_json()['message']
