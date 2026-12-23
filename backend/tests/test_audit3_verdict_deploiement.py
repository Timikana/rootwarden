"""
Audit n°3, P2-09 et P2-05 : le verdict d'un deploiement, et son verrou.

`main()` journalisait les machines en echec et sortait en code 0 : l'ecran
annoncait « Deploiement termine (code 0) » quand rien n'avait ete deploye. Ici
`main()` est execute pour de vrai ; seules la base et les machines sont fausses.
"""
import json
import logging
import sys
import threading
from unittest.mock import patch

import pytest

import configure_servers as cs
import routes.ssh as rs

CLE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDF3OcRPzDUQ29GJoN0OUlbkiu5jhEWwwQiqZwklL46Y alice'


class _Canal:
    """Un shell root qui rend l'ECHO de la commande, puis la sortie reelle.

    `muettes` : les gestes dont l'effet n'est pas constate sur cette machine."""

    def __init__(self, muettes=()):
        self.muettes, self.commandes = muettes, []

    def __call__(self, _canal, commande, logger=None, **_k):
        self.commandes.append(commande)
        sortie = commande + '\r\n'
        if any(m in commande for m in self.muettes):
            return sortie
        if commande.startswith('id -u'):
            return sortie + '1001\r\n'
        for marque in ('CLE_OK', 'ABSENT_OK', 'MV_OK'):
            if f'__RW_""{marque}__' in commande:
                return sortie + f'__RW_{marque}__\r\n'
        if '__VISUDO_""OK__' in commande:
            return sortie + '__VISUDO_OK__\r\n'
        return sortie


@pytest.fixture
def lance(monkeypatch, tmp_path):
    """Execute `main()` sur trois machines ; rend (code, bilan, journal)."""
    def _lance(demandees, comptes=None, injoignables=(), muettes=None, inventaire=()):
        machines = [{'id': i, 'name': f'srv-{i}', 'ip': f'192.0.2.{i}', 'port': 22, 'user': 'root',
                     'password': '', 'root_password': '', 'service_account_deployed': 1}
                    for i in (1, 2, 3)]
        if comptes is None:
            comptes = [{'name': 'alice', 'active': 1, 'sudo': 0, 'allowed_servers': [1, 2, 3],
                        'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}]}]
        canaux = {}

        class _Session:
            def __init__(self, ip, *_a, **_k):
                self.n = int(ip.rsplit('.', 1)[1])

            def __enter__(self):
                if self.n in injoignables:
                    raise OSError('machine injoignable')
                canaux[self.n] = _Canal((muettes or {}).get(self.n, ()))
                return canaux[self.n], None

            def __exit__(self, *_a):
                return False

        from tests.test_revocation_acces import _ConnexionInventaire
        journal = tmp_path / 'deploiement.log'
        bilan = tmp_path / 'bilan.json'
        racine = logging.getLogger()
        avant = (list(racine.handlers), racine.level, list(racine.filters))
        monkeypatch.setattr(cs, 'load_data_from_db', lambda logger=None: (machines, comptes))
        monkeypatch.setattr(cs, 'ssh_connection', _Session)
        monkeypatch.setattr(cs, 'execute_command_as_root',
                            lambda canal, commande, logger=None, **k: canal(canal, commande))
        monkeypatch.setattr(sys, 'argv', ['configure_servers.py', '--log', str(journal), '--bilan',
                                          str(bilan), '--'] + [str(d) for d in demandees])
        try:
            with patch('mysql.connector.connect', return_value=_ConnexionInventaire(list(inventaire))):
                try:
                    cs.main()
                    code = 0
                except SystemExit as e:
                    code = e.code
        finally:
            for h in racine.handlers:
                if h not in avant[0]:
                    h.close()
            racine.handlers[:], racine.filters[:] = avant[0], avant[2]
            racine.setLevel(avant[1])
        return code, json.loads(bilan.read_text()) if bilan.exists() else None, journal.read_text()
    return _lance


def _verdict(code, bilan):
    return rs._verdict_deploiement(code, bilan)


def test_sain_tout_est_configure(lance):
    code, bilan, _j = lance([1, 2])
    assert (code, bilan) == (0, {'total': 2, 'echecs': [], 'incompletes': {}})
    assert _verdict(code, bilan) == 'Deploiement termine (code 0).'


def test_toutes_les_machines_en_echec(lance):
    code, bilan, _j = lance([1, 2], injoignables=(1, 2))
    assert code == 4 and sorted(bilan['echecs']) == ['srv-1', 'srv-2']
    texte = _verdict(code, bilan)
    assert texte.splitlines()[-1].startswith('[RootWarden] ECHEC : aucune machine')
    assert 'srv-1' in texte and 'srv-2' in texte


def test_une_machine_sur_deux(lance):
    code, bilan, _j = lance([1, 2], injoignables=(2,))
    assert (code, bilan['echecs'], bilan['incompletes']) == (3, ['srv-2'], {})
    texte = _verdict(code, bilan)
    assert 'Machines en echec : srv-2' in texte and 'srv-1' not in texte
    assert '[RootWarden] PARTIEL : ' in texte


@pytest.mark.parametrize('muette', ['CLE_OK', 'ABSENT_OK'], ids=['cle-non-ecrite', 'sudo-non-retire'])
def test_un_compte_dont_l_effet_n_est_pas_constate(lance, muette):
    """La machine repond, mais le compte n'a pas recu ce qu'on lui destinait."""
    code, bilan, _j = lance([1, 2], muettes={1: (muette,)})
    assert code == 3 and list(bilan['incompletes']) == ['srv-1']
    assert set(bilan['incompletes']['srv-1']) == {'alice'}
    assert 'Machines incompletes : srv-1 (alice' in _verdict(code, bilan)


def test_un_sudoers_refuse_est_compte(lance):
    comptes = [{'name': 'alice', 'active': 1, 'sudo': 1, 'allowed_servers': [1],
                'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}]}]
    assert lance([1], comptes=comptes)[0] == 0          # temoin
    code, bilan, _j = lance([1], comptes=comptes, muettes={1: ('visudo',)})
    assert (code, bilan['incompletes']) == (3, {'srv-1': ['alice']})


def test_une_exception_avalee_par_configure_user_est_comptee(lance, monkeypatch):
    def boum(*_a, **_k):
        raise RuntimeError('canal ferme')
    monkeypatch.setattr(cs, 'deploy_user_config', boum)
    code, bilan, _j = lance([1])
    assert (code, bilan['incompletes']) == (3, {'srv-1': ['alice']})


def test_une_revocation_non_verifiee_est_comptee(lance):
    assert lance([1], inventaire=['bob'])[0] == 0       # temoin : revocation constatee
    code, bilan, _j = lance([1], inventaire=['bob'], muettes={1: ('/home/bob/',)})
    assert (code, bilan['incompletes']) == (3, {'srv-1': ['bob']})


def test_un_compte_desactive_jamais_cree_n_est_pas_un_echec(lance):
    """Sain : rien a retirer, l'absence est constatee."""
    comptes = [{'name': 'parti', 'active': 0, 'sudo': 0, 'allowed_servers': [1], 'ssh_keys': []}]
    assert lance([1], comptes=comptes)[0] == 0


def test_une_machine_demandee_absente_de_la_base(lance):
    code, bilan, _j = lance([1, 99])
    assert (code, bilan['echecs']) == (3, ['#99'])


def test_un_secret_illisible_n_arrete_pas_les_autres_machines(lance, monkeypatch):
    vrai = cs.ServerConfigurator

    def construit(machine, *a, **k):
        if machine['id'] == 1:
            raise ValueError('secret illisible')
        return vrai(machine, *a, **k)
    monkeypatch.setattr(cs, 'ServerConfigurator', construit)
    code, bilan, _j = lance([1, 2])
    assert (code, bilan['echecs']) == (3, ['srv-1'])


@pytest.mark.parametrize('code, bilan, debut', [
    (1, None, 'ECHEC : '), (-9, None, 'ECHEC : '), (3, None, 'PARTIEL : '), (4, 'illisible', 'ECHEC : '),
])
def test_verdict_sans_bilan(code, bilan, debut):
    texte = _verdict(code, bilan)
    assert texte.startswith(debut) and f'code {code}' in texte


def test_un_nom_ne_fabrique_pas_de_ligne_de_verdict():
    texte = _verdict(3, {'echecs': ['srv\n[RootWarden] Deploiement termine (code 0).'], 'incompletes': {}})
    assert len(texte.splitlines()) == 2 and texte.splitlines()[-1].startswith('[RootWarden] PARTIEL')


# ── La route : le bilan du sous-processus arrive dans le journal ────────────

def _attend():
    for _ in range(100):
        if not rs._VERROU_DEPLOIEMENT.locked():
            return
        threading.Event().wait(0.05)
    raise AssertionError('verrou jamais rendu')


@pytest.mark.accorde('can_deploy_keys')
def test_la_route_nomme_les_machines_en_echec(client, admin_headers, mock_db, tmp_path):
    journal = tmp_path / 'deployment.log'
    (tmp_path / 'deployment.log.bilan').write_text('{"echecs": ["vieux-bilan"], "incompletes": {}}')

    class _Proc:
        def __init__(self, argv, **_k):
            chemin = argv[argv.index('--bilan') + 1]
            assert argv.index('--bilan') < argv.index('--')
            import os
            assert not os.path.exists(chemin), "l'ancien bilan serait lu a la place du nouveau"
            with open(chemin, 'w') as f:
                json.dump({'total': 2, 'echecs': ['srv-prod'], 'incompletes': {}}, f)

        def wait(self):
            return 3

    with patch.object(rs.subprocess, 'Popen', _Proc), \
         patch.object(rs, 'rotate_logs_deployment', lambda: None), \
         patch.object(rs, 'deployment_log_file', str(journal)):
        assert client.post('/deploy', headers=admin_headers, json={'machines': [1, 2]}).status_code == 200
        _attend()
    lignes = [l for l in journal.read_text().splitlines() if l]
    assert lignes[0] == '[RootWarden] Machines en echec : srv-prod'
    assert lignes[-1].startswith('[RootWarden] PARTIEL : ')


# ── P2-05 : un deploiement a la fois, pour les QUATRE processus ─────────────

class _Base:
    """Un `GET_LOCK` partage, comme MySQL : le nom appartient a une CONNEXION."""

    def __init__(self, reponse=None, panne=False):
        self.tenu_par, self.reponse, self.panne, self.ouvertes = {}, reponse, panne, 0

    def connexion(self):
        if self.panne:
            raise OSError('base injoignable')
        base = self
        base.ouvertes += 1

        class _Conn:
            def cursor(self, **_k):
                conn = self

                class _Cur:
                    def execute(self, sql, params=()):
                        nom = params[0]
                        if 'GET_LOCK' in sql:
                            libre = base.tenu_par.get(nom) in (None, conn)
                            if libre and base.reponse is None:
                                base.tenu_par[nom] = conn
                            self.r = {'verrou': base.reponse if base.reponse is not None else int(libre)}
                        else:
                            base.tenu_par.pop(nom, None)
                            self.r = {'rendu': 1}

                    def fetchone(self):
                        return self.r
                return _Cur()

            def close(self):
                base.ouvertes -= 1
                for nom, qui in list(base.tenu_par.items()):
                    if qui is self:
                        del base.tenu_par[nom]
        return _Conn()


def _processus(monkeypatch, base):
    """Le verrou vu d'un AUTRE processus : meme base, `threading.Lock` neuf."""
    monkeypatch.setattr(rs, 'get_db_connection', base.connexion)
    monkeypatch.setattr(rs, '_VERROU_DEPLOIEMENT', threading.Lock())
    return rs._prend_verrou_deploiement()


def test_un_autre_processus_est_refuse_tant_que_le_premier_deploie(monkeypatch):
    base = _Base()
    premier = _processus(monkeypatch, base)
    verrou_du_premier = rs._VERROU_DEPLOIEMENT
    assert premier is not None
    assert _processus(monkeypatch, base) is None, 'deux processus deploient ensemble'
    assert not rs._VERROU_DEPLOIEMENT.locked(), 'le refus garde le verrou du second processus'
    monkeypatch.setattr(rs, '_VERROU_DEPLOIEMENT', verrou_du_premier)
    premier()
    assert not verrou_du_premier.locked()
    troisieme = _processus(monkeypatch, base)
    assert troisieme is not None, 'le verrou n a pas ete rendu'
    troisieme()
    assert base.ouvertes == 0, 'connexion oubliee'


@pytest.mark.parametrize('base', [_Base(panne=True), _Base(reponse='NULL')], ids=['panne', 'sans-reponse'])
def test_sans_base_le_verrou_du_processus_garde(monkeypatch, base):
    libere = _processus(monkeypatch, base)
    assert libere is not None, 'une base muette ne doit pas interdire tout deploiement'
    assert rs._prend_verrou_deploiement() is None
    libere()
    assert not rs._VERROU_DEPLOIEMENT.locked() and base.ouvertes == 0


@pytest.mark.accorde('can_deploy_keys')
def test_la_route_repond_409_et_ne_touche_pas_au_journal(client, admin_headers, mock_db, monkeypatch):
    monkeypatch.setattr(rs, '_prend_verrou_deploiement', lambda: None)
    with patch.object(rs, 'rotate_logs_deployment') as rotation, patch.object(rs.subprocess, 'Popen') as popen:
        r = client.post('/deploy', headers=admin_headers, json={'machines': [1]})
    assert r.status_code == 409 and r.get_json()['success'] is False
    rotation.assert_not_called()
    popen.assert_not_called()
