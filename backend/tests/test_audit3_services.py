"""
test_audit3_services.py - Audit n°3 : l'identite reelle d'une unite, les lectures
qui echouent, et le resultat d'un geste au journal d'audit.

Le double de la machine rend ce que `systemctl show --property=Id,Names` rend sur
un Debian 13 : l'unite reelle dans `Id`, tous ses noms dans `Names`, et le nom
demande tel quel pour une unite inconnue.
"""
import contextlib

import pytest

import routes.services as rs
import services_manager as sm
from tests.conftest import UTILISATEUR_ID

pytestmark = [pytest.mark.accorde('can_manage_services'),
              pytest.mark.accorde('can_manage_services', a=UTILISATEUR_ID)]

ALIAS = {
    'syslog.service': ('rsyslog.service', 'syslog.service'),
    'dbus-org.freedesktop.login1.service': (
        'systemd-logind.service', 'dbus-org.freedesktop.login1.service'),
    'dbus-org.freedesktop.network1.service': (
        'systemd-networkd.service', 'dbus-org.freedesktop.network1.service'),
    'mysql.service': ('mariadb.service', 'mysql.service', 'mysqld.service'),
}


class Machine:
    def __init__(self, code=0, erreur=''):
        self.gestes, self.code, self.erreur = [], code, erreur

    def __call__(self, client, commande, mdp, timeout=None, **k):
        verbe, nom = commande.split()[1], commande.split()[-1]
        if verbe == 'show':
            entier = nom if nom.endswith('.service') else nom + '.service'
            noms = ALIAS.get(entier, (entier,))
            return f"Id={noms[0]}\nNames={' '.join(noms)}", '', 0
        self.gestes.append((verbe, nom))
        if isinstance(self.code, Exception):
            raise self.code
        return '', self.erreur, self.code


@pytest.fixture
def machine(monkeypatch):
    m = Machine()
    monkeypatch.setattr(sm, 'execute_as_root', m)
    return m


@pytest.mark.parametrize('nom, role', [
    ('syslog', 1), ('syslog.service', 1), ('dbus-org.freedesktop.network1', 1),
    ('dbus-org.freedesktop.login1', 1), ('dbus-org.freedesktop.login1.service', 3),
    ('ifup@eth0.service', 1), ('wpa_supplicant', 1), ('wg-quick@wg0', 1),
])
def test_un_alias_est_juge_sur_l_unite_qu_il_designe(nom, role, machine):
    with pytest.raises(sm.UniteRefusee):
        sm.stop_service(object(), 'pw', nom, role=role)
    assert machine.gestes == []


@pytest.mark.parametrize('nom, role', [
    ('mysql', 1), ('nginx.service', 1), ('php8.4-fpm', 1), ('getty@tty1.service', 1),
    ('syslog', 2), ('ifup@eth0.service', 2),
])
def test_temoin_les_unites_ordinaires_se_pilotent(nom, role, machine):
    sm.restart_service(object(), 'pw', nom, role=role)
    assert machine.gestes == [('restart', nom)]


def test_une_identite_illisible_n_agit_pas(monkeypatch):
    commandes = []
    monkeypatch.setattr(sm, 'execute_as_root',
                        lambda c, cmd, *a, **k: commandes.append(cmd) or ('', 'sudo: refuse', 1))
    with pytest.raises(sm.ServiceEchec, match='sudo: refuse'):
        sm.stop_service(object(), 'pw', 'nginx', role=3)
    assert not [c for c in commandes if ' stop ' in c]


@pytest.mark.parametrize('lecture', [
    lambda: sm.list_services(object(), 'pw', role=2),
    lambda: sm.get_service_status(object(), 'pw', 'nginx'),
    lambda: sm.get_service_logs(object(), 'pw', 'nginx'),
])
def test_une_lecture_en_echec_leve_avec_sa_raison(lecture, monkeypatch):
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: ('', 'sudo: a refuse', 1))
    with pytest.raises(sm.ServiceEchec, match='a refuse'):
        lecture()


def test_temoin_une_machine_sans_service_rend_une_liste_vide(monkeypatch):
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: ('0 loaded units listed.', '', 0))
    assert sm.list_services(object(), 'pw', role=2) == []


@pytest.fixture
def appli(monkeypatch, machine, mock_db):
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rs.bp)
    a.audit = []

    @contextlib.contextmanager
    def session(*x, **k):
        yield object()
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, t, **k: a.audit.append(t) or True)
    monkeypatch.setattr(rs, 'ssh_session', session)
    monkeypatch.setattr(rs, '_resolve_ssh_creds',
                        lambda d: ('192.0.2.10', 22, 'u', 'p', 'r', False, 5, None))
    return a


@pytest.mark.parametrize('nom, issue, statut, resultat', [
    ('nginx', 0, 200, 'ok'),
    ('nginx', 5, 502, 'echec'),
    ('nginx', TimeoutError('x'), 504, 'inconnu'),
    ('dbus-org.freedesktop.login1', 0, 403, 'refuse'),
])
def test_le_journal_porte_le_resultat(nom, issue, statut, resultat, appli, machine, api_headers):
    machine.code, machine.erreur = issue, 'Unit nginx.service not found.'
    r = appli.test_client().post('/services/stop', json={'machine_id': 5, 'service': nom},
                                 headers={**api_headers, 'X-User-ID': '1', 'X-User-Role': '2'})
    d = r.get_json()
    assert r.status_code == statut and d['success'] is (statut == 200)
    assert d.get('incertain', False) is (statut == 504)
    assert appli.audit == [f'service_stop - Service {nom} sur machine #5 resultat={resultat}']
    if resultat == 'echec':
        assert 'not found' in d['message']


def test_la_liste_en_echec_rend_502(appli, monkeypatch, api_headers):
    monkeypatch.setattr(sm, 'execute_as_root', lambda *a, **k: ('', 'sudo: a refuse', 1))
    r = appli.test_client().post('/services/list', json={'machine_id': 5},
                                 headers={**api_headers, 'X-User-ID': '1', 'X-User-Role': '2'})
    assert r.status_code == 502 and 'a refuse' in r.get_json()['message']
