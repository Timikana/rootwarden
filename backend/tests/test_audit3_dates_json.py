"""
Audit n°3, P5-16 - Une date de l'API porte son decalage.

La base et le backend ecrivent en UTC dans des colonnes sans fuseau. Rendues
telles quelles, ces dates etaient lues par le navigateur comme des heures locales.
Le curseur double rend des `datetime`, comme le pilote MySQL : c'est la reponse
HTTP reelle qui est lue.
"""

from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone

import pytest

import dates_json

INSTANT = datetime(2026, 7, 1, 10, 0, 0)
RENDU = '2026-07-01T10:00:00+00:00'


@pytest.mark.parametrize('valeur, attendu', [
    (INSTANT, RENDU),
    (datetime(2026, 7, 1, 12, 0, tzinfo=timezone(timedelta(hours=2))), '2026-07-01T12:00:00+02:00'),
    (date(2026, 7, 1), '2026-07-01'),
])
def test_le_fournisseur_rend_le_decalage(app, valeur, attendu):
    assert app.json.loads(app.json.dumps({'d': valeur})) == {'d': attendu}


def test_les_autres_types_restent_ceux_de_flask(app):
    from decimal import Decimal
    assert app.json.loads(app.json.dumps({'d': Decimal('9.8')})) == {'d': '9.8'}
    with pytest.raises(TypeError):
        app.json.dumps({'d': object()})


def test_server_py_installe_le_fournisseur():
    """La vraie application, pas seulement celle du banc."""
    import ast
    from pathlib import Path
    arbre = ast.parse((Path(dates_json.__file__).parent / 'server.py').read_text(encoding='utf-8'))
    noms = {a.asname or a.name for n in ast.walk(arbre) if isinstance(n, ast.ImportFrom)
            and n.module == 'dates_json' for a in n.names}
    appels = [n for n in arbre.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call)
              and getattr(n.value.func, 'id', None) in noms]
    assert len(appels) == 1 and appels[0].value.args[0].id == 'app'


ROUTES = [
    ('/tasks/list', 'tasks', {'id': 1, 'n': 1}, ('created_at', 'started_at', 'finished_at')),
    ('/command_log', 'commands', {'id': 1}, ('created_at',)),
    ('/tickets', 'tickets', {'id': 1}, ('created_at',)),
    ('/docker/results', 'containers', {'id': 1, 'machine_id': 1}, ('checked_at',)),
    ('/fail2ban/history?server_id=1', 'history', {'id': 1}, ('created_at',)),
    ('/iptables-history?server_id=1', 'history', {'id': 1}, ('created_at',)),
    ('/ssh-audit/fleet', 'results', {'machine_id': 1}, ('last_scan',)),
    ('/ssh-audit/results?machine_id=1', 'results', {'id': 1, 'findings_json': '[]'}, ('audited_at',)),
    ('/ssh-audit/policies', 'policies', {'id': 1}, ('updated_at',)),
    ('/ssh-audit/schedules', 'schedules', {'id': 1}, ('last_run', 'next_run', 'created_at')),
    ('/graylog/servers', 'servers', {'id': 1}, ('last_deploy_at',)),
    ('/approvals', 'approvals', {'id': 1}, ('created_at', 'decided_at', 'expires_at')),
    ('/groups', 'groups', {'id': 1, 'filters': '{}', 'group_type': 'static'}, ('created_at',)),
    ('/cve_schedules', 'schedules', {'id': 1}, ('last_run', 'next_run', 'created_at')),
    ('/cve_whitelist', 'whitelist', {'id': 1}, ('created_at',)),
    ('/cve_remediation', 'remediations', {'id': 1}, ('opened_at', 'resolved_at')),
    ('/filter_servers', 'machines', {'id': 1}, ('last_checked', 'last_reboot', 'maj_secu_last_exec_date')),
]


@pytest.fixture
def client_complet(app):
    """L'application du banc, plus fail2ban qu'elle n'enregistre pas."""
    from flask import Flask
    from routes.fail2ban import bp
    complete = Flask('dates')
    dates_json.installe(complete)
    for b in (*app.blueprints.values(), bp):
        complete.register_blueprint(b)
    return complete.test_client()


@pytest.mark.parametrize('route, cle, ligne, champs', ROUTES, ids=[r[0] for r in ROUTES])
def test_chaque_route_rend_ses_dates_avec_leur_decalage(client_complet, superadmin_headers, mock_cursor,
                                                        route, cle, ligne, champs):
    mock_cursor._results = [{**ligne, **{c: INSTANT for c in champs}}]
    r = client_complet.get(route, headers=superadmin_headers)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    rendue = r.get_json()[cle][0]
    assert {c: rendue[c] for c in champs} == {c: RENDU for c in champs}


def test_un_jour_seul_reste_un_jour(client, superadmin_headers, mock_cursor):
    mock_cursor._results = [{'id': 1, 'expires_at': date(2026, 12, 31), 'created_at': INSTANT}]
    assert client.get('/cve_whitelist', headers=superadmin_headers).get_json()['whitelist'][0]['expires_at'] == '2026-12-31'


def test_l_heure_planifiee_de_la_machine_ne_recoit_pas_de_decalage(client, superadmin_headers, mock_cursor):
    """cron l'applique a l'heure de la machine : ce n'est pas un instant UTC."""
    mock_cursor._results = [{'id': 1, 'maj_secu_date': INSTANT}, {'id': 2, 'maj_secu_date': None}]
    machines = client.get('/filter_servers', headers=superadmin_headers).get_json()['machines']
    assert [m['maj_secu_date'] for m in machines] == ['2026-07-01 10:00:00', None]


def test_la_recherche_rend_la_date_a_part(client, superadmin_headers, mock_cursor):
    """Fondue dans un texte, l'ecran ne pouvait plus la convertir."""
    mock_cursor._results = [{'id': 1, 'name': 'srv-a', 'action': 'connexion', 'user_name': 'alice', 'ip': '192.0.2.1',
                             'cve_id': 'CVE-2024-0001', 'package_name': 'p', 'severity': 'HIGH', 'summary': 's', 'source': 'manual', 'email': '',
                             'created_at': INSTANT}]
    ligne = client.get('/search?q=connexion', headers=superadmin_headers).get_json()['results']['audit'][0]
    assert ligne['sub'] == 'alice' and ligne['quand'] == RENDU


def test_les_sauvegardes_portent_leur_decalage(client, superadmin_headers, monkeypatch, tmp_path, mock_db):
    import os
    import db_backup
    monkeypatch.setattr(db_backup, 'BACKUP_DIR', tmp_path)
    f = tmp_path / 'rootwarden_backup_20260701_100000.sql.gz'
    f.write_bytes(b'x')
    epoque = INSTANT.replace(tzinfo=timezone.utc).timestamp()
    os.utime(f, (epoque, epoque))
    rendue = client.get('/admin/backups', headers=superadmin_headers).get_json()['backups'][0]['created_at']
    lue = datetime.fromisoformat(rendue)
    assert lue.tzinfo is not None and lue.timestamp() == epoque
    assert datetime.fromisoformat(db_backup.etat_sauvegarde()['derniere_reussie']).timestamp() == epoque


class _Flux:
    def __init__(self, texte):
        self._texte = texte

    def read(self):
        return self._texte.encode()


def test_le_dernier_demarrage_est_lu_en_utc(client, superadmin_headers, mock_cursor, monkeypatch):
    """La machine double est a Paris : sans `TZ=UTC`, elle rend son heure locale."""
    import routes.monitoring as m

    class Machine:
        def exec_command(self, commande, timeout=None):
            if 'uptime' in commande:
                return None, _Flux('2026-07-01 10:00:00\n' if commande.startswith('TZ=UTC ')
                                   else '2026-07-01 12:00:00\n'), _Flux('')
            return None, _Flux('NO\n'), _Flux('')

    @contextmanager
    def session(*a, **k):
        yield Machine()

    monkeypatch.setattr(m, 'ssh_session', session)
    mock_cursor._results = [{'id': 1, 'ip': '192.0.2.1', 'port': 22, 'user': 'u', 'password': '',
                             'root_password': '', 'service_account_deployed': 0}]
    r = client.post('/last_reboot', headers=superadmin_headers, json={'machine_id': 1})
    assert r.get_json()['last_reboot'] == '2026-07-01 10:00:00'
    ecrit = [p for q, p in mock_cursor.requetes if 'last_reboot = ' in q]
    assert ecrit and ecrit[0][0] == '2026-07-01 10:00:00'
