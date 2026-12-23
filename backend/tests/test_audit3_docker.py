"""test_audit3_docker.py - Audit n°3 : l'inventaire ne garde pas une machine archivee."""
import routes.docker as rd
from tests.base_sqlite import BaseSqlite

DDL = """
CREATE TABLE machines (id INTEGER PRIMARY KEY, name TEXT, lifecycle_status TEXT);
CREATE TABLE docker_inventory (id INTEGER PRIMARY KEY, machine_id INTEGER, container_name TEXT,
    checked_at TEXT);
INSERT INTO machines VALUES (1, 'srv-a', NULL), (2, 'srv-b', 'active'), (3, 'srv-c', 'archived');
INSERT INTO docker_inventory VALUES (1, 1, 'web', NULL), (2, 2, 'db', NULL), (3, 3, 'vieux', NULL);
"""


def _noms(client, entetes, suite=''):
    r = client.get('/docker/results' + suite, headers=entetes)
    return [c['container_name'] for c in r.get_json()['containers']]


def test_les_machines_archivees_sont_absentes(monkeypatch, api_headers, mock_db):
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rd.bp)
    entetes = {**api_headers, 'X-User-ID': '1', 'X-User-Role': '2'}
    monkeypatch.setattr(rd, 'get_db_connection', BaseSqlite(DDL).connexion)
    assert _noms(a.test_client(), entetes) == ['web', 'db']
    assert _noms(a.test_client(), entetes, '?machine_id=2') == ['db']
    assert _noms(a.test_client(), entetes, '?machine_id=3') == []
