"""
test_fuites_relayees.py - FRT-10 (audit 2026-11-24).

Trois formes de fuite vers le navigateur :
  - `str(e)` dans des reponses 500 (graylog, bashrc) : le texte d'une exception
    de base ou de SSH porte des noms d'hote, de compte, de chemin ;
  - `POST /admin/backups` rendait le CHEMIN interne de la sauvegarde ;
  - `GET /graylog/config` faisait `SELECT *`, donc rendait `api_token` sur une
    base mise a jour depuis l'ancien schema (migration 033 : les colonnes
    `server_url` / `api_token` restent en place).
"""
import re
import sqlite3
from unittest.mock import patch

import pytest

SECRET = "Access denied for user 'compte'@'base.example' (using password: YES)"


def _base_en_panne():
    raise RuntimeError(SECRET)


@pytest.mark.accorde('can_manage_graylog')
@pytest.mark.parametrize('methode, url, corps', [
    ('post', '/graylog/config', {'server_host': 'graylog.example.com', 'server_port': 514,
                                 'protocol': 'udp'}),
    ('delete', '/graylog/templates/syslog', None),
    ('post', '/graylog/templates', {'name': 'syslog', 'content': '*.* @x:514'}),
])
def test_graylog_ne_relaie_pas_l_exception(methode, url, corps, client, admin_headers, mock_db):
    with patch('routes.graylog.get_db_connection', _base_en_panne):
        reponse = getattr(client, methode)(url, headers=admin_headers, json=corps)

    assert reponse.status_code == 500
    assert 'Access denied' not in reponse.get_data(as_text=True)
    assert reponse.get_json()['message'] == 'Erreur interne'


@pytest.fixture
def appli_bashrc():
    from flask import Flask
    from routes.bashrc import bp
    a = Flask(__name__)
    a.register_blueprint(bp)
    return a.test_client()


@pytest.mark.accorde('can_manage_bashrc')
def test_bashrc_ne_relaie_pas_l_exception(appli_bashrc, admin_headers, mock_db):
    with patch('routes.bashrc._load_template', side_effect=RuntimeError(SECRET)):
        reponse = appli_bashrc.get('/bashrc/template', headers=admin_headers)

    assert reponse.status_code == 500
    assert 'Access denied' not in reponse.get_data(as_text=True)


@pytest.mark.accorde('can_manage_bashrc')
def test_bashrc_enregistrement_ne_relaie_pas_l_exception(appli_bashrc, admin_headers, mock_db):
    with patch('routes.bashrc.get_db_connection', _base_en_panne), \
            patch('routes.bashrc._validate_bash_syntax', return_value=(True, '')):
        reponse = appli_bashrc.post('/bashrc/template', headers=admin_headers,
                                    json={'content': 'echo ok\n'})

    assert 'Access denied' not in reponse.get_data(as_text=True)


@pytest.mark.accorde('can_manage_graylog')
def test_graylog_config_ne_selectionne_pas_le_jeton(client, admin_headers, mock_db):
    """La requete RELEVEE est executee sur une table a l'ancien ET au nouveau
    schema : le jeton ne doit pas en sortir."""
    releve = {}

    class _Cur:
        def execute(self, sql, params=None):
            releve['sql'] = sql

        def fetchone(self):
            return None

    class _Conn:
        def cursor(self, dictionary=False):
            return _Cur()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    with patch('routes.graylog.get_db_connection', return_value=_Conn()):
        client.get('/graylog/config', headers=admin_headers)

    base = sqlite3.connect(':memory:')
    base.row_factory = sqlite3.Row
    base.execute('CREATE TABLE graylog_config (id INT, server_url TEXT, api_token TEXT, '
                 'server_host TEXT, server_port INT, protocol TEXT, tls_ca_path TEXT, '
                 'ratelimit_burst INT, ratelimit_interval INT, updated_by INT, updated_at TEXT)')
    base.execute("INSERT INTO graylog_config VALUES (1, 'https://g', 'JETON-SECRET', 'g', 514, "
                 "'udp', NULL, 0, 0, 1, '2026-01-01')")
    ligne = dict(base.execute(releve['sql']).fetchone())

    assert 'api_token' not in ligne and 'JETON-SECRET' not in ligne.values()
    assert ligne['server_host'] == 'g'     # temoin : la configuration utile sort


@pytest.mark.accorde('can_admin_portal')
def test_la_sauvegarde_rend_un_nom_pas_un_chemin(client, admin_headers, mock_db):
    reponse = client.post('/admin/backups', headers=admin_headers)

    corps = reponse.get_json()
    # Vrai db_backup : vraie sauvegarde, ecrite dans le dossier du test.
    assert re.fullmatch(r'rootwarden_backup_\d{8}_\d{6}\.sql\.gz', corps['filename'])
    assert '/backups' not in reponse.get_data(as_text=True)
