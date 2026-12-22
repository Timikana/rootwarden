"""
test_audit2_graylog.py - Audit n°2, L2-08 et L2-23 : deploiement Graylog.

L2-08 : `rsyslogd -N1 2>&1 | head -40` est execute par `sh` sans `pipefail` :
le code rendu etait celui de `head`, `syntax_ok` valait toujours vrai et le
redemarrage partait sur une configuration refusee. Les codes d'ecriture des
modeles etaient jetes.

La commande de controle est EXECUTEE ici par `sh`, avec un faux `rsyslogd` :
c'est le code que rend le shell qui est mesure, pas le texte de la commande.
"""
import os
import stat
import subprocess

import pytest

import routes.graylog as gl
from tests.test_graylog_etat import _prepare
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_graylog'),
              pytest.mark.accorde('can_manage_graylog', a=UTILISATEUR_ID)]


def _faux_rsyslogd(dossier, code, lignes=1):
    chemin = os.path.join(dossier, 'rsyslogd')
    with open(chemin, 'w') as f:
        f.write('#!/bin/sh\n'
                f'i=0; while [ $i -lt {lignes} ]; do echo "ligne $i" >&2; i=$((i+1)); done\n'
                f'exit {code}\n')
    os.chmod(chemin, os.stat(chemin).st_mode | stat.S_IEXEC)


class TestControleDeSyntaxe:
    @pytest.fixture
    def commande(self, client, admin_headers, mock_db, monkeypatch):
        mock_db._cursor._results = []
        passees, _ = _prepare(monkeypatch, {})
        client.post('/graylog/deploy', headers=admin_headers, json={'machine_id': 2})
        cmd, = [c for c in passees if 'rsyslogd -N1' in c]
        return cmd

    @pytest.mark.parametrize('code', [1, 2, 0])
    def test_le_shell_rend_le_code_de_rsyslogd(self, code, commande, tmp_path):
        _faux_rsyslogd(str(tmp_path), code, lignes=60)
        r = subprocess.run(['sh', '-c', commande], capture_output=True, text=True,
                           env={**os.environ, 'PATH': f"{tmp_path}:{os.environ['PATH']}"})
        assert r.returncode == code
        assert len(r.stdout.splitlines()) == 40, "la sortie reste bornee a 40 lignes"


class TestDeploiementDecisif:
    def _deploie(self, client, admin_headers, mock_db, monkeypatch, scenario, modeles=()):
        mock_db._cursor._results = [{'name': n, 'content': 'x'} for n in modeles]
        passees, etats = _prepare(monkeypatch, scenario)
        r = client.post('/graylog/deploy', headers=admin_headers, json={'machine_id': 2})
        return r.get_json(), passees, etats

    def test_syntaxe_refusee_pas_de_redemarrage_et_fichiers_retires(
            self, client, admin_headers, mock_db, monkeypatch):
        corps, passees, etats = self._deploie(client, admin_headers, mock_db, monkeypatch,
                                              {'rsyslogd -N1': ('erreur ligne 3', '', 1)})
        assert corps['success'] is False and corps['syntax_ok'] is False
        assert not any('systemctl restart rsyslog' in c for c in passees)
        assert any(gl._RW_FORWARD_CONF in c and c.startswith('rm -f') for c in passees)
        assert 'erreur ligne 3' in corps['stderr']
        assert etats[-1][1]['forward_deployed'] is False

    def test_modele_non_ecrit_pas_de_redemarrage(self, client, admin_headers, mock_db,
                                                 monkeypatch):
        corps, passees, etats = self._deploie(
            client, admin_headers, mock_db, monkeypatch,
            {'50-rootwarden-ssh.conf && chmod': ('', 'No space left on device', 1)},
            modeles=('auth', 'ssh'))
        assert corps['success'] is False
        assert corps['templates_pushed'] == ['auth']
        assert corps['templates_failed'] == ['ssh']
        assert not any('systemctl restart rsyslog' in c for c in passees)
        assert etats[-1][1]['forward_deployed'] is False

    def test_nettoyage_initial_en_echec_pas_de_redemarrage(self, client, admin_headers,
                                                           mock_db, monkeypatch):
        corps, passees, _ = self._deploie(
            client, admin_headers, mock_db, monkeypatch,
            {"rm -f /etc/rsyslog.d/50-rootwarden-*.conf": ('', 'Read-only file system', 1)})
        assert corps['success'] is False
        assert not any('systemctl restart rsyslog' in c for c in passees)

    def test_temoin_tout_reussit(self, client, admin_headers, mock_db, monkeypatch):
        corps, passees, etats = self._deploie(client, admin_headers, mock_db, monkeypatch,
                                              {}, modeles=('auth', 'ssh'))
        assert corps['success'] is True
        assert corps['templates_pushed'] == ['auth', 'ssh']
        assert corps['templates_failed'] == []
        assert sum('systemctl restart rsyslog' in c for c in passees) == 1
        assert not any(gl._RW_FORWARD_CONF in c and c.startswith('rm -f') for c in passees)
        assert etats[-1][1]['forward_deployed'] is True


class TestEnregistrementDeLaConfiguration:
    @pytest.mark.parametrize('corps', [
        {'server_host': 5},
        {'server_host': 'graylog.example', 'protocol': 5},
        {'server_host': 'graylog.example', 'tls_ca_path': ['x']},
        {'server_host': 'graylog.example', 'ratelimit_burst': 'abc'},
        {'server_host': 'graylog.example', 'ratelimit_interval': [1]},
    ])
    def test_type_inattendu_rend_400(self, corps, client, admin_headers, mock_db):
        r = client.post('/graylog/config', headers=admin_headers, json=corps)
        assert r.status_code == 400

    def test_temoin(self, client, admin_headers, mock_db, monkeypatch):
        monkeypatch.setattr(gl, '_audit', lambda *a, **k: None)
        r = client.post('/graylog/config', headers=admin_headers,
                        json={'server_host': 'graylog.example', 'ratelimit_burst': '10'})
        assert r.status_code == 200


class TestGardeDesModeles:
    """D14 (RAPPORT-L2 §4) : `save_template` sans `@require_role(2)` survivait.
    Une variable a la fois : le role, toutes permissions accordees."""

    @pytest.fixture
    def ecritures(self, monkeypatch):
        faites = []

        class _Conn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self, *a, **k):
                return self

            def execute(self, sql, params=None):
                faites.append(sql)

            def commit(self):
                pass

        monkeypatch.setattr(gl, 'get_db_connection', _Conn)
        monkeypatch.setattr(gl, '_audit', lambda *a, **k: None)
        return faites

    def _poste(self, client, headers):
        return client.post('/graylog/templates', headers=headers,
                           json={'name': 'ssh', 'content': 'auth.* /var/log/x\n'})

    def test_role_1_refuse(self, client, user_headers, mock_db, ecritures):
        assert self._poste(client, user_headers).status_code == 403
        assert ecritures == []

    def test_temoin_role_2(self, client, admin_headers, mock_db, ecritures):
        assert self._poste(client, admin_headers).status_code == 200
        assert ecritures
