"""
test_audit2_graylog.py - Audit n°2, L2-08 et L2-23 : deploiement Graylog.

L2-08 : `rsyslogd -N1 2>&1 | head -40` est execute par `sh` sans `pipefail` :
le code rendu etait celui de `head`, `syntax_ok` valait toujours vrai et le
redemarrage partait sur une configuration refusee. Les codes d'ecriture des
modeles etaient jetes.

Audit n°3 : un refus effacait aussi le transfert en place, et la limite de debit
le provoquait a coup sur. Le deploiement est EXECUTE ici par `sh`, sur un dossier
temporaire, avec de faux `rsyslogd` et `systemctl`.
"""
import os
import subprocess

import pytest

import routes.graylog as gl
from tests.test_graylog_etat import CONFIG, _prepare
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_graylog'),
              pytest.mark.accorde('can_manage_graylog', a=UTILISATEUR_ID)]


# ── Une machine de poche : /etc/rsyslog.d est un dossier temporaire ─────────
#
# Les scripts s'executent pour de vrai. Les doubles rendent ce que rsyslog
# 8.2504 a rendu en conteneur : `-N1` sort en 1 et cite le fichier fautif ;
# `$SystemLogRateLimitBurst` est « currently not permitted » sur un Debian
# standard ; `omrelp` est introuvable sans son paquet.

RSYSLOGD = r'''#!/bin/sh
[ "$1" = -N1 ] || { echo "rsyslogd  8.2504.0 (aka 2025.04)"; exit 0; }
rc=0
for f in "$BANC"/d/*.conf; do
  [ -e "$f" ] || continue
  if grep -q 'SystemLogRateLimit' "$f"; then
    echo "rsyslogd: command 'SystemLogRateLimitBurst' is currently not permitted" >&2; rc=1; fi
  if grep -q 'omrelp' "$f" && ! grep -qs rsyslog-relp "$BANC/paquets"; then
    echo "rsyslogd: could not load module 'omrelp'" >&2; rc=1; fi
  if grep -q 'FAUTIF' "$f"; then
    echo "rsyslogd: error during parsing file $f, on or before line 1" >&2; rc=1; fi
done
exit $rc
'''
SYSTEMCTL = r'''#!/bin/sh
case "$1" in
  restart) echo r >> "$BANC/redemarrages"
    if grep -qs MEURT "$BANC"/d/*.conf || [ -e "$BANC/mort" ]; then
      echo "Job for rsyslog.service failed" >&2; exit 1; fi ;;
  is-active) echo active ;;
esac
'''
DPKG = '#!/bin/sh\ngrep -qx "$4" "$BANC/paquets" && echo "install ok installed"\n'
APT = '#!/bin/sh\n[ "$1" = install ] || exit 0\nshift 2\nfor p in "$@"; do echo "$p" >> "$BANC/paquets"; done\n'


class Machine:
    def __init__(self, racine):
        self.racine, self.d = racine, racine / 'd'
        self.d.mkdir()
        (racine / 'bin').mkdir()
        (racine / 'paquets').write_text('rsyslog\n')
        for nom, corps in {'rsyslogd': RSYSLOGD, 'systemctl': SYSTEMCTL,
                           'dpkg-query': DPKG, 'apt-get': APT}.items():
            p = racine / 'bin' / nom
            p.write_text(corps)
            p.chmod(0o755)

    def execute(self, client, commande, mdp, timeout=None, logger=None):
        r = subprocess.run(['sh', '-s'], input=commande, capture_output=True, text=True,
                           env={'PATH': f"{self.racine / 'bin'}:{os.environ['PATH']}",
                                'BANC': str(self.racine)}, timeout=20)
        return r.stdout.strip(), r.stderr.strip(), r.returncode

    @property
    def fichiers(self):
        return {p.name: p.read_text() for p in sorted(self.d.iterdir())}

    @property
    def redemarrages(self):
        p = self.racine / 'redemarrages'
        return len(p.read_text().split()) if p.exists() else 0


ANCIENS = {'50-rootwarden-auth.conf': '# ancien modele\n',
           '99-rootwarden-graylog-forward.conf': '*.* @192.0.2.9:514\n'}


class TestDeploiementDecisif:
    @pytest.fixture
    def machine(self, tmp_path, monkeypatch, mock_db):
        _, self.etats = _prepare(monkeypatch, {})
        m = Machine(tmp_path)
        monkeypatch.setattr(gl, 'execute_as_root', m.execute)
        monkeypatch.setattr(gl, '_RSYSLOG_D', str(m.d))
        mock_db._cursor._results = []
        self.mock_db, self.monkeypatch = mock_db, monkeypatch
        return m

    def _anciens(self, machine):
        for nom, contenu in ANCIENS.items():
            (machine.d / nom).write_text(contenu)

    def _deploie(self, client, admin_headers, config=None, **modeles):
        self.mock_db._cursor._results = [{'name': n, 'content': c} for n, c in modeles.items()]
        if config:
            self.monkeypatch.setattr(gl, '_get_config', lambda: {**CONFIG, **config})
        return client.post('/graylog/deploy', headers=admin_headers,
                           json={'machine_id': 2}).get_json()

    def test_un_refus_remet_les_fichiers_precedents(self, client, admin_headers, machine):
        self._anciens(machine)
        corps = self._deploie(client, admin_headers, auth='# neuf\n', ssh='FAUTIF\n')
        assert corps['success'] is False and corps['syntax_ok'] is False
        assert machine.fichiers == ANCIENS, 'le transfert en place a ete retire'
        assert machine.redemarrages == 0
        assert corps['templates_failed'] == ['ssh']
        assert 'le transfert en place continue' in corps['message']
        assert self.etats[-1][1]['forward_deployed'] is True

    def test_un_premier_deploiement_refuse_ne_laisse_rien(self, client, admin_headers, machine):
        corps = self._deploie(client, admin_headers, ssh='FAUTIF\n')
        assert machine.fichiers == {}
        assert "aucun transfert n'était en place" in corps['message']
        assert self.etats[-1][1]['forward_deployed'] is False

    def test_un_redemarrage_rate_remet_et_relance(self, client, admin_headers, machine):
        self._anciens(machine)
        corps = self._deploie(client, admin_headers, ssh='MEURT\n')
        assert corps['success'] is False and corps['restart_ok'] is False
        assert machine.fichiers == ANCIENS and machine.redemarrages == 2
        assert self.etats[-1][1]['forward_deployed'] is True
        assert 'last_deploy_at' not in self.etats[-1][1]

    def test_un_rsyslog_reste_arrete_est_dit(self, client, admin_headers, machine):
        self._anciens(machine)
        (machine.racine / 'mort').touch()
        corps = self._deploie(client, admin_headers)
        assert 'EST ARRÊTÉ' in corps['message'] and 'continue' not in corps['message']
        assert self.etats[-1][1]['forward_deployed'] is False

    def test_la_faute_d_un_fichier_tiers_est_dite(self, client, admin_headers, machine):
        self._anciens(machine)
        (machine.d / '30-autre.conf').write_text('FAUTIF\n')
        corps = self._deploie(client, admin_headers)
        assert machine.fichiers == {**ANCIENS, '30-autre.conf': 'FAUTIF\n'}
        assert 'refuse aussi la configuration qui reste' in corps['message']
        assert '30-autre.conf' in corps['stderr']

    def test_une_ecriture_impossible_remet_et_ne_redemarre_pas(self, client, admin_headers, machine):
        self._anciens(machine)
        (machine.racine / 'bin' / 'base64').write_text('#!/bin/sh\necho "No space left" >&2\nexit 1\n')
        (machine.racine / 'bin' / 'base64').chmod(0o755)
        corps = self._deploie(client, admin_headers, auth='x')
        assert corps['success'] is False and machine.redemarrages == 0
        assert machine.fichiers == ANCIENS

    @pytest.mark.parametrize('proto', ['udp', 'tcp', 'tls'])
    def test_la_limite_de_debit_se_deploie(self, client, admin_headers, machine, proto):
        corps = self._deploie(client, admin_headers, config={
            'protocol': proto, 'ratelimit_burst': 500, 'ratelimit_interval': 5})
        assert corps['success'] is True, corps
        conf = machine.fichiers['99-rootwarden-graylog-forward.conf']
        assert 'ratelimit.interval="5" ratelimit.burst="500")' in conf

    def test_relp_installe_son_paquet(self, client, admin_headers, machine):
        assert self._deploie(client, admin_headers, config={'protocol': 'relp'})['success'] is True
        assert 'rsyslog-relp' in (machine.racine / 'paquets').read_text().split()

    def test_temoin_tout_reussit(self, client, admin_headers, machine):
        self._anciens(machine)
        corps = self._deploie(client, admin_headers, ssh='ok "avec" l\'apostrophe\n')
        assert corps['success'] is True and corps['message'] == ''
        assert corps['templates_pushed'] == ['ssh'] and corps['templates_failed'] == []
        assert sorted(machine.fichiers) == ['50-rootwarden-ssh.conf',
                                            '99-rootwarden-graylog-forward.conf']
        assert machine.fichiers['50-rootwarden-ssh.conf'] == 'ok "avec" l\'apostrophe\n'
        assert machine.redemarrages == 1
        assert self.etats[-1][1]['forward_deployed'] is True

    def test_une_issue_inconnue_ne_touche_pas_a_l_etat(self, client, admin_headers, machine,
                                                       monkeypatch):
        monkeypatch.setattr(gl, 'execute_as_root', lambda c, cmd, *a, **k: (
            ('', 'coupe', 255) if 'RW_ISSUE' in cmd else ('', '', 0)))
        corps = self._deploie(client, admin_headers)
        assert corps['success'] is False and 'Issue inconnue' in corps['message']
        assert 'forward_deployed' not in self.etats[-1][1]


def test_relp_avec_limite_est_refuse_a_l_enregistrement(client, admin_headers, mock_db):
    corps = {'server_host': 'graylog.example', 'protocol': 'relp'}
    limite = {'ratelimit_burst': 5, 'ratelimit_interval': 5}
    assert client.post('/graylog/config', headers=admin_headers,
                       json={**corps, **limite}).status_code == 400
    assert client.post('/graylog/config', headers=admin_headers, json=corps).status_code != 400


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
