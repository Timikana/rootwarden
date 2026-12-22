"""
test_supervision_valeurs_agent.py - SEC-PY-2 / INJ-6 (audit 2026-11-24).

La garde E-85 (une valeur de configuration d'agent tient sur UNE ligne) n'etait
posee que sur les overrides par machine. La configuration globale et les
profils de supervision ecrivaient leurs valeurs telles quelles dans
`zabbix_agent2.conf` : un saut de ligne dans `host_metadata` y produisait une
directive autonome — ici `AllowKey=system.run[*]`, l'execution de commandes par
l'agent. Les routes de profils n'exigent que `can_manage_supervision`.

Aucune machine n'est jointe : on mesure la REPONSE de la route, ce qu'elle a
ECRIT en base, et les lignes que `_build_config_lines` produit.
"""
import pytest

from routes import supervision
from routes.supervision import _build_config_lines, _champs_agent_invalides

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_manage_supervision` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_manage_supervision')


INJECTION = 'linux\nAllowKey=system.run[*]'


class _CurseurEcrit:
    """Retient TOUTES les requetes (le MockCursor partage ne garde que la derniere)."""

    def __init__(self):
        self.requetes = []
        self.lastrowid = 1
        self.rowcount = 1

    def execute(self, sql, params=None):
        self.requetes.append(' '.join(sql.split()).lower())

    def fetchone(self):
        return None

    def fetchall(self):
        return []

    @property
    def ecritures(self):
        return [r for r in self.requetes if r.startswith(('insert', 'update'))]


class _ConnexionEcrit:
    def __init__(self, curseur):
        self.curseur = curseur

    def cursor(self, dictionary=False):
        return self.curseur

    def commit(self):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


@pytest.fixture
def base(monkeypatch):
    curseur = _CurseurEcrit()
    monkeypatch.setattr(supervision, 'get_db_connection', lambda: _ConnexionEcrit(curseur))
    return curseur


# ── La forme des valeurs ────────────────────────────────────────────────────

@pytest.mark.parametrize('champ, forme, valeur', [
    ('host_metadata', 'ligne', INJECTION),
    ('host_metadata', 'ligne', 'linux\r'),
    ('zabbix_server', 'serveurs', '10.0.0.1\nAllowKey=system.run[*]'),
    ('zabbix_server', 'serveurs', 'zabbix.example.com UserParameter=x'),
    ('zabbix_proxy', 'serveurs', 'proxy;rm -rf'),
    ('tls_connect', 'tls', 'psk\nAllowKey=system.run[*]'),
    ('tls_accept', 'tls', 'n-importe-quoi'),
    ('tls_psk_identity', 'ligne', 'x' * 129),
    ('hostname_pattern', 'ligne', '{machine.name}\nLogType=console'),
])
def test_valeur_refusee(champ, forme, valeur):
    assert _champs_agent_invalides({champ: valeur}, {champ: forme}) == [champ]


@pytest.mark.parametrize('champ, forme, valeur', [
    ('zabbix_server', 'serveurs', '10.0.0.1'),
    ('zabbix_server', 'serveurs', '10.0.0.1,192.0.2.0/24, ::1, zabbix.example.com'),
    ('zabbix_server_active', 'serveurs', 'zbx-a.example.com:10051;zbx-b.example.com:10051,[2001:db8::1]:10051'),
    ('tls_connect', 'tls', 'psk'),
    ('tls_accept', 'tls', 'unencrypted'),
    ('host_metadata', 'ligne', 'linux web prod {machine.name}'),
    ('tls_psk_identity', 'ligne', 'PSK 001'),
    ('host_metadata', 'ligne', ''),
    ('host_metadata', 'ligne', None),
])
def test_temoin_valeur_acceptee(champ, forme, valeur):
    assert _champs_agent_invalides({champ: valeur}, {champ: forme}) == []


# ── Les routes refusent AVANT d'ecrire ───────────────────────────────────────

@pytest.mark.parametrize('champ, valeur', [
    ('host_metadata', INJECTION),
    ('zabbix_server', '10.0.0.1\nAllowKey=system.run[*]'),
    ('zabbix_server_active', '10.0.0.1\nAllowKey=system.run[*]'),
    ('zabbix_proxy', '10.0.0.1\nAllowKey=system.run[*]'),
    ('tls_connect', 'psk\nAllowKey=system.run[*]'),
    ('tls_accept', 'psk\nAllowKey=system.run[*]'),
])
def test_profil_refuse_sans_ecrire(champ, valeur, client, admin_headers, mock_db, base):
    reponse = client.post('/supervision/profiles', headers=admin_headers,
                          json={'name': 'Profil1', 'platform': 'zabbix', champ: valeur})

    assert reponse.status_code == 400
    assert base.ecritures == []


def test_profil_temoin_valide_ecrit(client, admin_headers, mock_db, base):
    reponse = client.post('/supervision/profiles', headers=admin_headers,
                          json={'name': 'Profil1', 'platform': 'zabbix',
                                'host_metadata': 'linux web', 'zabbix_server': '10.0.0.1',
                                'tls_connect': 'psk'})

    assert reponse.status_code == 200
    assert len(base.ecritures) == 1


@pytest.mark.parametrize('champ, valeur', [
    ('host_metadata_template', INJECTION),
    ('zabbix_server', '10.0.0.1\nAllowKey=system.run[*]'),
    ('zabbix_server_active', '10.0.0.1\nAllowKey=system.run[*]'),
    ('hostname_pattern', '{machine.name}\nAllowKey=system.run[*]'),
    ('tls_connect', 'psk\nAllowKey=system.run[*]'),
    ('tls_accept', 'autre'),
    ('tls_psk_identity', 'id\nAllowKey=system.run[*]'),
])
def test_configuration_globale_refuse_sans_ecrire(champ, valeur, client, admin_headers,
                                                  mock_db, base):
    corps = {'zabbix_server': '10.0.0.1', 'agent_version': '7.0'}
    corps[champ] = valeur
    reponse = client.post('/supervision/config', headers=admin_headers, json=corps)

    assert reponse.status_code == 400
    assert champ in reponse.get_json()['champs_refuses']
    assert base.ecritures == []


def test_configuration_globale_extra_config_reste_LIBRE(client, admin_headers, mock_db, base):
    """`extra_config` est multiligne par conception : la garde ne le touche pas."""
    reponse = client.post('/supervision/config', headers=admin_headers,
                          json={'zabbix_server': '10.0.0.1', 'agent_version': '7.0',
                                'extra_config': 'Timeout=5\nLogFileSize=10'})

    assert reponse.status_code == 200
    assert len(base.ecritures) == 1


# ── La relecture ecarte ce que la base contient deja ─────────────────────────

_MACHINE = {'id': 3, 'name': 'banc', 'ip': '203.0.113.7'}
_GLOBALE = {'hostname_pattern': '{machine.name}', 'zabbix_server': '10.0.0.1',
            'zabbix_server_active': None, 'host_metadata_template': '',
            'listen_port': 10050, 'tls_connect': 'unencrypted', 'tls_accept': 'unencrypted'}


def _aucune_directive_injectee(lignes):
    return all('\n' not in str(v) and '\r' not in str(v) for v in lignes.values())


def test_relecture_profil_pose_avant_la_garde():
    lignes = _build_config_lines(dict(_GLOBALE), _MACHINE, {}, {'host_metadata': INJECTION})

    assert 'HostMetadata' not in lignes
    assert _aucune_directive_injectee(lignes)
    assert lignes['Server'] == '10.0.0.1'   # le reste est intact


def test_relecture_configuration_globale_posee_avant_la_garde():
    globale = dict(_GLOBALE, zabbix_server='10.0.0.1\nAllowKey=system.run[*]',
                   tls_connect='psk\nAllowKey=system.run[*]')
    lignes = _build_config_lines(globale, _MACHINE, {}, {})

    assert 'Server' not in lignes
    assert 'TLSConnect' not in lignes
    assert _aucune_directive_injectee(lignes)
