"""
test_services_unites_sensibles.py - SEC-PY-7 (audit 2026-11-24).

La liste protegee de la gestion des services ne couvrait que l'ACCES (ssh,
journal, sessions, bus). Un role 1 porteur de `can_manage_services` pouvait
`start poweroff.target`, `start debug-shell` ou `stop wazuh-agent` — eteindre la
machine sans quatre-yeux ni fenetre de maintenance, ouvrir un shell root, ou
aveugler la detection.

Aucun geste reel : la session SSH est interceptee, et la propriete mesuree est
qu'elle n'est JAMAIS ouverte pour une unite refusee.
"""
from unittest.mock import MagicMock, patch

import pytest

import services_manager
from services_manager import motif_refus_unite

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_manage_services` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_manage_services')


REFUSEES = [
    'poweroff.target', 'reboot.target', 'rescue.target', 'emergency.target',
    'halt.target', 'kexec.target', 'ctrl-alt-del.target', 'multi-user.target',
    'graphical.target', 'Poweroff.TARGET',
    'systemd-poweroff.service', 'systemd-reboot', 'poweroff', 'reboot',
    'debug-shell', 'debug-shell.service',
    'wazuh-agent', 'wazuh-agent.service', 'auditd', 'auditd.service',
    'falcon-sensor', 'mdatp', 'osqueryd', 'apparmor', 'aide.timer',
    'home.mount', 'swapfile.swap', 'user.slice', 'session-1.scope',
    'dev-sda1.device', 'proc-sys-fs-binfmt_misc.automount', 'cups.path',
    # la liste d'origine reste couverte
    'ssh', 'ssh.socket', 'sshd.service', 'systemd-journald', 'dbus',
]

PILOTABLES = [
    'nginx', 'nginx.service', 'php8.2-fpm', 'php8.2-fpm.service', 'cron',
    'cron.service', 'apt-daily.timer', 'docker.socket', 'getty@tty1.service',
    'zabbix-agent2', 'fail2ban', 'ufw', 'mysql',
]


@pytest.mark.parametrize('unite', REFUSEES)
def test_unite_refusee(unite):
    assert motif_refus_unite(unite), f'{unite} doit etre refusee'


@pytest.mark.parametrize('unite', PILOTABLES)
def test_temoin_unite_pilotable(unite):
    """L'autre moitie : un refus trop large rendrait l'ecran inutilisable."""
    assert motif_refus_unite(unite) is None, f'{unite} doit rester pilotable'


@pytest.mark.parametrize('fonction', ['start_service', 'stop_service', 'restart_service',
                                      'enable_service', 'disable_service'])
def test_les_fonctions_de_controle_refusent(fonction):
    """Seconde ligne : la fonction elle-meme refuse, quel que soit l'appelant."""
    execute = MagicMock(return_value=('', '', 0))
    with patch.object(services_manager, 'execute_as_root', execute):
        with pytest.raises(ValueError):
            getattr(services_manager, fonction)(MagicMock(), 'x', 'poweroff.target')
    execute.assert_not_called()


def test_l_inventaire_marque_les_unites_sensibles():
    sortie_units = ('UNIT LOAD ACTIVE SUB DESCRIPTION\n'
                    'nginx.service loaded active running A high performance web server\n'
                    'debug-shell.service loaded inactive dead Early root shell\n'
                    'wazuh-agent.service loaded active running Wazuh agent\n')
    execute = MagicMock(side_effect=[(sortie_units, '', 0), ('', '', 0)])
    with patch.object(services_manager, 'execute_as_root', execute):
        services = services_manager.list_services(MagicMock(), 'x')

    proteges = {s['name']: s['protected'] for s in services}
    assert proteges.get('nginx.service') is False
    assert proteges.get('debug-shell.service') is True
    assert proteges.get('wazuh-agent.service') is True


@pytest.fixture
def appli():
    from flask import Flask
    from routes.services import bp
    a = Flask(__name__)
    a.register_blueprint(bp)
    return a.test_client()


@pytest.mark.parametrize('action', ['start', 'stop', 'restart', 'enable', 'disable'])
@pytest.mark.parametrize('unite', ['poweroff.target', 'debug-shell', 'wazuh-agent.service'])
def test_la_route_refuse_AVANT_toute_session(action, unite, appli, admin_headers, mock_db):
    session = MagicMock()
    with patch('routes.services.ssh_session', session):
        reponse = appli.post(f'/services/{action}', headers=admin_headers,
                             json={'machine_id': 999, 'service': unite})

    assert reponse.status_code == 403
    session.assert_not_called()


def test_la_route_temoin_une_unite_ordinaire_va_jusqu_a_la_machine(appli, admin_headers,
                                                                   mock_db):
    """Le temoin : `nginx` traverse le refus et la route cherche la machine
    (inexistante ici, donc refus 400 SANS session)."""
    session = MagicMock()
    with patch('routes.services.ssh_session', session):
        reponse = appli.post('/services/start', headers=admin_headers,
                             json={'machine_id': 999, 'service': 'nginx'})

    assert reponse.status_code != 403
