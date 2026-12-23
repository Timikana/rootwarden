"""
test_updates_securite.py - « Mises a jour de securite » n'installe QUE celles-la
(Audit 2026-11-24, BUG-PY-10).

Avant : `apt-get upgrade --with-new-pkgs --only-upgrade -y`, sans filtre de
depot, donc TOUTES les mises a jour en attente, sur `/security_updates`, la
methode 'security' de `/apt_update` et le cron de securite.

La chaine produite est EXECUTEE ici par `sh`, contre un faux `apt-get` place en
tete du PATH : il rend une simulation `apt-get -s dist-upgrade` ecrite d'apres
les sorties reelles de Debian 12, Debian 10 et Ubuntu 24.04, et journalise ses
arguments. On mesure donc ce que la commande DEMANDE a apt, pas sa forme.
"""

import os
import shutil
import subprocess

import pytest

import routes.updates as updates

pytestmark = pytest.mark.skipif(
    shutil.which('sh') is None or shutil.which('awk') is None,
    reason='sh ou awk absent : la chaine shell de securite ne peut pas etre executee ici',
)

SIMULATION = """\
NOTE: This is only a simulation!
Reading package lists...
Inst libssl3 [3.0.11-1~deb12u1] (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0+deb12u1] (2024b-0+deb12u1 Debian:12.7/stable [all])
Inst linux-image-6.1.0-26-amd64 (6.1.112-1 Debian-Security:12/stable-security [amd64])
Inst openssl [1.1.1n-0+deb10u5] (1.1.1n-0+deb10u6 Debian-Security:10/oldoldstable [amd64])
Inst libc6 [2.39-0ubuntu8.2] (2.39-0ubuntu8.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst snapd [2.63+24.04] (2.65.3+24.04 Ubuntu:24.04/noble-updates [amd64])
Inst python3-security-lib [1.0] (1.1 Debian:12/stable [all])
Conf libssl3 (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
Remv vieux-paquet [0.1]
"""

ATTENDUS = ['libssl3', 'linux-image-6.1.0-26-amd64', 'openssl', 'libc6']


def _execute(tmp_path, commande, simulation=SIMULATION, rc_sim=0, rc_update=0):
    journal = tmp_path / 'appels'
    fichier_sim = tmp_path / 'simulation'
    fichier_sim.write_text(simulation)
    faux = tmp_path / 'apt-get'
    faux.write_text(
        '#!/bin/sh\n'
        'echo "$*" >> "$JOURNAL"\n'
        'case "$1" in\n'
        '  update) exit "$RC_UPDATE" ;;\n'
        '  -s) cat "$SIMULATION"; exit "$RC_SIM" ;;\n'
        'esac\n'
        'exit 0\n'
    )
    faux.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
               JOURNAL=str(journal), SIMULATION=str(fichier_sim),
               RC_SIM=str(rc_sim), RC_UPDATE=str(rc_update))
    fin = subprocess.run(['sh', '-c', commande], env=env, capture_output=True, text=True, timeout=30)
    appels = journal.read_text().splitlines() if journal.exists() else []
    return fin, appels


def _installs(appels):
    return [a for a in appels if a.startswith('install')]


class TestChaineExecutee:
    def test_seuls_les_paquets_des_depots_de_securite_sont_installes(self, tmp_path):
        fin, appels = _execute(tmp_path, updates._COMMANDE_SECURITE)
        assert fin.returncode == 0, fin.stderr
        installs = _installs(appels)
        assert len(installs) == 1, appels
        mots = installs[0].split()
        assert '--only-upgrade' in mots and '-y' in mots
        paquets = [m for m in mots if not m.startswith('-') and m != 'install'
                   and 'Dpkg::Options' not in m]
        assert paquets == ATTENDUS
        # ni les depots ordinaires, ni un nom qui contient « security »
        for ecarte in ('tzdata', 'snapd', 'python3-security-lib', 'vieux-paquet'):
            assert ecarte not in mots

    def test_aucune_mise_a_jour_de_securite_rien_n_est_installe(self, tmp_path):
        sans = 'Inst tzdata [2024a] (2024b Debian:12.7/stable [all])\n'
        fin, appels = _execute(tmp_path, updates._COMMANDE_SECURITE, simulation=sans)
        assert fin.returncode == 0
        assert _installs(appels) == []
        assert 'Aucune mise a jour de securite en attente' in fin.stdout

    def test_une_simulation_en_echec_n_est_pas_rien_a_installer(self, tmp_path):
        fin, appels = _execute(tmp_path, updates._COMMANDE_SECURITE, rc_sim=100)
        assert fin.returncode != 0
        assert _installs(appels) == []
        assert 'Aucune mise a jour' not in fin.stdout

    def test_un_apt_update_en_echec_n_est_jamais_une_reussite(self, tmp_path):
        """Audit n°3, P7-02. Ce test exigeait l'arret : un depot TIERS en panne
        privait alors la machine de ses correctifs de securite. Ils s'installent,
        et le verdict reste un echec."""
        fin, appels = _execute(tmp_path, updates._COMMANDE_SECURITE, rc_update=100)
        assert fin.returncode != 0
        assert 'ERREUR: un depot au moins ne repond pas' in fin.stdout
        assert len(_installs(appels)) == 1


class TestFormes:
    def test_aucune_commande_ne_met_tout_a_jour(self):
        for commande in (updates._COMMANDE_SECURITE, updates._COMMANDE_SECURITE_CRON):
            assert 'upgrade --with-new-pkgs' not in commande
            assert ' upgrade ' not in commande

    def test_la_variante_cron_ne_differe_que_par_le_chemin(self):
        assert updates._COMMANDE_SECURITE_CRON == updates._COMMANDE_SECURITE.replace(
            'apt-get', '/usr/bin/apt-get')

    def test_rien_que_le_cron_ne_supporte_pas(self):
        # `%` devient un saut de ligne dans cron.d ; un saut de ligne couperait la ligne.
        for commande in (updates._COMMANDE_SECURITE, updates._COMMANDE_SECURITE_CRON):
            assert '%' not in commande
            assert '\n' not in commande


class TestRoutes:
    """Les trois points d'entree emploient la meme chaine."""

    MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
               'root_password': 'r', 'service_account_deployed': False}

    @staticmethod
    def _ssh():
        from unittest.mock import MagicMock
        ssh = MagicMock()
        ssh.__enter__ = MagicMock(return_value=ssh)
        ssh.__exit__ = MagicMock(return_value=False)
        return ssh

    @staticmethod
    def _root(commande_vue):
        def faux(client, commande, mdp, logger=None, timeout=120):
            commande_vue.append(commande)
            if 'fuser' in commande:
                return updates._MARQUE_VERROU_LIBRE + '\n', '', 0
            return '', '', 0
        return faux

    def test_security_updates(self, client, superadmin_headers, mock_cursor):
        from unittest.mock import MagicMock, patch
        mock_cursor._results = [self.MACHINE]
        flux = MagicMock(side_effect=lambda *a, **k: iter(['ok\n']))
        with patch('routes.updates.ssh_session', return_value=self._ssh()), \
             patch('routes.updates.execute_as_root', side_effect=self._root([])), \
             patch('routes.updates.execute_as_root_stream', flux), \
             patch('routes.updates._maintenance_block', return_value=None):
            client.post('/security_updates', headers=superadmin_headers,
                        json={'machine_id': 5}).get_data()
        assert flux.call_args.args[1] == updates._COMMANDE_SECURITE

    def test_apt_update_methode_securite(self, client, superadmin_headers, mock_cursor):
        from unittest.mock import patch
        mock_cursor._results = [self.MACHINE]
        vues = []
        with patch('routes.updates.ssh_session', return_value=self._ssh()), \
             patch('routes.updates.execute_as_root', side_effect=self._root(vues)):
            client.post('/apt_update', headers=superadmin_headers,
                        json={'machine_id': 5, 'method': 'security'})
        assert updates._COMMANDE_SECURITE in vues

    def test_cron_de_securite(self, client, superadmin_headers, mock_cursor):
        from tests.banc_maj_secu import ligne_cron, planifie, script
        mock_cursor._results = [self.MACHINE]
        resp, vues, _ = planifie(client, superadmin_headers, {
            'machine_id': 5, 'date': '2099-01-05', 'time': '03:30', 'repeat': 'weekly'})
        assert resp.status_code == 200, resp.get_json()
        assert ligne_cron(vues) == f'30 3 * * 1 root /bin/sh {updates._SCRIPT_SECU}\n'
        assert '( ' + updates._COMMANDE_SECURITE_CRON + ' ) >> /var/log/auto_security_update.log 2>&1' in script(vues)
        assert 'upgrade --with-new-pkgs' not in script(vues)
