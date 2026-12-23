"""
test_audit3_updates_index_et_verrou.py - Audit n°3.

P7-02 : `apt-get update` rend 0 quand un depot ne repond pas.
P4-20 : « Simuler » lancait `upgrade`, la mise a jour complete `full-upgrade`.
P4-08 : sans `fuser`, le demon permanent `unattended-upgrade-shutdown` faisait
        voir le verrou apt tenu sans fin.

Les commandes sont EXECUTEES par `sh`. Le faux `apt-get` rend ce que rendent les
vrais (mesure sur apt 2.6.1 et 3.0.3, un depot sur deux injoignable) :
  - avec `Error-Mode=any` : code 100 et « E: Some index files failed to download » ;
  - sans l'option, ou avec un apt qui ne la connait pas : code 0 et « W: ... ».
"""
import os
import shutil
import subprocess
import time
from unittest.mock import MagicMock, patch

import pytest

import routes.updates as u

pytestmark = [
    pytest.mark.accorde('can_update_linux'),
    pytest.mark.skipif(shutil.which('sh') is None or shutil.which('awk') is None,
                       reason='sh ou awk absent : rien ne peut etre execute ici'),
]

PERIME = 'Some index files failed to download. They have been ignored, or old ones used instead.'
FAUX_APT = r'''#!/bin/sh
echo "$(basename "$0") $*" >> "$JOURNAL"
case "$1" in
  update)
    echo "Reading package lists..."
    [ "$DEPOTS" = ok ] && exit 0
    case "$ANCIEN$*" in
      oui*) echo "W: PERIME" >&2; exit 0 ;;
      *Error-Mode=any*) echo "E: PERIME" >&2; exit 100 ;;
      *) echo "W: PERIME" >&2; exit 0 ;;
    esac ;;
  -s) echo "Inst openssl [3.0.11] (3.0.15 Debian-Security:12/stable-security [amd64])" ;;
  list) echo "openssl/stable-security 3.0.15 amd64 [upgradable from: 3.0.11]" ;;
esac
exit 0
'''.replace('PERIME', PERIME)


@pytest.fixture
def joue(tmp_path):
    for nom in ('apt', 'apt-get'):
        f = tmp_path / nom
        f.write_text(FAUX_APT)
        f.chmod(0o755)

    def _joue(commande, depots='ok', ancien=''):
        journal = tmp_path / 'journal'
        journal.write_text('')
        env = dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}", JOURNAL=str(journal),
                   DEPOTS=depots, ANCIEN=ancien)
        fin = subprocess.run(['sh', '-c', commande], env=env, capture_output=True, text=True, timeout=30)
        return fin.returncode, fin.stdout + fin.stderr, journal.read_text()
    return _joue


def _commande(client, headers, mock_cursor, route, corps):
    """La commande REELLE qu'une route envoie a la machine."""
    mock_cursor._results = [{'ip': '192.0.2.5', 'port': 22, 'user': 'u', 'password': 'p',
                             'root_password': 'r', 'service_account_deployed': False}]
    vues = []
    ssh = MagicMock()
    ssh.__enter__ = MagicMock(return_value=ssh)
    ssh.__exit__ = MagicMock(return_value=False)

    def root(c, commande, *a, **k):
        vues.append(commande)
        return (u._MARQUE_VERROU_LIBRE + '\n' if 'fuser' in commande else ''), '', 0

    def flux(c, commande, *a, **k):
        vues.append(commande)
        return iter(())
    with patch('routes.updates.ssh_session', return_value=ssh), \
         patch('routes.updates.execute_as_root', side_effect=root), \
         patch('routes.updates.execute_as_root_stream', side_effect=flux), \
         patch('routes.updates._maintenance_block', return_value=None):
        client.post(route, headers=headers, json={'machine_id': 5, **corps}).get_data()
    return [c for c in vues if 'apt' in c and 'fuser' not in c]


GESTES = pytest.mark.parametrize('route,corps,installe_quand_meme', [
    ('/update', {}, False),
    ('/apt_update', {'method': 'full'}, False),
    ('/apt_update', {'method': 'specific', 'packages': ['curl']}, False),
    ('/custom_update', {'selected_packages': ['curl']}, False),
    ('/security_updates', {}, True),
    ('/apt_update', {'method': 'security'}, True),
    ('/dry_run_update', {}, True),
], ids=['complete', 'apt-full', 'apt-specific', 'selection', 'securite', 'apt-security', 'simulation'])


@GESTES
@pytest.mark.parametrize('ancien', ['', 'oui'], ids=['apt-recent', 'apt-sans-l-option'])
def test_P7_02_un_depot_muet_n_est_jamais_une_reussite(client, admin_headers, mock_cursor, joue,
                                                       route, corps, installe_quand_meme, ancien):
    commandes = _commande(client, admin_headers, mock_cursor, route, corps)
    code, sortie, journal = joue(commandes[0], depots='panne', ancien=ancien)
    assert code != 0, sortie
    assert 'ERREUR: un depot au moins ne repond pas' in sortie
    agit = any(m in journal for m in ('full-upgrade', 'install ', '-s dist-upgrade'))
    assert agit is installe_quand_meme, journal


@GESTES
def test_P7_02_temoin_des_depots_joignables_reussissent(client, admin_headers, mock_cursor, joue,
                                                        route, corps, installe_quand_meme):
    code, sortie = 0, ''
    for commande in _commande(client, admin_headers, mock_cursor, route, corps):
        c, s, journal = joue(commande)
        code, sortie = code or c, sortie + s
    assert code == 0, sortie
    assert 'ERREUR' not in sortie
    assert any(m in journal for m in ('full-upgrade', 'install ', '-s dist-upgrade')), journal


@pytest.mark.parametrize('depots,ancien,rc_maj', [('ok', '', 0), ('panne', '', 1), ('panne', 'oui', 1)])
def test_P7_02_la_liste_en_attente_dit_l_index_perime(joue, depots, ancien, rc_maj):
    _, sortie, _ = joue(u._LISTE_UPGRADABLES, depots=depots, ancien=ancien)
    assert u._codes_marques(sortie) == (rc_maj, 0)
    assert 'openssl/stable-security' in sortie, 'la liste reste rendue'


def test_P7_02_le_cron_de_securite_aussi(joue, tmp_path):
    commande = u._COMMANDE_SECURITE_CRON.replace('/usr/bin/apt-get', 'apt-get')
    code, sortie, journal = joue(commande, depots='panne')
    assert code != 0 and 'install --only-upgrade' in journal
    assert joue(commande)[0] == 0, 'temoin'


def test_P4_20_la_simulation_porte_sur_la_mise_a_jour_complete(client, admin_headers, mock_cursor, joue):
    _, _, journal = joue(_commande(client, admin_headers, mock_cursor, '/dry_run_update', {})[0])
    assert 'apt-get -s dist-upgrade' in journal and 'apt-get upgrade' not in journal


# ── P4-08 : de vrais processus, la vraie sonde ──────────────────────────────

@pytest.fixture
def processus(tmp_path):
    """Lance un processus dont la ligne de commande est celle donnee."""
    if shutil.which('pgrep') is None:
        pytest.skip('pgrep absent')
    lances = []

    def lance(chemin, *args):
        script = tmp_path / chemin
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text('import time\ntime.sleep(60)\n')
        lances.append(subprocess.Popen(['python3', str(script), *args]))
        time.sleep(0.3)
    yield lance
    for p in lances:
        p.kill()
        p.wait()


def _sonde_sans_fuser(tmp_path):
    """La sonde du module, sur un PATH sans `fuser` : seul le repli peut repondre."""
    bac = tmp_path / 'bin'
    bac.mkdir(exist_ok=True)
    for outil in ('sh', 'pgrep', 'echo'):
        cible = bac / outil
        if not cible.exists() and shutil.which(outil):
            cible.symlink_to(shutil.which(outil))
    return subprocess.run([shutil.which('sh'), '-c', u._SONDE_VERROU], env={'PATH': str(bac)},
                          capture_output=True, text=True, timeout=10).stdout.strip()


def test_P4_08_le_demon_permanent_ne_tient_pas_le_verrou(processus, tmp_path):
    processus('usr/share/unattended-upgrades/unattended-upgrade-shutdown', '--wait-for-signal')
    assert _sonde_sans_fuser(tmp_path) == u._MARQUE_VERROU_LIBRE


@pytest.mark.parametrize('args', [(), ('--download-only',)])
def test_P4_08_temoin_une_mise_a_jour_automatique_en_cours_est_vue(processus, tmp_path, args):
    processus('usr/bin/unattended-upgrade', *args)
    assert _sonde_sans_fuser(tmp_path) == u._MARQUE_VERROU_TENU
