"""
test_updates_verrou_apt.py - Le verrou apt/dpkg se lit, s'attend, et ne se force
que sur demande (Audit 2026-11-24, BUG-PY-9).

Trois defauts, chacun mesure ici :

- `dpkg --configure -a -o Dpkg::Options::=...` : `-o` est une option d'apt, pas
  de dpkg. La reparation echouait TOUJOURS, et seule la sortie standard etait
  rendue : `/dpkg_repair` repondait « Réparation dpkg terminée » ;
- la sonde `... && echo LOCKED || echo FREE` puis `'LOCKED' in out` : l'echo PTY
  du mode legacy porte le mot LOCKED, donc le verrou etait vu tenu en
  permanence ;
- un verrou vu tenu declenchait, dans `/update` et `/security_updates`,
  `killall -9 apt apt-get dpkg` SANS attendre : un apt legitime etait tue.

Les faux SSH repondent selon la commande recue ; aucun reseau.
"""

from unittest.mock import MagicMock, patch

import pytest

import routes.updates as updates

MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}


def _client_ssh():
    client = MagicMock()
    client.__enter__ = MagicMock(return_value=client)
    client.__exit__ = MagicMock(return_value=False)
    return client


class _FauxRoot:
    """`execute_as_root` simule : la sonde rend tour a tour les etats donnes."""

    def __init__(self, etats, dpkg=('Configuration terminee\n', '', 0), echo=False):
        self.etats = list(etats)
        self.dpkg = dpkg
        self.echo = echo
        self.commandes = []

    def __call__(self, client, commande, mot_de_passe, logger=None, timeout=120):
        self.commandes.append(commande)
        if 'fuser' in commande:
            etat = self.etats.pop(0) if len(self.etats) > 1 else self.etats[0]
            # Mode legacy : la sortie commence par l'ECHO de la commande.
            sortie = (commande + '\n') if self.echo else ''
            if etat == 'tenu':
                sortie += updates._MARQUE_VERROU_TENU + '\n'
            elif etat == 'libre':
                sortie += updates._MARQUE_VERROU_LIBRE + '\n'
            return sortie, '', 0
        if commande.startswith('ps '):
            return '4242 01:02 /usr/bin/python3 /usr/bin/unattended-upgrade\n', '', 0
        if 'dpkg --configure' in commande:
            return self.dpkg
        return '', '', 0

    def a_tue(self):
        return any('killall' in c for c in self.commandes)


@pytest.fixture
def sans_attente():
    with patch('routes.updates._dors') as dors:
        yield dors


def _poste(client, headers, mock_cursor, chemin, faux_root, flux=None):
    mock_cursor._results = [MACHINE]
    flux = flux or MagicMock(side_effect=lambda *a, **k: iter(['Exécution terminée (code 0).\n']))
    with patch('routes.updates.ssh_session', return_value=_client_ssh()), \
         patch('routes.updates.execute_as_root', side_effect=faux_root), \
         patch('routes.updates.execute_as_root_stream', flux), \
         patch('routes.updates._maintenance_block', return_value=None):
        resp = client.post(chemin, headers=headers, json={'machine_id': 5})
        corps = resp.get_data(as_text=True)
    return resp, corps, flux


class TestCommandeDpkg:
    def test_les_options_sont_celles_de_dpkg(self):
        assert 'dpkg --configure -a --force-confold --force-confdef' in updates._DPKG_CONFIGURE
        assert 'Dpkg::Options' not in updates._DPKG_CONFIGURE

    def test_la_sonde_ne_porte_aucun_marqueur_en_clair(self):
        # L'echo PTY de la commande ne doit jamais pouvoir passer pour la reponse.
        assert updates._MARQUE_VERROU_TENU not in updates._SONDE_VERROU
        assert updates._MARQUE_VERROU_LIBRE not in updates._SONDE_VERROU


class TestSonde:
    @pytest.mark.parametrize('etat', ['tenu', 'libre'])
    def test_l_echo_pty_ne_fausse_pas_la_lecture(self, etat):
        faux = _FauxRoot([etat], echo=True)
        with patch('routes.updates.execute_as_root', side_effect=faux):
            lu, _ = updates._check_apt_lock(MagicMock(), 'r')
        assert lu == etat

    def test_sans_marqueur_l_etat_est_inconnu(self):
        # Seul l'echo revient (elevation refusee) : ni tenu ni libre.
        faux = _FauxRoot(['muet'], echo=True)
        with patch('routes.updates.execute_as_root', side_effect=faux):
            lu, _ = updates._check_apt_lock(MagicMock(), 'r')
        assert lu == 'inconnu'


class TestFluxDeMiseAJour:
    @pytest.mark.parametrize('chemin', ['/update', '/security_updates'])
    def test_verrou_tenu_jusqu_au_bout_rien_n_est_tue_ni_lance(
            self, chemin, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['tenu'])
        resp, corps, flux = _poste(client, superadmin_headers, mock_cursor, chemin, faux)
        assert resp.status_code == 200
        assert not faux.a_tue(), faux.commandes
        assert not any(c.startswith('rm -f') for c in faux.commandes)
        flux.assert_not_called()
        assert 'ERREUR: apt ou dpkg tient toujours le verrou' in corps
        assert 'unattended-upgrade' in corps          # le processus est nomme
        # l'attente est bornee et annoncee
        assert sans_attente.call_count == updates._ATTENTE_VERROU_MAJ_S // updates._PAS_VERROU_S
        assert 'INFO: apt ou dpkg est deja en cours' in corps

    @pytest.mark.parametrize('chemin', ['/update', '/security_updates'])
    def test_verrou_libere_pendant_l_attente_la_mise_a_jour_part(
            self, chemin, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['tenu', 'tenu', 'libre'])
        resp, corps, flux = _poste(client, superadmin_headers, mock_cursor, chemin, faux)
        assert not faux.a_tue()
        flux.assert_called_once()
        assert 'ERREUR' not in corps
        assert sans_attente.call_count == 2

    def test_temoin_verrou_libre_aucune_attente(
            self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['libre'], echo=True)
        resp, corps, flux = _poste(client, superadmin_headers, mock_cursor, '/update', faux)
        flux.assert_called_once()
        sans_attente.assert_not_called()
        assert 'INFO' not in corps and 'ERREUR' not in corps

    def test_etat_illisible_rien_n_est_lance(
            self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['muet'])
        resp, corps, flux = _poste(client, superadmin_headers, mock_cursor, '/update', faux)
        flux.assert_not_called()
        assert 'ERREUR: etat du verrou' in corps


class TestReparation:
    def test_verrou_libre_aucun_arret_force(self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['libre'])
        resp, _, _ = _poste(client, superadmin_headers, mock_cursor, '/dpkg_repair', faux)
        assert resp.status_code == 200
        assert not faux.a_tue()
        assert any('dpkg --configure -a --force-confold' in c for c in faux.commandes)

    def test_verrou_tenu_arret_force_annonce_apres_attente(
            self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['tenu'])
        resp, _, _ = _poste(client, superadmin_headers, mock_cursor, '/dpkg_repair', faux)
        assert resp.status_code == 200
        assert faux.a_tue()
        assert sans_attente.call_count == (updates._ATTENTE_VERROU_REPARATION_S
                                           // updates._PAS_VERROU_S)
        sortie = resp.get_json()['output']
        assert 'arret force de ces processus' in sortie
        assert 'unattended-upgrade' in sortie
        # l'arret precede la reparation
        rang_kill = next(i for i, c in enumerate(faux.commandes) if 'killall' in c)
        rang_dpkg = next(i for i, c in enumerate(faux.commandes) if 'dpkg --configure' in c)
        assert rang_kill < rang_dpkg

    def test_un_echec_de_dpkg_n_est_pas_un_succes(
            self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['libre'], dpkg=('', 'dpkg: error processing package x', 1))
        resp, _, _ = _poste(client, superadmin_headers, mock_cursor, '/dpkg_repair', faux)
        assert resp.status_code == 500
        corps = resp.get_json()
        assert corps['success'] is False
        assert 'code 1' in corps['message']
        assert 'error processing package' in corps['message']

    def test_etat_illisible_rien_n_est_arrete(self, client, superadmin_headers, mock_cursor, sans_attente):
        faux = _FauxRoot(['muet'])
        resp, _, _ = _poste(client, superadmin_headers, mock_cursor, '/dpkg_repair', faux)
        assert resp.status_code == 500
        assert not faux.a_tue()
        assert not any('dpkg --configure' in c for c in faux.commandes)


class TestControleDuVerrou:
    def test_un_etat_illisible_ne_se_dit_pas_libre(self, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(['muet'])
        mock_cursor._results = [MACHINE]
        with patch('routes.updates.ssh_session', return_value=_client_ssh()), \
             patch('routes.updates.execute_as_root', side_effect=faux):
            resp = client.post('/apt_check_lock', headers=superadmin_headers, json={'machine_id': 5})
        corps = resp.get_json()
        assert corps['locked'] is None
        assert corps['etat'] == 'inconnu'
