"""
test_updates_holds.py - Un code de sortie se lit, un `apt-mark hold` se rend
(Audit 2026-11-24, BUG-PY-11).

Avant :
- `/apt_update` et `/custom_update` jetaient code et erreur et repondaient
  200 + success:true quoi qu'il arrive ;
- `apt-mark unhold` etait hors de tout `finally` : une exception laissait les
  exclusions bloquees ;
- il debloquait AUSSI un paquet que l'administrateur avait bloque avant ;
- la planification de securite ecrivait son fichier cron sans lire les codes,
  puis inscrivait la date en base.
"""

from unittest.mock import MagicMock, patch

import pytest

from tests.banc_maj_secu import planifie

MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}


def _ssh():
    ssh = MagicMock()
    ssh.__enter__ = MagicMock(return_value=ssh)
    ssh.__exit__ = MagicMock(return_value=False)
    return ssh


class _FauxRoot:
    """Repond selon la commande ; `codes` force un code par fragment de commande."""

    def __init__(self, deja_bloques='', codes=None, leve=None):
        self.deja_bloques = deja_bloques
        self.codes = codes or {}
        self.leve = leve
        self.commandes = []

    def __call__(self, client, commande, mdp, logger=None, timeout=120):
        self.commandes.append(commande)
        if self.leve and self.leve in commande:
            raise RuntimeError('canal SSH perdu')
        code = next((c for frag, c in self.codes.items() if frag in commande), 0)
        if commande == 'apt-mark showhold':
            return self.deja_bloques, '', code
        return ('sortie\n', 'E: echec simule' if code else '', code)

    def avec(self, debut):
        return [c for c in self.commandes if c.startswith(debut)]


def _poste(client, headers, mock_cursor, chemin, corps, faux):
    mock_cursor._results = [MACHINE]
    with patch('routes.updates.ssh_session', return_value=_ssh()), \
         patch('routes.updates.execute_as_root', side_effect=faux), \
         patch('routes.updates._maintenance_block', return_value=None):
        return client.post(chemin, headers=headers, json=dict(corps, machine_id=5))


APT_UPDATE = ('/apt_update', {'method': 'full', 'exclusions': ['nginx', 'curl']})
CUSTOM = ('/custom_update', {'selected_packages': ['openssl'], 'excluded_packages': ['nginx', 'curl']})


@pytest.mark.parametrize('chemin,corps', [APT_UPDATE, CUSTOM])
class TestHolds:
    def test_un_blocage_anterieur_n_est_pas_defait(self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(deja_bloques='curl\n')
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 200, resp.get_json()
        assert faux.avec('apt-mark hold') == ['apt-mark hold nginx']
        assert faux.avec('apt-mark unhold') == ['apt-mark unhold nginx']

    def test_temoin_sans_blocage_anterieur_les_deux_sont_bloques_puis_rendus(
            self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot()
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 200
        assert faux.avec('apt-mark hold') == ['apt-mark hold nginx curl']
        assert faux.avec('apt-mark unhold') == ['apt-mark unhold nginx curl']

    def test_une_exception_rend_quand_meme_les_blocages(
            self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(leve='apt-get')
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 500
        assert faux.avec('apt-mark unhold') == ['apt-mark unhold nginx curl']

    def test_un_echec_apt_n_est_pas_un_succes(self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(codes={'apt-get': 100})
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 500
        assert resp.get_json()['success'] is False
        assert 'code 100' in resp.get_json()['message']
        assert faux.avec('apt-mark unhold') == ['apt-mark unhold nginx curl']

    def test_un_blocage_en_echec_annule_la_mise_a_jour(
            self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(codes={'apt-mark hold': 1})
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 500
        assert not [c for c in faux.commandes if 'apt-get' in c]

    def test_un_deblocage_en_echec_est_dit(self, chemin, corps, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(codes={'apt-mark unhold': 1})
        resp = _poste(client, superadmin_headers, mock_cursor, chemin, corps, faux)
        assert resp.status_code == 500
        assert 'restent bloques' in resp.get_json()['message']


class TestCustomUpdate:
    def test_un_apt_get_update_en_echec_n_installe_rien(self, client, superadmin_headers, mock_cursor):
        faux = _FauxRoot(codes={'apt-get update': 100})
        resp = _poste(client, superadmin_headers, mock_cursor, *CUSTOM, faux)
        assert resp.status_code == 500
        assert not [c for c in faux.commandes if 'apt-get install' in c]


class TestPlanification:
    CORPS = {'date': '2099-01-05', 'time': '03:30', 'repeat': 'weekly'}

    def _planifie(self, client, headers, mock_cursor, faux):
        requetes = []
        executer = mock_cursor.execute
        mock_cursor.execute = lambda q, p=None: (requetes.append(q), executer(q, p))
        mock_cursor._results = [MACHINE]
        resp, _, _ = planifie(client, headers, {'machine_id': 5, **self.CORPS},
                              root=lambda c: faux(None, c, None))
        return resp, [q for q in requetes if 'maj_secu_date' in q]

    @pytest.mark.parametrize('fragment', ['base64 -d', 'chmod 0644'])
    def test_une_ecriture_en_echec_n_inscrit_rien_en_base(
            self, fragment, client, superadmin_headers, mock_cursor):
        resp, majs = self._planifie(client, superadmin_headers, mock_cursor,
                                    _FauxRoot(codes={fragment: 1}))
        assert resp.status_code == 500
        assert resp.get_json()['success'] is False
        assert majs == []

    def test_temoin_ecriture_reussie_date_inscrite(self, client, superadmin_headers, mock_cursor):
        resp, majs = self._planifie(client, superadmin_headers, mock_cursor, _FauxRoot())
        assert resp.status_code == 200
        assert len(majs) == 1
