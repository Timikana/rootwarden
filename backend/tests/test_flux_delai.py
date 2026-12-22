"""
`execute_as_root_stream` est borne par un delai — audit 2026-11-24, BUG-PY-19.

Sans delai, une commande qui attend une saisie (invite dpkg, pager) ou un canal
que le serveur ne ferme jamais tenait un thread du backend indefiniment, et le
flux ne se terminait pas. Delai depasse : le flux le DIT, le canal est ferme,
et la valeur rendue est None — un echec pour toutes les routes qui la lisent.

Canal rejoue avec horloge simulee (voir `test_su_exec_verdict.py`).
"""
import pytest

from tests.test_su_exec_verdict import _CanalSu, _Client, _Horloge, _Select, su


def _vide(gen):
    morceaux = []
    try:
        while True:
            morceaux.append(next(gen))
    except StopIteration as fin:
        return morceaux, fin.value


@pytest.fixture
def horloge(monkeypatch):
    h = _Horloge()
    monkeypatch.setattr(su, 'time', h)
    monkeypatch.setattr(su, 'select', _Select(h))
    return h


class _ClientFlux(_Client):
    """Le canal rejoue sert la commande root ; le reste (sondes, ecritures) reussit."""

    def __init__(self, canal, methode):
        super().__init__(canal)
        self._rootwarden_auth_method = methode

    def exec_command(self, cmd, **k):
        self.commandes.append(cmd)
        if k.get('get_pty'):
            from tests.test_su_exec_verdict import _Flux
            return _Flux(), _Flux(self.canal_su), _Flux()
        return super().exec_command(cmd, **k)


@pytest.mark.parametrize('methode', ['service_account', 'password'])
def test_une_commande_sans_fin_est_interrompue_au_delai(horloge, methode):
    canal = _CanalSu(horloge, [('donnees', b'en cours...\r\n'), ('silence', 1e9)])
    client = _ClientFlux(canal, methode)
    debut = horloge.t

    morceaux, code = _vide(su.execute_as_root_stream(client, 'attendre', 'mdp', timeout=60))

    assert code is None, f'un flux interrompu doit rendre un echec, pas {code!r}'
    assert any('Délai dépassé' in m for m in morceaux), morceaux
    assert canal.ferme
    assert horloge.t - debut < 70


@pytest.mark.parametrize('methode', ['service_account', 'password'])
def test_temoin_une_commande_qui_finit_rend_son_code(horloge, methode):
    canal = _CanalSu(horloge, [('silence', 30.0), ('donnees', b'fini\r\n')])
    client = _ClientFlux(canal, methode)

    morceaux, code = _vide(su.execute_as_root_stream(client, 'travailler', 'mdp', timeout=60))

    assert code == 0
    assert any('fini' in m for m in morceaux)
