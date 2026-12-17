"""
`connect_ssh` ferme chaque client qu'il cree quand il releve — audit 2026-11-24, BUG-PY-20.

Sur une cle d'hote changee, une machine injoignable ou un refus
d'authentification, la fonction relevait sans fermer le client : son
transport paramiko (et son thread) restait ouvert jusqu'au ramasse-miettes.
Aucun appelant ne recoit ce client : lui seul pouvait le fermer.
"""
import errno
import sys
import types

import paramiko
import pytest
from paramiko.ssh_exception import NoValidConnectionsError

from tests.test_machine_injoignable import su

_HOTE = '192.0.2.11'   # TEST-NET-1


@pytest.fixture
def clients(monkeypatch):
    """Chaque client cree est enregistre ; `connect` leve l'erreur armee."""
    crees = []
    arme = {}

    class _Client:
        def __init__(self):
            self.ferme = False
            crees.append(self)

        def set_missing_host_key_policy(self, _p):
            pass

        def connect(self, **_k):
            raise arme['erreur']

        def close(self):
            self.ferme = True

    monkeypatch.setitem(sys.modules, 'ssh_key_manager',
                        types.SimpleNamespace(get_platform_private_key=lambda: object()))
    monkeypatch.setattr(su, 'politique_cle_hote', lambda: None)
    monkeypatch.setattr(su.paramiko, 'SSHClient', _Client)

    def avec(erreur):
        arme['erreur'] = erreur
        return crees

    return avec


_INJOIGNABLE = NoValidConnectionsError({(_HOTE, 22): OSError(errno.EHOSTUNREACH, 'No route to host')})


@pytest.mark.parametrize('erreur, mdp, compte_service, attendue', [
    (_INJOIGNABLE, None, True, su.MachineInjoignable),                       # tentative 0
    (_INJOIGNABLE, None, False, su.MachineInjoignable),                      # tentative 1
    (su.CleHoteChangee('cle changee'), 'mdp', True, su.CleHoteChangee),      # tentative 0
    (su.CleHoteChangee('cle changee'), 'mdp', False, su.CleHoteChangee),     # tentative 1
    (paramiko.AuthenticationException('refus'), None, True, paramiko.AuthenticationException),
    (paramiko.AuthenticationException('refus'), 'mdp', True, paramiko.AuthenticationException),
    (paramiko.SSHException('negociation'), 'mdp', False, paramiko.SSHException),
], ids=['injoignable-t0', 'injoignable-t1', 'cle-t0', 'cle-t1',
        'auth-sans-mdp', 'auth-t2', 'ssh-t2'])
def test_tout_client_cree_est_ferme_quand_la_connexion_echoue(clients, erreur, mdp, compte_service, attendue):
    crees = clients(erreur)

    with pytest.raises(attendue):
        su.connect_ssh(_HOTE, 'admin', mdp, 22, service_account=compte_service)

    assert crees, 'aucun client cree : le banc ne mesure rien'
    ouverts = [i for i, c in enumerate(crees) if not c.ferme]
    assert not ouverts, f'client(s) {ouverts} sur {len(crees)} laisse(s) ouvert(s)'
