"""
banc_maj_secu.py - Une machine simulee pour la planification de la mise a jour de
securite : elle rend son HORLOGE et ses fichiers, et garde les commandes root recues.

Pas un test (pas de prefixe `test_`) : les fichiers de test l'importent.
"""
import base64
import re
from datetime import datetime
from unittest.mock import MagicMock, patch

import routes.updates as updates


def machine_ssh(horloge=None, fichiers=None):
    """`horloge` : la sortie de `date` (defaut : l'heure reelle). `fichiers` : {chemin: contenu}."""
    fichiers = fichiers or {}
    ssh = MagicMock()
    ssh.__enter__ = MagicMock(return_value=ssh)
    ssh.__exit__ = MagicMock(return_value=False)

    def exec_command(commande, timeout=None):
        sortie = ''
        if commande.startswith('date '):
            sortie = horloge if horloge is not None else datetime.now().astimezone().strftime('%Y-%m-%dT%H:%M:%S%z')
        for chemin, contenu in fichiers.items():
            if commande == f'cat {chemin} 2>/dev/null':
                sortie = contenu
            elif commande.endswith(f'cat {chemin}; fi'):
                sortie = updates._MARQUE_PRESENT + '\n' + contenu
        stdout = MagicMock()
        stdout.read.return_value = sortie.encode()
        return MagicMock(), stdout, MagicMock()
    ssh.exec_command.side_effect = exec_command
    return ssh


def planifie(client, entetes, corps, horloge=None, root=None):
    """(reponse, commandes root) d'un POST de planification."""
    vues = []

    def faux(client_ssh, commande, mdp, logger=None, timeout=120):
        vues.append(commande)
        return root(commande) if root else ('', '', 0)
    with patch('routes.updates.ssh_session', return_value=machine_ssh(horloge)) as session, \
         patch('routes.updates.execute_as_root', side_effect=faux):
        resp = client.post('/schedule_advanced_security_update', headers=entetes, json=corps)
    return resp, vues, session


def ecrit(vues, chemin):
    """Le contenu depose dans `chemin` par ces commandes, ou None."""
    for c in vues:
        m = re.search(r"printf '%s' '([^']+)' \| base64 -d > " + re.escape(chemin), c)
        if m:
            return base64.b64decode(m.group(1)).decode()
    return None


def ligne_cron(vues):
    return ecrit(vues, updates._FICHIERS_PLANIFICATION['auto_security_update_advanced'])


def script(vues):
    return ecrit(vues, updates._SCRIPT_SECU)
