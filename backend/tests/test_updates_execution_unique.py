"""
test_updates_execution_unique.py - Une planification « une seule fois » ne se
repete plus chaque annee (Audit 2026-11-24, BUG-PY-18).

Avant : repeat='none' ecrivait `M H J Mo *`, ce qui veut dire « chaque annee a
cette date » ; le fichier cron restait en place pour toujours.

Apres : la ligne porte une garde d'annee et retire son propre fichier apres
l'execution. La structure shell est EXECUTEE ici par `sh`, apres la
transformation que cron applique (`\\%` -> `%`), en remplacant les trois gestes
reels (mise a jour, rappel, `rm`) par des `echo` : rien ne touche au systeme.
"""

import base64
import datetime
import os
import re
import shutil
import subprocess
from unittest.mock import MagicMock, patch

import pytest

import routes.updates as updates

MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}
FICHIER = '/etc/cron.d/auto_security_update_advanced'
SECU = '( ' + updates._COMMANDE_SECURITE_CRON + ' ) >> /var/log/auto_security_update.log 2>&1'


def _ligne_cron(client, headers, mock_cursor, repeat, date='2099-01-05'):
    mock_cursor._results = [MACHINE]
    vues = []

    def faux(client_ssh, commande, mdp, logger=None, timeout=120):
        vues.append(commande)
        return '', '', 0

    ssh = MagicMock()
    ssh.__enter__ = MagicMock(return_value=ssh)
    ssh.__exit__ = MagicMock(return_value=False)
    with patch('routes.updates.ssh_session', return_value=ssh) as session, \
         patch('routes.updates.execute_as_root', side_effect=faux):
        resp = client.post('/schedule_advanced_security_update', headers=headers,
                           json={'machine_id': 5, 'date': date, 'time': '03:30', 'repeat': repeat})
    ecriture = [c for c in vues if 'base64 -d' in c]
    if not ecriture:
        return resp, None, session
    b64 = re.search(r"printf '%s' '([^']+)'", ecriture[0]).group(1)
    return resp, base64.b64decode(b64).decode(), session


def _commande_comme_cron(ligne):
    """Ce que cron passe au shell : apres les 6 champs, `\\%` devient `%`."""
    commande = ligne.rstrip('\n').split(' ', 6)[6]
    assert re.search(r'(?<!\\)%', commande) is None, 'un % nu serait un saut de ligne pour cron'
    return commande.replace('\\%', '%')


def _joue(tmp_path, commande, annee, secu_reussit=True):
    """Execute la structure de la ligne, gestes reels remplaces par des echo."""
    rappel = re.search(r"curl -s -X POST .*?/update_security_exec", commande).group(0)
    jouable = (commande
               .replace(SECU, 'echo SECU' if secu_reussit else 'false')
               .replace(rappel, 'echo RAPPEL')
               .replace('rm -f ' + FICHIER, 'echo RETIRE'))
    assert 'apt-get' not in jouable and 'rm -f' not in jouable and 'curl' not in jouable
    faux_date = tmp_path / 'date'
    faux_date.write_text(f'#!/bin/sh\necho {annee}\n')
    faux_date.chmod(0o755)
    env = dict(os.environ, PATH=f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}")
    fin = subprocess.run(['sh', '-c', jouable], env=env, capture_output=True, text=True, timeout=30)
    return fin.stdout.split()


class TestExecutionUnique:
    def test_la_ligne_porte_l_annee_et_se_retire(self, client, superadmin_headers, mock_cursor):
        resp, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none')
        assert resp.status_code == 200
        assert ligne.startswith('30 3 5 1 * root ')
        assert '[ "$(date +\\%Y)" = "2099" ]' in ligne
        assert 'rm -f ' + FICHIER in ligne

    @pytest.mark.skipif(shutil.which('sh') is None, reason='sh absent : structure non executable ici')
    def test_hors_de_l_annee_rien_ne_part(self, client, superadmin_headers, mock_cursor, tmp_path):
        _, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none')
        assert _joue(tmp_path, _commande_comme_cron(ligne), 2100) == []

    @pytest.mark.skipif(shutil.which('sh') is None, reason='sh absent : structure non executable ici')
    def test_dans_l_annee_execution_rappel_puis_retrait(self, client, superadmin_headers, mock_cursor, tmp_path):
        _, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none')
        assert _joue(tmp_path, _commande_comme_cron(ligne), 2099) == ['SECU', 'RAPPEL', 'RETIRE']

    @pytest.mark.skipif(shutil.which('sh') is None, reason='sh absent : structure non executable ici')
    def test_une_mise_a_jour_en_echec_retire_quand_meme_sans_rappel(
            self, client, superadmin_headers, mock_cursor, tmp_path):
        _, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none')
        assert _joue(tmp_path, _commande_comme_cron(ligne), 2099, secu_reussit=False) == ['RETIRE']

    def test_une_date_passee_est_refusee_sans_ssh(self, client, superadmin_headers, mock_cursor):
        hier = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        resp, ligne, session = _ligne_cron(client, superadmin_headers, mock_cursor, 'none', date=hier)
        assert resp.status_code == 400
        assert ligne is None
        session.assert_not_called()


class TestRepetitions:
    @pytest.mark.parametrize('repeat', ['daily', 'weekly', 'monthly'])
    def test_temoin_une_repetition_ne_se_retire_pas(self, repeat, client, superadmin_headers, mock_cursor):
        resp, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, repeat)
        assert resp.status_code == 200
        assert 'rm -f' not in ligne and 'date +' not in ligne

    def test_une_ancre_passee_reste_permise_pour_une_repetition(self, client, superadmin_headers, mock_cursor):
        resp, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'weekly', date='2020-01-06')
        assert resp.status_code == 200
        assert ligne.startswith('30 3 * * 1 root ')
