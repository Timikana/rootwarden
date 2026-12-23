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

import datetime
import os
import re
import shutil
import subprocess

import pytest

import routes.updates as updates
from tests.banc_maj_secu import ligne_cron, planifie, script

MACHINE = {'ip': '10.0.0.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}
FICHIER = '/etc/cron.d/auto_security_update_advanced'


def _planifie(client, headers, mock_cursor, repeat, date='2099-01-05', heure='03:30', horloge=None):
    mock_cursor._results = [MACHINE]
    return planifie(client, headers, {'machine_id': 5, 'date': date, 'time': heure, 'repeat': repeat},
                    horloge=horloge)


def _ligne_cron(client, headers, mock_cursor, repeat, **k):
    resp, vues, session = _planifie(client, headers, mock_cursor, repeat, **k)
    return resp, ligne_cron(vues), session


def _commande_comme_cron(ligne):
    """Ce que cron passe au shell : apres les 6 champs, `\\%` devient `%`."""
    commande = ligne.rstrip('\n').split(' ', 6)[6]
    assert re.search(r'(?<!\\)%', commande) is None, 'un % nu serait un saut de ligne pour cron'
    return commande.replace('\\%', '%')


def _joue(tmp_path, commande, annee):
    """Execute la structure de la ligne, gestes reels remplaces par des echo."""
    jouable = (commande
               .replace('/bin/sh ' + updates._SCRIPT_SECU, 'echo SCRIPT')
               .replace('rm -f ' + FICHIER, 'echo RETIRE'))
    assert 'rm -f' not in jouable and updates._SCRIPT_SECU not in jouable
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
    def test_dans_l_annee_le_script_puis_le_retrait(self, client, superadmin_headers, mock_cursor, tmp_path):
        """Le retrait suit le script, qu'il ait reussi ou non (`;`, pas `&&`)."""
        _, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none')
        assert _joue(tmp_path, _commande_comme_cron(ligne), 2099) == ['SCRIPT', 'RETIRE']
        assert f'{updates._SCRIPT_SECU}; rm -f {FICHIER};' in ligne

    @pytest.mark.parametrize('fuseau,heure,statut', [
        ('+0000', '14:00', 400),       # il est 15:00 sur la machine : passe
        ('+0000', '15:00', 400),       # maintenant : la minute est deja entamee
        ('+0000', '15:01', 200),
    ])
    def test_P4_14_l_heure_se_juge_sur_l_horloge_de_la_machine(
            self, client, superadmin_headers, mock_cursor, fuseau, heure, statut):
        """Audit n°3 : seule la DATE etait comparee, a celle du serveur."""
        horloge = '2099-01-05T15:00:20' + fuseau
        resp, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none',
                                     heure=heure, horloge=horloge)
        assert resp.status_code == statut, resp.get_json()
        if statut == 400:
            assert ligne is None and '15:00' in resp.get_json()['message']

    def test_P4_14_un_fuseau_en_retard_sur_le_serveur_reste_planifiable(
            self, client, superadmin_headers, mock_cursor):
        """La veille au soir pour la machine : la date du serveur la disait passee."""
        hier = datetime.date.today() - datetime.timedelta(days=1)
        resp, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, 'none',
                                     date=hier.isoformat(), heure='23:30',
                                     horloge=f'{hier.isoformat()}T20:00:00-1000')
        assert resp.status_code == 200, resp.get_json()

    def test_une_horloge_illisible_ne_planifie_rien(self, client, superadmin_headers, mock_cursor):
        resp, vues, _ = _planifie(client, superadmin_headers, mock_cursor, 'daily', horloge='date: introuvable')
        assert resp.status_code == 500 and 'heure de la machine' in resp.get_json()['message']
        assert vues == []

    def test_une_date_passee_est_refusee_sans_ssh(self, client, superadmin_headers, mock_cursor):
        passe = (datetime.date.today() - datetime.timedelta(days=2)).isoformat()
        resp, ligne, session = _ligne_cron(client, superadmin_headers, mock_cursor, 'none', date=passe)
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


# ── Audit n°3, P4-09 / P6-08 : le script laisse son resultat sur la machine ──

@pytest.mark.skipif(shutil.which('sh') is None, reason='sh absent : script non executable ici')
class TestScript:
    def _joue(self, tmp_path, client, headers, mock_cursor, secu):
        """Le VRAI script, execute : seuls ses chemins et la mise a jour sont remplaces."""
        _, vues, _ = _planifie(client, headers, mock_cursor, 'daily')
        texte = script(vues)
        assert '\r' not in texte and texte.startswith('#!/bin/sh\n')
        assert updates._COMMANDE_SECURITE_CRON in texte
        appels = tmp_path / 'appels'
        curl = tmp_path / 'curl'
        curl.write_text(f'#!/bin/sh\necho "$*" >> {appels}\n')
        curl.chmod(0o755)
        jeton = tmp_path / 'jeton'
        jeton.write_text('f' * 64)
        fichier = tmp_path / 'maj.sh'
        fichier.write_text(texte.replace(updates._COMMANDE_SECURITE_CRON, secu)
                           .replace(updates._JOURNAL_SECU, str(tmp_path / 'journal'))
                           .replace(updates._ETAT_SECU, str(tmp_path / 'etat'))
                           .replace(updates._FICHIER_JETON, str(jeton)))
        env = dict(os.environ, PATH=f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}")
        fin = subprocess.run(['sh', str(fichier)], env=env, capture_output=True, text=True, timeout=30)
        return fin.returncode, (tmp_path / 'etat').read_text(), (tmp_path / 'journal').read_text(), \
            appels.read_text() if appels.exists() else ''

    def test_une_reussite_laisse_son_etat_et_rappelle(self, tmp_path, client, superadmin_headers, mock_cursor):
        code, etat, journal, rappel = self._joue(tmp_path, client, superadmin_headers, mock_cursor, 'echo FAIT')
        assert code == 0 and re.fullmatch(r'\d{10} 0\n', etat) and journal == 'FAIT\n'
        assert 'X-Update-Token: ' + 'f' * 64 in rappel and '{"machine_id": 5}' in rappel
        assert '--max-time 15' in rappel, 'un rappel injoignable ne doit pas durer'

    def test_un_echec_laisse_son_code_et_ne_rappelle_pas(self, tmp_path, client, superadmin_headers, mock_cursor):
        code, etat, _, rappel = self._joue(tmp_path, client, superadmin_headers, mock_cursor, '(exit 100)')
        assert code == 100 and etat.endswith(' 100\n') and rappel == ''

    def test_l_etat_du_script_est_celui_que_le_backend_lit(self, tmp_path, client, superadmin_headers, mock_cursor):
        from tests.banc_maj_secu import machine_ssh
        _, etat, _, _ = self._joue(tmp_path, client, superadmin_headers, mock_cursor, '(exit 7)')
        lu = updates._lit_etat_secu(machine_ssh(fichiers={updates._ETAT_SECU: etat}))
        assert lu == {'epoque': int(etat.split()[0]), 'code': 7}


def test_la_ligne_cron_tient_dans_la_limite_de_cron(client, superadmin_headers, mock_cursor):
    """Cron coupe une commande de plus de 998 caracteres."""
    for repeat in ('none', 'daily'):
        _, ligne, _ = _ligne_cron(client, superadmin_headers, mock_cursor, repeat)
        assert len(ligne) < 300, ligne
