"""
Les ecritures dans le HOME d'un compte gere se font SOUS SON IDENTITE.

Audit 2026-11-24, SEC-PY-1. Le backend ecrivait, `chown`ait et supprimait EN
ROOT dans `/home/<compte>` : `.bashrc`, `.bashrc.local`, `.ssh/`,
`authorized_keys`, les sauvegardes. Un lien pose par le compte
(`~/.bashrc -> /etc/ld.so.preload`, `~/.ssh -> /root/.ssh`) faisait ecrire root
sur la cible — le compte devenait root.

La correction est par construction : la commande root n'est plus que
`en_tant_que(<compte>, <script>)`. Les tests verifient donc deux choses :

1. la commande EMISE est EXACTEMENT cette enveloppe — rien ne s'execute en root
   a cote (`deballe` exige l'egalite, pas une inclusion) ;
2. le script enveloppe FAIT le travail, et un lien piege vers un fichier que le
   compte ne peut pas modifier ne le modifie pas : on l'execute pour de vrai,
   sans root, dans un dossier jetable. Le fichier « victime » est en lecture
   seule dans un dossier en lecture seule — ce que serait un fichier de root
   pour le compte.

Aucune machine n'est jointe.
"""
import base64
import logging
import os
import shlex
import stat
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

import configure_servers as cs
from identite_distante import en_tant_que
from tests.test_revocation_acces import CanalFactice, _branche

CLE = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDF3OcRPzDUQ29GJoN0OUlbkiu5jhEWwwQiqZwklL46Y alice'


def deballe(commande):
    """(compte, script) si `commande` vaut EXACTEMENT `en_tant_que(compte, script)`, sinon None."""
    try:
        mots = shlex.split(commande)
    except ValueError:
        return None
    i = next((k for k in range(len(mots) - 6) if mots[k:k + 2] == ['runuser', '-u']), None)
    if i is None or mots[i + 3:i + 6] != ['--', 'sh', '-c']:
        return None
    compte, script = mots[i + 2], mots[i + 6]
    return (compte, script) if commande == en_tant_que(compte, script) else None


# ═════════════════════════════════════════════════════════════════════════════
# L'enveloppe elle-meme
# ═════════════════════════════════════════════════════════════════════════════

def test_l_enveloppe_se_relit():
    assert deballe(en_tant_que('alice', "echo 'a b' > \"$t\"")) == ('alice', "echo 'a b' > \"$t\"")


@pytest.mark.parametrize('nom', ['', '-x', '.', '..', 'a b', 'a;b', "a'b", 'a/b'])
def test_un_nom_de_compte_dangereux_est_refuse(nom):
    with pytest.raises(ValueError):
        en_tant_que(nom, 'true')


def test_le_repli_su_impose_le_shell():
    # `su` sans `-s` lancerait le shell de connexion du compte : `nologin` ferait
    # echouer le geste, un shell modifie par le compte l'executerait.
    assert ' su -s /bin/sh ' in en_tant_que('alice', 'true')


# ═════════════════════════════════════════════════════════════════════════════
# configure_servers : depot, retrait, revocation
# ═════════════════════════════════════════════════════════════════════════════

def _deploie(compte):
    canal = CanalFactice()
    with _branche(canal):
        cs.deploy_user_config(object(), compte, logger=logging.getLogger('epreuve.identite'), machine_id=1)
    return canal.commandes


def test_le_depot_de_cles_est_une_seule_commande_sous_l_identite_du_compte():
    commandes = _deploie({'name': 'alice', 'active': 1,
                          'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}]})

    assert len(commandes) == 1, commandes
    assert deballe(commandes[0]) is not None and deballe(commandes[0])[0] == 'alice', commandes[0]
    assert 'chown' not in commandes[0]


def test_le_retrait_d_un_compte_inactif_est_sous_son_identite():
    commandes = _deploie({'name': 'alice', 'active': 0,
                          'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}]})

    # Suivi de la sonde d'absence : lecture seule, elle peut rester en root.
    assert [deballe(c) for c in commandes[:1]] == [('alice', 'rm -f /home/alice/.ssh/authorized_keys')]
    assert [c.startswith('test ! -e ') for c in commandes[1:]] == [True], commandes


def test_la_revocation_retire_la_cle_sous_l_identite_du_compte():
    from tests.test_revocation_acces import _ConnexionInventaire
    canal = CanalFactice(lambda _c: '')
    configurateur = cs.ServerConfigurator(
        {'id': 4242, 'name': 'machine-factice', 'ip': '192.0.2.30',
         'user': 'compte-factice', 'password': '', 'root_password': ''},
        all_users=[], logger=logging.getLogger('epreuve.identite'))
    with _branche(canal), \
         patch.object(cs, 'remove_from_sudoers', side_effect=lambda ch, u, logger=None: None), \
         patch('mysql.connector.connect', return_value=_ConnexionInventaire(['bob'])):
        configurateur.configure_users(object())

    retraits = [c for c in canal.commandes if 'authorized_keys' in c and 'test ! -e' not in c]
    assert [deballe(c) for c in retraits] == [('bob', 'rm -f /home/bob/.ssh/authorized_keys')], retraits


# ═════════════════════════════════════════════════════════════════════════════
# Le script enveloppe, EXECUTE (sans root), avec un lien piege
# ═════════════════════════════════════════════════════════════════════════════

def _sh(script, racine):
    """Execute le script d'un compte en relogeant `/home` dans un dossier jetable."""
    return subprocess.run(['sh', '-c', script.replace('/home/', f'{racine}/home/')],
                          capture_output=True, text=True, timeout=20)


@pytest.fixture
def victime():
    """Un dossier de ROOT, que le compte ne peut pas modifier : la cible du lien.

    Pas un dossier cree par le test : son proprietaire serait le compte qui
    execute le test, qui pourrait donc le `chmod` — et la mesure serait fausse :
    c'est ce qu'a fait la premiere version de ce test, ou le script
    « reussissait » a travers le lien parce que le faux coffre lui appartenait.
    """
    cible = Path('/etc')
    if cible.stat().st_uid != 0:
        pytest.skip('/etc n appartient pas a root ici')
    avant = (stat.S_IMODE(cible.stat().st_mode), sorted(os.listdir(cible)))
    yield cible
    assert (stat.S_IMODE(cible.stat().st_mode), sorted(os.listdir(cible))) == avant


@pytest.mark.skipif(os.geteuid() == 0, reason='en root, les droits ne protegent rien : la mesure serait vide')
def test_le_script_de_depot_ecrit_les_cles_et_ne_suit_pas_un_lien_piege(tmp_path, victime):
    commande = _deploie({'name': 'alice', 'active': 1,
                         'ssh_keys': [{'cle': CLE, 'toutes': True, 'machines': set()}]})[0]
    _, script = deballe(commande)

    # Cas nominal : le fichier est ecrit, en 0600, dans un `.ssh` en 0700.
    (tmp_path / 'home' / 'alice').mkdir(parents=True)
    r = _sh(script, tmp_path)
    ak = tmp_path / 'home' / 'alice' / '.ssh' / 'authorized_keys'
    assert r.returncode == 0, r.stderr
    assert ak.read_text() == CLE + '\n'
    assert stat.S_IMODE(ak.stat().st_mode) == 0o600
    assert stat.S_IMODE(ak.parent.stat().st_mode) == 0o700

    # Piege : `.ssh` est un lien vers un dossier de root (`/root/.ssh` en vrai).
    piege = tmp_path / 'piege'
    (piege / 'home' / 'alice').mkdir(parents=True)
    (piege / 'home' / 'alice' / '.ssh').symlink_to(victime)
    r = _sh(script, piege)
    assert r.returncode != 0, 'le geste a abouti a travers le lien'
    assert not (victime / 'authorized_keys').exists()


# ═════════════════════════════════════════════════════════════════════════════
# routes/ssh.py : retrait cible et vidage
# ═════════════════════════════════════════════════════════════════════════════

def test_le_retrait_par_empreintes_et_le_vidage_sont_sous_l_identite_du_compte():
    from routes.ssh import _script_retrait_par_empreintes, _script_vidage_complet

    for commande in (_script_retrait_par_empreintes('alice', ['abc']), _script_vidage_complet('alice')):
        compte_script = deballe(commande)
        assert compte_script is not None, commande[:120]
        assert compte_script[0] == 'alice'
        assert 'authorized_keys' in compte_script[1]


# ═════════════════════════════════════════════════════════════════════════════
# routes/bashrc.py : depot, sauvegarde, restauration, lectures
# ═════════════════════════════════════════════════════════════════════════════

class _ClientBashrc:
    """Enregistre les commandes root ; rend un `.bashrc` existant a la lecture."""

    def __init__(self, contenu_actuel='ancien\n'):
        self.commandes = []
        self._actuel = base64.b64encode(contenu_actuel.encode()).decode()

    def execute(self, client, cmd, root_password, logger=None, timeout=30, **_k):
        self.commandes.append(cmd)
        if 'base64 -w0' in cmd:
            return 'LU ' + self._actuel, '', 0
        return '', '', 0


def test_le_depot_de_bashrc_ne_touche_le_home_que_sous_l_identite_du_compte(monkeypatch):
    import routes.bashrc as rb
    faux = _ClientBashrc()
    monkeypatch.setattr(rb, 'execute_as_root', faux.execute)

    res = rb._deploie_bashrc(object(), 'mdp', 'alice', {'home': '/home/alice'},
                             'nouveau\n', 'f' * 64, 'merge', False, '20261124_000000')

    assert res.get('ok'), res
    assert faux.commandes, 'aucune commande emise'
    for c in faux.commandes:
        assert deballe(c) is not None and deballe(c)[0] == 'alice', f'geste en root : {c[:120]}'
        assert 'chown' not in c


@pytest.mark.accorde('can_manage_bashrc')
def test_la_restauration_est_sous_l_identite_du_compte(monkeypatch, mock_db, admin_headers):
    from flask import Flask
    import routes.bashrc as rb
    faux = _ClientBashrc()
    monkeypatch.setattr(rb, 'execute_as_root', faux.execute)
    monkeypatch.setattr(rb, '_resolve_machine', lambda mid: ({'id': 1}, None))
    monkeypatch.setattr(rb, '_get_ssh_creds', lambda row: ('192.0.2.1', 22, 'u', 'p', 'r', False))
    monkeypatch.setattr(rb, '_list_users', lambda c, r: [{'name': 'alice', 'home': '/home/alice'}])
    monkeypatch.setattr(rb, '_audit_log', lambda *a, **k: None)
    app = Flask('epreuve_bashrc')
    app.register_blueprint(rb.bp)

    with patch.object(rb, 'ssh_session'):
        reponse = app.test_client().post(
            '/bashrc/restore', headers=admin_headers,
            json={'machine_id': 1, 'user': 'alice', 'backup': '.bashrc.bak.20261124_000000'})

    gestes = [c for c in faux.commandes if 'cp -a' in c]
    assert gestes, (reponse.status_code, reponse.get_json(), faux.commandes)
    assert all(deballe(c) and deballe(c)[0] == 'alice' and 'chown' not in c for c in gestes), gestes
