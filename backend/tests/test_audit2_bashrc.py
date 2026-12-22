"""
test_audit2_bashrc.py - Audit n°2 : routes SSH du module bashrc.

L2-13 : `_deploie_bashrc` rendait `ok: True` quand `bash -n` refusait le
nouveau fichier, sans remettre la sauvegarde ; le code d'ecriture de
`.bashrc.local` etait jete alors que `custom_migrated` annoncait la migration.
L2-11 : six reponses relayaient `f"Erreur SSH : {e}"` (base, chemins).
L2-23 : `restore` levait sur un `user` non textuel, hors de tout `try`.
RAPPORT-L2 §3/§4 : AUCUN test des routes SSH de bashrc. Les trois motifs qui
protegent les commandes root (L36 `_USERNAME_RE`, L37 `_HOME_RE`, L38
`_BACKUP_NAME_RE`) et les gardes de `deploy` / `save_template` (D16, D17)
n'etaient pas mesures.

Aucun geste distant : la session est un double, `_dans_le_home` est SCRIPTE
par contenu de commande et garde la trace de ce qui a ete envoye.
"""
import contextlib

import pytest

import routes.bashrc as bb
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module, au role 2 (ADMIN_ID) et au role 1 (UTILISATEUR_ID). Les refus
# eprouves ici retirent la permission ou le perimetre explicitement.
pytestmark = [pytest.mark.accorde('can_manage_bashrc'),
              pytest.mark.accorde('can_manage_bashrc', a=UTILISATEUR_ID)]


SECRET = "1146 (42S02): Table 'rootwarden.bashrc_templates' doesn't exist"
ROLE_1 = {'X-User-ID': '10', 'X-User-Role': '1'}
ROLE_2 = {'X-User-ID': '1', 'X-User-Role': '2'}
BLOC_CUSTOM = ('echo ancien\n# >>> USER CUSTOM >>>\nalias ll="ls -l"\n'
               '# <<< USER CUSTOM <<<\n')


@pytest.fixture
def appli():
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(bb.bp)
    return a.test_client()


class Distant:
    """`_dans_le_home` scripte : `regles` = {fragment: (out, err, code)}."""

    def __init__(self):
        self.regles = {}
        self.commandes = []
        self.actuel = 'echo ancien\n'
        self.home = '/home/alice'

    def dans_le_home(self, client, root_pwd, uname, cmd, timeout=30):
        self.commandes.append(cmd)
        for fragment, resultat in self.regles.items():
            if fragment in cmd:
                return resultat
        return ('', '', 0)

    def a_envoye(self, fragment):
        return any(fragment in c for c in self.commandes)


@pytest.fixture
def distant(monkeypatch):
    d = Distant()
    sessions = []

    @contextlib.contextmanager
    def session(*a, **k):
        sessions.append(a)
        yield object()

    monkeypatch.setattr(bb, 'ssh_session', session)
    monkeypatch.setattr(bb, '_dans_le_home', d.dans_le_home)
    monkeypatch.setattr(bb, '_list_users',
                        lambda client, rp: [{'name': 'alice', 'home': d.home}])
    monkeypatch.setattr(bb, '_read_remote_bashrc', lambda client, rp, home, u: d.actuel)
    monkeypatch.setattr(bb, '_ssh_exec', lambda *a, **k: ('', '', 0))
    monkeypatch.setattr(bb, '_load_template', lambda *a, **k: 'echo modele\n')
    monkeypatch.setattr(bb, '_template_sha256', lambda *a, **k: 'empreinte')
    monkeypatch.setattr(bb, '_resolve_machine',
                        lambda mid: ({'id': 5, 'name': 'srv-prod'}, None))
    monkeypatch.setattr(bb, '_get_ssh_creds',
                        lambda row: ('192.0.2.5', 22, 'u', 'p', 'r', False))
    monkeypatch.setattr(bb, '_audit_log', lambda *a, **k: None)
    d.sessions = sessions
    return d


def _deploie(appli, api_headers, mode='overwrite', qui=ROLE_2):
    r = appli.post('/bashrc/deploy', headers={**api_headers, **qui},
                   json={'machine_id': 5, 'users': ['alice'], 'mode': mode})
    return r


def _resultat(r):
    resultat, = r.get_json()['results']
    return resultat


# ═════════════════════════════════════════════════════════════════════════════
# 1. L2-13 — le controle de syntaxe et l'ecriture du bloc custom decident
# ═════════════════════════════════════════════════════════════════════════════

class TestDeploiementDecisif:
    def test_syntaxe_refusee_remet_la_sauvegarde(self, appli, api_headers, mock_db, distant):
        distant.regles = {'bash -n': ('', "ligne 3: erreur de syntaxe", 2)}

        res = _resultat(_deploie(appli, api_headers))

        assert res['ok'] is False and res['syntax_ok'] is False
        assert res['restored'] is True
        assert distant.a_envoye(f"cp -a '/home/alice/{res['backup']}'")

    def test_syntaxe_refusee_sans_fichier_precedent_retire_le_fichier(
            self, appli, api_headers, mock_db, distant):
        distant.actuel = ''
        distant.regles = {'bash -n': ('', 'erreur', 2)}

        res = _resultat(_deploie(appli, api_headers))

        assert res['ok'] is False and res['restored'] is True
        assert distant.a_envoye("rm -f '/home/alice/.bashrc'")

    def test_remise_en_etat_echouee_est_dite(self, appli, api_headers, mock_db, distant):
        distant.regles = {'bash -n': ('', 'erreur', 2),
                          '.rw-retour': ('', 'Permission denied', 1)}

        res = _resultat(_deploie(appli, api_headers))

        assert res['ok'] is False and res['restored'] is False
        assert 'ECHOUEE' in res['error']

    def test_bloc_custom_non_ecrit(self, appli, api_headers, mock_db, distant):
        distant.actuel = BLOC_CUSTOM
        distant.regles = {'.bashrc.local': ('', 'No space left on device', 1)}

        res = _resultat(_deploie(appli, api_headers, mode='merge'))

        assert res['ok'] is False
        assert res.get('custom_migrated') is not True
        assert res['restored'] is True

    def test_temoin_tout_reussit(self, appli, api_headers, mock_db, distant):
        res = _resultat(_deploie(appli, api_headers))

        assert res['ok'] is True and res['syntax_ok'] is True
        assert not distant.a_envoye('.rw-retour')
        assert not distant.a_envoye("rm -f '/home/alice/.bashrc'")


    def test_temoin_bloc_custom_ecrit(self, appli, api_headers, mock_db, distant):
        distant.actuel = BLOC_CUSTOM

        res = _resultat(_deploie(appli, api_headers, mode='merge'))

        assert res['ok'] is True and res['custom_migrated'] is True
        assert distant.a_envoye('.bashrc.local')


def test_le_bloc_custom_est_reconnu():
    """Garde d'instrument : sans bloc detecte, le test du bloc non ecrit ne
    mesurerait rien (la branche ne serait pas parcourue)."""
    assert bb._extract_custom_blocks(BLOC_CUSTOM) == 'alias ll="ls -l"'


# ═════════════════════════════════════════════════════════════════════════════
# 2. L36 / L37 / L38 — les motifs qui gardent les commandes root
# ═════════════════════════════════════════════════════════════════════════════

class TestMotifs:
    # Seuls des noms DANGEREUX sont asserts refuses : ceux que toute regle de
    # nom de compte du backend doit refuser. Les choix de domaine (majuscules,
    # point, chiffre en tete) ne sont pas figes ici, pour que la regle commune
    # puisse remplacer `_nom_valide` sans reecrire ce test.
    @pytest.mark.parametrize('nom', ['a;id', '-x', 'a b', "a'b", 'a' * 33, '', '.', '..',
                                     '../x', 'a/b', 'a\nb', '$(id)', 'ALL', None, 5])
    def test_username_refuse(self, nom):
        assert not bb._nom_valide(nom)

    @pytest.mark.parametrize('nom', ['alice', '_svc', 'a-b_1', 'a' * 32])
    def test_username_temoin(self, nom):
        assert bb._nom_valide(nom)

    @pytest.mark.parametrize('home', ["/home/a'b", 'home/a', '/home/a b', '/home/$(id)',
                                      '/home/a;id', '/' + 'a' * 129, '', None, '/home/a\nb'])
    def test_home_refuse(self, home):
        assert not bb._safe_home(home)

    @pytest.mark.parametrize('home', ['/home/alice', '/var/lib/svc-1.2', '/root'])
    def test_home_temoin(self, home):
        assert bb._safe_home(home)

    @pytest.mark.parametrize('nom', ['.bashrc.bak.2026', '../.bashrc.bak.20260101_000000',
                                     '.bashrc.bak.20260101_000000/x', '.bashrc',
                                     '.bashrc.bak.20260101_000000\n', 'x.bashrc.bak.20260101_000000'])
    def test_sauvegarde_refuse(self, nom):
        assert not bb._BACKUP_NAME_RE.fullmatch(nom)

    def test_sauvegarde_temoin(self):
        assert bb._BACKUP_NAME_RE.fullmatch('.bashrc.bak.20260101_000000')

    def test_route_home_non_conforme_ne_touche_rien(self, appli, api_headers, mock_db,
                                                    distant):
        distant.home = "/home/a'; rm -rf ~; '"
        res = _resultat(_deploie(appli, api_headers))
        assert res['ok'] is False and res['error'] == 'home non conforme'
        assert distant.commandes == []

    @pytest.mark.parametrize('corps', [
        {'user': 'alice', 'backup': '../../etc/shadow'},
        {'user': 'alice; id'},
        {'user': 5},
        {'user': 'alice', 'backup': ['x']},
    ])
    def test_route_restore_refuse_avant_toute_session(self, corps, appli, api_headers,
                                                       mock_db, distant):
        r = appli.post('/bashrc/restore', headers={**api_headers, **ROLE_2},
                       json={'machine_id': 5, **corps})
        assert r.status_code == 400
        assert distant.sessions == []


# ═════════════════════════════════════════════════════════════════════════════
# 3. L2-11 — la cause interne reste au journal
# ═════════════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize('methode, chemin, corps', [
    ('get', '/bashrc/users?machine_id=5', None),
    ('post', '/bashrc/prerequisites', {'machine_id': 5}),
    ('post', '/bashrc/preview', {'machine_id': 5, 'users': ['alice']}),
    ('post', '/bashrc/deploy', {'machine_id': 5, 'users': ['alice']}),
    ('post', '/bashrc/restore', {'machine_id': 5, 'user': 'alice'}),
    ('get', '/bashrc/backups?machine_id=5&user=alice', None),
])
def test_la_cause_interne_reste_au_journal(methode, chemin, corps, appli, api_headers,
                                           mock_db, distant, monkeypatch):
    def session(*a, **k):
        raise RuntimeError(SECRET)
    monkeypatch.setattr(bb, 'ssh_session', session)

    r = getattr(appli, methode)(chemin, json=corps, headers={**api_headers, **ROLE_2})

    assert r.status_code == 500
    assert 'bashrc_templates' not in r.get_data(as_text=True)


# ═════════════════════════════════════════════════════════════════════════════
# 4. D16 / D17 — gardes de deploy et save_template, une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

def _perimetre(mock_db, *permissions_retirees):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        if 'from user_machine_access' in curseur._last_query:
            return (1,)
        ligne = original()
        if permissions_retirees and 'from permissions' in curseur._last_query \
                and isinstance(ligne, dict):
            ligne = {**ligne, **{p: 0 for p in permissions_retirees}}
        return ligne
    curseur.fetchone = fetchone


class TestGardes:
    @pytest.fixture
    def modele(self, monkeypatch):
        ecrits = []
        monkeypatch.setattr(bb, '_save_template', lambda *a, **k: ecrits.append(a))
        monkeypatch.setattr(bb, '_load_template', lambda *a, **k: 'echo ancien\n')
        monkeypatch.setattr(bb, '_audit_log', lambda *a, **k: None)
        return ecrits

    def _modele(self, appli, api_headers, qui):
        return appli.post('/bashrc/template', headers={**api_headers, **qui},
                          json={'content': 'echo nouveau\n'})

    def test_deploy_role_1(self, appli, api_headers, mock_db, distant):
        _perimetre(mock_db)
        assert _deploie(appli, api_headers, qui=ROLE_1).status_code == 403
        assert distant.sessions == []

    def test_deploy_sans_permission(self, appli, api_headers, mock_db, distant):
        _perimetre(mock_db, 'can_manage_bashrc')
        assert _deploie(appli, api_headers).status_code == 403
        assert distant.sessions == []

    def test_deploy_temoin(self, appli, api_headers, mock_db, distant):
        _perimetre(mock_db)
        assert _deploie(appli, api_headers).status_code == 200
        assert len(distant.sessions) == 1

    def test_template_role_1(self, appli, api_headers, mock_db, modele):
        _perimetre(mock_db)
        assert self._modele(appli, api_headers, ROLE_1).status_code == 403
        assert modele == []

    def test_template_sans_permission(self, appli, api_headers, mock_db, modele):
        _perimetre(mock_db, 'can_manage_bashrc')
        assert self._modele(appli, api_headers, ROLE_2).status_code == 403
        assert modele == []

    def test_template_temoin(self, appli, api_headers, mock_db, modele):
        _perimetre(mock_db)
        assert self._modele(appli, api_headers, ROLE_2).status_code == 200
        assert len(modele) == 1
