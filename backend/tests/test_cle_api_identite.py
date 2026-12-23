"""
Une cle d'API agit au nom de SON CREATEUR — audit du 2026-10-13, B-1.

Le backend relit le role en base (`get_current_user`), mais il prend
`X-User-ID` dans l'EN-TETE : quiconque detient une cle d'API pleine portee
peut annoncer `X-User-ID: <superadmin>` et agir en role 3 sur tout le parc.

Desormais :
  - la cle du portail, c'est-a-dire l'`API_KEY` de l'environnement et elle
    seule, relaie l'identite de chaque utilisateur : l'en-tete reste lu ;
  - une cle creee par un utilisateur agit au nom de `created_by`, quel que soit
    l'en-tete ;
  - une cle sans createur est REFUSEE (audit n°3, P1-04). Supprimer le compte
    createur met `created_by` a NULL : la cle, qui aurait du mourir avec lui,
    pouvait alors annoncer n'importe qui.

`mock_db` (conftest) rend, pour `SELECT ... FROM users WHERE id = %s`, un role
derive de l'id : 2 -> role 3, 10 -> role 1.
"""
import pytest
from flask import g

from config import Config
from routes import helpers
from tests.base_sqlite import BaseSqlite


def _identite(app, cle, en_tete):
    with app.test_request_context(headers={'X-User-ID': str(en_tete)}):
        if cle is not None:
            g._rw_cle_api = cle
        return helpers.get_current_user()


def test_une_cle_d_utilisateur_ne_peut_pas_s_annoncer_superadmin(app, mock_db):
    cle = {'id': 7, 'created_by': 10, 'interne': False}   # creee par un role 1

    uid, role = _identite(app, cle, en_tete=2)            # s'annonce superadmin

    assert (uid, role) == (10, 1), f"la cle a obtenu l'identite annoncee : {(uid, role)}"


def test_la_cle_interne_du_portail_relaie_l_identite(app, mock_db):
    cle = {'id': 1, 'created_by': None, 'interne': True}

    assert _identite(app, cle, en_tete=2) == (2, 3)
    assert _identite(app, cle, en_tete=10) == (10, 1)


def test_une_cle_sans_createur_n_a_aucune_identite(app, mock_db):
    cle = {'id': 9, 'created_by': None, 'interne': False}

    assert _identite(app, cle, en_tete=2) == (0, 0)


def test_sans_information_de_cle_le_comportement_est_inchange(app, mock_db):
    # Temoin : le chemin de secours (API_KEY_BOOTSTRAP) ne pose pas d'info de cle.
    assert _identite(app, None, en_tete=2) == (2, 3)


class _Cur:
    def __init__(self, lignes):
        self._lignes = lignes
        self._q = ''

    def execute(self, q, p=()):
        self._q = q

    def fetchone(self):
        if 'COUNT(*)' in self._q:
            return {'cnt': 1}
        if 'FROM api_keys' in self._q:
            return self._lignes
        return None


class _Conn:
    def __init__(self, ligne):
        self._ligne = ligne

    def cursor(self, dictionary=False):
        return _Cur(self._ligne)

    def commit(self):
        pass

    def close(self):
        pass


def test_la_validation_memorise_le_createur_et_le_caractere_interne(app, monkeypatch):
    ligne = {'id': 7, 'name': 'integration', 'scope_json': None, 'revoked_at': None,
             'created_by': 10, 'auto_generated': 0}
    monkeypatch.setattr(helpers, 'get_db_connection', lambda: _Conn(ligne))

    with app.test_request_context('/list_machines'):
        ok, _ = helpers._validate_api_key_from_db('rw_live_cle', '/list_machines')
        assert ok is True
        assert g._rw_cle_api == {'id': 7, 'created_by': 10, 'interne': False}


# ── Audit n°3, P1-04 : la cle d'un compte supprime, sur la requete reelle ───

DDL = """
CREATE TABLE users (id INTEGER PRIMARY KEY, role_id INTEGER, active INTEGER);
CREATE TABLE permissions (user_id INTEGER PRIMARY KEY);
CREATE TABLE temporary_permissions (user_id INTEGER, permission TEXT, expires_at TEXT);
CREATE TABLE api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, key_prefix TEXT,
    key_hash TEXT, scope_json TEXT, created_by INTEGER, revoked_at TEXT, last_used_at TEXT,
    last_used_ip TEXT, auto_generated INTEGER DEFAULT 0);
"""


@pytest.fixture
def cles(monkeypatch):
    import hashlib
    b = BaseSqlite(DDL)
    b.ecrit('INSERT INTO users VALUES (1,3,1),(5,2,1)')

    def pose(valeur, createur=None, auto=0, nom=None):
        b.ecrit('INSERT INTO api_keys (name, key_hash, created_by, auto_generated) VALUES (?,?,?,?)',
                (nom or valeur, hashlib.sha256(valeur.encode()).hexdigest(), createur, auto))
    b.pose = pose
    monkeypatch.setattr(helpers, 'get_db_connection', b.connexion)
    return b


def _qui(app, cle, annonce):
    """(acceptee ?, identite) d'une requete portant `cle` et `X-User-ID: annonce`."""
    with app.test_request_context('/x', headers={'X-API-KEY': cle, 'X-User-ID': str(annonce)}):
        vue = helpers.require_api_key(lambda: ('oui', helpers.get_current_user()))
        r = vue()
        return r if r[0] == 'oui' else ('non', r[1])


@pytest.mark.parametrize('auto', [0, 1])
def test_la_cle_d_un_createur_disparu_est_refusee(app, cles, auto):
    cles.pose('rw_live_orpheline', createur=None, auto=auto)
    assert _qui(app, 'rw_live_orpheline', annonce=1) == ('non', 401)


@pytest.mark.parametrize('createur,auto', [(None, 1), (None, 0), (5, 1), (5, 0)])
def test_la_cle_de_l_environnement_reste_celle_du_portail(app, cles, createur, auto):
    """Sous toutes ses formes en base : la refuser couperait le portail."""
    cles.pose(Config.API_KEY, createur=createur, auto=auto)
    assert _qui(app, Config.API_KEY, annonce=1) == ('oui', (1, 3))


def test_temoin_une_cle_d_utilisateur_agit_toujours_pour_lui(app, cles):
    cles.pose('rw_live_de_5', createur=5)
    assert _qui(app, 'rw_live_de_5', annonce=1) == ('oui', (5, 2))


def test_au_demarrage_les_orphelines_sont_revoquees_et_elles_seules(cles):
    import bootstrap_api_key
    cles.pose('rw_live_orpheline', nom='orpheline')
    cles.pose('rw_live_de_5', createur=5, nom='de-5')
    cles.pose('ancienne-api-key', auto=1, nom='ancienne-env')
    cles.pose(Config.API_KEY, auto=0, nom='env-ancienne-forme')

    bootstrap_api_key.bootstrap_legacy_api_key()

    assert [l['name'] for l in cles.lit('SELECT name FROM api_keys WHERE revoked_at IS NOT NULL')] == ['orpheline']
    assert len(cles.lit('SELECT 1 FROM api_keys')) == 4, 'la cle du portail etait deja la'


# ── Audit n°3, P1-12 : changer API_KEY deux fois le meme jour ───────────────

def test_deux_changements_de_cle_le_meme_jour_restent_acceptes(app, cles, monkeypatch):
    import bootstrap_api_key
    for valeur in ('premiere-api-key-du-jour', 'seconde-api-key-du-jour'):
        monkeypatch.setattr(Config, 'API_KEY', valeur)
        bootstrap_api_key.bootstrap_legacy_api_key()
        assert _qui(app, valeur, annonce=1) == ('oui', (1, 3)), valeur
    # Et l'ancienne ne parle plus au nom de personne.
    assert _qui(app, 'premiere-api-key-du-jour', annonce=1) == ('non', 401)


def test_une_cle_qui_n_a_pas_pu_s_inserer_le_dit_en_erreur(cles, caplog):
    import logging
    from unittest.mock import patch
    import bootstrap_api_key
    vrai = cles.connexion

    class _NomPris:
        """La base refuse l'insertion (nom deja pris), comme `INSERT IGNORE` le tait."""
        def __init__(self):
            self._c = vrai()

        def cursor(self, *a, **k):
            cur = self._c.cursor(*a, **k)
            executer = cur.execute
            cur.execute = lambda q, p=None: executer(
                q.replace('VALUES (%s, %s, %s, NULL, NULL, 1)', 'SELECT %s, %s, %s, NULL, NULL, 1 WHERE 0'), p)
            return cur

        def __getattr__(self, nom):
            return getattr(self._c, nom)
    with patch.object(helpers, 'get_db_connection', _NomPris), caplog.at_level(logging.INFO, logger='rootwarden'):
        bootstrap_api_key.bootstrap_legacy_api_key()
    assert any(r.levelno == logging.ERROR and "n'a PAS pu" in r.getMessage() for r in caplog.records)
