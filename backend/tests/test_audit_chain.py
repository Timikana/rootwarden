"""
Le journal d'audit CHAINE ecrit par le backend (`audit_chain.py`).

Audit n°2 :
- L8-03 : aucun test ne visait ce module ; les mutations A01 (tete ignoree),
  A02 (separateur change), A03 (validation retiree), A04 et A05 (journal
  retire des routes wazuh et ssh) survivaient toutes ;
- L3-15 : sans cle, la chaine etait signee par une constante PUBLIQUE ;
- L8-04 : la purge de retention rompait la chaine pour toujours.

La base est un vrai SQLite (fichier), derriere un adaptateur minimal qui
traduit les tournures MySQL employees (`%s`, `FOR UPDATE`, `FOR SHARE`). Les lignes
sont RELUES par une autre connexion : une ecriture non validee n'y est pas.

LA CONCORDANCE PHP <-> PYTHON est portee par un fichier de vecteurs partage,
`tests/fixtures/journal_audit_concordance.json`, que
`laravel/tests/Feature/JournalAuditConcordanceTest.php` relit avec
`JournalAudit` : meme entree, meme empreinte, des deux cotes.
"""
import hashlib
import hmac
import importlib
import json
import logging
import pathlib
import sqlite3
import sys
from datetime import datetime, timezone

import pytest

_ICI = pathlib.Path(__file__).resolve().parent
_VECTEURS = _ICI / 'fixtures' / 'journal_audit_concordance.json'
_CLE = 'cle-de-concordance-0123456789abcdef'


# ── Le vrai module ──────────────────────────────────────────────────────────

@pytest.fixture
def ac(monkeypatch):
    """Le VRAI `audit_chain`, recharge avec une cle connue."""
    monkeypatch.setenv('AUDIT_HMAC_KEY', _CLE)
    monkeypatch.delenv('SECRET_KEY', raising=False)
    sys.modules.pop('audit_chain', None)
    mod = importlib.import_module('audit_chain')
    mod._cle_cache = None
    yield mod
    sys.modules.pop('audit_chain', None)


# ── Une base SQLite qui parle le dialecte des requetes du module ───────────

def _depuis_unix(ts):
    return None if ts is None else datetime.fromtimestamp(int(ts), timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


class _Curseur:
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, params=()):
        sql = sql.replace('%s', '?').replace(' FOR UPDATE', '').replace(' FOR SHARE', '')
        params = tuple(p.strftime('%Y-%m-%d %H:%M:%S') if isinstance(p, datetime) else p
                       for p in (params or ()))
        self._cur.execute(sql, params)

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    @property
    def rowcount(self):
        return self._cur.rowcount


class _Connexion:
    def __init__(self, chemin):
        self._c = sqlite3.connect(chemin)
        self._c.create_function('FROM_UNIXTIME', 1, _depuis_unix)
        self.commits = 0

    def cursor(self, *a, **k):
        return _Curseur(self._c.cursor())

    def commit(self):
        self.commits += 1
        self._c.commit()

    def close(self):
        self._c.close()


@pytest.fixture
def base(tmp_path, monkeypatch):
    chemin = str(tmp_path / 'audit.sqlite')
    c = sqlite3.connect(chemin)
    c.executescript("""
        CREATE TABLE users (id INTEGER PRIMARY KEY);
        CREATE TABLE audit_chain_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO audit_chain_settings VALUES ('sha256_legacy_max_id', '0');
        CREATE TABLE user_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INT NOT NULL,
            action TEXT NOT NULL, created_at TEXT, prev_hash TEXT, self_hash TEXT);
        CREATE TABLE user_logs_anchors (id INTEGER PRIMARY KEY AUTOINCREMENT,
            purged_through_id INT NOT NULL, head_hash TEXT NOT NULL,
            purged_rows INT NOT NULL DEFAULT 0, anchor_hash TEXT NOT NULL, created_at TEXT);
        CREATE TABLE login_history (id INTEGER PRIMARY KEY, created_at TEXT);
        CREATE TABLE login_attempts (id INTEGER PRIMARY KEY, attempted_at TEXT);
    """)
    c.commit()
    c.close()

    import routes.helpers as helpers
    monkeypatch.setattr(helpers, 'get_db_connection', lambda: _Connexion(chemin))
    return chemin


def _lignes(chemin):
    c = sqlite3.connect(chemin)
    try:
        return c.execute('SELECT id, user_id, action, created_at, prev_hash, self_hash '
                         'FROM user_logs ORDER BY id').fetchall()
    finally:
        c.close()


def _ts(created_at):
    return int(datetime.strptime(created_at, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp())


def _verifie(chemin, cle=_CLE):
    """Le parcours de `JournalAudit::parcourt()` (PHP), en miniature : ancre,
    chainage, HMAC. Rend (integre, motif)."""
    c = sqlite3.connect(chemin)
    try:
        ancre = c.execute('SELECT purged_through_id, head_hash, anchor_hash FROM user_logs_anchors '
                          'ORDER BY purged_through_id DESC, id DESC LIMIT 1').fetchone()
        lignes = c.execute('SELECT id, user_id, action, created_at, prev_hash, self_hash '
                           'FROM user_logs ORDER BY id').fetchall()
    finally:
        c.close()
    tete, depart = 'GENESIS', 0
    if ancre:
        attendu = hmac.new(cle.encode(), f'PURGE|{ancre[0]}|{ancre[1]}'.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(attendu, ancre[2]):
            return False, 'ANCRE_ALTEREE'
        depart, tete = ancre[0], ancre[1]
    for (i, u, a, cr, prev, soi) in lignes:
        if i <= depart or soi is None:
            continue
        if prev != tete:
            return False, f'CHAINON_ROMPU@{i}'
        attendu = hmac.new(cle.encode(), f'{prev}|{u}|{a}|{_ts(cr)}'.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(attendu, soi):
            return False, f'EMPREINTE_ALTEREE@{i}'
        tete = soi
    return True, None


# ── A01, A03 : l'ecriture chainee, relue par une autre connexion ───────────

def test_trois_lignes_chainees_et_validees(ac, base):
    for k in range(3):
        assert ac.journalise(7, f'geste {k}') is True

    lignes = _lignes(base)
    assert [l[2] for l in lignes] == ['geste 0', 'geste 1', 'geste 2'], 'A03 : chaque ligne est VALIDEE'
    assert lignes[0][4] == 'GENESIS'
    assert lignes[1][4] == lignes[0][5], 'A01 : la ligne 2 chaine sur la ligne 1'
    assert lignes[2][4] == lignes[1][5]
    assert _verifie(base) == (True, None)


def test_la_tete_saute_les_lignes_nues(ac, base):
    ac.journalise(7, 'scellee')
    c = sqlite3.connect(base)
    c.execute("INSERT INTO user_logs (user_id, action, created_at) VALUES (1, 'nue', '2026-01-01 00:00:00')")
    c.commit()
    c.close()
    ac.journalise(7, 'suivante')

    lignes = _lignes(base)
    assert lignes[2][4] == lignes[0][5]
    assert _verifie(base) == (True, None)


def test_une_ligne_alteree_est_vue(ac, base):
    """Temoin du verificateur de test : il ne dit pas « integre » a tout."""
    ac.journalise(7, 'a')
    ac.journalise(7, 'b')
    c = sqlite3.connect(base)
    c.execute("UPDATE user_logs SET action = 'falsifiee' WHERE id = 1")
    c.commit()
    c.close()
    assert _verifie(base)[0] is False


def test_avec_une_connexion_fournie_l_appelant_garde_la_transaction(ac, base):
    conn = _Connexion(base)
    assert ac.journalise(7, 'dans ma transaction', conn=conn) is True
    assert conn.commits == 0
    assert _lignes(base) == [], 'non validee : invisible a une autre connexion'
    conn.commit()
    conn.close()
    assert len(_lignes(base)) == 1


def test_l_action_est_tronquee_avant_d_etre_hachee(ac, base):
    ac.journalise(7, 'x' * 400)
    (ligne,) = _lignes(base)
    assert len(ligne[2]) == 255
    assert _verifie(base) == (True, None)


# ── L3-15 : sans cle, on trace sans sceller ─────────────────────────────────

def test_sans_cle_la_ligne_est_ecrite_hors_chaine_et_l_absence_crie(ac, base, monkeypatch, caplog):
    monkeypatch.delenv('AUDIT_HMAC_KEY', raising=False)
    monkeypatch.delenv('SECRET_KEY', raising=False)
    ac._cle_cache = None

    with caplog.at_level(logging.WARNING, logger='audit_chain'):
        assert ac.journalise(7, 'sans cle') is True

    (ligne,) = _lignes(base)
    assert ligne[2] == 'sans cle', 'la trace du geste n est pas perdue'
    assert ligne[4] is None and ligne[5] is None, 'jamais signee par une constante publique'
    assert any(r.levelno >= logging.ERROR and 'aucune cle' in r.getMessage() for r in caplog.records)
    with pytest.raises(RuntimeError):
        ac.empreinte('GENESIS', 1, 'x', 1)


def test_la_constante_publique_n_est_plus_une_cle(ac):
    """Avec une cle, l'empreinte n'est PAS celle de l'ancienne constante."""
    publique = hmac.new(b'rootwarden-audit-default', b'GENESIS|1|x|1', hashlib.sha256).hexdigest()
    assert ac.empreinte('GENESIS', 1, 'x', 1) != publique


# ── A02 + concordance PHP : les vecteurs partages ───────────────────────────

def _vecteurs():
    return json.loads(_VECTEURS.read_text(encoding='utf-8'))


def test_vecteurs_d_empreinte(ac, monkeypatch):
    for v in _vecteurs()['empreintes']:
        monkeypatch.setenv('AUDIT_HMAC_KEY', v['cle'])
        ac._cle_cache = None
        assert ac.empreinte(v['precedent'], v['utilisateur'], v['action'], v['ts']) == v['attendu'], v


def test_vecteurs_d_ancre(ac, monkeypatch):
    for v in _vecteurs()['ancres']:
        monkeypatch.setenv('AUDIT_HMAC_KEY', v['cle'])
        ac._cle_cache = None
        assert ac.signature_ancre(v['jusqua'], v['tete']) == v['attendu'], v


# ── L8-04 : la purge ancre la chaine ────────────────────────────────────────

def _ecrit_a(ac, monkeypatch, quand, action):
    monkeypatch.setattr(ac.time, 'time', lambda: quand)
    assert ac.journalise(7, action) is True


def test_purge_ancree_la_chaine_reste_verifiable(ac, base, monkeypatch):
    jour = 86400
    t0 = 1_766_000_000
    for k in range(5):
        _ecrit_a(ac, monkeypatch, t0 + k * jour, f'geste {k}')

    conn = _Connexion(base)
    avant = datetime.fromtimestamp(t0 + 2 * jour + 10, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    supprimees = ac.purge_ancree(conn.cursor(), avant)
    conn.commit()
    conn.close()

    assert supprimees == 3
    assert [l[2] for l in _lignes(base)] == ['geste 3', 'geste 4']
    assert _verifie(base) == (True, None)


def test_temoin_une_purge_sans_ancre_rompt_la_chaine(ac, base, monkeypatch):
    t0 = 1_766_000_000
    for k in range(3):
        _ecrit_a(ac, monkeypatch, t0 + k, f'geste {k}')
    c = sqlite3.connect(base)
    c.execute('DELETE FROM user_logs WHERE id <= 1')
    c.commit()
    c.close()
    assert _verifie(base) == (False, 'CHAINON_ROMPU@2')


def test_une_ancre_forgee_sans_la_cle_est_refusee(ac, base, monkeypatch):
    t0 = 1_766_000_000
    for k in range(3):
        _ecrit_a(ac, monkeypatch, t0 + k, f'geste {k}')
    c = sqlite3.connect(base)
    tete = c.execute('SELECT self_hash FROM user_logs WHERE id = 1').fetchone()[0]
    c.execute('DELETE FROM user_logs WHERE id <= 1')
    faux = hashlib.sha256(f'PURGE|1|{tete}'.encode()).hexdigest()
    c.execute('INSERT INTO user_logs_anchors (purged_through_id, head_hash, anchor_hash) VALUES (1, ?, ?)',
              (tete, faux))
    c.commit()
    c.close()
    assert _verifie(base) == (False, 'ANCRE_ALTEREE')


def test_deux_purges_successives(ac, base, monkeypatch):
    jour = 86400
    t0 = 1_766_000_000
    for k in range(6):
        _ecrit_a(ac, monkeypatch, t0 + k * jour, f'geste {k}')
    for coupe in (1, 3):
        conn = _Connexion(base)
        avant = datetime.fromtimestamp(t0 + coupe * jour + 10, timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        ac.purge_ancree(conn.cursor(), avant)
        conn.commit()
        conn.close()
    assert [l[2] for l in _lignes(base)] == ['geste 4', 'geste 5']
    assert _verifie(base) == (True, None)


def test_une_purge_sans_ligne_scellee_reprend_la_tete_de_l_ancre_precedente(ac, base, monkeypatch):
    jour = 86400
    t0 = 1_766_000_000
    _ecrit_a(ac, monkeypatch, t0, 'scellee')
    c = sqlite3.connect(base)
    c.execute("INSERT INTO user_logs (user_id, action, created_at) VALUES (1, 'nue', ?)",
              (_depuis_unix(t0 + jour),))
    c.commit()
    c.close()
    _ecrit_a(ac, monkeypatch, t0 + 3 * jour, 'recente')

    for coupe in (0, 1):
        conn = _Connexion(base)
        ac.purge_ancree(conn.cursor(), _depuis_unix(t0 + coupe * jour + 10))
        conn.commit()
        conn.close()
    assert [l[2] for l in _lignes(base)] == ['recente']
    assert _verifie(base) == (True, None)


def test_sans_cle_la_purge_du_journal_est_refusee(ac, base, monkeypatch):
    _ecrit_a(ac, monkeypatch, 1_766_000_000, 'ancienne')
    monkeypatch.delenv('AUDIT_HMAC_KEY', raising=False)
    ac._cle_cache = None
    conn = _Connexion(base)
    assert ac.purge_ancree(conn.cursor(), '2099-01-01 00:00:00') == 0
    conn.commit()
    conn.close()
    assert len(_lignes(base)) == 1


# ── Le scenario partage avec le portail ─────────────────────────────────────

def _scenario(ac, base, monkeypatch):
    """Cinq lignes, une purge des trois premieres : ce que le portail relit."""
    jour = 86400
    t0 = 1_766_000_000
    for k in range(5):
        _ecrit_a(ac, monkeypatch, t0 + k * jour, f'geste {k}')
    conn = _Connexion(base)
    ac.purge_ancree(conn.cursor(), _depuis_unix(t0 + 2 * jour + 10))
    conn.commit()
    conn.close()
    c = sqlite3.connect(base)
    try:
        ancre = c.execute('SELECT purged_through_id, head_hash, purged_rows, anchor_hash '
                          'FROM user_logs_anchors').fetchone()
    finally:
        c.close()
    return {
        'cle': _CLE,
        'lignes': [dict(zip(('id', 'user_id', 'action', 'created_at', 'prev_hash', 'self_hash'), l))
                   for l in _lignes(base)],
        'ancre': dict(zip(('purged_through_id', 'head_hash', 'purged_rows', 'anchor_hash'), ancre)),
    }


def test_le_scenario_de_purge_est_celui_que_le_portail_relit(ac, base, monkeypatch):
    assert _scenario(ac, base, monkeypatch) == _vecteurs()['scenario_purge']


# ── Audit n°3, P6-06 : une purge qui emporte TOUT ───────────────────────────

def test_apres_une_purge_totale_la_chaine_reprend_a_l_ancre(ac, base, monkeypatch):
    t0 = 1_766_000_000
    for k in range(3):
        _ecrit_a(ac, monkeypatch, t0 + k, f'geste {k}')
    conn = _Connexion(base)
    assert ac.purge_ancree(conn.cursor(), _depuis_unix(t0 + 100)) == 3
    conn.commit()
    conn.close()
    assert _lignes(base) == [], 'temoin : la purge a tout emporte'

    _ecrit_a(ac, monkeypatch, t0 + 200, 'premier geste apres la purge')
    _ecrit_a(ac, monkeypatch, t0 + 201, 'le suivant')

    assert _verifie(base) == (True, None)


# ── Audit n°3, P6-05 : aucune ligne perdue en silence ───────────────────────

class _Concurrence(Exception):
    """Ce que `mysql.connector` leve : une exception qui porte `errno`."""
    def __init__(self, errno):
        super().__init__(f'{errno} (40001): Deadlock found when trying to get lock')
        self.errno = errno


class _Defaillante(_Connexion):
    """Leve `errno` a l'insertion."""
    def __init__(self, chemin, errno):
        super().__init__(chemin)
        self._errno = errno

    def cursor(self, *a, **k):
        cur, errno = super().cursor(), self._errno
        vrai = cur.execute

        def execute(sql, params=()):
            if sql.startswith('INSERT INTO user_logs'):
                raise _Concurrence(errno)
            vrai(sql, params)
        cur.execute = execute
        return cur


@pytest.mark.parametrize('errno', [1213, 1205])
def test_une_erreur_de_concurrence_est_rejouee(ac, base, monkeypatch, errno):
    import routes.helpers as helpers
    connexions = [_Defaillante(base, errno), _Defaillante(base, errno), _Connexion(base)]
    monkeypatch.setattr(helpers, 'get_db_connection', lambda: connexions.pop(0))

    assert ac.journalise(7, 'geste') is True

    assert connexions == []
    assert [l[2] for l in _lignes(base)] == ['geste']


def test_un_echec_en_transaction_propre_est_rendu_et_crie(ac, base, monkeypatch, caplog):
    import routes.helpers as helpers
    ouvertes = []
    monkeypatch.setattr(helpers, 'get_db_connection',
                        lambda: ouvertes.append(1) or _Defaillante(base, 1452))
    with caplog.at_level(logging.ERROR, logger='audit_chain'):
        assert ac.journalise(7, 'geste') is False
    assert len(ouvertes) == 1, 'une cle etrangere refusee ne se rejoue pas'
    assert any(r.levelno == logging.ERROR for r in caplog.records)


def test_un_echec_dans_la_transaction_de_l_appelant_leve(ac, base):
    with pytest.raises(_Concurrence):
        ac.journalise(7, 'geste', conn=_Defaillante(base, 1213))


def test_une_erreur_en_lisant_la_tete_n_ecrit_pas_sur_genesis(ac, base):
    """Un interblocage avale a la lecture ferait repartir la chaine de GENESIS."""
    ac.journalise(7, 'premier')
    conn = _Connexion(base)
    vrai_curseur = conn.cursor

    def cursor(*a, **k):
        cur = vrai_curseur()
        vrai = cur.execute

        def execute(sql, params=()):
            if 'FROM user_logs' in sql:
                raise _Concurrence(1213)
            vrai(sql, params)
        cur.execute = execute
        return cur
    conn.cursor = cursor
    with pytest.raises(_Concurrence):
        ac.journalise(7, 'geste', conn=conn)


def test_table_de_verrou_absente_la_ligne_s_ecrit_quand_meme(ac, base):
    """Portail et backend mis a jour avant la migration 071 : pas de journal coupe."""
    class _SansTable(_Connexion):
        def cursor(self, *a, **k):
            cur = super().cursor()
            vrai = cur.execute

            def execute(sql, params=()):
                if 'audit_chain_settings' in sql:
                    raise _Concurrence(1146)
                vrai(sql, params)
            cur.execute = execute
            return cur
    conn = _SansTable(base)
    assert ac.journalise(7, 'geste', conn=conn) is True


# ── A04, A05 : les routes journalisent pour de vrai ────────────────────────

def test_A04_wazuh_journalise_dans_la_chaine(ac, monkeypatch):
    vus = []
    monkeypatch.setattr(ac, 'journalise', lambda uid, action, conn=None: vus.append((uid, action)) or True)
    import routes.wazuh as wazuh
    wazuh._audit(7, 'restart', 'machine_id=3 code=0')
    assert vus == [(7, '[wazuh] restart - machine_id=3 code=0')]


@pytest.mark.accorde('can_manage_remote_users')
def test_A05_remove_user_keys_journalise_le_retrait(ac, monkeypatch, client, admin_headers, mock_cursor):
    import contextlib
    import routes.ssh as ssh
    vus = []
    monkeypatch.setattr(ac, 'journalise', lambda uid, action, conn=None: vus.append((uid, action)) or True)
    monkeypatch.setattr(ssh, 'ssh_session', lambda *a, **k: contextlib.nullcontext(object()))
    monkeypatch.setattr(ssh, 'execute_as_root', lambda *a, **k: ('removed=2\n', '', 0))
    monkeypatch.setattr(ssh, 'server_decrypt_password', lambda v: 'x')
    mock_cursor._results = [{'id': 3, 'name': 'srv-test', 'ip': '192.0.2.3', 'port': 22, 'user': 'admin',
                             'password': 'p', 'root_password': 'r', 'service_account_deployed': 0,
                             'fingerprint_sha256': 'SHA256:x'}]

    r = client.post('/remove_user_keys', headers=admin_headers,
                    json={'machine_id': 3, 'username': 'alice', 'mode': 'all', 'force': True})

    assert r.status_code == 200, r.get_json()
    assert len(vus) == 1 and 'remove_user_keys' in vus[0][1] and 'alice@srv-test' in vus[0][1]
