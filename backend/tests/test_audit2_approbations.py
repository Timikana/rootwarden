"""
test_audit2_approbations.py - Audit n°2 : quatre-yeux (L2-04, L2-19, L2-20,
L2-31) et les tests qui ne prouvaient rien (RAPPORT-L2 §3 : L03, L05, D24, D25,
D36).

Ce qui est mesure ici l'est sur le CODE REEL : `gate()` et `chatops._decide`
tournent contre une base SQLite qui execute leurs requetes (`base_sqlite`), et
non contre un simulacre qui rend la meme ligne quoi qu'on lui demande. Un seul
cas ne peut pas etre rejoue ainsi : la course de L2-04, qui exige deux lectures
AVANT la premiere ecriture. Il a son propre double, `BaseEnCourse`, qui fige la
lecture et applique l'ecriture a l'etat vivant — exactement ce que voient deux
transactions concurrentes.
"""
import json
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest

import approvals
import chatops
from config import Config
from tests.base_sqlite import BaseSqlite
from tests.conftest import UTILISATEUR_ID

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module au compte role 2 (ADMIN_ID).
pytestmark = pytest.mark.accorde('can_admin_portal')


DDL = """
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, role_id INTEGER, active INTEGER);
CREATE TABLE permissions (user_id INTEGER PRIMARY KEY, can_admin_portal INTEGER DEFAULT 0);
CREATE TABLE temporary_permissions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER,
    permission TEXT, expires_at TEXT);
CREATE TABLE approval_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, action_type TEXT,
    machine_id INTEGER, target TEXT DEFAULT '', payload TEXT, status TEXT DEFAULT 'pending',
    requested_by INTEGER, approved_by INTEGER, decision_reason TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP, decided_at TEXT, expires_at TEXT);
"""


@pytest.fixture
def approbation_active():
    ancien = Config.APPROVAL_ENABLED
    Config.APPROVAL_ENABLED = True
    yield
    Config.APPROVAL_ENABLED = ancien


@pytest.fixture
def base(monkeypatch):
    b = BaseSqlite(DDL)
    monkeypatch.setattr(approvals, '_conn', b.connexion)
    monkeypatch.setattr(chatops, '_conn', b.connexion)
    return b


def _approuvee(base, payload, echeance=None, demandeur=1):
    base.ecrit("INSERT INTO approval_requests (action_type, machine_id, target, payload, "
               "status, requested_by, approved_by, expires_at) "
               "VALUES ('reboot_server', 5, 'reboot', ?, 'approved', ?, 2, ?)",
               (json.dumps(payload), demandeur,
                echeance or datetime.now() + timedelta(hours=1)))


# ═════════════════════════════════════════════════════════════════════════════
# L2-04 : une approbation ne sert qu'une fois, meme en concurrence
# ═════════════════════════════════════════════════════════════════════════════

class BaseEnCourse:
    """Deux appels concurrents LISENT la meme ligne `approved` avant que l'un
    d'eux n'ecrive : la lecture est figee, l'ecriture porte sur l'etat vivant
    et respecte sa clause WHERE comme le ferait MySQL."""

    def __init__(self):
        self.vivant = {5: 'approved'}
        self.ligne = {'id': 5, 'payload': json.dumps({'delay_minutes': 0}),
                      'expires_at': datetime.now() + timedelta(hours=1)}
        self.insertions = 0

    def connexion(self):
        base = self

        class _Cur:
            rowcount = 0
            lastrowid = 77

            def execute(self, sql, params=None):
                self._s = ' '.join(sql.split()).lower()
                self._p = tuple(params or ())
                self.rowcount = 0
                if self._s.startswith("update approval_requests set status='executed'"):
                    rid = self._p[0]
                    if "and status='approved'" in self._s and base.vivant.get(rid) != 'approved':
                        return
                    base.vivant[rid] = 'executed'
                    self.rowcount = 1
                elif self._s.startswith('insert into approval_requests'):
                    base.insertions += 1
                    self.rowcount = 1

            def fetchall(self):
                # La LECTURE est figee : les deux appels voient la ligne
                # `approved`, comme deux transactions lancees ensemble.
                if (self._s.startswith('select') and 'from approval_requests' in self._s
                        and self._p and self._p[-1] == 'approved'):
                    return [dict(base.ligne)]
                return []

            def fetchone(self):
                return {'n': 1}

        class _Conn:
            def cursor(self, dictionary=False):
                return _Cur()

            def commit(self):
                pass

            def close(self):
                pass

        return _Conn()


class TestUneApprobationNeSertQuUneFois:

    def test_deux_consommations_concurrentes_une_seule_autorisee(self, approbation_active,
                                                                monkeypatch):
        course = BaseEnCourse()
        monkeypatch.setattr(approvals, '_conn', course.connexion)

        premier = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)
        second = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                requested_by=1, role=2)

        # Temoin : le premier consomme l'approbation, et elle l'est.
        assert premier is None
        assert course.vivant[5] == 'executed'
        # Le second, qui avait LU la meme ligne `approved`, n'est pas autorise :
        # sa tentative devient une nouvelle demande, soumise a un second regard.
        assert second is not None, "une approbation unique a autorise deux gestes"
        assert second['status'] == 'created'
        assert course.insertions == 1

    def test_sequentiel_sur_la_vraie_requete(self, approbation_active, base):
        """Le meme contrat sur les requetes reelles : la seconde consommation
        d'une approbation deja executee est refusee."""
        _approuvee(base, {'delay_minutes': 0})

        assert approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                              requested_by=1, role=2) is None
        second = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                requested_by=1, role=2)

        assert second is not None and second['status'] == 'created'
        statuts = [r['status'] for r in base.lit("SELECT status FROM approval_requests ORDER BY id")]
        assert statuts == ['executed', 'pending']


# ═════════════════════════════════════════════════════════════════════════════
# L2-31 : la purge compare a l'horloge qui a ECRIT l'echeance
# ═════════════════════════════════════════════════════════════════════════════

class TestDeuxHorloges:

    def test_une_base_en_avance_ne_perime_pas_une_approbation_valide(self, approbation_active,
                                                                    base):
        """L'horloge de la base a trois heures d'avance (fuseau different) ;
        l'approbation expire dans une heure selon l'horloge qui l'a ecrite."""
        base.decalage = timedelta(hours=3)
        _approuvee(base, {'delay_minutes': 0})

        verdict = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)

        assert verdict is None, "la purge a lu l'horloge de la base, pas celle de l'echeance"

    def test_temoin_une_approbation_perimee_est_purgee(self, approbation_active, base):
        _approuvee(base, {'delay_minutes': 0},
                   echeance=datetime.now() - timedelta(minutes=5))

        verdict = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)

        assert verdict is not None
        assert base.lit("SELECT status FROM approval_requests WHERE id = 1")[0]['status'] == 'expired'


# ═════════════════════════════════════════════════════════════════════════════
# L2-19 : le decompte des approbateurs suit la regle de la route d'approbation
# ═════════════════════════════════════════════════════════════════════════════

def _compte(base, demandeur=1):
    conn = base.connexion()
    return approvals._compte_approbateurs_eligibles(conn.cursor(dictionary=True), demandeur)


class TestDecompteDesApprobateurs:

    def test_un_role_1_porteur_de_la_permission_n_est_pas_compte(self, base):
        base.ecrit("INSERT INTO users VALUES (9, 'op', 1, 1)")
        base.ecrit("INSERT INTO permissions VALUES (9, 1)")
        assert _compte(base) == 0

    def test_temoin_un_role_2_porteur_est_compte(self, base):
        base.ecrit("INSERT INTO users VALUES (9, 'adm', 2, 1)")
        base.ecrit("INSERT INTO permissions VALUES (9, 1)")
        assert _compte(base) == 1

    def test_un_octroi_temporaire_valide_compte(self, base):
        base.ecrit("INSERT INTO users VALUES (9, 'adm', 2, 1)")
        base.ecrit("INSERT INTO permissions VALUES (9, 0)")
        base.ecrit("INSERT INTO temporary_permissions (user_id, permission, expires_at) "
                   "VALUES (9, 'can_admin_portal', ?)", (datetime.now() + timedelta(hours=2),))
        assert _compte(base) == 1

    def test_un_octroi_temporaire_expire_ne_compte_pas(self, base):
        base.ecrit("INSERT INTO users VALUES (9, 'adm', 2, 1)")
        base.ecrit("INSERT INTO temporary_permissions (user_id, permission, expires_at) "
                   "VALUES (9, 'can_admin_portal', ?)", (datetime.now() - timedelta(hours=2),))
        assert _compte(base) == 0

    def test_un_role_3_sans_permission_est_compte(self, base):
        base.ecrit("INSERT INTO users VALUES (9, 'sup', 3, 1)")
        assert _compte(base) == 1

    def test_le_demandeur_ne_se_compte_pas(self, base):
        base.ecrit("INSERT INTO users VALUES (1, 'sup', 3, 1)")
        assert _compte(base, demandeur=1) == 0


# ═════════════════════════════════════════════════════════════════════════════
# L03 : le quatre-yeux du chat, sur le VRAI `_decide`
# ═════════════════════════════════════════════════════════════════════════════

class TestQuatreYeuxDuChat:

    def _demande(self, base, demandeur=7):
        base.ecrit("INSERT INTO approval_requests (action_type, machine_id, target, payload, "
                   "status, requested_by, expires_at) VALUES "
                   "('reboot_server', 5, 'reboot', '{}', 'pending', ?, ?)",
                   (demandeur, datetime.now() + timedelta(hours=1)))

    def test_le_demandeur_ne_peut_pas_approuver_sa_propre_demande(self, base):
        self._demande(base, demandeur=7)

        texte = chatops._decide('1', 'approved', 7, 2)

        assert '4-eyes' in texte
        assert base.lit("SELECT status FROM approval_requests")[0]['status'] == 'pending'

    def test_temoin_un_autre_administrateur_approuve(self, base):
        self._demande(base, demandeur=7)

        texte = chatops._decide('1', 'approved', 8, 2)

        assert 'approuvee' in texte
        ligne = base.lit("SELECT status, approved_by FROM approval_requests")[0]
        assert ligne == {'status': 'approved', 'approved_by': 8}

    def test_le_demandeur_peut_rejeter_sa_propre_demande(self, base):
        """La regle porte sur l'APPROBATION : retirer sa demande reste permis."""
        self._demande(base, demandeur=7)

        chatops._decide('1', 'rejected', 7, 2)

        assert base.lit("SELECT status FROM approval_requests")[0]['status'] == 'rejected'


# ═════════════════════════════════════════════════════════════════════════════
# L05 et L2-20 : une seule variable change — le role, ou la permission
# ═════════════════════════════════════════════════════════════════════════════

class TestGardesDuChat:

    @pytest.mark.parametrize('role, attendu', [(1, False), (2, True)])
    def test_peut_decider_role_avec_la_permission(self, role, attendu, monkeypatch):
        """La permission est ACQUISE dans les deux cas : seul le role change."""
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)
        assert chatops.peut_decider(7, role) is attendu

    @pytest.fixture
    def lectures(self, monkeypatch):
        monkeypatch.setattr(chatops, '_list_pending', lambda: 'LISTE')
        monkeypatch.setattr(chatops, '_fleet_status', lambda: 'ETAT')

    @pytest.mark.parametrize('commande', ['approvals', 'status'])
    def test_un_role_1_porteur_de_la_permission_ne_lit_pas(self, commande, lectures,
                                                           monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (5, 1, 'op'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)

        texte = chatops.dispatch(commande, 'Uop')

        assert texte not in ('LISTE', 'ETAT')
        assert 'insuffisant' in texte.lower()

    @pytest.mark.parametrize('commande, attendu', [('approvals', 'LISTE'), ('status', 'ETAT')])
    def test_temoin_un_role_2_porteur_lit(self, commande, attendu, lectures, monkeypatch):
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'adm'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: True)

        assert chatops.dispatch(commande, 'Uadm') == attendu

    def test_un_role_2_sans_permission_ne_lit_pas_les_demandes(self, lectures, monkeypatch):
        """Meme regle que `GET /approvals` : role 2 ET `can_admin_portal`."""
        monkeypatch.setattr(chatops, 'resolve_user', lambda cu, p='slack': (7, 2, 'adm'))
        monkeypatch.setattr(chatops, '_a_la_permission_d_approbation', lambda uid: False)

        assert chatops.dispatch('approvals', 'Uadm') != 'LISTE'


# ═════════════════════════════════════════════════════════════════════════════
# D24, D25, D36 : les routes web d'approbation, une variable a la fois
# ═════════════════════════════════════════════════════════════════════════════

ROUTES_WEB = [('GET', '/approvals'), ('POST', '/approvals/3/approve'),
              ('POST', '/approvals/3/reject'), ('GET', '/approvals/stats')]


def _sans_permission(mock_db, nom):
    curseur = mock_db._cursor
    original = curseur.fetchone

    def fetchone():
        ligne = original()
        if 'from permissions' in curseur._last_query and isinstance(ligne, dict):
            ligne = {**ligne, nom: 0}
        return ligne
    curseur.fetchone = fetchone


def _appelle(client, api_headers, methode, chemin, uid, role):
    r = client.open(chemin, method=methode, json={} if methode == 'POST' else None,
                    headers={**api_headers, 'X-User-ID': str(uid), 'X-User-Role': str(role)})
    corps = r.get_json(silent=True) or {}
    return r.status_code, corps.get('message')


@pytest.mark.parametrize('methode, chemin', ROUTES_WEB)
def test_role_2_sans_can_admin_portal_refuse(methode, chemin, client, api_headers, mock_db):
    _sans_permission(mock_db, 'can_admin_portal')
    assert _appelle(client, api_headers, methode, chemin, 1, 2) == (403, 'Permission insuffisante')


@pytest.mark.accorde('can_admin_portal', a=UTILISATEUR_ID)
@pytest.mark.parametrize('methode, chemin', ROUTES_WEB)
def test_role_1_avec_can_admin_portal_refuse(methode, chemin, client, api_headers, mock_db):
    assert _appelle(client, api_headers, methode, chemin, 10, 1) == (403, 'Permission insuffisante')


@pytest.mark.parametrize('methode, chemin', ROUTES_WEB)
def test_temoin_role_2_avec_can_admin_portal_passe_la_garde(methode, chemin, client,
                                                             api_headers, mock_db):
    statut, message = _appelle(client, api_headers, methode, chemin, 1, 2)
    assert not (statut == 403 and message == 'Permission insuffisante')


def test_route_web_le_demandeur_ne_peut_pas_approuver(client, api_headers, mock_db):
    """La regle 4-eyes de la route web, sur la vraie requete : le compte 1
    (role 2, porteur de la permission) approuve SA demande -> refus."""
    b = BaseSqlite(DDL)
    b.ecrit("INSERT INTO approval_requests (action_type, machine_id, target, payload, status, "
            "requested_by, expires_at) VALUES ('reboot_server', 5, 'reboot', '{}', 'pending', ?, ?)",
            (1, datetime.now() + timedelta(hours=1)))
    import routes.approvals as ra
    with patch.object(ra, 'get_db_connection', b.connexion):
        refuse = _appelle(client, api_headers, 'POST', '/approvals/1/approve', 1, 2)
        assert refuse[0] == 403 and '4-eyes' in refuse[1]
        assert b.lit("SELECT status FROM approval_requests")[0]['status'] == 'pending'
        # Temoin : le compte 2 (un autre administrateur) approuve.
        accepte = client.post('/approvals/1/approve', json={},
                              headers={**api_headers, 'X-User-ID': '2', 'X-User-Role': '3'})
        assert accepte.get_json()['success'] is True
        assert b.lit("SELECT status FROM approval_requests")[0]['status'] == 'approved'
