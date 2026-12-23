"""
test_tickets.py - Ticketing ITSM (v1.33) : gating de role + dedup (source, ref, machine_id).

Sans provider configure (TICKETING_ENABLED off), un ticket est trace en 'local'.
La dedup evite de recreer un ticket pour un finding deja pousse.
"""
import pytest

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_admin_portal` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_admin_portal')


class TestTicketGating:
    def test_post_refuse_role1(self, client, user_headers, mock_db):
        resp = client.post('/tickets', headers=user_headers,
                           json={'summary': 'x', 'description': 'y'})
        assert resp.status_code == 403

    def test_post_summary_requis(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.post('/tickets', headers=admin_headers, json={'source': 'manual'})
        assert resp.status_code == 400

    def test_get_liste_ok(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.get('/tickets', headers=admin_headers)
        assert resp.status_code == 200
        assert resp.get_json()['success'] is True


class TestTicketDedup:
    def test_dedup_hit_retourne_existant(self, client, admin_headers, mock_cursor):
        # un ticket existe deja pour (source, ref, machine_id) -> deduped, pas de creation
        mock_cursor._results = [{'id': 42, 'provider': 'jira'}]
        resp = client.post('/tickets', headers=admin_headers,
                           json={'source': 'cve', 'ref': 'CVE-2026-1', 'machine_id': 2,
                                 'summary': 'CVE-2026-1'})
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['deduped'] is True
        assert data['id'] == 42
        assert data['provider'] == 'jira'

    def test_dedup_miss_cree_ticket_local(self, client, admin_headers, mock_cursor):
        # aucun ticket existant + provider desactive -> ticket 'local', deduped=False
        mock_cursor._results = []
        resp = client.post('/tickets', headers=admin_headers,
                           json={'source': 'cve', 'ref': 'CVE-2026-2', 'machine_id': 2,
                                 'summary': 'CVE-2026-2'})
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['deduped'] is False
        assert data['provider'] == 'local'

    def test_source_cve_summary_auto(self, client, admin_headers, mock_cursor):
        # source=cve + ref sans summary -> summary genere automatiquement (pas de 400)
        mock_cursor._results = []
        resp = client.post('/tickets', headers=admin_headers,
                           json={'source': 'cve', 'ref': 'CVE-2026-3', 'machine_id': 2})
        assert resp.status_code == 200


# ── Audit n°3, P4-18 : un repli local se dit, et se retente ─────────────────

class TestRepliLocal:
    DDL = """CREATE TABLE tickets (id INTEGER PRIMARY KEY, source TEXT, ref TEXT, machine_id INT, provider TEXT,
        external_id TEXT, external_url TEXT, summary TEXT, created_by INT);"""

    @pytest.fixture
    def itsm(self, monkeypatch, mock_db):
        """Une vraie table, et un fournisseur dont le test regle l'etat."""
        import types

        import routes.tickets as rt
        import ticketing
        from tests.base_sqlite import BaseSqlite
        base = BaseSqlite(self.DDL)
        etat = types.SimpleNamespace(actif=True, en_panne=False, recus=[], base=base)

        def cree(resume, description):
            if etat.en_panne:
                raise ticketing.TicketError('HTTP 503')
            etat.recus.append(resume)
            return 'jira', f'OPS-{len(etat.recus)}', 'https://itsm.example.com/OPS'
        monkeypatch.setattr(rt, 'get_db_connection', base.connexion)
        monkeypatch.setattr(ticketing, 'is_enabled', lambda: etat.actif)
        monkeypatch.setattr(ticketing, 'create_ticket', cree)
        return etat

    CORPS = {'source': 'cve', 'ref': 'CVE-2024-1111', 'machine_id': 2, 'summary': 's'}

    def _cree(self, client, headers):
        return client.post('/tickets', headers=headers, json=self.CORPS).get_json()

    def test_un_fournisseur_en_panne_se_dit_puis_le_ticket_part(self, client, admin_headers, itsm):
        itsm.en_panne = True
        r = self._cree(client, admin_headers)
        assert (r['provider'], r['repli'], r['deduped']) == ('local', True, False)
        r = self._cree(client, admin_headers)
        assert (r['repli'], r['deduped'], r['transmis']) == (True, True, False)

        itsm.en_panne = False
        r = self._cree(client, admin_headers)
        assert (r['provider'], r['repli'], r['transmis']) == ('jira', False, True)
        assert self._cree(client, admin_headers)['transmis'] is False
        assert itsm.recus == ['s'], 'transmis une seule fois'
        lignes = itsm.base.lit('SELECT provider, external_id FROM tickets')
        assert lignes == [{'provider': 'jira', 'external_id': 'OPS-1'}]

    def test_temoin_sans_fournisseur_un_ticket_local_n_est_pas_un_repli(self, client, admin_headers, itsm):
        itsm.actif = False
        r = self._cree(client, admin_headers)
        assert (r['provider'], r['repli'], r['deduped']) == ('local', False, False)
        r = self._cree(client, admin_headers)
        assert (r['repli'], r['deduped'], r['transmis']) == (False, True, False)

    def test_apres_un_echec_le_fournisseur_n_est_plus_sollicite(self, itsm):
        from routes.tickets import create_or_get_ticket
        r = create_or_get_ticket('cve', 'CVE-2024-2', 2, 's', 'd', None, distant=False)
        assert r['repli'] is True and itsm.recus == []
