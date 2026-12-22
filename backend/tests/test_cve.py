"""
test_cve.py - Tests des routes CVE (scan, results, history, whitelist, schedules, remediation).
"""

import json
import pytest
from unittest.mock import patch, MagicMock

from tests.conftest import UTILISATEUR_ID

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_scan_cve` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_scan_cve')


class TestCveTrends:
    """GET /cve_trends - tendances CVE 30 jours."""

    def test_cve_trends_success(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.get('/cve_trends', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True
        assert isinstance(data['trends'], list)

    def test_cve_trends_no_api_key(self, client):
        resp = client.get('/cve_trends')
        assert resp.status_code == 401


class TestCveScan:
    """POST /cve_scan - scan CVE sur un serveur."""

    def test_cve_scan_no_api_key(self, client):
        resp = client.post('/cve_scan', json={'machine_id': 1})
        assert resp.status_code == 401

    def test_cve_scan_missing_machine_id(self, client, admin_headers, mock_db):
        resp = client.post('/cve_scan', headers=admin_headers, json={})
        assert resp.status_code == 400

    def test_cve_scan_all_no_api_key(self, client):
        resp = client.post('/cve_scan_all', json={})
        assert resp.status_code == 401

    def test_cve_scan_rate_limit_60s(self, client, admin_headers, mock_cursor):
        """Patch A04-INSEC-N2 : 60s min entre 2 scans par utilisateur -> 429.

        Audit n°2, L3-09 : le dernier passage est lu en BASE (`backend_rate_limits`),
        partage par les quatre workers ; la memoire du processus n'est plus qu'un repli."""
        import time as _t
        mock_cursor._results = [{'dernier_at': _t.time()}]   # user 1 vient de scanner
        resp = client.post('/cve_scan', headers=admin_headers, json={'machine_id': 1})
        assert resp.status_code == 429
        assert 'patientez' in (resp.get_json() or {}).get('message', '').lower()

    def test_cve_scan_throttle_expire(self, client, admin_headers, mock_cursor):
        """Un dernier scan il y a > 60s ne doit PAS declencher le throttle (pas de 429)."""
        import time as _t
        from unittest.mock import patch as _patch
        mock_cursor._results = [{'dernier_at': _t.time() - 120}]   # il y a 2 min
        with _patch('routes.cve._stream_cve_scan', return_value=iter(())):
            resp = client.post('/cve_scan', headers=admin_headers, json={'machine_id': 1})
        assert resp.status_code != 429, "un scan vieux de 2 min ne doit pas etre throttle"


class TestCveResults:
    """GET /cve_results - resultats du dernier scan."""

    def test_cve_results_no_api_key(self, client):
        resp = client.get('/cve_results?machine_id=1')
        assert resp.status_code == 401

    def test_cve_results_missing_machine_id(self, client, admin_headers, mock_db):
        resp = client.get('/cve_results', headers=admin_headers)
        assert resp.status_code == 400

    def test_cve_results_success(self, client, admin_headers, mock_db):
        # Le vrai cve_scanner.get_last_scan_results lit la base simulee (vide).
        resp = client.get('/cve_results?machine_id=1', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True


class TestCveHistory:
    """GET /cve_history - historique des scans."""

    def test_cve_history_no_api_key(self, client):
        resp = client.get('/cve_history?machine_id=1')
        assert resp.status_code == 401

    def test_cve_history_missing_machine_id(self, client, admin_headers, mock_db):
        resp = client.get('/cve_history', headers=admin_headers)
        assert resp.status_code == 400

    def test_cve_history_success(self, client, admin_headers, mock_db):
        # Le vrai cve_scanner.get_scan_history lit la base simulee (vide).
        resp = client.get('/cve_history?machine_id=1', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True


class TestCveCompare:
    """GET /cve_compare - comparaison de 2 scans."""

    def test_cve_compare_no_api_key(self, client):
        resp = client.get('/cve_compare?machine_id=1')
        assert resp.status_code == 401

    def test_cve_compare_missing_machine_id(self, client, admin_headers, mock_db):
        resp = client.get('/cve_compare', headers=admin_headers)
        assert resp.status_code == 400

    def test_cve_compare_not_enough_scans(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []  # Pas assez de scans
        resp = client.get('/cve_compare?machine_id=1', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is False


class TestCveTestConnection:
    """GET /cve_test_connection - test connectivite OpenCVE."""

    def test_cve_test_connection_no_api_key(self, client):
        resp = client.get('/cve_test_connection')
        assert resp.status_code == 401

    def test_cve_test_connection_success(self, client, admin_headers, mock_db, monkeypatch):
        import routes.cve
        mock_client = MagicMock()
        mock_client.test_connection.return_value = (True, 'OK')
        monkeypatch.setattr(routes.cve, 'get_opencve_client', lambda: mock_client)
        resp = client.get('/cve_test_connection', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True


class TestCveSchedules:
    """CRUD /cve_schedules - planification des scans CVE."""

    def test_list_schedules(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.get('/cve_schedules', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True
        assert isinstance(data['schedules'], list)

    def test_list_schedules_no_api_key(self, client):
        resp = client.get('/cve_schedules')
        assert resp.status_code == 401

    def test_create_schedule_missing_name(self, client, admin_headers, mock_db):
        resp = client.post('/cve_schedules', headers=admin_headers, json={})
        assert resp.status_code == 400

    def test_create_schedule_success(self, client, admin_headers, mock_db):
        # ⚠ UNE PORTEE EXPLICITE EST DESORMAIS EXIGEE (2026-09-04, `1d99a23`).
        # Ce test postait un corps SANS `target_type` et passait grace au repli
        # implicite vers `'all'`. Le repli est retire : une planification ne peut
        # plus viser tout le parc par omission. Le corps porte donc sa portee —
        # ce que la nouvelle regle demande de tout appelant.
        resp = client.post('/cve_schedules', headers=admin_headers, json={
            'name': 'Scan nightly', 'cron_expression': '0 3 * * *', 'min_cvss': 7.0,
            'target_type': 'tag', 'target_value': 'production'
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True

    def test_delete_schedule(self, client, admin_headers, mock_db):
        resp = client.delete('/cve_schedules/1', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True

    def test_update_schedule_not_found(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.put('/cve_schedules/999', headers=admin_headers, json={'name': 'Updated'})
        assert resp.status_code == 404

    def test_update_schedule_success(self, client, admin_headers, mock_cursor):
        mock_cursor._results = [{'id': 1, 'name': 'Old'}]
        resp = client.put('/cve_schedules/1', headers=admin_headers, json={'name': 'Updated'})
        assert resp.status_code == 200


class TestCveWhitelist:
    """CRUD /cve_whitelist - gestion des faux positifs."""

    def test_list_whitelist(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.get('/cve_whitelist', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True

    def test_list_whitelist_no_api_key(self, client):
        resp = client.get('/cve_whitelist')
        assert resp.status_code == 401

    def test_add_whitelist_success(self, client, admin_headers, mock_db):
        resp = client.post('/cve_whitelist', headers=admin_headers, json={
            'cve_id': 'CVE-2024-12345', 'reason': 'Faux positif confirme'
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True

    def test_add_whitelist_missing_fields(self, client, admin_headers, mock_db):
        resp = client.post('/cve_whitelist', headers=admin_headers, json={})
        assert resp.status_code == 400

    def test_delete_whitelist(self, client, admin_headers, mock_db):
        resp = client.delete('/cve_whitelist/1', headers=admin_headers)
        assert resp.status_code == 200


class TestCveRemediation:
    """CRUD /cve_remediation - plan de remediation."""

    def test_list_remediation(self, client, admin_headers, mock_cursor):
        mock_cursor._results = []
        resp = client.get('/cve_remediation', headers=admin_headers)
        assert resp.status_code == 200
        data = resp.get_json()
        assert data['success'] is True

    def test_list_remediation_no_api_key(self, client):
        resp = client.get('/cve_remediation')
        assert resp.status_code == 401

    def test_create_remediation_success(self, client, admin_headers, mock_db):
        resp = client.post('/cve_remediation', headers=admin_headers, json={
            'cve_id': 'CVE-2024-12345', 'machine_id': 1, 'status': 'open'
        })
        assert resp.status_code == 200

    def test_create_remediation_missing_fields(self, client, admin_headers, mock_db):
        resp = client.post('/cve_remediation', headers=admin_headers, json={})
        assert resp.status_code == 400

    def test_remediation_stats(self, client, admin_headers, mock_cursor):
        # Ne PAS clobber fetchone : get_current_user (DB-verified depuis v1.21) fait
        # d'abord un SELECT ... FROM users que le MockCursor reconnait. On passe les
        # stats via _results (fetchall = by-status ; fetchone overdue = _results[0]).
        mock_cursor._results = [{'status': 'open', 'cnt': 3}]
        resp = client.get('/cve_remediation/stats', headers=admin_headers)
        assert resp.status_code == 200

    def test_remediation_stats_no_api_key(self, client):
        resp = client.get('/cve_remediation/stats')
        assert resp.status_code == 401


class TestCveReprioritizeNeDetruitPas:
    """`/cve_reprioritize` ne doit pas ecraser l'enrichissement qu'il n'a pas pu lire.

    `enrich_findings` rattrape lui-meme les echecs EPSS et KEV et rend
    normalement, si bien que la branche 503 de la route etait inatteignable pour
    une panne reseau. L'UPDATE ecrivait alors `kev = 0` pour TOUS les findings et
    `epss_score` a NULL — un clic pendant une coupure vers CISA effacait le
    drapeau des CVE reellement exploitees, et l'ecran affichait
    « Re-priorisation terminee ».
    """

    def _prepare(self, mock_cursor):
        """Un scan complet ET un finding, dans UNE SEULE ligne.

        Le curseur factice rend `_results[0]` pour `fetchone` et la liste ENTIERE
        pour `fetchall` : deux formes de lignes ne peuvent donc pas cohabiter. Une
        ligne portant a la fois `id` (lu comme le scan) et `cve_id`/`cvss_score`
        (lus comme le finding) satisfait les deux lectures.
        """
        mock_cursor._results = [
            {'id': 42, 'cve_id': 'CVE-2024-0001', 'cvss_score': 9.8},
        ]

    def test_refuse_d_ecrire_quand_kev_est_indisponible(self, client, admin_headers, mock_cursor):
        self._prepare(mock_cursor)
        faux = {'epss': 0, 'kev': 0, 'epss_echoue': False, 'kev_echoue': True}
        with patch('cve_enrich.enrich_findings', return_value=faux):
            resp = client.post('/cve_reprioritize', headers=admin_headers,
                               json={'machine_id': 1})
        assert resp.status_code == 503
        assert 'KEV' in resp.get_json()['message']
        # ET RIEN N'A ETE ECRIT : la derniere requete n'est pas un UPDATE des
        # findings. Un 503 qui aurait quand meme ecrit ne vaudrait rien.
        assert 'update cve_findings' not in mock_cursor._last_query

    def test_refuse_d_ecrire_quand_epss_est_indisponible(self, client, admin_headers, mock_cursor):
        self._prepare(mock_cursor)
        faux = {'epss': 0, 'kev': 0, 'epss_echoue': True, 'kev_echoue': False}
        with patch('cve_enrich.enrich_findings', return_value=faux):
            resp = client.post('/cve_reprioritize', headers=admin_headers,
                               json={'machine_id': 1})
        assert resp.status_code == 503
        assert 'EPSS' in resp.get_json()['message']
        assert 'update cve_findings' not in mock_cursor._last_query

    def test_ecrit_normalement_quand_l_enrichissement_a_reussi(self, client, admin_headers, mock_cursor):
        """Le chemin nominal doit rester intact : le refus ne doit pas tout bloquer."""
        self._prepare(mock_cursor)
        bon = {'epss': 1, 'kev': 1, 'epss_echoue': False, 'kev_echoue': False}
        with patch('cve_enrich.enrich_findings', return_value=bon):
            resp = client.post('/cve_reprioritize', headers=admin_headers,
                               json={'machine_id': 1})
        assert resp.status_code == 200
        assert resp.get_json()['success'] is True

    def test_reprioritize_exige_la_permission(self, client, mock_cursor, api_headers):
        """La seule ECRITURE du module qui n'avait ni role ni permission.

        Un role 1 disposant d'une machine attribuee pouvait reecrire les six
        colonnes d'enrichissement de tous les findings du dernier scan — alors que
        la page qui porte le bouton exige `can_scan_cve` depuis toujours. La garde
        protegeait la page, pas la requete.

        On simule un compte SANS la permission : `role_id < 3` et un jeu de
        permissions vide.
        """
        self._prepare(mock_cursor)
        with patch('routes.helpers.get_current_user', return_value=(10, 1)), \
             patch('routes.helpers.get_user_permissions', return_value={}):
            resp = client.post('/cve_reprioritize', headers=api_headers,
                               json={'machine_id': 1})
        assert resp.status_code == 403
        # Et rien n'a ete ecrit : un 403 qui aurait quand meme reecrit les
        # findings ne prouverait rien.
        assert 'update cve_findings' not in mock_cursor._last_query


@pytest.mark.accorde('can_scan_cve', a=UTILISATEUR_ID, machines=[1])
class TestRequireMachineAccessLitToutesLesSources:
    """Le garde d'acces doit controler TOUTE machine presente dans la requete.

    L'ancienne resolution enchainait les sources par `or` et gardait la PREMIERE
    trouvee -- le corps JSON avant la query string. Or `cve_results`,
    `cve_history` et `cve_compare` lisent EXCLUSIVEMENT `request.args`. Un GET
    portant un corps avec une machine autorisee et une query avec celle d'autrui
    faisait donc autoriser l'une et servir l'autre. Flask parse le corps d'un GET
    des que le `Content-Type` est `application/json`.

    Le compte role 1 du banc porte `can_scan_cve` et la SEULE machine 1, en base
    simulee : c'est le VRAI `check_machine_access` qui decide (il etait remplace
    par un simulacre ici, si bien que le retirer de la route ne rougissait rien).
    """

    # Audit 2026-11-24, FRT-4 : `/cve_results` exige desormais `can_scan_cve`.
    # Un appel SANS identite (`api_headers`, role 0) serait refuse par la
    # PERMISSION avant d'atteindre le garde machine : ces tests ne mesureraient
    # plus ce qu'ils nomment. Ils passent donc sous un role 1 porteur de la
    # permission — le cas reel que la borne par machine protege — et le refus
    # attendu est NOMME par son message.
    def test_refuse_quand_la_query_porte_une_machine_interdite(self, client, user_headers, mock_cursor):
        """LE CONTOURNEMENT : corps autorise, query interdite."""
        mock_cursor._results = []
        resp = client.get('/cve_results?machine_id=99', headers=user_headers,
                          json={'machine_id': 1})
        assert resp.status_code == 403
        assert resp.get_json()['message'] == 'Acces refuse a cette machine'

    def test_refuse_quand_le_corps_porte_une_machine_interdite(self, client, user_headers, mock_cursor):
        """Et la symetrie : query autorisee, corps interdit. Les deux comptent."""
        mock_cursor._results = []
        resp = client.get('/cve_results?machine_id=1', headers=user_headers,
                          json={'machine_id': 99})
        assert resp.status_code == 403
        assert resp.get_json()['message'] == 'Acces refuse a cette machine'

    def test_autorise_une_source_unique_legitime(self, client, user_headers, mock_cursor):
        """Non-regression : un appel normal n'a qu'une source, et il passe."""
        mock_cursor._results = []
        resp = client.get('/cve_results?machine_id=1', headers=user_headers)
        assert resp.status_code != 403

    @pytest.mark.parametrize('mid, attendu', [(99, 403), (1, 200)])
    def test_lit_l_identifiant_du_CHEMIN(self, mock_db, mid, attendu):
        """`/supervision/machines/<mid>/profile` porte son id dans l'URL.

        Le decorateur ne regardait ni le chemin ni les `kwargs` : il ne trouvait
        donc aucun identifiant et laissait tout passer.

        Mesure sur une route minimale portant SEULEMENT `require_machine_access`
        et un parametre de chemin : les routes reelles a chemin exigent le role 2,
        qui a acces a tout, si bien qu'un refus y viendrait du ROLE (l'ancienne
        version de ce test, en `api_headers`, etait refusee par `require_role`
        et ne mesurait donc pas le chemin). Temoin : la machine autorisee passe.
        """
        from flask import Flask
        from routes.helpers import require_machine_access
        app_min = Flask('chemin')

        @app_min.route('/x/<int:mid>')
        @require_machine_access
        def vue(mid):
            return 'ok'

        resp = app_min.test_client().get(f'/x/{mid}', headers={'X-User-ID': str(UTILISATEUR_ID)})
        assert resp.status_code == attendu


class TestWhitelistAttributionNonFalsifiable:
    """Blanchir une CVE est une decision qui s'assume : elle doit porter le nom de
    qui l'a prise.

    Avant : `whitelisted_by = (data.get('whitelisted_by') or 'admin').strip()`.
    Le client choisissait donc le nom sous lequel l'acceptation de risque etait
    signee — n'importe quel nom, ou « admin » par defaut s'il omettait le champ.
    """

    def test_le_nom_envoye_par_le_client_est_ignore(self, client, admin_headers, mock_cursor):
        mock_cursor._results = [{'name': 'rw-test-admin'}]
        resp = client.post('/cve_whitelist', headers=admin_headers, json={
            'cve_id': 'CVE-2024-0002', 'reason': 'faux positif',
            'whitelisted_by': 'quelqun-dautre',
        })
        assert resp.status_code == 200
        params = mock_cursor._last_params or ()
        assert 'quelqun-dautre' not in params, (
            "le nom fourni par le client a ete persiste")

    def test_l_auteur_vient_de_la_session(self, client, admin_headers, mock_cursor):
        mock_cursor._results = [{'name': 'rw-test-admin'}]
        resp = client.post('/cve_whitelist', headers=admin_headers, json={
            'cve_id': 'CVE-2024-0003', 'reason': 'faux positif',
        })
        assert resp.status_code == 200
        # Plus de repli sur « admin » : c'est le compte reel, ou son identifiant.
        params = mock_cursor._last_params or ()
        assert 'admin' not in params or 'rw-test-admin' in params


class TestScanManuelExclutLesArchivees:
    """Le scan CVE manuel (cible ou tout le parc) ne lit jamais une machine archivee.

    Le chemin planifie les excluait deja ; le declenchement manuel les prenait
    toutes, et se connectait donc en SSH a des machines retirees du parc.
    """

    @staticmethod
    def _requetes(monkeypatch, machine_ids):
        import routes.cve as cve_mod
        vues = []

        class _Cur:
            def execute(self, sql, params=None):
                vues.append(' '.join(str(sql).split()))
            def fetchall(self):
                return []
            def fetchone(self):
                return None
            def close(self):
                pass

        class _Conn:
            def cursor(self, *a, **k):
                return _Cur()
            def close(self):
                pass
            def commit(self):
                pass

        monkeypatch.setattr(cve_mod, 'get_db_connection', lambda *a, **k: _Conn())
        list(cve_mod._stream_cve_scan(machine_ids, 7.0))
        return [q for q in vues if 'FROM machines' in q]

    @pytest.mark.parametrize('machine_ids', [[1, 2], []])
    def test_chaque_lecture_des_machines_ecarte_les_archivees(self, monkeypatch, machine_ids):
        requetes = self._requetes(monkeypatch, machine_ids)
        # Temoin : sans au moins une requete capturee, l'assertion suivante ne
        # mesurerait rien.
        assert requetes, 'aucune lecture de machines capturee'
        assert all("lifecycle_status != 'archived'" in q for q in requetes), requetes


class TestPlafondAntiFrequence:
    """Le plafond de 10 minutes vaut pour la creation, la modification et l'apercu.

    Deux contournements mesures : la modification n'appliquait aucune garde
    (`* * * * *` s'ecrivait par un PUT), et la creation ne comparait que les
    deux prochaines occurrences (`0,59 * * * *` passait selon la minute).
    """

    def _put(self, client, admin_headers, mock_cursor, corps):
        mock_cursor._results = [{'id': 1, 'name': 'Existante'}]
        resp = client.put('/cve_schedules/1', headers=admin_headers, json=corps)
        return resp, mock_cursor._last_query

    @pytest.mark.parametrize('expr', ['* * * * *', '0,59 * * * *', '*/5 * * * *', 'pas du cron', ''])
    def test_la_modification_refuse_et_n_ecrit_rien(self, client, admin_headers, mock_cursor, expr):
        resp, derniere = self._put(client, admin_headers, mock_cursor, {'cron_expression': expr})
        assert resp.status_code == 400, resp.get_json()
        assert 'update cve_scan_schedules' not in derniere

    def test_la_modification_accepte_une_frequence_raisonnable(self, client, admin_headers, mock_cursor):
        resp, derniere = self._put(client, admin_headers, mock_cursor, {'cron_expression': '0 4 * * *'})
        assert resp.status_code == 200
        assert 'update cve_scan_schedules' in derniere and 'next_run' in derniere

    @pytest.mark.parametrize('corps', [{'min_cvss': 999}, {'min_cvss': 'abc'}, {'min_cvss': -1}, {'name': '  '}])
    def test_la_modification_refuse_les_valeurs_hors_bornes(self, client, admin_headers, mock_cursor, corps):
        resp, derniere = self._put(client, admin_headers, mock_cursor, corps)
        assert resp.status_code == 400
        assert 'update cve_scan_schedules' not in derniere

    def test_la_creation_refuse_les_ecarts_alternes(self, client, admin_headers, mock_db):
        resp = client.post('/cve_schedules', headers=admin_headers, json={
            'name': 'Alterne', 'cron_expression': '0,59 * * * *', 'min_cvss': 7.0,
            'target_type': 'tag', 'target_value': 'production'})
        assert resp.status_code == 400

    def test_la_creation_refuse_un_cvss_non_numerique(self, client, admin_headers, mock_db):
        resp = client.post('/cve_schedules', headers=admin_headers, json={
            'name': 'X', 'cron_expression': '0 3 * * *', 'min_cvss': 'abc',
            'target_type': 'tag', 'target_value': 'production'})
        assert resp.status_code == 400

    def test_l_apercu_annonce_le_refus(self, client, admin_headers, mock_db):
        resp = client.get('/cron_preview?expr=0,59%20*%20*%20*%20*', headers=admin_headers)
        assert resp.get_json()['valid'] is False

    @pytest.mark.parametrize('expr,refus', [
        ('0 3 * * *', False),
        ('*/10 * * * *', False),
        ('0,30 * * * *', False),
        ('0,59 * * * *', True),            # passage d'heure
        ('0,59 0,23 * * *', True),         # passage de jour, 23:59 -> 00:00
        ('0,59 0,23 1,31 * *', True),      # passage de mois, 31 -> 1
        ('0,59 0,23 1,31 1,12 *', True),   # passage d'annee, decembre -> janvier
    ])
    def test_l_ecart_minimal_est_mesure_sur_tous_les_passages(self, expr, refus):
        from routes.cve import _refus_cron
        assert (_refus_cron(expr) is not None) is refus, expr
