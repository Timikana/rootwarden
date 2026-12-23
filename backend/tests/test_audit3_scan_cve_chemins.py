"""
test_audit3_scan_cve_chemins.py - Audit n°3 : un scan CVE a la demande, de groupe
ou planifie previent, compte et se verrouille PAREIL.

P4-05 : le courriel et les notifications ignoraient la liste blanche et l'etat
        incomplet, et affichaient « CVSS ? ».
P4-06 : le scan planifie ne prevenait personne.
P4-10 : le scan de groupe prenait un autre verrou, et finissait toujours en succes.

Le VRAI `scan_server` tourne ; seules la machine, la source CVE et les sorties
(courriel, table des notifications) sont simulees.
"""
import contextlib
import json
from unittest.mock import MagicMock

import pytest

import cve_scanner as cs
import mail_utils
import notify
import routes.cve as rc
import routes.groups as rg

MACHINE = {'id': 5, 'name': 'srv-prod', 'ip': '192.0.2.5', 'port': 22, 'user': 'u',
           'password': 'c', 'root_password': 'c', 'service_account_deployed': 0,
           'platform_key_deployed': 0, 'lifecycle_status': None}


class _Flux:
    def __init__(self, texte):
        self.texte = texte
        self.channel = MagicMock(recv_exit_status=MagicMock(return_value=0))

    def read(self):
        return self.texte.encode()


class _Ssh:
    def exec_command(self, cmd, timeout=None):
        return None, _Flux('openssl\t3.0.11-1\tinstalled\ncurl\t8.5.0-2\tinstalled\n'
                           if cmd.startswith('dpkg-query') else ''), _Flux('')


class _Base:
    """Rend la machine, et note les requetes."""

    def __init__(self):
        self.requetes, self.deja_vues = [], []

    def __call__(self, *a, **k):
        return self

    def cursor(self, *a, **k):
        base = self

        class _Cur:
            rowcount, lastrowid = 1, 99

            def execute(self, sql, params=None):
                sql = ' '.join(sql.split())
                base.requetes.append((sql, params))
                self.lignes = [{'cve_id': c} for c in base.deja_vues] if 'SELECT DISTINCT f.cve_id' in sql else [
                    dict(MACHINE)] if 'FROM machines' in sql else (
                    [{'verrou': 1}] if 'GET_LOCK' in sql else [])

            def fetchall(self):
                return self.lignes

            def fetchone(self):
                return self.lignes[0] if self.lignes else None

            def close(self):
                pass
        return _Cur()

    def commit(self):
        pass

    def close(self):
        pass


@pytest.fixture
def banc(monkeypatch):
    b = MagicMock()
    b.base, b.courriels, b.notes, b.taches = _Base(), [], [], []
    b.blanchies, b.cves = set(), {'openssl': [('CVE-2024-1111', 9.8), ('CVE-2024-2222', 7.5)]}
    b.injoignable = False

    @contextlib.contextmanager
    def session(*a, **k):
        if b.injoignable:
            raise OSError('connexion refusee')
        yield _Ssh()

    class OpenCVE:
        def get_cves_for_package(self, nom, vendor):
            r = b.cves.get(nom, [])
            if isinstance(r, Exception):
                raise r
            return [{'id': c, 'summary': '', 'cvss': {'v3': s}} for c, s in r]

    monkeypatch.setattr('mysql.connector.connect', b.base)
    monkeypatch.setattr(rc, 'ssh_session', session)
    monkeypatch.setattr('ssh_utils.ssh_session', session)
    monkeypatch.setattr(rc, 'server_decrypt_password', lambda *a, **k: 'x')
    monkeypatch.setattr('encryption.Encryption.decrypt_password', lambda self, v: 'x')
    monkeypatch.setattr(cs, 'get_opencve_client', lambda: OpenCVE())
    monkeypatch.setattr(cs.Config, 'CVE_ENRICH_ENABLED', False)
    monkeypatch.setattr(cs.Config, 'NVD_ENRICHMENT_ENABLED', False)
    monkeypatch.setattr('liste_blanche_cve.cves_blanchies', lambda mid: b.blanchies)
    monkeypatch.setattr(mail_utils, 'send_cve_report', lambda **k: b.courriels.append(k))
    monkeypatch.setattr(notify, 'notify_subscribed', lambda **k: b.notes.append(k))
    monkeypatch.setattr('task_tracker.create_task', lambda *a, **k: 1)
    monkeypatch.setattr('task_tracker.update_task', lambda tid, **k: b.taches.append(k))
    return b


def _a_la_demande():
    return [json.loads(l) for l in rc._stream_cve_scan([5], 7.0, None, 'fast')]


def _de_groupe():
    rg._run_bulk('cve_scan', [5], 7.0, 1)


def _planifie():
    import scheduler
    scheduler._run_scheduled_scan({'id': 1, 'name': 'nuit', 'target_type': 'all',
                                   'target_value': None, 'min_cvss': 7.0, 'scan_source': 'fast'})


CHEMINS = pytest.mark.parametrize('chemin', [_a_la_demande, _de_groupe, _planifie],
                                  ids=['a-la-demande', 'groupe', 'planifie'])


@CHEMINS
def test_P4_06_chaque_chemin_previent_une_fois(banc, chemin):
    chemin()
    assert [(c['machine_name'], c['ip'], len(c['findings'])) for c in banc.courriels] == [
        ('srv-prod', '192.0.2.5', 2)]
    assert [n['event_type'] for n in banc.notes] == ['cve_scan', 'security_alert']
    assert all(n['machine_id'] == 5 for n in banc.notes), 'la portee du role 1 en depend'
    assert 'CVE-2024-1111 (CVSS 9.8)' in banc.notes[1]['message']


@CHEMINS
def test_P4_05_une_cve_en_liste_blanche_ne_previent_pas(banc, chemin):
    banc.blanchies = {'CVE-2024-1111'}
    chemin()
    assert [f['cve_id'] for f in banc.courriels[0]['findings']] == ['CVE-2024-2222']
    assert [n['event_type'] for n in banc.notes] == ['cve_scan'], 'plus aucune critique'
    assert '1 CVE' in banc.notes[0]['message']


@CHEMINS
def test_P4_05_un_scan_incomplet_n_envoie_rien(banc, chemin):
    banc.cves['curl'] = cs.SourceCveIndisponible('muet')
    with contextlib.suppress(RuntimeError):
        chemin()
    assert any("'failed'" in str(p) or 'failed' in (p or ()) for q, p in banc.base.requetes
               if q.startswith('INSERT INTO cve_scans')), 'temoin : le scan a bien eu lieu'
    assert banc.courriels == [] and banc.notes == []


def test_P4_06_un_scan_planifie_n_annonce_que_les_nouvelles(banc):
    """Sans cela, chaque nuit renverrait a chacun le rapport de la veille."""
    banc.base.deja_vues = ['CVE-2024-1111']
    _planifie()
    assert [f['cve_id'] for f in banc.courriels[0]['findings']] == ['CVE-2024-2222']
    assert [n['event_type'] for n in banc.notes] == ['cve_scan'] and '1 nouvelle(s)' in banc.notes[0]['title']

    banc.courriels.clear()
    banc.notes.clear()
    banc.base.deja_vues = ['CVE-2024-1111', 'CVE-2024-2222']
    _planifie()
    assert banc.courriels == [] and banc.notes == []
    _a_la_demande()
    assert len(banc.courriels[0]['findings']) == 2, 'a la demande : le rapport entier'


def test_P4_06_ce_qu_un_scan_incomplet_a_vu_reste_a_annoncer(monkeypatch):
    from tests.base_sqlite import BaseSqlite
    base = BaseSqlite("""CREATE TABLE cve_scans (id INTEGER, machine_id INT, status TEXT);
        CREATE TABLE cve_findings (scan_id INT, cve_id TEXT);
        INSERT INTO cve_scans VALUES (1, 5, 'completed'), (2, 5, 'failed'), (3, 6, 'completed');
        INSERT INTO cve_findings VALUES (1, 'CVE-A'), (2, 'CVE-B'), (3, 'CVE-C');""")
    monkeypatch.setattr(cs.mysql.connector, 'connect', base.connexion)
    assert cs._cves_deja_vues(5) == {'CVE-A'}


def test_P4_06_une_panne_de_courriel_n_empeche_ni_notification_ni_fin(banc, monkeypatch):
    def casse(**k):
        raise OSError('smtp muet')
    monkeypatch.setattr(mail_utils, 'send_cve_report', casse)
    assert _a_la_demande()[-1]['type'] == 'done'
    assert len(banc.notes) == 2


# ── P4-10 ───────────────────────────────────────────────────────────────────

def test_P4_10_un_scan_de_groupe_complet_reussit(banc):
    _de_groupe()
    assert banc.taches[-1]['status'] == 'success'


def test_P4_10_une_machine_injoignable_fait_echouer_la_tache_de_groupe(banc):
    banc.injoignable = True
    _de_groupe()
    assert banc.taches[-1]['status'] == 'error'


def test_P4_10_un_scan_de_groupe_incomplet_nomme_la_source(banc):
    banc.cves['curl'] = cs.SourceCveIndisponible('muet')
    _de_groupe()
    assert banc.taches[-1]['status'] == 'error' and 'OpenCVE' in banc.taches[-1]['detail']


@pytest.mark.parametrize('chemin', [_de_groupe, _planifie], ids=['groupe', 'planifie'])
def test_P4_10_le_verrou_est_celui_du_scan_a_la_demande(banc, chemin):
    chemin()
    ordres = [q.split('(')[0] for q, _ in banc.base.requetes if '_LOCK(' in q]
    assert ordres == ['SELECT GET_LOCK', 'SELECT RELEASE_LOCK']


def test_P4_10_un_verrou_tenu_s_attend_puis_le_scan_part(banc, monkeypatch):
    essais = iter([None, None, lambda: None])
    monkeypatch.setattr(rc, '_prend_verrou_scan', lambda: next(essais))
    pauses = []
    monkeypatch.setattr(rc, '_dors', pauses.append)
    _de_groupe()
    assert len(pauses) == 2 and banc.taches[-1]['status'] == 'success'


@pytest.mark.parametrize('chemin', [_de_groupe, _planifie], ids=['groupe', 'planifie'])
def test_P4_10_un_verrou_jamais_libre_se_dit(banc, monkeypatch, chemin):
    monkeypatch.setattr(rc, '_prend_verrou_scan', lambda: None)
    monkeypatch.setattr(rc, '_dors', lambda s: None)
    if chemin is _planifie:
        with pytest.raises(RuntimeError, match='autre scan CVE'):
            chemin()
    else:
        chemin()
        assert banc.taches[-1]['status'] == 'error' and 'autre scan CVE' in banc.taches[-1]['detail']
    assert not [q for q, _ in banc.base.requetes if 'INSERT INTO cve_scans' in q]
