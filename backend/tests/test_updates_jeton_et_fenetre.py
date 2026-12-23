"""
test_updates_jeton_et_fenetre.py - Mises a jour : jeton de rappel, fenetre de
maintenance, erreurs relayees, corps invalides (audit n°2).

L3-10 / U03 : le rappel cron `/update_security_exec` n'accepte que le jeton
       ALEATOIRE enregistre pour la machine (empreinte en base, expiration) ;
       le jeton HMAC herite n'est accepte que si la machine n'en a aucun. Le
       jeton n'est plus ecrit dans la ligne cron (fichier 0644) mais dans un
       fichier 0600.
L3-04 / U08 : toute route qui modifie les paquets ou leur planification
       consulte la fenetre de maintenance.
L3-05 : une exception SSH n'est plus relayee au client par `/apt_update`.
L3-18 : un corps absent ou en liste rend 400, pas 500.
"""
import hashlib
import re
from unittest.mock import MagicMock, patch

import pytest

import routes.updates as updates
from tests.banc_droits import Banc
from tests.banc_maj_secu import ligne_cron, machine_ssh, planifie, script

# Banc qui refuse par defaut : le fichier accorde la permission de son
# module au compte role 2 (ADMIN_ID).
pytestmark = pytest.mark.accorde('can_update_linux')

JETON = 'f' * 64
MACHINE = {'ip': '192.0.2.5', 'port': 22, 'user': 'u', 'password': 'p',
           'root_password': 'r', 'service_account_deployed': False}


class _Errno(Exception):
    def __init__(self, errno):
        super().__init__(f'errno {errno}')
        self.errno = errno


def _rappel(client, banc, jeton, machine_id=5):
    with banc.branche():
        r = client.post('/update_security_exec', json={'machine_id': machine_id},
                        headers={'X-Update-Token': jeton} if jeton is not None else {})
    maj = [q for q, _ in banc.requetes if 'maj_secu_last_exec_date = now()' in q]
    return r.status_code, bool(maj)


def _ligne(empreinte, valide=1):
    return {'token_hash': empreinte, 'valide': valide}


# ── Rappel cron : le jeton ──────────────────────────────────────────────────

def test_U03_le_jeton_enregistre_est_accepte(client):
    banc = Banc(jeton=_ligne(hashlib.sha256(JETON.encode()).hexdigest()))
    assert _rappel(client, banc, JETON) == (200, True)


def test_U03_un_jeton_faux_est_refuse(client):
    banc = Banc(jeton=_ligne(hashlib.sha256(JETON.encode()).hexdigest()))
    assert _rappel(client, banc, 'e' * 64) == (401, False)


def test_U03_un_jeton_expire_est_refuse(client):
    banc = Banc(jeton=_ligne(hashlib.sha256(JETON.encode()).hexdigest(), valide=0))
    assert _rappel(client, banc, JETON) == (401, False)


def test_U03_sans_jeton_fourni_refus(client):
    banc = Banc(jeton=_ligne(hashlib.sha256(JETON.encode()).hexdigest()))
    assert _rappel(client, banc, None) == (401, False)


def test_U03_le_jeton_herite_est_refuse_des_qu_un_jeton_neuf_existe(client):
    banc = Banc(jeton=_ligne(hashlib.sha256(JETON.encode()).hexdigest()))
    assert _rappel(client, banc, updates._security_exec_token(5)) == (401, False)


def test_U03_temoin_le_jeton_herite_passe_si_la_machine_n_a_aucun_jeton(client):
    assert _rappel(client, Banc(jeton=None), updates._security_exec_token(5)) == (200, True)


def test_U03_le_jeton_herite_d_une_autre_machine_est_refuse(client):
    assert _rappel(client, Banc(jeton=None), updates._security_exec_token(6)) == (401, False)


def test_U03_base_illisible_ferme(client):
    banc = Banc(leve_sur=('from update_exec_tokens', _Errno(2013)))
    assert _rappel(client, banc, updates._security_exec_token(5)) == (503, False)


def test_U03_table_absente_garde_le_jeton_herite(client):
    banc = Banc(leve_sur=('from update_exec_tokens', _Errno(1146)))
    assert _rappel(client, banc, updates._security_exec_token(5)) == (200, True)


# ── Planification : ou vit le jeton ─────────────────────────────────────────

def _planifie(client, repeat, date='2099-01-05', **k):
    banc = Banc(comptes={2: (3, True)}, resultats=[MACHINE])
    with banc.branche():
        r, vues, _ = planifie(client, {'X-API-KEY': 'test-api-key-for-pytest', 'X-User-ID': '2'},
                              {'machine_id': 5, 'date': date, 'time': '03:30', 'repeat': repeat}, **k)
    return r, vues, banc


def _jeton_ecrit(vues):
    ecrit = [c for c in vues if updates._FICHIER_JETON in c]
    assert ecrit, f'aucune ecriture du fichier de jeton : {vues}'
    m = re.search(r"printf '%s' '([0-9a-f]{64})' > " + re.escape(updates._FICHIER_JETON), ecrit[0])
    assert m, ecrit[0]
    return ecrit[0], m.group(1)


def test_L3_10_le_jeton_est_ecrit_en_0600_et_absent_du_cron_et_du_script(client):
    r, vues, banc = _planifie(client, 'daily')
    assert r.status_code == 200, r.get_json()
    commande, jeton = _jeton_ecrit(vues)
    assert commande.startswith('umask 077') and 'chmod 0600 ' + updates._FICHIER_JETON in commande
    assert 'chmod 0700 ' + updates._SCRIPT_SECU in commande
    assert jeton not in ligne_cron(vues) and jeton not in script(vues)
    assert '$(cat ' + updates._FICHIER_JETON in script(vues)
    # le jeton et le script precedent la ligne cron
    assert vues.index(commande) < next(i for i, c in enumerate(vues) if '/etc/cron.d/' in c)
    inserts = [p for q, p in banc.requetes if 'into update_exec_tokens' in q]
    assert inserts and inserts[0][1] == hashlib.sha256(jeton.encode()).hexdigest()
    assert inserts[0][2] is None          # une repetition n'expire pas


def test_P4_13_une_machine_en_echec_garde_son_ancien_jeton(client):
    """Audit n°3 : l'empreinte neuve etait en base AVANT la connexion ; le cron en
    place gardait l'ancien jeton, et ses rappels etaient refuses."""
    r, _, banc = _planifie(client, 'daily', root=lambda c: ('', 'disque plein', 1))
    assert r.status_code == 500
    assert not [q for q, _ in banc.requetes if 'update_exec_tokens' in q or 'update machines' in q]


def test_P4_13_apres_un_retrait_le_jeton_herite_reste_refuse(client):
    """La ligne supprimee au retrait rendait sa valeur au jeton HMAC, lisible en 0644."""
    banc = Banc(comptes={2: (3, True)}, resultats=[MACHINE])
    with banc.branche(), patch('routes.updates.ssh_session', return_value=machine_ssh()), \
            patch('routes.updates.execute_as_root', return_value=('', '', 0)):
        r = client.post('/scheduled_updates/remove',
                        headers={'X-API-KEY': 'test-api-key-for-pytest', 'X-User-ID': '2'},
                        json={'machine_id': 5, 'fichier': 'auto_security_update_advanced'})
    assert r.status_code == 200, r.get_json()
    poses = [p for q, p in banc.requetes if 'update_exec_tokens' in q]
    assert len(poses) == 1 and poses[0][0] == 5, 'la ligne reste, revoquee'
    apres = Banc(jeton=_ligne(poses[0][1]))
    assert _rappel(client, apres, updates._security_exec_token(5)) == (401, False)


def test_L3_10_une_execution_unique_a_un_jeton_qui_expire(client):
    import datetime
    r, vues, banc = _planifie(client, 'none')
    assert r.status_code == 200
    inserts = [p for q, p in banc.requetes if 'into update_exec_tokens' in q]
    assert inserts[0][2] == datetime.datetime(2099, 1, 5, 3, 30) + datetime.timedelta(days=2)


def test_L3_10_deux_planifications_tirent_deux_jetons(client):
    _, vues1, _ = _planifie(client, 'daily')
    _, vues2, _ = _planifie(client, 'daily')
    assert _jeton_ecrit(vues1)[1] != _jeton_ecrit(vues2)[1]


# ── Fenetre de maintenance sur toutes les routes mutantes (L3-04) ───────────

_ROUTES_MUTANTES = [
    ('/update', {'machine_id': 5}),
    ('/security_updates', {'machine_id': 5}),
    ('/custom_update', {'machine_id': 5, 'selected_packages': ['curl']}),
    ('/apt_update', {'machine_id': 5, 'method': 'full'}),
    ('/apt_update', {'machine_id': 5, 'method': 'security'}),
    ('/dpkg_repair', {'machine_id': 5}),
]


@pytest.mark.parametrize('route,corps', _ROUTES_MUTANTES, ids=[f'{r}-{c.get("method", "")}' for r, c in _ROUTES_MUTANTES])
def test_U08_hors_fenetre_la_route_est_bloquee(client, admin_headers, mock_db, route, corps):
    session = MagicMock(side_effect=RuntimeError('ne doit pas etre ouverte'))
    with patch('maintenance.is_allowed', return_value=(False, 'outside-window')), \
            patch('routes.updates.ssh_session', session):
        r = client.post(route, headers=admin_headers, json=corps)
    assert r.status_code == 423, (route, r.status_code, r.get_json())
    session.assert_not_called()


@pytest.mark.parametrize('route,corps', _ROUTES_MUTANTES, ids=[f'{r}-{c.get("method", "")}' for r, c in _ROUTES_MUTANTES])
def test_U08_temoin_dans_la_fenetre_la_route_n_est_pas_bloquee(client, admin_headers, mock_db, route, corps):
    mock_db._cursor._results = [MACHINE]
    with patch('maintenance.is_allowed', return_value=(True, 'in-window')), \
            patch('routes.updates.ssh_session', side_effect=RuntimeError('arret du temoin')):
        # Les routes en FLUX (/update, /security_updates) ouvrent la session
        # dans le generateur : l'exception du temoin remonte alors au client de
        # test. Elle prouve la meme chose qu'un statut : la fenetre a laisse passer.
        try:
            statut = client.post(route, headers=admin_headers, json=corps).status_code
        except RuntimeError as e:
            assert 'arret du temoin' in str(e)
            statut = 'session ouverte'
    assert statut != 423, route


# ── Audit n°3, P4-07 : une planification se juge a l'heure PLANIFIEE ─────────

def _sous_fenetre(client, entetes, mock_db, jours, debut, fin, corps, horloge='2026-12-23T14:00:00+0000'):
    """Planifie avec une fenetre reelle ; le mercredi 23/12/2026 a 14:00 sur la machine."""
    import datetime as dt

    import maintenance
    mock_db._cursor._results = [MACHINE]

    class _Conn:
        def cursor(self, **k):
            return self

        def execute(self, *a):
            pass

        def fetchall(self):
            return [{'days': jours, 'start_time': dt.time(*debut), 'end_time': dt.time(*fin)}]

        def close(self):
            pass
    with patch.object(maintenance, '_conn', return_value=_Conn()):
        r, vues, _ = planifie(client, entetes, {'machine_id': 5, 'date': '2026-12-30', **corps}, horloge=horloge)
    return r, vues


TOUS, SEMAINE = '0,1,2,3,4,5,6', '0,1,2,3,4'


@pytest.mark.parametrize('jours,corps,statut', [
    # la fenetre est 02:00-04:00 ; le clic a lieu a 14:00
    (TOUS, {'time': '02:30', 'repeat': 'none'}, 200),
    (TOUS, {'time': '02:30', 'repeat': 'daily'}, 200),
    (TOUS, {'time': '02:30', 'repeat': 'monthly'}, 200),
    (TOUS, {'time': '14:30', 'repeat': 'none'}, 423),
    (TOUS, {'time': '14:30', 'repeat': 'daily'}, 423),
    # la semaine seulement : le 30/12/2026 est un mercredi
    (SEMAINE, {'time': '02:30', 'repeat': 'weekly'}, 200),
    (SEMAINE, {'time': '02:30', 'repeat': 'none'}, 200),
    (SEMAINE, {'time': '02:30', 'repeat': 'daily'}, 423),      # samedi et dimanche
    (SEMAINE, {'time': '02:30', 'repeat': 'monthly'}, 423),    # le 30 tombe un jour un dimanche
])
def test_P4_07_l_heure_planifiee_est_jugee(client, admin_headers, mock_db, jours, corps, statut):
    r, vues = _sous_fenetre(client, admin_headers, mock_db, jours, (2, 0), (4, 0), corps)
    assert r.status_code == statut, r.get_json()
    assert (ligne_cron(vues) is not None) is (statut == 200)
    if statut == 423:
        assert vues == [], 'rien n est ecrit sur la machine'
        assert corps['time'] in r.get_json()['message']


def test_P4_07_le_fuseau_de_la_machine_compte(client, admin_headers, mock_db):
    """02:30 a +0100 est 01:30 en UTC, l'heure du serveur : avant la fenetre."""
    corps = {'time': '02:30', 'repeat': 'daily'}
    decalage = (__import__('datetime').datetime.now().astimezone().utcoffset().total_seconds())
    if decalage:
        pytest.skip('ce banc suppose un serveur en UTC, comme les conteneurs')
    r, _ = _sous_fenetre(client, admin_headers, mock_db, TOUS, (2, 0), (4, 0), corps,
                         horloge='2026-12-23T15:00:00+0100')
    assert r.status_code == 423 and '01:30' in r.get_json()['message']
    r, _ = _sous_fenetre(client, admin_headers, mock_db, TOUS, (2, 0), (4, 0),
                         {'time': '03:30', 'repeat': 'daily'}, horloge='2026-12-23T15:00:00+0100')
    assert r.status_code == 200, r.get_json()


def test_P4_07_le_retrait_reste_permis_hors_fenetre(client, admin_headers, mock_db):
    mock_db._cursor._results = [MACHINE]
    with patch('maintenance.is_allowed', return_value=(False, 'outside-window')), \
            patch('routes.updates.ssh_session', return_value=machine_ssh()), \
            patch('routes.updates.execute_as_root', return_value=('', '', 0)):
        r = client.post('/scheduled_updates/remove', headers=admin_headers,
                        json={'machine_id': 5, 'fichier': 'auto_security_update_advanced'})
    assert r.status_code == 200, r.get_json()


def test_U08_le_contournement_superadmin_est_journalise(client, superadmin_headers, mock_db, caplog):
    mock_db._cursor._results = [MACHINE]
    with patch('routes.updates.ssh_session', side_effect=RuntimeError('arret')):
        client.post('/dpkg_repair', headers=superadmin_headers, json={'machine_id': 5})
    assert any('CONTOURNEE' in rec.getMessage() for rec in caplog.records)


# ── L3-05 : l'exception SSH n'est pas relayee ───────────────────────────────

def test_L3_05_apt_update_ne_relaie_pas_l_exception(client, admin_headers, mock_db):
    mock_db._cursor._results = [MACHINE]
    secret = "Access denied for user 'compte'@'base.example' (using password: YES)"
    with patch('maintenance.is_allowed', return_value=(True, 'no-window')), \
            patch('routes.updates.ssh_session', side_effect=RuntimeError(secret)):
        r = client.post('/apt_update', headers=admin_headers, json={'machine_id': 5, 'method': 'full'})
    assert r.status_code == 500
    assert 'Access denied' not in (r.get_json() or {}).get('message', '')


def test_L3_05_custom_update_ne_relaie_pas_l_exception(client, admin_headers, mock_db):
    mock_db._cursor._results = [MACHINE]
    with patch('maintenance.is_allowed', return_value=(True, 'no-window')), \
            patch('routes.updates.ssh_session', side_effect=RuntimeError('/root/.secret')):
        r = client.post('/custom_update', headers=admin_headers,
                        json={'machine_id': 5, 'selected_packages': ['curl']})
    assert r.status_code == 500
    assert '/root/.secret' not in (r.get_json() or {}).get('message', '')


# ── L3-18 : corps absent ou en liste ────────────────────────────────────────

@pytest.mark.parametrize('route', ['/update', '/security_updates', '/apt_update', '/custom_update',
                                   '/apt_check_lock', '/schedule_advanced_security_update',
                                   '/scheduled_updates', '/scheduled_updates/remove'])
def test_L3_18_un_corps_en_liste_rend_400(client, admin_headers, mock_db, route):
    r = client.post(route, headers=admin_headers, json=[5])
    assert r.status_code == 400, (route, r.status_code)


def test_L3_18_rappel_sans_corps_rend_400(client):
    r = client.post('/update_security_exec', data='pas du json',
                    headers={'Content-Type': 'text/plain', 'X-Update-Token': JETON})
    assert r.status_code == 400
