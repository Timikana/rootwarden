"""
test_audit3_pare_feu.py - Audit n°3 : le chemin de la session, la lecture du
pare-feu, l'aller sans retour, le dossier absent et le journal d'audit.

Les commandes distantes sont JOUEES par un vrai `sh` (binaires et chemins
systeme remplaces par ceux d'un dossier jetable) : ce qui est mesure est ce que
la machine repondrait, pas le texte de la commande.
"""

import importlib.util
import io
import pathlib
import subprocess

import pytest

import iptables_garde_ssh as garde
import routes.iptables as ipt

pytestmark = pytest.mark.accorde('can_manage_iptables')

_CHEMIN = pathlib.Path(__file__).resolve().parent.parent / 'iptables_manager.py'
_spec = importlib.util.spec_from_file_location('iptables_manager_audit3', _CHEMIN)
im = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(im)


# ── Le chemin de la session ──────────────────────────────────────────────────

ADRESSES = (
    '1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n'
    '1: lo    inet6 ::1/128 scope host \\       valid_lft forever\n'
    '2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever\n'
    '2: eth0    inet6 2001:db8::10/64 scope global \\       valid_lft forever\n'
    '3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever\n'
    '4: br-0123456789ab    inet 172.18.0.1/16 scope global br-0123456789ab\\       valid_lft forever\n')
SECONDE = '5: eth1    inet 198.51.100.10/24 scope global eth1\\       valid_lft forever\n'
ROUTE = '203.0.113.5 from 192.0.2.10 via 192.0.2.1 dev eth0 uid 1000 \\    cache \n'


class _Client:
    """Un compte distant : `ip` et `/proc/sys` factices, le reste est le vrai shell."""

    def __init__(self, tmp_path, session, route=ROUTE, adresses=ADRESSES, retour=None):
        self.env = {'PATH': f'{tmp_path}/bin:/usr/bin:/bin', 'SSH_CONNECTION': session}
        (tmp_path / 'bin').mkdir()
        (tmp_path / 'route').write_text(route)
        (tmp_path / 'adresses').write_text(adresses)
        ip = tmp_path / 'bin' / 'ip'
        ip.write_text(f'#!/bin/sh\ncase "$2" in route) cat {tmp_path}/route;; *) cat {tmp_path}/adresses;; esac\n')
        ip.chmod(0o755)
        for nom, valeur in (retour or {}).items():
            d = tmp_path / 'conf' / nom
            d.mkdir(parents=True)
            (d / 'rp_filter').write_text(f'{valeur}\n')
        self.tmp = tmp_path

    def exec_command(self, commande, timeout=None):
        commande = commande.replace('/proc/sys/net/ipv4/conf/', f'{self.tmp}/conf/')
        r = subprocess.run(['sh', '-c', commande], env=self.env, capture_output=True, timeout=20)
        return None, io.BytesIO(r.stdout), io.BytesIO(r.stderr)


SESSION = '203.0.113.5 40512 192.0.2.10 22'


class TestLitChemin:
    def test_serveur_ordinaire_avec_docker(self, tmp_path):
        assert garde.lit_chemin(_Client(tmp_path, SESSION), '192.0.2.10', 22) == {
            'source': '203.0.113.5', 'destination': '192.0.2.10', 'interface': 'eth0',
            'port': 22, 'famille': 4, 'traduite': False}

    def test_une_seconde_carte_laisse_l_interface_inconnue(self, tmp_path):
        # Un paquet peut entrer par l'autre carte : la route du retour n'est pas une preuve.
        ch = garde.lit_chemin(_Client(tmp_path, SESSION, adresses=ADRESSES + SECONDE), '192.0.2.10', 22)
        assert ch['interface'] is None and ch['source'] == '203.0.113.5'

    @pytest.mark.parametrize('retour,attendue', [
        ({'all': 1, 'eth0': 0, 'eth1': 0}, 'eth0'), ({'all': 0, 'eth0': 1, 'eth1': 1}, 'eth0'),
        ({'all': 2, 'eth0': 1, 'eth1': 1}, None), ({'all': 0, 'eth0': 1, 'eth1': 0}, None)])
    def test_sauf_si_le_noyau_refuse_les_autres_cartes(self, tmp_path, retour, attendue):
        ch = garde.lit_chemin(_Client(tmp_path, SESSION, adresses=ADRESSES + SECONDE, retour=retour),
                              '192.0.2.10', 22)
        assert ch['interface'] == attendue

    @pytest.mark.parametrize('route', [
        '', ROUTE.replace('uid 1000', 'table 100 uid 1000'), ROUTE.replace('eth0', 'eth1')])
    def test_route_inconnue_reglee_ou_differente(self, tmp_path, route):
        assert garde.lit_chemin(_Client(tmp_path, SESSION, route=route), '192.0.2.10', 22)['interface'] is None

    @pytest.mark.parametrize('jointe,port,famille', [
        ('198.51.100.99', 22, 4), ('192.0.2.10', 2222, 4), ('srv-prod', 22, None)])
    def test_une_traduction_d_adresse_ou_de_port_se_voit(self, tmp_path, jointe, port, famille):
        ch = garde.lit_chemin(_Client(tmp_path, SESSION), jointe, port)
        assert ch['traduite'] is True and ch['famille'] == famille and ch['port'] == 22

    @pytest.mark.parametrize('session', ['', 'a b c d', '203.0.113.5 1 192.0.2.10 0', '203.0.113.5 1'])
    def test_illisible_tout_est_inconnu(self, tmp_path, session):
        ch = garde.lit_chemin(_Client(tmp_path, session), '192.0.2.10', 22)
        assert ch == {'source': None, 'destination': None, 'interface': None,
                      'port': None, 'famille': None, 'traduite': True}

    def test_une_session_coupee_ne_leve_pas(self):
        class Coupe:
            def exec_command(self, *a, **k):
                raise OSError('coupe')
        assert garde.lit_chemin(Coupe(), '192.0.2.10', 22)['source'] is None

    def test_ipv4_dans_ipv6(self, tmp_path):
        ch = garde.lit_chemin(_Client(tmp_path, '::ffff:203.0.113.5 1 ::ffff:192.0.2.10 22'), '192.0.2.10', 22)
        assert (ch['source'], ch['destination'], ch['famille']) == ('203.0.113.5', '192.0.2.10', 4)


# ── La lecture du pare-feu ───────────────────────────────────────────────────

LISTE_VIDE = 'Chain INPUT (policy ACCEPT 0 packets, 0 bytes)\n'


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """`execute_as_root` joue la commande dans un vrai `sh`, chemins deplaces."""
    etc, binaires = tmp_path / 'iptables', tmp_path / 'bin'
    binaires.mkdir()
    (tmp_path / 'if_inet6').write_text('')

    def binaire(nom, sortie='', code=0, erreur=''):
        f = binaires / nom
        f.write_text(f"#!/bin/sh\nprintf '%s' '{sortie}'\nprintf '%s' '{erreur}' >&2\nexit {code}\n")
        f.chmod(0o755)

    def joue(client, commande, root_password, timeout=None, **k):
        commande = commande.replace('/etc/iptables', str(etc)).replace('/proc/net/if_inet6', f'{tmp_path}/if_inet6') \
            .replace(':/usr/sbin:/sbin', '')
        # `sh` et `cat` seulement : les vrais iptables de l'image ne repondent pas.
        r = subprocess.run(['/bin/sh', '-c', commande], env={'PATH': f'{binaires}:{tmp_path}/outils'},
                           capture_output=True, text=True, timeout=20)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    (tmp_path / 'outils').mkdir()
    (tmp_path / 'outils' / 'cat').symlink_to('/bin/cat')
    monkeypatch.setattr(im, 'execute_as_root', joue)
    joue.etc, joue.binaire, joue.tmp = etc, binaire, tmp_path
    binaire('iptables', LISTE_VIDE)
    binaire('ip6tables', LISTE_VIDE)
    etc.mkdir()
    return joue


class TestLecture:
    def test_temoin_une_machine_saine(self, machine):
        (machine.etc / 'rules.v4').write_text('*filter\nCOMMIT\n')
        r = im.get_iptables_rules(None, 'rp')
        assert r['current_rules_v4'].startswith('Chain INPUT') and r['current_rules_v6'].startswith('Chain INPUT')
        assert r['file_rules_v4'] == '*filter\nCOMMIT' and r['file_rules_v6'] == im.SANS_IPV6

    @pytest.mark.parametrize('panne', [
        dict(code=1, erreur='sudo: refuse'), dict(code=0), dict(code=4, sortie='verrou')])
    def test_une_lecture_ipv4_ratee_n_est_pas_un_pare_feu_vide(self, machine, panne):
        machine.binaire('iptables', **panne)
        with pytest.raises(im.LecturePareFeu, match='IPv4') as e:
            im.get_iptables_rules(None, 'rp')
        assert e.value.famille == 'IPv4'

    def test_iptables_absent(self, machine):
        (machine.tmp / 'bin' / 'iptables').unlink()
        with pytest.raises(im.LecturePareFeu, match='not found'):
            im.get_iptables_rules(None, 'rp')

    def test_une_lecture_ipv6_ratee_nomme_ipv6(self, machine):
        machine.binaire('ip6tables', code=1, erreur='refuse')
        with pytest.raises(im.LecturePareFeu) as e:
            im.get_iptables_rules(None, 'rp')
        assert e.value.famille == 'IPv6'

    @pytest.mark.parametrize('retire', ['bin/ip6tables', 'if_inet6'])
    def test_sans_ip6tables_ou_sans_ipv6_c_est_un_cas_normal(self, machine, retire):
        machine.binaire('ip6tables', code=3, erreur='Address family not supported')
        (machine.tmp / retire).unlink()
        r = im.get_iptables_rules(None, 'rp')
        assert r['current_rules_v6'] == im.SANS_IPV6 and r['current_rules_v4'].startswith('Chain')

    def test_un_fichier_illisible_n_est_pas_un_fichier_absent(self, machine):
        (machine.etc / 'rules.v4').mkdir()   # `cat` echoue, quel que soit le compte
        with pytest.raises(im.LecturePareFeu, match='rules.v4'):
            im.get_iptables_rules(None, 'rp', actives=False)

    def test_dossier_persistant(self, machine):
        assert im.dossier_persistant_present(None, 'rp') is True
        machine.etc.rmdir()
        assert im.dossier_persistant_present(None, 'rp') is False

    def test_dossier_persistant_sans_reponse_n_est_pas_un_dossier_absent(self, monkeypatch):
        monkeypatch.setattr(im, 'execute_as_root', lambda *a, **k: ('', 'sudo: refuse', 1))
        with pytest.raises(im.LecturePareFeu):
            im.dossier_persistant_present(None, 'rp')


# ── Les routes ───────────────────────────────────────────────────────────────

def _jeu(*regles, politique='DROP'):
    return '\n'.join(['*filter', f':INPUT {politique} [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]',
                      *regles, 'COMMIT', ''])


EST = '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'
OUVERT = _jeu('-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT')
FERME = _jeu('-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT')
PAR_CARTE = _jeu(EST, '-A INPUT -i eth0 -p tcp -m tcp --dport 22 -j ACCEPT')
PAR_LIMITE = _jeu(EST, '-A INPUT -p tcp -m tcp --dport 22 -m limit --limit 5/min -j ACCEPT')

CONNU = {'source': '203.0.113.5', 'destination': '192.0.2.10', 'interface': 'eth0',
         'port': 22, 'famille': 4, 'traduite': False}
CORPS = {'machine_id': 3, 'action': 'apply'}


class _Session:
    def __enter__(self):
        return object()

    def __exit__(self, *a):
        return False


class _Base:
    def cursor(self, *a, **k):
        return self

    def execute(self, sql, params=None):
        self.sql = sql

    def fetchone(self):
        return ('compte',)

    def commit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def porte(monkeypatch):
    """Les quatre sorties doublees ; `porte.*` regle ce que la machine repond."""
    class Porte:
        appliques, journal = [], []
        chemin, dossier, panne = CONNU, True, None
        fichiers = {'file_rules_v4': OUVERT, 'file_rules_v6': 'No IPv6 rules'}
    porte = Porte()
    porte.appliques, porte.journal = [], []

    def lit(client, rp, actives=True):
        if isinstance(porte.fichiers, Exception):
            raise porte.fichiers
        return dict(porte.fichiers, **({'current_rules_v4': 'Chain', 'current_rules_v6': 'Chain'} if actives else {}))

    def applique(client, rp, v4, v6=None):
        if porte.panne:
            raise porte.panne
        porte.appliques.append((v4, v6))

    def dossier(*a, **k):
        if isinstance(porte.dossier, Exception):
            raise porte.dossier
        return porte.dossier
    monkeypatch.setattr(ipt, 'ssh_session', lambda *a, **k: _Session())
    monkeypatch.setattr(ipt, 'get_iptables_rules', lit)
    monkeypatch.setattr(ipt, 'apply_iptables_rules', applique)
    monkeypatch.setattr(ipt, 'dossier_persistant_present', dossier)
    monkeypatch.setattr(ipt, 'lit_chemin', lambda *a: porte.chemin)
    monkeypatch.setattr(ipt, 'get_current_user', lambda: (14, 3))
    monkeypatch.setattr(ipt, 'get_db_connection', lambda *a, **k: _Base())
    monkeypatch.setattr(ipt, '_resolve_ssh_creds', lambda d: ('192.0.2.10', 22, 'u', 'p', 'rp', None, 3, None))
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, action, conn=None: porte.journal.append((uid, action)))
    return porte


def _post(client, entetes, corps, chemin='/iptables-apply'):
    r = client.post(chemin, headers=entetes, json=corps)
    return r.status_code, r.get_json()


class TestApplication:
    def test_un_jeu_limite_a_notre_carte_est_applique_quand_elle_est_connue(
            self, client, admin_headers, mock_db, porte):
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=PAR_CARTE))
        assert statut == 200, corps
        assert porte.appliques == [(PAR_CARTE, None)]
        assert corps['archive'] is True and corps['retour'] == {'possible': True, 'motif': None, 'famille': None}

    def test_le_meme_jeu_est_refuse_sans_accuser_quand_elle_ne_l_est_pas(
            self, client, admin_headers, mock_db, porte):
        porte.chemin = dict(CONNU, interface=None)
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=PAR_CARTE))
        assert statut == 409 and corps['ssh_ouvert'] is None and porte.appliques == []
        assert 'ne pouvons pas prouver' in corps['message'] and 'ferment le port' not in corps['message']

    def test_un_jeu_qui_ferme_est_accuse(self, client, admin_headers, mock_db, porte):
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=FERME))
        assert statut == 409 and corps['ssh_ouvert'] is False
        assert 'ferment le port SSH 22' in corps['message']

    def test_une_coupure_ipv6_passe_devant_un_doute_ipv4(self, client, admin_headers, mock_db, porte):
        porte.chemin = dict(CONNU, famille=None)
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=PAR_LIMITE, rules_v6=FERME))
        assert statut == 409 and (corps['ssh_ouvert'], corps['famille']) == (False, 'IPv6')

    def test_un_jeu_ipv6_ne_coupe_pas_une_machine_jointe_en_ipv4(self, client, admin_headers, mock_db, porte):
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT, rules_v6=FERME))
        assert statut == 200 and porte.appliques == [(OUVERT, FERME)]

    def test_le_port_vu_par_la_machine_compte_aussi(self, client, admin_headers, mock_db, porte):
        porte.chemin = dict(CONNU, port=2222, traduite=True)
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 409 and corps['ssh_ouvert'] is False and '2222' in corps['message']

    @pytest.mark.parametrize('fichier,motif', [
        (PAR_LIMITE, 'indecidable'), (FERME, 'ferme'), ('', 'etat_vide')])
    def test_l_aller_sans_retour_est_dit(self, client, admin_headers, mock_db, porte, fichier, motif):
        porte.fichiers = dict(porte.fichiers, file_rules_v4=fichier)
        statut, corps = _post(client, admin_headers, {'machine_id': 3, 'action': 'get'}, '/iptables')
        assert statut == 200 and corps['chemin'] == CONNU
        assert corps['retour']['possible'] is False and corps['retour']['motif'] == motif
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 200 and corps['retour']['motif'] == motif

    def test_sans_le_dossier_rien_n_est_touche_et_le_paquet_est_nomme(self, client, admin_headers, mock_db, porte):
        porte.dossier = False
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 409 and porte.appliques == []
        for mot in ('iptables-persistent', 'redémarrage', "Rien n'a été changé"):
            assert mot in corps['message']
        assert 'ssh_ouvert' not in corps

    def test_dossier_illisible_rien_n_est_touche(self, client, admin_headers, mock_db, porte):
        porte.dossier = ipt.LecturePareFeu('dossier', 'IPv4', 'refuse')
        statut, corps = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 502 and corps['applique'] is False and porte.appliques == []


def test_un_releve_rate_rend_502_et_la_famille(client, admin_headers, mock_db, porte):
    porte.fichiers = ipt.LecturePareFeu('règles actives', 'IPv6', 'sudo: refuse')
    statut, corps = _post(client, admin_headers, {'machine_id': 3, 'action': 'get'}, '/iptables')
    assert statut == 502 and corps['success'] is False and corps['famille'] == 'IPv6'
    assert 'sudo: refuse' in corps['message'] and 'current_rules_v4' not in corps


class TestJournal:
    def test_une_application(self, client, admin_headers, mock_db, porte):
        _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert porte.journal == [(14, '[iptables] application machine_id=3 : applique, version precedente archivee')]

    def test_un_refus(self, client, admin_headers, mock_db, porte):
        _post(client, admin_headers, dict(CORPS, rules_v4=FERME), '/iptables')
        assert len(porte.journal) == 1 and 'REFUSE (SSH ferme, IPv4)' in porte.journal[0][1]

    def test_un_echec(self, client, admin_headers, mock_db, porte):
        porte.panne = RuntimeError('iptables-restore a refuse le jeu')
        statut, _ = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 500
        assert len(porte.journal) == 1 and 'ECHEC' in porte.journal[0][1] and 'a refuse le jeu' in porte.journal[0][1]

    def test_un_retour_arriere_nomme_sa_version(self, client, admin_headers, mock_db, porte, monkeypatch):
        ligne = {'id': 7, 'server_id': 3, 'rules_v4': OUVERT, 'rules_v6': '', 'ip': '192.0.2.10', 'port': 22,
                 'user': 'u', 'password': '', 'root_password': '', 'service_account_deployed': 0}

        class Base(_Base):
            def fetchone(self):
                return ligne if 'iptables_history h' in self.sql else ('compte',)

            def close(self):
                pass
        monkeypatch.setattr(ipt, 'get_db_connection', lambda *a, **k: Base())
        monkeypatch.setattr(ipt, 'check_machine_access', lambda *a, **k: True)
        monkeypatch.setattr(ipt, 'server_decrypt_password', lambda v, **k: 'clair')
        statut, _ = _post(client, admin_headers, {'history_id': 7}, '/iptables-rollback')
        assert statut == 200
        assert porte.journal[0][1].startswith('[iptables] retour a la version #7 machine_id=3 : applique')

    def test_un_journal_en_panne_ne_defait_pas_l_application(self, client, admin_headers, mock_db, porte, monkeypatch):
        import audit_chain

        def panne(*a, **k):
            raise RuntimeError('base injoignable')
        monkeypatch.setattr(audit_chain, 'journalise', panne)
        statut, _ = _post(client, admin_headers, dict(CORPS, rules_v4=OUVERT))
        assert statut == 200 and porte.appliques
