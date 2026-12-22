"""
test_iptables_garde_ssh.py - Un jeu de regles qui couperait SSH est refuse PAR LE
BACKEND, pas seulement par l'ecran (audit du 2026-11-24, garde anti-coupure).

Avant : la propriete Q2 n'existait que dans `laravel/public/js/pare-feu-ssh-ouvert.js`.
Une requete forgee, une cle d'API ou tout autre client appliquait par
`iptables-restore` un jeu qui coupe SSH — et `/iptables-rollback` passant lui
aussi par SSH, la reprise exigeait une console physique.

Deux parties :
- le predicat, cas par cas, dont les cas documentes dans le fichier JS ;
- les portes : un refus n'archive rien et n'applique rien.

Un ecart volontaire avec le JS est mesure : `--dport ssh` vaut 22 ici. En JS,
`Number('ssh')` est NaN : un `DROP` sur `ssh` y passait inapercu et le jeu
etait declare OUVERT.
"""

from unittest.mock import MagicMock

import pytest

from iptables_garde_ssh import laisse_le_ssh_ouvert

# Droit declare : le banc refuse par defaut (voir conftest.py). Les routes de
# ce fichier exigent `can_manage_iptables` ; le compte admin du banc la porte ici.
pytestmark = pytest.mark.accorde('can_manage_iptables')


def _jeu(*regles, politique='DROP', chaines=()):
    lignes = ['*filter', f':INPUT {politique} [0:0]', ':FORWARD DROP [0:0]', ':OUTPUT ACCEPT [0:0]']
    lignes += [f':{c} - [0:0]' for c in chaines]
    lignes += list(regles) + ['COMMIT', '']
    return '\n'.join(lignes)


OUVERT_22 = _jeu('-A INPUT -i lo -j ACCEPT',
                 '-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT',
                 '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT')


class TestPredicat:
    def test_temoin_accept_explicite_sur_le_port(self):
        assert laisse_le_ssh_ouvert(OUVERT_22, 22) is True

    def test_l_ordre_decide(self):
        jeu = _jeu('-A INPUT -j DROP', '-A INPUT -p tcp --dport 22 -j ACCEPT')
        assert laisse_le_ssh_ouvert(jeu, 22) is False

    def test_les_deux_premieres_lignes_d_un_pare_feu_durci_ne_suffisent_pas(self):
        # ESTABLISHED laisse vivre la session en cours et tue toutes les suivantes.
        jeu = _jeu('-A INPUT -i lo -j ACCEPT',
                   '-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT')
        assert laisse_le_ssh_ouvert(jeu, 22) is False

    def test_le_port_de_la_machine_compte(self):
        assert laisse_le_ssh_ouvert(OUVERT_22, 2222) is False

    def test_une_insertion_rend_tout_illisible(self):
        jeu = _jeu('-A INPUT -p tcp --dport 22 -j ACCEPT', '-I INPUT -j DROP')
        assert laisse_le_ssh_ouvert(jeu, 22) is None

    def test_fail2ban_ordinaire_est_suivi(self):
        jeu = _jeu('-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd',
                   '-A INPUT -p tcp --dport 22 -j ACCEPT',
                   '-A f2b-sshd -s 203.0.113.9/32 -j REJECT --reject-with icmp-port-unreachable',
                   '-A f2b-sshd -j RETURN', chaines=('f2b-sshd',))
        assert laisse_le_ssh_ouvert(jeu, 22) is True

    def test_un_accept_qualifie_puis_un_drop_est_indecidable(self):
        jeu = _jeu('-A INPUT -i eth0 -p tcp --dport 22 -j ACCEPT', '-A INPUT -j DROP')
        assert laisse_le_ssh_ouvert(jeu, 22) is None

    def test_udp_n_ouvre_pas_ssh(self):
        assert laisse_le_ssh_ouvert(_jeu('-A INPUT -p udp --dport 22 -j ACCEPT'), 22) is False

    @pytest.mark.parametrize('jeton', ['20:30', '22', ':1024'])
    def test_plages(self, jeton):
        assert laisse_le_ssh_ouvert(_jeu(f'-A INPUT -p tcp --dport {jeton} -j ACCEPT'), 22) is True

    def test_multiport(self):
        jeu = _jeu('-A INPUT -p tcp -m multiport --dports 80,443,22 -j ACCEPT')
        assert laisse_le_ssh_ouvert(jeu, 22) is True

    def test_politique_accept_sans_regle(self):
        assert laisse_le_ssh_ouvert(_jeu(politique='ACCEPT'), 22) is True

    @pytest.mark.parametrize('texte,port', [
        ('', 22), ('*filter\nCOMMIT\n', 22), (OUVERT_22, 0), (OUVERT_22, 70000),
        (OUVERT_22, '22'), (OUVERT_22, None), (OUVERT_22, True),
    ])
    def test_le_doute_rend_none(self, texte, port):
        assert laisse_le_ssh_ouvert(texte, port) is None


class TestPortNomme:
    """L'ecart avec le JS : un nom de service est resolu."""

    def test_un_accept_sur_ssh_ouvre(self):
        assert laisse_le_ssh_ouvert(_jeu('-A INPUT -p tcp --dport ssh -j ACCEPT'), 22) is True

    def test_un_drop_sur_ssh_coupe(self):
        # LE cas dangereux : le JS le declare OUVERT.
        jeu = _jeu('-A INPUT -p tcp --dport ssh -j DROP', politique='ACCEPT')
        assert laisse_le_ssh_ouvert(jeu, 22) is False

    def test_ssh_ne_couvre_pas_un_autre_port(self):
        assert laisse_le_ssh_ouvert(_jeu('-A INPUT -p tcp --dport ssh -j ACCEPT'), 2222) is False

    def test_un_nom_inconnu_rend_le_verdict_indecidable(self):
        jeu = _jeu('-A INPUT -p tcp --dport monservice -j DROP', politique='ACCEPT')
        assert laisse_le_ssh_ouvert(jeu, 22) is None


# ── Les portes ───────────────────────────────────────────────────────────────

COUPE_22 = _jeu('-A INPUT -p tcp --dport 80 -j ACCEPT')


def _harnais(monkeypatch, port=22, ligne_historique=None):
    """Double tout ce qui sort : aucune machine jointe, rien d'applique pour de vrai."""
    import routes.iptables as ipt

    inserts, appliques = [], []

    class _Curseur:
        def execute(self, sql, params=None):
            if 'INSERT INTO iptables_history' in sql:
                inserts.append(params)
            self._sql = sql

        def fetchone(self):
            sql = getattr(self, '_sql', '')
            if 'FROM iptables_history h' in sql:
                return ligne_historique
            return ('rw-test-admin',) if 'FROM users' in sql else None

    class _Conn:
        def cursor(self, *a, **k):
            return _Curseur()

        def commit(self):
            pass

        def close(self):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _Session:
        def __enter__(self):
            return MagicMock()

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ipt, 'ssh_session', lambda *a, **k: _Session())
    monkeypatch.setattr(ipt, 'get_iptables_rules', lambda *a, **k: {
        'file_rules_v4': OUVERT_22, 'file_rules_v6': ''})
    monkeypatch.setattr(ipt, 'apply_iptables_rules', lambda *a, **k: appliques.append(a[2]))
    monkeypatch.setattr(ipt, 'get_current_user', lambda: (14, 3))
    monkeypatch.setattr(ipt, 'get_db_connection', lambda *a, **k: _Conn())
    monkeypatch.setattr(ipt, '_resolve_ssh_creds',
                        lambda d: ('10.0.0.1', port, 'admin', 'p', 'rp', None, 3, None))
    monkeypatch.setattr(ipt, 'server_decrypt_password', lambda v, **k: 'clair')
    monkeypatch.setattr(ipt, 'check_machine_access', lambda *a, **k: True)
    return inserts, appliques


CORPS = {'machine_id': 3, 'action': 'apply', 'rules_v6': ''}


class TestPortes:
    @pytest.mark.parametrize('chemin', ['/iptables', '/iptables-apply'])
    def test_un_jeu_qui_coupe_ssh_est_refuse_sans_rien_toucher(
            self, chemin, client, admin_headers, mock_db, monkeypatch):
        inserts, appliques = _harnais(monkeypatch)
        resp = client.post(chemin, headers=admin_headers, json=dict(CORPS, rules_v4=COUPE_22))
        assert resp.status_code == 409
        assert resp.get_json()['ssh_ouvert'] is False
        assert appliques == [] and inserts == []

    @pytest.mark.parametrize('chemin', ['/iptables', '/iptables-apply'])
    def test_temoin_un_jeu_ouvert_est_applique(self, chemin, client, admin_headers, mock_db, monkeypatch):
        inserts, appliques = _harnais(monkeypatch)
        resp = client.post(chemin, headers=admin_headers, json=dict(CORPS, rules_v4=OUVERT_22))
        assert resp.status_code == 200, resp.get_data(as_text=True)[:200]
        assert appliques == [OUVERT_22]

    def test_le_port_vient_de_la_machine(self, client, admin_headers, mock_db, monkeypatch):
        # Ouvert sur 22, la machine est jointe sur 2222 : refuse.
        inserts, appliques = _harnais(monkeypatch, port=2222)
        resp = client.post('/iptables', headers=admin_headers, json=dict(CORPS, rules_v4=OUVERT_22))
        assert resp.status_code == 409
        assert appliques == []

    def test_le_doute_est_un_refus(self, client, admin_headers, mock_db, monkeypatch):
        inserts, appliques = _harnais(monkeypatch)
        resp = client.post('/iptables', headers=admin_headers,
                           json=dict(CORPS, rules_v4='*filter\nCOMMIT\n'))
        assert resp.status_code == 409
        assert resp.get_json()['ssh_ouvert'] is None
        assert appliques == []

    def test_le_rollback_aussi(self, client, admin_headers, mock_db, monkeypatch):
        ligne = {'id': 7, 'server_id': 3, 'rules_v4': COUPE_22, 'rules_v6': '',
                 'ip': '10.0.0.1', 'port': 22, 'user': 'admin', 'password': 'enc',
                 'root_password': 'enc', 'service_account_deployed': 0, 'platform_key_deployed': 0}
        inserts, appliques = _harnais(monkeypatch, ligne_historique=ligne)
        resp = client.post('/iptables-rollback', headers=admin_headers, json={'history_id': 7})
        assert resp.status_code == 409
        assert appliques == [] and inserts == []
