"""
test_audit3_fail2ban.py - Audit n°3 : tout debannir, liste blanche, reglage d'une
jail, redemarrage, gestes de parc en flux.

Les fichiers et les scripts sont reels (voir `banc_fail2ban`) : on mesure ce que
contient jail.local apres le geste, pas le texte des commandes.
"""
import configparser
import contextlib
import json

import pytest

import fail2ban_manager as f2b
import routes.fail2ban as rf
from tests.banc_fail2ban import installe

pytestmark = pytest.mark.accorde('can_manage_fail2ban')
ROLE_2 = {'X-User-ID': '1', 'X-User-Role': '2'}

ECRIT_A_LA_MAIN = """# notes de l'equipe, a propos de [DEFAULT]
[DEFAULT]
bantime = 1h
ignoreip = 127.0.0.1/8, ::1, 192.0.2.10 ; bastion
           # supervision
           sonde.example.test, 198.51.100.0/24

           %(reseau_admin)s
reseau_admin = 203.0.113.0/28

[sshd]
backend = systemd
port = 2222
banaction = nftables
ignoreip = 203.0.113.4
maxretry = 3 ; serre
"""


class Client:
    """La session SSH : la machine voit RootWarden arriver sur ce port."""

    def __init__(self, port=22):
        self.port = port

    def exec_command(self, commande, timeout=None):
        import io
        return None, io.BytesIO(f'198.51.100.7 50000 192.0.2.10 {self.port}'.encode()), None


@pytest.fixture
def banc(monkeypatch, tmp_path):
    return installe(monkeypatch, tmp_path)


def lu_par_fail2ban(texte):
    """Ce que fail2ban lirait : son analyseur est `ConfigParser`, avec `;`."""
    c = configparser.ConfigParser(inline_comment_prefixes=';', strict=False, interpolation=None)
    c.read_string(texte)
    return {(s, o): v.replace(',', ' ').split()
            for s in ['DEFAULT', *c.sections()]
            for o, v in (c.defaults() if s == 'DEFAULT' else c._sections[s]).items()}


# ── Tout debannir ───────────────────────────────────────────────────────────

def test_tout_debannir_debannit(banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2', '2001:db8::5', '198.51.100.0/24')
    b = f2b.unban_all(Client(), 'pw', 'sshd')
    assert (banc.etat / 'jails/sshd').read_text() == ''
    assert (b['avant'], b['debannies'], b['restantes']) == (4, 4, [])


def test_tout_debannir_quand_une_commande_ne_prend_qu_une_adresse(banc):
    (banc.etat / 'une_a_la_fois').touch()
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2', '192.0.2.3')
    assert f2b.unban_all(Client(), 'pw', 'sshd')['restantes'] == []
    assert (banc.etat / 'jails/sshd').read_text() == ''


def test_une_adresse_qui_reste_bannie_se_dit(banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    (banc.etat / 'tenace').write_text('192.0.2.2')
    b = f2b.unban_all(Client(), 'pw', 'sshd')
    assert b['debannies'] == 1 and b['restantes'] == ['192.0.2.2']


def test_une_jail_illisible_leve(banc):
    with pytest.raises(f2b.Fail2banEchec):
        f2b.unban_all(Client(), 'pw', 'inconnue')
    with pytest.raises(f2b.Fail2banEchec):
        f2b.get_jail_status(Client(), 'pw', 'inconnue')


# ── Liste blanche ───────────────────────────────────────────────────────────

def test_l_ajout_garde_toutes_les_entrees(banc):
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    banc.jail_local.chmod(0o600)
    r = f2b.manage_whitelist(Client(), 'pw', 'add', '198.51.100.7')
    apres = banc.jail_local.read_text()

    attendu = lu_par_fail2ban(ECRIT_A_LA_MAIN)
    attendu['DEFAULT', 'ignoreip'].append('198.51.100.7')
    assert lu_par_fail2ban(apres) == attendu
    assert r['ips'] == attendu['DEFAULT', 'ignoreip']
    for commentaire in ("# notes de l'equipe", '; bastion', '# supervision', '; serre'):
        assert commentaire in apres
    assert banc.jail_local.stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in banc.f.iterdir()) == ['jail.d', 'jail.local']
    assert banc.redemarrages == 1


@pytest.mark.parametrize('ligne, retiree, reste', [
    ('ignoreip = 192.0.2.1', '192.0.2.1', []),
    ('ignoreip=192.0.2.1,192.0.2.2,h.example.test', '192.0.2.1', ['192.0.2.2', 'h.example.test']),
    ('ignoreip = 192.0.2.2, 192.0.2.1 ; note', '192.0.2.1', ['192.0.2.2']),
    ('ignoreip =\n  192.0.2.1\n  192.0.2.2', '192.0.2.1', ['192.0.2.2']),
    ('ignoreip: 192.0.2.1 192.0.2.2 192.0.2.1', '192.0.2.1', ['192.0.2.2']),
    ('ignoreip = 2001:DB8:0::1 ::1', '2001:db8::1', ['::1']),
])
def test_le_retrait_ne_retire_que_l_adresse_demandee(banc, ligne, retiree, reste):
    avant = f'[DEFAULT]\nbantime = 1h\n{ligne}\nmaxretry = 4\n[sshd]\nignoreip = 192.0.2.1\n'
    banc.jail_local.write_text(avant)
    f2b.manage_whitelist(Client(), 'pw', 'remove', retiree)
    attendu = lu_par_fail2ban(avant)
    attendu['DEFAULT', 'ignoreip'] = reste
    assert lu_par_fail2ban(banc.jail_local.read_text()) == attendu


def test_les_options_en_retrait_ne_sont_pas_avalees(banc):
    banc.jail_local.write_text('[DEFAULT]\n  bantime = 1h\n  maxretry = 4\n')
    f2b.manage_whitelist(Client(), 'pw', 'add', '192.0.2.7')
    assert lu_par_fail2ban(banc.jail_local.read_text()) == {
        ('DEFAULT', 'bantime'): ['1h'], ('DEFAULT', 'maxretry'): ['4'],
        ('DEFAULT', 'ignoreip'): ['127.0.0.1/8', '::1', '192.0.2.7']}


def test_une_liste_heritee_est_reprise_en_entier(banc):
    """jail.local masque jail.d/*.conf : y ecrire la seule adresse ajoutee perdrait les autres."""
    (banc.f / 'jail.d/equipe.conf').write_text('[DEFAULT]\nignoreip = 192.0.2.99, h.example.test\n')
    f2b.manage_whitelist(Client(), 'pw', 'add', '192.0.2.7')
    assert lu_par_fail2ban(banc.jail_local.read_text())['DEFAULT', 'ignoreip'] == [
        '192.0.2.99', 'h.example.test', '192.0.2.7']


def test_une_liste_fixee_apres_jail_local_refuse_sans_ecrire(banc):
    (banc.f / 'jail.d/site.local').write_text('[DEFAULT]\nignoreip = 192.0.2.99\n')
    vue = f2b.manage_whitelist(Client(), 'pw', 'list')
    assert vue['ips'] == ['192.0.2.99'] and vue['source'] == 'jail.d/site.local'
    with pytest.raises(f2b.Fail2banRefus, match='site.local'):
        f2b.manage_whitelist(Client(), 'pw', 'add', '192.0.2.7')
    assert not banc.jail_local.exists() and banc.redemarrages == 0


def test_deja_presente_ou_absente_n_ecrit_ni_ne_redemarre(banc):
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    assert f2b.manage_whitelist(Client(), 'pw', 'add', '192.0.2.10')['modifiee'] is False
    with pytest.raises(f2b.Fail2banRefus):
        f2b.manage_whitelist(Client(), 'pw', 'remove', '192.0.2.200')
    assert banc.jail_local.read_text() == ECRIT_A_LA_MAIN and banc.redemarrages == 0


def test_un_fichier_change_entre_temps_n_est_pas_ecrase(banc, monkeypatch):
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    lit = f2b._lit_config

    def puis_un_autre_ecrit(*a):
        rendu = lit(*a)
        banc.jail_local.write_text('[DEFAULT]\nbantime = 2h\n')
        return rendu
    monkeypatch.setattr(f2b, '_lit_config', puis_un_autre_ecrit)
    with pytest.raises(f2b.Fail2banEchec, match='entre-temps'):
        f2b.manage_whitelist(Client(), 'pw', 'add', '192.0.2.7')
    assert banc.jail_local.read_text() == '[DEFAULT]\nbantime = 2h\n'


# ── Activer, desactiver ─────────────────────────────────────────────────────

def test_desactiver_puis_activer_garde_les_reglages(banc):
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    f2b.disable_jail(Client(2222), 'pw', 'sshd')
    assert not (banc.etat / 'jails/sshd').exists()
    f2b.enable_jail(Client(2222), 'pw', 'sshd', 5, 3600, 600)
    attendu = lu_par_fail2ban(ECRIT_A_LA_MAIN)
    attendu.update({('sshd', 'enabled'): ['true'], ('sshd', 'maxretry'): ['5'],
                    ('sshd', 'bantime'): ['3600'], ('sshd', 'findtime'): ['600']})
    assert lu_par_fail2ban(banc.jail_local.read_text()) == attendu


@pytest.mark.parametrize('port, attendu', [(22, None), (2222, ['ssh', '2222'])])
def test_le_port_de_la_machine_est_ecrit_pour_sshd(banc, port, attendu):
    (banc.f / 'jail.conf').write_text('[sshd]\nport = ssh\n')
    f2b.enable_jail(Client(port), 'pw', 'sshd')
    assert lu_par_fail2ban(banc.jail_local.read_text()).get(('sshd', 'port')) == attendu


def test_une_configuration_refusee_remet_le_fichier_sans_arreter(banc):
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    with pytest.raises(f2b.Fail2banEchec, match='Have not found any log file') as e:
        f2b.enable_jail(Client(), 'pw', 'nginx-http-auth')
    assert 'précédent est remis' in str(e.value)
    assert banc.jail_local.read_text() == ECRIT_A_LA_MAIN
    assert banc.redemarrages == 0 and (banc.etat / 'tourne').exists()
    assert sorted(p.name for p in banc.f.iterdir()) == ['jail.d', 'jail.local']


def test_un_demarrage_rate_remet_le_fichier_et_relance(banc):
    """`systemctl restart` sort en 0 : seul le silence de fail2ban dit l'echec."""
    (banc.etat / 'sans_test').touch()   # une version sans `--test`
    (banc.etat / 'meurt_si').write_text('nginx-http-auth')
    banc.jail_local.write_text(ECRIT_A_LA_MAIN)
    with pytest.raises(f2b.Fail2banEchec, match='Il tourne de nouveau'):
        f2b.enable_jail(Client(), 'pw', 'nginx-http-auth')
    assert banc.jail_local.read_text() == ECRIT_A_LA_MAIN
    assert (banc.etat / 'tourne').exists() and banc.redemarrages == 2


def test_un_reglage_masque_est_refuse(banc):
    (banc.f / 'jail.d/site.local').write_text('[sshd]\nenabled = true\n')
    with pytest.raises(f2b.Fail2banRefus, match='site.local'):
        f2b.disable_jail(Client(), 'pw', 'sshd')
    assert not banc.jail_local.exists()
    f2b.enable_jail(Client(), 'pw', 'sshd')     # meme valeur : rien ne s'y oppose


def test_redemarrer_une_configuration_fautive_laisse_tourner(banc):
    banc.jail_local.write_text('[nginx-http-auth]\nenabled = true\n')
    with pytest.raises(f2b.Fail2banEchec, match="n'a pas été redémarré"):
        f2b.restart_fail2ban(Client(), 'pw')
    assert banc.redemarrages == 0 and (banc.etat / 'tourne').exists()


def test_redemarrer_constate_la_reponse(banc):
    f2b.restart_fail2ban(Client(), 'pw')
    (banc.etat / 'meurt_si').write_text('DEFAULT')
    banc.jail_local.write_text('[DEFAULT]\n')
    with pytest.raises(f2b.Fail2banEchec):
        f2b.restart_fail2ban(Client(), 'pw')


# ── Routes ──────────────────────────────────────────────────────────────────

@pytest.fixture
def appli(monkeypatch, banc, mock_db):
    from flask import Flask
    a = Flask(__name__)
    a.register_blueprint(rf.bp)
    a.audit, a.historique = [], []

    @contextlib.contextmanager
    def session(ip, *args, **k):
        if ip == '192.0.2.66':
            raise OSError('chemin interne /srv/secret')
        yield Client()
    import audit_chain
    monkeypatch.setattr(audit_chain, 'journalise', lambda uid, t, **k: a.audit.append(t) or True)
    monkeypatch.setattr(rf, '_historique', lambda *x: a.historique.append(x))
    monkeypatch.setattr(rf, 'ssh_session', session)
    monkeypatch.setattr(rf, '_resolve_ssh_creds',
                        lambda d: ('192.0.2.10', 22, 'u', 'p', 'r', False, 5, None))
    return a


def _post(appli, api_headers, chemin, **corps):
    return appli.test_client().post(chemin, json={'machine_id': 5, **corps},
                                    headers={**api_headers, **ROLE_2})


def test_route_tout_debannir_dit_le_compte_constate(appli, api_headers, banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    d = _post(appli, api_headers, '/fail2ban/unban_all', jail='sshd').get_json()
    assert d['success'] is True and '2 adresse' in d['message']
    assert appli.audit == ['[fail2ban] unban ip=* jail=sshd machine_id=5 resultat=ok debannies=2']
    assert [x[2] for x in appli.historique] == ['*']


def test_route_tout_debannir_incomplet_est_un_echec(appli, api_headers, banc):
    banc.bannies('sshd', '192.0.2.1', '192.0.2.2')
    (banc.etat / 'tenace').write_text('192.0.2.2')
    r = _post(appli, api_headers, '/fail2ban/unban_all', jail='sshd')
    assert r.status_code == 502 and '1 reste(nt)' in r.get_json()['message']
    assert appli.historique == [] and appli.audit[0].endswith('resultat=echec')


def test_debannir_une_adresse_non_bannie_ne_s_invente_pas(appli, api_headers, banc):
    banc.bannies('sshd', '192.0.2.1')
    d = _post(appli, api_headers, '/fail2ban/unban', jail='sshd', ip='192.0.2.9').get_json()
    assert "n'était pas banni" in d['message'] and appli.historique == []


@pytest.mark.parametrize('chemin, corps, libelle, code, resultat', [
    ('/fail2ban/restart', {}, 'redemarrage', 200, 'ok'),
    ('/fail2ban/enable_jail', {'jail': 'sshd'}, 'activation jail=sshd', 200, 'ok'),
    ('/fail2ban/enable_jail', {'jail': 'nginx-http-auth'}, 'activation jail=nginx', 502, 'echec'),
    ('/fail2ban/disable_jail', {'jail': 'sshd'}, 'desactivation jail=sshd', 200, 'ok'),
    ('/fail2ban/whitelist', {'action': 'add', 'ip': '192.0.2.7'}, 'liste blanche add', 200, 'ok'),
    ('/fail2ban/whitelist', {'action': 'remove', 'ip': '192.0.2.7'}, 'liste blanche remove', 409,
     'refuse'),
])
def test_chaque_geste_est_journalise_avec_son_resultat(appli, api_headers, banc, chemin, corps,
                                                       libelle, code, resultat):
    r = _post(appli, api_headers, chemin, **corps)
    assert r.status_code == code, r.get_json()
    assert len(appli.audit) == 1
    assert libelle in appli.audit[0] and appli.audit[0].endswith(f'resultat={resultat}')


def test_un_delai_depasse_est_une_issue_inconnue(appli, api_headers, monkeypatch):
    def trop_long(*a):
        raise TimeoutError('timed out')
    monkeypatch.setattr(rf, 'restart_fail2ban', trop_long)
    r = _post(appli, api_headers, '/fail2ban/restart')
    assert r.status_code == 504 and r.get_json()['incertain'] is True
    assert appli.audit[0].endswith('resultat=inconnu')


def test_lire_la_liste_ne_journalise_rien(appli, api_headers, banc):
    assert _post(appli, api_headers, '/fail2ban/whitelist', action='list').status_code == 200
    assert appli.audit == []


def test_une_jail_illisible_rend_502(appli, api_headers, banc):
    assert _post(appli, api_headers, '/fail2ban/jail', jail='inconnue').status_code == 502


def test_un_compte_illisible_n_ecrase_pas_le_releve(monkeypatch):
    monkeypatch.setattr(rf, 'get_db_connection', lambda: pytest.fail('le cache a ete ecrit'))
    rf._update_status_cache(5, {'installed': True, 'running': True,
                                'jails': [{'name': 'sshd', 'currently_banned': None}]})


def _parc(mock_db, *machines):
    mock_db._cursor._results = [
        {'id': i, 'name': n, 'ip': ip, 'port': 22, 'user': 'u', 'password': '',
         'root_password': '', 'service_account_deployed': 1} for i, n, ip in machines]


def test_geste_de_parc_rend_une_ligne_par_etape(appli, api_headers, mock_db, monkeypatch):
    _parc(mock_db, (1, 'srv-a', '192.0.2.10'), (2, 'srv-b', '192.0.2.11'), (3, 'srv-c', '192.0.2.66'))
    codes = iter([('fait', '', 0), ('', 'E: Unable to locate package fail2ban', 100)])
    monkeypatch.setattr(rf, 'install_fail2ban', lambda *a: next(codes))
    r = _post(appli, api_headers, '/fail2ban/install_all')
    lignes = [json.loads(x) for x in r.get_data(as_text=True).splitlines()]

    assert r.mimetype == 'text/plain'
    assert [x['type'] for x in lignes] == ['debut', 'resultat'] * 3 + ['fin']
    resultats = [x for x in lignes if x['type'] == 'resultat']
    assert [x['success'] for x in resultats] == [True, False, False]
    assert 'Unable to locate' in resultats[1]['error']
    assert 'secret' not in resultats[2]['error']
    assert (lignes[-1]['success'], lignes[-1]['reussis'], lignes[-1]['total']) == (False, 1, 3)
    assert [x.split('=')[-1] for x in appli.audit] == ['ok', 'echec', 'inconnu']


def test_une_machine_injoignable_est_un_echec_pas_une_issue_inconnue():
    class MachineInjoignable(Exception):
        pass
    assert rf._issue(MachineInjoignable('x')) == 'echec'
    assert rf._issue(TimeoutError('x')) == 'inconnu'


def test_ban_de_parc_une_saisie_fausse_ne_joint_personne(appli, api_headers, mock_db):
    _parc(mock_db, (1, 'srv-a', '192.0.2.10'))
    r = _post(appli, api_headers, '/fail2ban/ban_all_servers', ip='pas-une-adresse')
    assert r.status_code == 400 and appli.audit == []
