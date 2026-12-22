"""
test_gardes_alignees_sur_les_pages.py - LE BACKEND EXIGE AU MOINS CE QU'EXIGE LA
PAGE QUI L'APPELLE.

Audit 2026-11-24, FRT-1 et FRT-4.

La passerelle du portail (`/api/gateway/{chemin}`) relaie au backend tout chemin
de sa liste blanche, choisi par le NAVIGATEUR. Sa seule garde propre est la
session ; sa « reserve a l'administration » ne regarde que le ROLE. Les
permissions fines posees sur les PAGES (`perm:can_xxx`) ne protegent donc rien
sur ce chemin : un compte role 2 depourvu de `can_manage_remote_users` pouvait
forger `POST /api/gateway/delete_remote_user`. C'est au backend de les exiger.

Chaque ligne de la table nomme la route, la garde de la page appelante, et ce
que le test mesure dans les DEUX sens :
  - le compte auquel il manque EXACTEMENT ce que la page exige -> 403 ;
  - le meme compte, avec ce qu'exige la page -> la garde ne refuse pas.

« La garde ne refuse pas » ne veut pas dire « 200 » : le corps envoye est vide,
et la plupart des routes rendent 400 faute d'identifiant. C'est voulu : aucune
session SSH, aucun fil de deploiement. Ce qui est asserte est l'ABSENCE du refus
des decorateurs (`Permission insuffisante`, 401), seule propriete en jeu.

Les flux `/logs` et `/update-logs` sont pointes sur un journal absent (voir
`journaux_absents`) : sans cela, le client de test lit le flux et attend les
30 s d'inactivite du suivi.
"""
import json

import pytest

from tests.conftest import PERMISSIONS

REFUS_DE_GARDE = 'Permission insuffisante'

# (methode, chemin, permission exigee par la page ou None, role minimal, page)
#
# `permission` peut etre un TUPLE : la route a deux pages appelantes gardees par
# deux permissions, et en porter une suffit (`require_permission(*noms)`).
FRT_1 = [
    # comptes-distants : role:2 + can_manage_remote_users
    ('GET',    '/server_users_inventory',            'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/scan_server_users',                 'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/sshd_allow_user',                   'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/server_user_remove_key',            'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/remove_user_keys',                  'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/delete_remote_user',                'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/exclude_user',                      'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/admin/user_inventory/classify',     'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/admin/user_inventory/classify_bulk', 'can_manage_remote_users', 2, 'comptes-distants'),
    # cle-plateforme : role:1 + can_manage_platform_key (les gestes, role 2)
    ('POST',   '/deploy_platform_key',               'can_manage_platform_key', 2, 'cle-plateforme'),
    ('POST',   '/deploy_service_account',            'can_manage_platform_key', 2, 'cle-plateforme'),
    ('POST',   '/remove_ssh_password',               'can_manage_platform_key', 2, 'cle-plateforme'),
    ('POST',   '/reenter_ssh_password',              'can_manage_platform_key', 2, 'cle-plateforme'),
    # cles-ssh : role:1 + can_deploy_keys (journal du deploiement)
    ('GET',    '/logs',                              'can_deploy_keys',         2, 'cles-ssh'),
    # audit-ssh : role:1 + can_audit_ssh
    ('POST',   '/ssh-audit/scan-all',                'can_audit_ssh',           2, 'audit-ssh'),
    ('GET',    '/ssh-audit/fleet',                   'can_audit_ssh',           2, 'audit-ssh'),
    ('GET',    '/ssh-audit/trends',                  'can_audit_ssh',           2, 'audit-ssh'),
    ('POST',   '/ssh-audit/fix',                     'can_audit_ssh',           2, 'audit-ssh'),
    ('POST',   '/ssh-audit/save-config',             'can_audit_ssh',           2, 'audit-ssh'),
    ('POST',   '/ssh-audit/toggle',                  'can_audit_ssh',           2, 'audit-ssh'),
    ('POST',   '/ssh-audit/restore',                 'can_audit_ssh',           2, 'audit-ssh'),
    ('POST',   '/ssh-audit/reload',                  'can_audit_ssh',           2, 'audit-ssh'),
    # mises-a-jour : role:1 + can_update_linux
    ('POST',   '/reboot_server',                     'can_update_linux',        2, 'mises-a-jour'),
    ('POST',   '/apt_check_lock',                    'can_update_linux',        2, 'mises-a-jour'),
    ('GET',    '/update-logs',                       'can_update_linux',        2, 'mises-a-jour'),
    # serveurs (role:2 + can_admin_portal) ET mises-a-jour (role:1 + can_update_linux)
    ('POST',   '/server_status', ('can_admin_portal', 'can_update_linux'),      2, 'serveurs, mises-a-jour'),
    # scan-cve : role:1 + can_scan_cve ; planifications / liste blanche : role:2
    ('POST',   '/cve_scan_all',                      'can_scan_cve',            2, 'scan-cve'),
    ('GET',    '/cve_schedules',                     'can_scan_cve',            2, 'scan-cve/planifications'),
    ('POST',   '/cve_schedules',                     'can_scan_cve',            2, 'scan-cve/planifications'),
    ('PUT',    '/cve_schedules/1',                   'can_scan_cve',            2, 'scan-cve/planifications'),
    ('DELETE', '/cve_schedules/1',                   'can_scan_cve',            2, 'scan-cve/planifications'),
    ('GET',    '/cron_preview',                      'can_scan_cve',            2, 'scan-cve/planifications'),
    ('GET',    '/cve_whitelist',                     'can_scan_cve',            2, 'scan-cve/liste-blanche'),
    ('POST',   '/cve_whitelist',                     'can_scan_cve',            2, 'scan-cve/liste-blanche'),
    ('DELETE', '/cve_whitelist/1',                   'can_scan_cve',            2, 'scan-cve/liste-blanche'),
    ('GET',    '/cve_remediation',                   'can_scan_cve',            2, 'scan-cve/suivi'),
    ('POST',   '/cve_remediation',                   'can_scan_cve',            2, 'scan-cve/suivi'),
    ('GET',    '/cve_remediation/stats',             'can_scan_cve',            2, 'scan-cve/suivi'),
    # sauvegardes / serveurs : role:2 + can_admin_portal
    ('GET',    '/admin/backups',                     'can_admin_portal',        2, 'sauvegardes'),
    ('POST',   '/admin/backups',                     'can_admin_portal',        2, 'sauvegardes'),
    ('GET',    '/admin/backups/etat',                'can_admin_portal',        2, 'sauvegardes'),
    ('POST',   '/admin/backups/verify',              'can_admin_portal',        2, 'sauvegardes'),
    ('POST',   '/server_lifecycle',                  'can_admin_portal',        2, 'serveurs'),
    # pages en role:3 : permissions, notifications/preferences
    ('GET',    '/admin/temp_permissions',            None,                      3, 'permissions'),
    ('DELETE', '/admin/temp_permissions/1',          None,                      3, 'permissions'),
    ('GET',    '/admin/notification_prefs',          None,                      3, 'notifications/preferences'),
    # supervision : role:2 + can_manage_supervision (le role manquait, E-77)
    ('GET',    '/supervision/profiles',              'can_manage_supervision',  2, 'supervision'),
    ('POST',   '/supervision/profiles',              'can_manage_supervision',  2, 'supervision'),
    ('DELETE', '/supervision/profiles/1',            'can_manage_supervision',  2, 'supervision'),
    ('GET',    '/supervision/profiles/assignments',  'can_manage_supervision',  2, 'supervision'),
]

# FRT-4 : routes qui n'avaient QUE `@require_machine_access`. Le role 1 est
# GARDE la ou la page l'admet (scan-cve, cles-ssh, cle-plateforme,
# mises-a-jour) : la borne par machine continue de le limiter a SES machines.
FRT_4 = [
    ('POST',   '/docker/scan',                       None,                      2, 'docker'),
    ('GET',    '/docker/results',                    None,                      2, 'docker'),
    ('POST',   '/cve_scan',                          'can_scan_cve',            1, 'scan-cve'),
    ('GET',    '/cve_results',                       'can_scan_cve',            1, 'scan-cve'),
    ('GET',    '/cve_history',                       'can_scan_cve',            1, 'scan-cve'),
    ('GET',    '/cve_compare',                       'can_scan_cve',            1, 'scan-cve'),
    ('POST',   '/preflight_check',                   'can_deploy_keys',         1, 'cles-ssh'),
    ('POST',   '/test_platform_key',                 'can_manage_platform_key', 1, 'cle-plateforme'),
    ('GET',    '/machines/credential-status',        'can_manage_platform_key', 1, 'cle-plateforme'),
    ('GET',    '/server_user_keys',                  'can_manage_remote_users', 2, 'comptes-distants'),
    ('POST',   '/linux_version',                     'can_update_linux',        1, 'mises-a-jour'),
    ('POST',   '/last_reboot',                       'can_update_linux',        1, 'mises-a-jour'),
]

# FRT-5 : `/cve_test_connection` n'a aucun appelant au portail ; la garde est
# celle que l'audit prescrit (role 2 + `can_scan_cve`). `/cve_trends` garde le
# role 1 et se borne PAR LA REQUETE : voir test_cve_perimetre_et_opencve.py.
FRT_5 = [
    ('GET',    '/cve_test_connection',               'can_scan_cve',            2, 'aucune (scan-cve)'),
]

TOUTES = FRT_1 + FRT_4 + FRT_5

ENTETES = {
    1: {'X-User-ID': '10', 'X-User-Role': '1'},
    2: {'X-User-ID': '1', 'X-User-Role': '2'},
    3: {'X-User-ID': '2', 'X-User-Role': '3'},
}
COMPTE = {role: int(e['X-User-ID']) for role, e in ENTETES.items()}


@pytest.fixture(autouse=True)
def journaux_absents(monkeypatch):
    """Les flux `/logs` et `/update-logs` suivent un fichier jusqu'a 30 s
    d'inactivite. Pointes sur un fichier absent, ils rendent une ligne d'erreur
    et se ferment : la garde est mesuree, pas la patience du suivi."""
    import routes.ssh
    import routes.updates
    monkeypatch.setattr(routes.ssh, 'deployment_log_file', '/inexistant/deployment.log')
    monkeypatch.setattr(routes.updates, 'update_log_file', '/inexistant/update_servers.log')


@pytest.fixture
def appelle(client, api_headers):
    """Appelle une route sous un role donne ; rend (statut, message)."""
    def _appelle(methode, chemin, role):
        try:
            reponse = client.open(chemin, method=methode, headers={**api_headers, **ENTETES[role]},
                                  data='{}' if methode in ('POST', 'PUT', 'DELETE') else None,
                                  buffered=False)
        except Exception:
            # Le CORPS a leve sur la base simulee : la garde l'avait donc laisse
            # entrer. Les decorateurs, eux, ne levent jamais — ils rendent 401/403.
            return 500, None
        statut = reponse.status_code
        message = None
        if reponse.mimetype == 'application/json':
            corps = json.loads(reponse.get_data(as_text=True) or 'null')
            message = corps.get('message') if isinstance(corps, dict) else None
        reponse.close()
        return statut, message
    return _appelle


def _tout_sauf(accorde, role, permissions):
    """Le compte du role porte TOUTES les permissions du schema, sauf celles
    nommees : le temoin et le cas refuse different par ces seules permissions."""
    accorde(*[p for p in PERMISSIONS if p not in permissions], a=COMPTE[role])


def _refuse_par_la_garde(statut, message):
    return statut == 401 or (statut == 403 and message == REFUS_DE_GARDE)


def _noms(permission):
    return permission if isinstance(permission, tuple) else (permission,)


def _ident(ligne):
    return f'{ligne[0]} {ligne[1]}'


def _cas_de_refus(lignes):
    """Une ligne de table -> les comptes qui doivent etre refuses.

    Garde de ROLE : le role juste en dessous, avec TOUTES les permissions.
    Garde de PERMISSION : le role 2 avec toutes les permissions SAUF celle(s)
    de la page ; et, si la page admet le role 1, le role 1 de meme.
    """
    for l in lignes:
        if l[2] is None:
            yield pytest.param(l, l[3] - 1, id=f'{_ident(l)} role {l[3] - 1}')
        else:
            for role in sorted({2, l[3]}):
                yield pytest.param(l, role, id=f'{_ident(l)} role {role} sans permission')


@pytest.mark.parametrize('ligne, role_eprouve', list(_cas_de_refus(TOUTES)))
def test_il_manque_ce_qu_exige_la_page_refuse(appelle, mock_db, accorde, ligne, role_eprouve):
    methode, chemin, permission, _role, page = ligne
    _tout_sauf(accorde, role_eprouve, _noms(permission) if permission is not None else ())
    statut, message = appelle(methode, chemin, role_eprouve)
    assert statut == 403 and message == REFUS_DE_GARDE, (
        f'{methode} {chemin} (page {page}) : {statut} {message!r} — attendu le refus de la garde')


@pytest.mark.parametrize('ligne', TOUTES, ids=_ident)
def test_avec_ce_qu_exige_la_page_la_garde_ne_refuse_pas(appelle, mock_db, accorde, ligne):
    methode, chemin, permission, role, page = ligne
    if permission is not None:
        accorde(*_noms(permission), a=COMPTE[role])
    statut, message = appelle(methode, chemin, role)
    assert not _refuse_par_la_garde(statut, message), (
        f'{methode} {chemin} (page {page}) : refuse par la garde ({statut}) '
        'pour un compte qui a ce qu exige la page')


@pytest.mark.parametrize('ligne', [l for l in TOUTES if l[3] == 2 and l[2] is not None], ids=_ident)
def test_un_role_1_porteur_de_la_permission_reste_refuse(appelle, mock_db, accorde, ligne):
    """Le role exige par la route ne baisse pas en posant la permission."""
    methode, chemin, permission, _role, _page = ligne
    accorde(*_noms(permission), a=COMPTE[1])
    statut, message = appelle(methode, chemin, 1)
    assert statut == 403 and message == REFUS_DE_GARDE


@pytest.mark.parametrize('garde', ['can_admin_portal', 'can_update_linux'])
def test_server_status_une_des_deux_permissions_suffit(appelle, mock_db, accorde, garde):
    """Deux pages appellent `/server_status` : porter l'une OU l'autre passe."""
    accorde(garde, a=COMPTE[2])
    statut, message = appelle('POST', '/server_status', 2)
    assert not _refuse_par_la_garde(statut, message)


def test_require_permission_sans_nom_est_refuse_a_la_declaration():
    """Un decorateur qui n'exigerait rien doit echouer au chargement, pas passer."""
    from routes.helpers import require_permission
    with pytest.raises(ValueError):
        require_permission()
