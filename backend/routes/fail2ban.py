"""
routes/fail2ban.py - Routes de gestion Fail2ban sur serveurs distants.

Routes :
    POST /fail2ban/status   - Statut global (installed, running, jails)
    POST /fail2ban/jail     - Detail d'un jail (IPs bannies, config)
    POST /fail2ban/install  - Installer fail2ban
    POST /fail2ban/ban      - Bannir une IP
    POST /fail2ban/unban    - Debannir une IP
    POST /fail2ban/restart  - Redemarrer le service
    POST /fail2ban/config   - Lire jail.local
    GET  /fail2ban/history  - Historique des bans depuis la BDD
"""

import json
import logging
from flask import Blueprint, Response, jsonify, request

from routes.helpers import resolve_ssh_creds as _resolve_ssh_creds, erreur_interne
from routes.helpers import (
    require_api_key, require_role, require_permission, require_machine_access, threaded_route,
    get_db_connection, server_decrypt_password, logger, get_current_user, message_public,
    _ERREURS_DE_CONNEXION,
)
from ssh_utils import ssh_session
from fail2ban_manager import (
    get_status, get_jail_status, get_jail_config,
    install_fail2ban, ban_ip, unban_ip, unban_all,
    restart_fail2ban, get_config_file, get_fail2ban_logs,
    detect_services, enable_jail, disable_jail,
    manage_whitelist, JAIL_TEMPLATES, geoip_lookup,
    motif_refus_ban, Fail2banEchec, Fail2banRefus, _validate_ip, _validate_jail,
)

bp = Blueprint('fail2ban', __name__)


def _texte(data, cle, defaut=''):
    """Valeur TEXTE du corps, ou None si elle n'en est pas une.

    Audit n°2, L2-23 : `data.get('ip', '').strip()` levait sur un nombre ou une
    liste, hors de tout `try` : page HTML 500. Une faute de la requete se
    refuse en 400.
    """
    valeur = data.get(cle, defaut)
    if valeur is None:
        valeur = defaut
    return valeur.strip() if isinstance(valeur, str) else None


def _refus_type(cle):
    return jsonify({'success': False, 'message': f'{cle} doit etre une chaine'}), 400


# Audit n°2, L2-16 : les gestes de PARC n'atteignent pas une machine archivee —
# la regle du selecteur de la page, et celle d'`install_all` wazuh.
_NON_ARCHIVEE = "(m.lifecycle_status IS NULL OR m.lifecycle_status <> 'archived')"


# ── Helper : resolution credentials SSH ────────────────────────────────────



def _update_status_cache(machine_id: int, status: dict):
    """Met a jour la table fail2ban_status (cache dashboard)."""
    if not machine_id:
        return
    if any(j.get('currently_banned') is None for j in status.get('jails', [])):
        return  # une jail illisible n'est pas une jail sans ban : l'ancien releve reste
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO fail2ban_status (server_id, installed, running, jails_json, total_banned, last_checked)
            VALUES (%s, %s, %s, %s, %s, NOW())
            ON DUPLICATE KEY UPDATE
                installed = VALUES(installed),
                running = VALUES(running),
                jails_json = VALUES(jails_json),
                total_banned = VALUES(total_banned),
                last_checked = NOW()
        """, (
            machine_id,
            status.get('installed', False),
            status.get('running', False),
            json.dumps(status.get('jails', [])),
            sum(j.get('currently_banned', 0) for j in status.get('jails', [])),
        ))
        conn.commit()
        conn.close()
    except Exception as e:
        # Audit n°2, L2-17 : WARNING, pas DEBUG — invisible en exploitation.
        logger.warning("fail2ban status cache update failed: %s", e)


def _auteur():
    """Qui agit, pour l'historique : l'identite RESOLUE par `get_current_user`.

    Audit 2026-11-24, FRT-8 : l'en-tete brut `X-User-ID` etait recopie tel
    quel, alors qu'une cle d'API d'ecran agit au nom de son CREATEUR — l'auteur
    journalise pouvait donc etre choisi par l'appelant.
    """
    uid, _ = get_current_user()
    return str(uid) if uid else 'admin'


def _historique(machine_id, jail: str, ip: str, action: str, user: str):
    """Insere une ligne dans `fail2ban_history` (tableau de bord)."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO fail2ban_history (server_id, jail, ip_address, action, performed_by) VALUES (%s,%s,%s,%s,%s)",
            (int(machine_id), jail, ip, action, user))
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning("fail2ban history insert failed: %s", e)


def _log_ban_action(machine_id: int, jail: str, ip: str, action: str, user: str = 'admin'):
    """Un ban ou un deban REUSSI : l'historique, et la chaine d'audit.

    `fail2ban_history` est une table de TABLEAU DE BORD, hors de la chaine
    `user_logs` : le geste est ecrit aux deux endroits (audit n°2, L2-17).
    """
    if not machine_id:
        return
    _historique(machine_id, jail, ip, action, user)
    _audit(machine_id, f'{action} ip={ip} jail={jail}', 'ok', str(user))


def _dernieres(*sorties) -> str:
    """La fin d'une sortie distante, bornee : c'est la qu'apt dit pourquoi."""
    lignes = [l.strip() for x in sorties for l in (x or '').splitlines() if l.strip()]
    return ' ; '.join(lignes[-3:])[:300] or 'aucun detail'


def _audit(machine_id, geste: str, resultat: str, auteur=None):
    """Le geste ET son resultat dans la chaine d'audit. Un echec d'ecriture se dit."""
    try:
        from audit_chain import journalise
        auteur = _auteur() if auteur is None else auteur
        journalise(int(auteur) if auteur.isdigit() else 0,
                   f"[fail2ban] {geste} machine_id={int(machine_id)} resultat={resultat}")
    except Exception as e:
        logger.warning("fail2ban : journal d'audit non ecrit (%s) : %s", geste, e)


def _issue(e) -> str:
    """Machine jamais jointe : echec certain. Session tombee en route : on ne sait pas."""
    return 'echec' if type(e).__name__ in _ERREURS_DE_CONNEXION else 'inconnu'


def _geste(data, libelle: str, action, prefixe: str = ''):
    """Execute un geste sur UNE machine et journalise son resultat.

    `action(client, root_password, machine_id)` rend le corps d'une reussite, ou leve.
    `prefixe` precede le motif d'un echec a l'ecran.
    """
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400
    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            corps = action(client, root_pass, mid)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Fail2banEchec as e:
        refus = isinstance(e, Fail2banRefus)
        logger.warning("[fail2ban] %s machine_id=%s : %s", libelle, mid, e)
        _audit(mid, libelle, 'refuse' if refus else 'echec')
        return jsonify({'success': False, 'message': prefixe + str(e)}), 409 if refus else 502
    except TimeoutError:
        _audit(mid, libelle, 'inconnu')
        return jsonify({'success': False, 'incertain': True, 'message':
                        "La machine n'a pas fini à temps : relevez son état avant de "
                        "recommencer."}), 504
    except Exception as e:
        logger.error("[fail2ban] %s machine_id=%s : %s", libelle, mid, e)
        _audit(mid, libelle, _issue(e))
        return erreur_interne(e)
    _audit(mid, libelle, corps.pop('audit', 'ok'))
    return jsonify(corps)


# ── Routes ──────────────────────────────────────────────────────────────────

@bp.route('/fail2ban/status', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_status():
    """Statut global de fail2ban sur un serveur."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            status = get_status(client, root_pass)
            _update_status_cache(mid, status)
            return jsonify({'success': True, **status})
    except Fail2banEchec as e:
        # Audit n°2, L2-18 : un etat illisible n'ecrit PAS le cache.
        # Statut non-200 : un appelant qui ne lit que `reponse.ok` ne doit pas
        # prendre l'echec pour une reussite (test_verdicts_deux_cents).
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[fail2ban/status] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/jail', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_jail():
    """Detail d'un jail : IPs bannies + config."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail', 'sshd')
    if jail is None:
        return _refus_type('jail')
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            status = get_jail_status(client, root_pass, jail)
            config = get_jail_config(client, root_pass, jail)
            return jsonify({'success': True, **status, 'config': config})
    except Fail2banEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        logger.error("[fail2ban/jail] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/install', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_install_route():
    """Installe fail2ban sur un serveur."""
    data = request.get_json(silent=True) or {}

    def installe(client, root_pass, _mid):
        out, _stderr, rc = install_fail2ban(client, root_pass)
        if rc != 0:
            raise Fail2banEchec(f"installation : echec d'apt-get (code {rc}) : {_dernieres(out, _stderr)}")
        return {'success': True, 'message': 'Fail2ban installe avec succes', 'output': out[:3000]}

    return _geste(data, 'installation', installe)


@bp.route('/fail2ban/ban', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_ban():
    """Ban une IP dans un jail."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail', 'sshd')
    target_ip = _texte(data, 'ip')
    if jail is None or target_ip is None:
        return _refus_type('jail/ip')
    if not target_ip:
        return jsonify({'success': False, 'message': 'IP requise'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            # Audit n°2, L2-02 : garde anti-coupure, sur la session meme.
            motif = motif_refus_ban(client, target_ip)
            if motif:
                logger.warning("[fail2ban/ban] refuse machine_id=%s : %s", mid, motif)
                return jsonify({'success': False, 'message': motif, 'garde': 'anti-coupure'}), 409
            out, stderr, rc = ban_ip(client, root_pass, jail, target_ip)
            # ══ UNE REUSSITE SE VERIFIE, ELLE NE S'ANNONCE PAS ═══════════
            #
            # `rc` etait recu et jamais teste : sur une machine sans fail2ban la
            # commande echouait, la route rendait `success: True` avec un message
            # affirmatif, et `_log_ban_action` inscrivait la ligne d'audit AVANT
            # tout controle. La table d'audit enregistrait donc un fait qui ne
            # s'etait pas produit — et un journal d'audit ne se relit pas, on lui
            # fait confiance (E-165, mesure le 2026-08-27).
            #
            # Les deux routes voisines, `/install` et `/restart`, testaient deja
            # `rc` : l'incoherence etait interne a ce fichier.
            #
            # La ligne d'audit n'est ecrite QUE si le geste a abouti. Un echec
            # n'en laisse aucune : c'est correct, rien n'a eu lieu. Le statut HTTP
            # reste 200 — l'appel d'API, lui, a fonctionne ; c'est la commande
            # distante qui a echoue, et le corps le dit.
            if rc != 0:
                _audit(mid, f'ban ip={target_ip} jail={jail}', 'echec')
                return jsonify({
                    'success': False,
                    'message': f'{target_ip} n\'a PAS ete banni dans {jail}',
                    'output': (out or '') + (stderr or ''),
                    'exit_code': rc,
                })
            if out.strip() == '0':  # fail2ban rend le nombre d'adresses ajoutees
                return jsonify({'success': True, 'output': out,
                                'message': f'{target_ip} etait deja banni dans {jail}'})
            _log_ban_action(mid, jail, target_ip, 'ban',
                            _auteur())
            return jsonify({'success': True, 'message': f'{target_ip} banni dans {jail}', 'output': out})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        logger.error("[fail2ban/ban] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/unban', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_unban():
    """Debannit une IP d'un jail."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail', 'sshd')
    target_ip = _texte(data, 'ip')
    if jail is None or target_ip is None:
        return _refus_type('jail/ip')
    if not target_ip:
        return jsonify({'success': False, 'message': 'IP requise'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            out, stderr, rc = unban_ip(client, root_pass, jail, target_ip)
            # Meme regle qu'au ban : voir la note de `/fail2ban/ban` (E-165).
            if rc != 0:
                _audit(mid, f'unban ip={target_ip} jail={jail}', 'echec')
                return jsonify({
                    'success': False,
                    'message': f'{target_ip} n\'a PAS ete debanni de {jail}',
                    'output': (out or '') + (stderr or ''),
                    'exit_code': rc,
                })
            if out.strip() == '0':  # le nombre d'adresses retirees
                return jsonify({'success': True, 'output': out,
                                'message': f"{target_ip} n'etait pas banni dans {jail}"})
            _log_ban_action(mid, jail, target_ip, 'unban',
                            _auteur())
            return jsonify({'success': True, 'message': f'{target_ip} debanni de {jail}', 'output': out})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        logger.error("[fail2ban/unban] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/restart', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_restart():
    """Redémarre le service fail2ban."""
    data = request.get_json(silent=True) or {}

    def redemarre(client, root_pass, _mid):
        restart_fail2ban(client, root_pass)
        return {'success': True, 'message': 'Fail2ban redémarré'}

    return _geste(data, 'redemarrage', redemarre)


@bp.route('/fail2ban/config', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_config():
    """Lit le contenu de jail.local."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            config = get_config_file(client, root_pass)
            return jsonify({'success': True, 'config': config})
    except Fail2banEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[fail2ban/config] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/history', methods=['GET'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_history():
    """Historique des bans/unbans depuis la BDD."""
    server_id = request.args.get('server_id')
    if not server_id:
        return jsonify({'success': False, 'message': 'server_id requis'}), 400

    # E-164, LA MOITIE QUI RESTAIT — et le correctif partiel etait le notre.
    #
    # Le cast vivait A L'INTERIEUR du `try` ci-dessous : un `server_id` non
    # numerique levait une `ValueError` que le `except Exception` attrapait, et
    # la route rendait « Erreur interne » en **500**. La premiere moitie d'E-164
    # est bien fermee — c'est du JSON, l'appelant peut le lire — mais la faute
    # est dans la REQUETE, et un 500 dit qu'elle est dans le serveur.
    #
    # Caste ICI, donc hors du `try` : la faute se refuse en 400, et le `try`
    # retrouve son role, qui est de couvrir la BASE et rien d'autre.
    try:
        server_id = int(server_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'server_id doit etre un nombre'}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT id, jail, ip_address, action, performed_by, created_at
            FROM fail2ban_history
            WHERE server_id = %s
            ORDER BY created_at DESC
            LIMIT 50
        """, (server_id,))
        history = cur.fetchall()
        conn.close()

        # Serialize datetimes
        for h in history:
            if hasattr(h.get('created_at'), 'isoformat'):
                h['created_at'] = h['created_at'].isoformat()

        return jsonify({'success': True, 'history': history})
    except Exception as e:
        logger.error("[fail2ban/history] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/services', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_services():
    """Detecte les services installes et les jails disponibles."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            services = detect_services(client, root_pass)
            return jsonify({'success': True, 'services': services})
    except Fail2banEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[fail2ban/services] %s", e)
        return erreur_interne(e)


@bp.route('/fail2ban/enable_jail', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_enable_jail():
    """Active un jail avec configuration personnalisee."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail')
    if jail is None:
        return _refus_type('jail')
    try:
        maxretry = int(data.get('maxretry', 5))
        bantime = int(data.get('bantime', 3600))
        findtime = int(data.get('findtime', 600))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'Parametres numeriques invalides'}), 400

    if not jail:
        return jsonify({'success': False, 'message': 'Jail requis'}), 400

    return _geste(
        data, f'activation jail={jail[:64]} maxretry={maxretry} bantime={bantime} findtime={findtime}',
        lambda client, root_pass, _mid: {
            'success': True,
            'message': enable_jail(client, root_pass, jail, maxretry, bantime, findtime)},
        f'Jail {jail} NON activee : ')


@bp.route('/fail2ban/disable_jail', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_disable_jail():
    """Desactive un jail."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail')
    if jail is None:
        return _refus_type('jail')
    if not jail:
        return jsonify({'success': False, 'message': 'Jail requis'}), 400

    return _geste(
        data, f'desactivation jail={jail[:64]}',
        lambda client, root_pass, _mid: {'success': True,
                                   'message': disable_jail(client, root_pass, jail)},
        f'Jail {jail} NON desactivee : ')


# ── Whitelist ───────────────────────────────────────────────────────────────

@bp.route('/fail2ban/whitelist', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_whitelist():
    """Gere la whitelist ignoreip (list/add/remove)."""
    data = request.get_json(silent=True) or {}
    action = data.get('action', 'list')
    target_ip = _texte(data, 'ip')
    if target_ip is None:
        return _refus_type('ip')
    if action not in ('list', 'add', 'remove'):
        return jsonify({'success': False, 'message': 'action invalide'}), 400

    if action in ('add', 'remove') and not target_ip:
        return jsonify({'success': False, 'message': 'IP requise'}), 400

    if action != 'list':
        return _geste(data, f'liste blanche {action} ip={target_ip[:64]}',
                      lambda client, root_pass, _mid: manage_whitelist(client, root_pass, action, target_ip),
                      'Liste blanche NON modifiee : ')

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            return jsonify(manage_whitelist(client, root_pass, action))
    except Fail2banEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[fail2ban/whitelist] %s", e)
        return erreur_interne(e)


# ── Unban All ───────────────────────────────────────────────────────────────

@bp.route('/fail2ban/unban_all', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_unban_all():
    """Debannit toutes les IPs d'un jail."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail', 'sshd')
    if jail is None:
        return _refus_type('jail')

    def debannit(client, root_pass, mid):
        b = unban_all(client, root_pass, jail)
        if b['restantes']:
            raise Fail2banEchec(
                f"{b['debannies']} adresse(s) debannie(s) sur {b['avant']} dans {jail} ; "
                f"{len(b['restantes'])} reste(nt) bannie(s)")
        if not b['avant']:
            return {'success': True, 'message': f"Aucune adresse n'etait bannie dans {jail}",
                    'debannies': 0, 'audit': 'ok debannies=0'}
        _historique(mid, jail, '*', 'unban', _auteur())
        nouvelles = (f" ; {b['nouvelles']} nouvelle(s) bannie(s) entre-temps"
                     if b['nouvelles'] else '')
        return {'success': True, 'debannies': b['debannies'],
                'message': f"{b['debannies']} adresse(s) debannie(s) de {jail}{nouvelles}",
                'audit': f"ok debannies={b['debannies']}"}

    return _geste(data, f'unban ip=* jail={jail[:64]}', debannit)


# ── Gestes de parc : un flux JSON-lines ─────────────────────────────────────
#
# Une machine peut prendre deux minutes : rendue d'un bloc, la reponse depassait
# le delai de la passerelle, l'ecran annoncait un echec, et le parc continuait.
# Lignes : {type: debut}, {type: resultat}, puis {type: fin} — sans cette
# derniere, l'appelant sait que le compte rendu est incomplet.

def _par_machine(machines, libelle, geste, resume):
    """Generateur du flux. `geste(client, root_password, machine)` rend les champs
    du resultat, dont `success`. `resume(ok, total)` rend la phrase finale."""
    auteur = _auteur()  # lu ici : le generateur s'execute hors de la requete

    def lignes():
        reussis = 0
        for m in machines:
            yield json.dumps({'type': 'debut', 'server': m['name']}) + '\n'
            try:
                ssh_pass = server_decrypt_password(m.get('password') or '', logger=logger) or ''
                root_pass = server_decrypt_password(m.get('root_password') or '', logger=logger) or ''
                with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                                 service_account=m.get('service_account_deployed', False)) as client:
                    resultat = geste(client, root_pass, m)
                verdict = 'ok' if resultat['success'] else 'echec'
            except Exception as e:
                logger.warning("[fail2ban] %s sur %s : %s", libelle, m['name'], e)
                resultat, verdict = {'success': False, 'error': message_public(e)}, _issue(e)
            reussis += bool(resultat['success'])
            if not resultat.pop('journalise', False):
                _audit(m['id'], libelle, verdict, auteur)
            yield json.dumps({'type': 'resultat', 'server': m['name'], **resultat}) + '\n'
        yield json.dumps({'type': 'fin', 'success': reussis == len(machines),
                          'message': resume(reussis, len(machines)),
                          'total': len(machines), 'reussis': reussis}) + '\n'
    return lignes


# ── Ban cross-serveur ───────────────────────────────────────────────────────

@bp.route('/fail2ban/ban_all_servers', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_fail2ban')  # E-152
@threaded_route
def fail2ban_ban_all_servers():
    """Ban une IP sur tous les serveurs avec fail2ban actif."""
    data = request.get_json(silent=True) or {}
    jail = _texte(data, 'jail', 'sshd')
    target_ip = _texte(data, 'ip')
    if jail is None or target_ip is None:
        return _refus_type('jail/ip')
    if not target_ip:
        return jsonify({'success': False, 'message': 'IP requise'}), 400

    try:  # avant le flux : une saisie fausse se refuse une fois, pas par machine
        target_ip, jail = _validate_ip(target_ip), _validate_jail(jail)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    # Recuperer tous les serveurs avec fail2ban actif (hors archives, L2-16)
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT m.id, m.name, m.ip, m.port, m.user, m.password, m.root_password,
                   m.service_account_deployed
            FROM machines m
            INNER JOIN fail2ban_status f ON m.id = f.server_id
            WHERE f.running = 1 AND """ + _NON_ARCHIVEE)
        machines = cur.fetchall()
        conn.close()
    except Exception as e:
        return erreur_interne(e)

    if not machines:
        return jsonify({'success': False, 'total': 0, 'reussis': 0, 'results': [],
                        'message': 'Aucun serveur avec fail2ban actif : rien n\'a ete fait'}), 409
    auteur = _auteur()

    def bannit(client, root_pass, m):
        # La garde anti-coupure, machine par machine : l'adresse de RootWarden
        # vue par chacune peut differer (audit n°2, L2-02).
        motif = motif_refus_ban(client, target_ip)
        if motif:
            return {'success': False, 'error': motif, 'garde': 'anti-coupure'}
        out, stderr, rc = ban_ip(client, root_pass, jail, target_ip)
        if rc != 0:
            return {'success': False, 'error': ((stderr or '') + (out or ''))[:100],
                    'exit_code': rc}
        _log_ban_action(m['id'], jail, target_ip, 'ban', auteur)
        return {'success': True, 'journalise': True}

    flux = _par_machine(machines, f'ban ip={target_ip} jail={jail}', bannit,
                        lambda ok, n: f'{target_ip} banni sur {ok}/{n} serveurs')
    return Response(flux(), mimetype='text/plain')


# ── Templates ───────────────────────────────────────────────────────────────

@bp.route('/fail2ban/templates', methods=['GET'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@threaded_route
def fail2ban_templates():
    """Retourne les templates de configuration jail."""
    return jsonify({'success': True, 'templates': JAIL_TEMPLATES})


# ── Logs viewer ─────────────────────────────────────────────────────────────

@bp.route('/fail2ban/logs', methods=['POST'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_logs():
    """Lit les dernieres lignes du log fail2ban."""
    data = request.get_json(silent=True) or {}
    # UNE FAUTE DE LA REQUETE SE REFUSE, ELLE NE CASSE PAS.
    #
    # Ce cast etait hors du `try` de la route : un `lines` non numerique y levait
    # une `ValueError` que rien n'attrapait, et Flask rendait une page **HTML**
    # « 500 Internal Server Error » — pas meme du JSON, donc le frontend echouait
    # aussi a la lire. La faute etait dans la requete, le statut disait qu'elle
    # etait dans le serveur (E-164, mesure le 2026-08-27).
    #
    # La borne, elle, existait deja — mais ailleurs : `get_fail2ban_logs` fait
    # `max(10, min(500, int(lines)))`. La route doublait donc une validation
    # qu'elle faisait moins bien, et c'est sa copie qui cassait.
    try:
        lines = int(data.get('lines', 50))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'lines doit etre un nombre'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            logs = get_fail2ban_logs(client, root_pass, lines)
            return jsonify({'success': True, 'logs': logs})
    except Fail2banEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[fail2ban/logs] %s", e)
        return erreur_interne(e)


# ── Stats timeline ──────────────────────────────────────────────────────────

@bp.route('/fail2ban/stats', methods=['GET'])
@require_api_key
@require_permission('can_manage_fail2ban')  # E-152
@require_machine_access
@threaded_route
def fail2ban_stats():
    """Stats des bans/unbans par jour (30 jours)."""
    server_id = request.args.get('server_id') or request.args.get('machine_id')
    # Meme faute qu'E-164, restee sur cette route : un `days` non numerique y
    # levait une `ValueError` hors de tout `try`, donc une page HTML 500. Corrige
    # au meme lot que la quatrieme occurrence d'E-165 — chercher la branche
    # jumelle est une regle de ce chantier, pas une precaution.
    try:
        days = min(max(1, int(request.args.get('days', 30))), 90)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'days doit etre un nombre'}), 400

    if not server_id:
        return jsonify({'success': False, 'message': 'server_id requis'}), 400

    # E-164, la moitie qui restait — meme faute que sur `/history`, meme remede.
    # `days` etait deja caste hors du `try` juste au-dessus : le cas visible
    # etait traite et le cas voisin pris a l'envers, dans la MEME fonction.
    try:
        server_id = int(server_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'server_id doit etre un nombre'}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT DATE(created_at) as day, action, COUNT(*) as count
            FROM fail2ban_history
            WHERE server_id = %s AND created_at >= DATE_SUB(NOW(), INTERVAL %s DAY)
            GROUP BY DATE(created_at), action
            ORDER BY day
        """, (server_id, days))
        rows = cur.fetchall()
        conn.close()

        for r in rows:
            if hasattr(r.get('day'), 'isoformat'):
                r['day'] = r['day'].isoformat()

        return jsonify({'success': True, 'stats': rows})
    except Exception as e:
        logger.error("[fail2ban/stats] %s", e)
        return erreur_interne(e)


# ── Install all ─────────────────────────────────────────────────────────────

@bp.route('/fail2ban/install_all', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_fail2ban')  # E-152
@threaded_route
def fail2ban_install_all():
    """Installe fail2ban sur les serveurs qui ne l'ont pas.

    Audit n°2, L2-16. Les machines ARCHIVEES sont exclues. `machine_ids`
    (liste d'entiers), quand il est fourni, BORNE le geste aux machines
    designees. Son absence garde le perimetre historique (tout le parc non
    archive) : la page l'appelle aujourd'hui avec un corps vide, et le refuser
    casserait son bouton. Le rendre obligatoire, comme `wazuh/install_all`
    (E-224), suppose que la page envoie la liste qu'elle affiche deja.
    """
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids')
    if machine_ids is not None:
        if not isinstance(machine_ids, list) or not machine_ids:
            return jsonify({'success': False,
                            'message': 'machine_ids doit etre une liste non vide'}), 400
        try:
            machine_ids = [int(x) for x in machine_ids]
        except (TypeError, ValueError):
            return jsonify({'success': False,
                            'message': "machine_ids doit etre une liste d'entiers"}), 400
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        requete = ("""
            SELECT m.id, m.name, m.ip, m.port, m.user, m.password, m.root_password,
                   m.service_account_deployed
            FROM machines m
            LEFT JOIN fail2ban_status f ON m.id = f.server_id
            WHERE (f.installed IS NULL OR f.installed = 0) AND """ + _NON_ARCHIVEE)
        params = []
        if machine_ids is not None:
            requete += " AND m.id IN (" + ','.join(['%s'] * len(machine_ids)) + ")"
            params = machine_ids
        cur.execute(requete, params)
        machines = cur.fetchall()
        conn.close()
    except Exception as e:
        return erreur_interne(e)

    if not machines:
        return jsonify({'success': True, 'message': 'Tous les serveurs ont deja Fail2ban', 'results': []})

    def installe(client, root_pass, m):
        out, stderr, rc = install_fail2ban(client, root_pass)
        if rc != 0:
            return {'success': False, 'exit_code': rc, 'error': _dernieres(out, stderr)}
        return {'success': True}

    flux = _par_machine(machines, 'installation', installe,
                        lambda ok, n: f'Fail2ban installe sur {ok}/{n} serveurs')
    return Response(flux(), mimetype='text/plain')


# ── GeoIP ───────────────────────────────────────────────────────────────────

@bp.route('/fail2ban/geoip', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_fail2ban')
@threaded_route
def fail2ban_geoip():
    """Lookup GeoIP pour une IP."""
    data = request.get_json(silent=True) or {}
    target_ip = _texte(data, 'ip')
    if target_ip is None:
        return _refus_type('ip')
    if not target_ip:
        return jsonify({'success': False, 'message': 'IP requise'}), 400

    try:
        result = geoip_lookup(target_ip)
        return jsonify({'success': True, **result})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        return erreur_interne(e)
