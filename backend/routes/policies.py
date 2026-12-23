"""
routes/policies.py - Politiques sudo + SFTP par utilisateur distant.

Routes (toutes superadmin only - role_id=3) :
    POST /policy/sudo/deploy       - Deploie une politique sudo sur un serveur
    POST /policy/sudo/audit        - Lit le fichier sudoers.d actuel
    POST /policy/sudo/remove       - Supprime le fichier sudoers.d
    POST /policy/sftp/deploy       - Deploie une politique SFTP/SSH
    POST /policy/sftp/audit        - Lit le bloc Match User actuel
    POST /policy/sftp/remove       - Supprime le bloc Match User
    POST /policy/rollback          - Restaure le contenu d'un deploiement passe
    (GET /policy/deployments a ete RETIREE : zero appelant, verifie sur l'arbre entier — E-459.)
    GET  /policy/list              - Liste toutes les politiques configurees en BDD

Securite (audit OWASP) :
- A01 Access Control : @require_role(3) sur TOUTES les routes (un admin
  classique ne peut pas reconfigurer le sudoers d'un serveur)
- A03 Injection : managers sudo/sftp ont leurs propres validations
  (regex username, path absolu, no traversal)
- A04 Insecure Design : validation visudo -cf / sshd -t avant tout move,
  backup .rwbak avant reload, rollback automatique si echec
- A09 Logging : chaque action audit_log avec policy_type, target_path,
  status, user actor
"""
import json
import logging

from flask import Blueprint, jsonify, request

from routes.helpers import resolve_ssh_creds as _resolve_ssh_creds
from routes.helpers import (
    require_api_key, require_role, require_machine_access, threaded_route,
    get_db_connection, server_decrypt_password, logger, get_current_user,
)
from ssh_utils import ssh_session
import magasin_sudo
import sudo_manager
import sftp_manager

bp = Blueprint('policies', __name__)


# ── Helpers ─────────────────────────────────────────────────────────────────



def _get_username_from_server_user_id(server_user_id: int, machine_id=None) -> str:
    """Lookup username via server_user_inventory.id. Retourne '' si introuvable.

    Patch A01 : si machine_id est fourni, on exige que la ligne appartienne bien
    a cette machine (WHERE id=%s AND machine_id=%s). Avant, un server_user_id
    d'une autre machine etait resolu sans controle -> on pouvait deployer/auditer
    un sudoers pour un username appartenant a une machine differente."""
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            if machine_id is not None:
                cur.execute(
                    "SELECT username FROM server_user_inventory WHERE id = %s AND machine_id = %s",
                    (int(server_user_id), int(machine_id)))
            else:
                cur.execute("SELECT username FROM server_user_inventory WHERE id = %s",
                            (int(server_user_id),))
            row = cur.fetchone()
    except Exception:
        return ''
    return row['username'] if row else ''


def _reussi(result) -> bool:
    """Le geste distant a-t-il abouti ? VRAI seulement si `success` vaut True.

    Audit n°2, L2-07. `sudo_remove` et `sftp_remove` enregistraient « applied »
    et desactivaient la politique quel que soit le resultat : la base disait
    « sudo retire » pendant que le sudoers restait en place. Le verdict est lu
    ici, une seule fois, et seule la valeur booleenne `True` fait une reussite :
    une cle absente, `None`, une chaine ou un dict malforme sont des ECHECS.
    """
    return isinstance(result, dict) and result.get('success') is True


# ══ CONTRAT DES GESTIONNAIRES sudo / SFTP ═══════════════════════════════════
# `deploy_policy`, `remove_policy`, `rollback_policy` rendent
# `{success: bool, target_path, previous_content, new_content,
#   validation_output, error?}` ; SFTP ajoute `restaure: bool` sur echec
# (False = la machine est restee dans un etat INTERMEDIAIRE). Ils levent
# `ValueError` sur des parametres invalides (aucun geste distant) et
# `RuntimeError` quand l'etat precedent est illisible. Le texte d'une
# exception ne part jamais au client, sauf celui d'une `ValueError`, ecrit par
# le gestionnaire pour decrire le parametre refuse.
_ERREUR_MAX = 500
_MSG_ETAT_ILLISIBLE = ("Etat de la machine illisible (elevation refusee ?) : "
                       "aucun changement n'a ete applique.")


def _geste(etiquette, fonction, *args):
    """Appelle un gestionnaire. Rend `(resultat, None)` ou `(None, (corps, statut))`.

    Seules les exceptions DU GESTIONNAIRE sont traduites ici ; celles de la
    session SSH restent a l'appelant.
    """
    try:
        return fonction(*args), None
    except ValueError as e:
        return None, ({'success': False, 'message': str(e)}, 400)
    except RuntimeError as e:
        logger.error("[%s] etat illisible : %s", etiquette, e)
        return None, ({'success': False, 'message': _MSG_ETAT_ILLISIBLE,
                       'etat_illisible': True}, 502)


def _corps_d_echec(result, defaut: str) -> dict:
    """Ce que le client apprend d'un geste en echec : la cause, et l'etat laisse.

    `error` est la cause rendue par le gestionnaire (bornee). `restaure: False`
    n'est PAS un echec ordinaire : la machine n'est ni dans l'etat demande ni
    dans l'etat d'avant, et le message le dit a part.
    """
    result = result if isinstance(result, dict) else {}
    erreur = result.get('error')
    cause = erreur[:_ERREUR_MAX] if isinstance(erreur, str) and erreur else ''
    corps = {'success': False}
    if result.get('restaure') is False:
        corps['etat_intermediaire'] = True
        corps['message'] = ("Etat intermediaire : la machine n'a PAS ete remise dans son "
                            "etat anterieur. Verification manuelle requise."
                            + (f" Cause : {cause}" if cause else ''))
    else:
        corps['message'] = cause or result.get('message') or defaut
    return corps


def _actor_id() -> int:
    """User_id du caller : l'identite RESOLUE par `get_current_user`.

    Audit 2026-11-24, FRT-8. L'en-tete brut `X-User-ID` alimentait le journal
    CHAINE, alors qu'une cle d'API d'ecran agit au nom de son createur
    (`get_current_user`, audit 2026-10-13 B-1) : la porteuse d'une telle cle
    pouvait faire signer ses gestes par quelqu'un d'autre.
    """
    uid, _ = get_current_user()
    return int(uid or 0)


def _audit_log(user_id: int, action: str, details: str):
    """Journalise une action CHAINEE dans `user_logs`.

    Scrub : un `details` long peut porter des regles sudoers, donc l'inventaire
    systeme d'une machine. Au-dela de 200 caracteres on n'en garde qu'un debut
    et une empreinte.

    ⚠ DEUX DEFAUTS CORRIGES ICI le 2026-09-05, tous deux SILENCIEUX :

    - le docblock annoncait « audit chain HMAC via trigger BDD ». **Il n'y a
      aucun trigger** : ni sur `user_logs`, ni ailleurs dans le schema. Le
      chainage n'existait pas, et le commentaire le faisait croire acquis.
    - `user_id or None` posait NULL sur une colonne `NOT NULL` des que
      l'identifiant valait 0 — l'insertion levait, et l'exception etait avalee.
      `user_logs` compte **0 ligne `[policy]`**.
    """
    import hashlib
    from audit_chain import journalise
    if len(details) > 200:
        sha = hashlib.sha256(details.encode('utf-8')).hexdigest()[:16]
        details = f"{details[:180]}... [scrubbed-sha256:{sha}]"
    journalise(int(user_id or 0), f"[policy] {action} - {details}")


def _origine_avant(machine_id, server_user_id):
    """Qui avait pose la politique sudo que ce geste remplace (`magasin_sudo`), ou None.

    Gardee avec le deploiement : l'annuler doit rendre la politique d'avant A SON
    ecran, sans quoi un prereglage de Permissions retabli passerait pour une
    politique de l'ecran Politiques et ne suivrait plus Permissions.
    """
    try:
        with get_db_connection() as conn:
            return magasin_sudo.origine_en_vigueur(conn, int(machine_id), int(server_user_id))
    except Exception as e:
        logger.warning("[policies] origine de la politique illisible : %s", e)
        return None


def _date_politique(table, machine_id, server_user_id):
    """`last_deployed_at = NOW()` : la date du serveur de base, pas celle du backend."""
    try:
        with get_db_connection() as conn:
            conn.cursor().execute(
                f"UPDATE {table} SET last_deployed_at = NOW() WHERE machine_id=%s AND server_user_id=%s",
                (int(machine_id), int(server_user_id)))
            conn.commit()
    except Exception as e:
        logger.error("[policies] date de %s non inscrite : %s", table, e)


def _inscrit_etat_retabli(policy_type, machine_id, server_user_id, contenu, origine, chemin):
    """Apres un retour arriere, la ligne de politique decrit ce qui est REELLEMENT en place."""
    manager = sudo_manager if policy_type == 'sudo' else sftp_manager
    table = f'server_user_{policy_type}_policies'
    politique = manager.politique_depuis_contenu(contenu)
    champs = {**politique, 'enabled': True} if politique else {'enabled': False}
    if policy_type == 'sudo':
        champs['origine'] = origine or magasin_sudo.POLITIQUES
    _upsert_policy_row(table, machine_id, server_user_id, _actor_id(), last_deployed_path=chemin, **champs)
    _date_politique(table, machine_id, server_user_id)


def _record_deployment(machine_id: int, server_user_id: int, policy_type: str,
                       policy_snapshot: dict, result: dict, actor_id: int,
                       status: str = 'applied') -> int:
    """Insere une ligne dans policy_deployments. Retourne l'id."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO policy_deployments "
            "(machine_id, server_user_id, policy_type, policy_snapshot, target_path, "
            "previous_file_content, new_file_content, status, validation_output, "
            "deployed_by, deployed_at) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())",
            (
                int(machine_id), int(server_user_id), policy_type,
                json.dumps(policy_snapshot),
                result.get('target_path', ''),
                result.get('previous_content'),
                result.get('new_content', ''),
                status,
                result.get('validation_output', ''),
                actor_id or None,
            )
        )
        deployment_id = cur.lastrowid
        conn.commit()
        conn.close()
        return deployment_id
    except Exception as e:
        logger.error("[policies] _record_deployment failed: %s", e)
        return 0


def _mark_supersede_previous(machine_id: int, server_user_id: int, policy_type: str):
    """Marque les anciens deployments 'applied' comme 'superseded' pour
    cette (machine, user, type). Utilise au moment d'un nouveau deploy."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE policy_deployments SET status = 'superseded' "
            "WHERE machine_id = %s AND server_user_id = %s AND policy_type = %s "
            "AND status = 'applied'",
            (int(machine_id), int(server_user_id), policy_type)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.debug("[policies] _mark_supersede_previous failed: %s", e)


def _upsert_policy_row(table: str, machine_id: int, server_user_id: int,
                        actor_id: int, **fields):
    """UPSERT dans server_user_sudo_policies ou server_user_sftp_policies.
    Met a jour last_deployed_at + last_deployed_path + created_by."""
    cols = ['machine_id', 'server_user_id', 'created_by'] + list(fields.keys())
    placeholders = ', '.join(['%s'] * len(cols))
    set_clauses = ', '.join(f"{k} = VALUES({k})" for k in fields.keys())
    values = [int(machine_id), int(server_user_id), actor_id or None] + list(fields.values())
    sql = (
        f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders}) "
        f"ON DUPLICATE KEY UPDATE {set_clauses}"
    )
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(sql, values)
        conn.commit()
        conn.close()
    except Exception as e:
        logger.error("[policies] _upsert_policy_row(%s) failed: %s", table, e)


# ── Routes SUDO ─────────────────────────────────────────────────────────────

@bp.route('/policy/sudo/deploy', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sudo_deploy():
    """Deploie une politique sudo sur un serveur pour un user.

    Body JSON : {
        machine_id, server_user_id, preset, nopasswd, runas,
        custom_rules (si preset=custom), services (si preset=systemctl_specific)
    }
    """
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400

    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    # ══ E-144 : LE REPLI RETOMBAIT DU COTE PERMISSIF ═════════════════════
    #
    # C'etait `data.get('preset', 'apt_only')`. Une requete qui OMET `preset`
    # obtenait donc `apt_only` — le prereglage dont la docstring de son propre
    # module dit : « AVERTISSEMENT : ce preset est EQUIVALENT ROOT »
    # (`sudo_manager.py:80`).
    #
    # Deviner un prereglage de privileges est une decision, et une decision ne
    # se prend pas par defaut. Fail-closed : la cle est EXIGEE.
    #
    # Le portage envoie toujours `preset`, donc il ne rencontrait pas ce repli —
    # c'est pour ca qu'il a survecu. Il restait ouvert pour tout autre appelant.
    if not data.get('preset'):
        return jsonify({'success': False,
                        'message': 'preset requis'}), 400

    policy = {
        'username': username,
        'preset': data.get('preset'),
        'nopasswd': bool(data.get('nopasswd', False)),
        'runas': data.get('runas', 'root'),
        'custom_rules': data.get('custom_rules', ''),
        'services': data.get('services', []),
    }

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            result, refus = _geste('policy/sudo/deploy', sudo_manager.deploy_policy,
                                   client, root_pass, policy)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        logger.error("[policy/sudo/deploy] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500
    if refus:
        return jsonify(refus[0]), refus[1]

    reussi = _reussi(result)
    status = 'applied' if reussi else 'failed'
    instantane = {**policy, 'origine_avant': _origine_avant(mid, server_user_id)}
    if reussi:
        _mark_supersede_previous(mid, server_user_id, 'sudo')
        _upsert_policy_row(
            'server_user_sudo_policies', mid, server_user_id, _actor_id(),
            preset=policy['preset'],
            custom_rules=policy['custom_rules'] or None,
            nopasswd=policy['nopasswd'],
            runas=policy['runas'],
            enabled=True,
            origine=magasin_sudo.POLITIQUES,
            last_deployed_path=result.get('target_path', ''),
        )
        _date_politique('server_user_sudo_policies', mid, server_user_id)

    deployment_id = _record_deployment(
        mid, server_user_id, 'sudo', instantane, result, _actor_id(), status)

    _audit_log(_actor_id(),
        f"sudo_deploy machine_id={mid} server_user_id={server_user_id} preset={policy['preset']} status={status}",
        f"target={result.get('target_path', '?')} nopasswd={policy['nopasswd']} runas={policy['runas']}")

    response = {**result, 'success': reussi, 'deployment_id': deployment_id}
    if not reussi:
        response.update(_corps_d_echec(result, "Deploiement sudo non constate."))
    return jsonify(response), (200 if reussi else 400)


@bp.route('/policy/sudo/audit', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sudo_audit():
    """Lit le fichier sudoers.d/rootwarden-<user> actuel sur le serveur."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400
    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            lu, refus = _geste('policy/sudo/audit', sudo_manager.audit_policy,
                               client, root_pass, username)
        if refus:
            return jsonify(refus[0]), refus[1]
        exists, content = lu
        return jsonify({'success': True, 'exists': exists, 'content': content,
                        'target_path': sudo_manager._target_path(username)})
    except Exception as e:
        logger.error("[policy/sudo/audit] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500


@bp.route('/policy/sudo/remove', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sudo_remove():
    """Supprime le fichier sudoers.d/rootwarden-<user>."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400
    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            result, refus = _geste('policy/sudo/remove', sudo_manager.remove_policy,
                                   client, root_pass, username)
    except Exception as e:
        logger.error("[policy/sudo/remove] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500
    if refus:
        return jsonify(refus[0]), refus[1]

    # ══ LA REVOCATION SUIT LE VERDICT — audit n°2, L2-07 ════════════════════
    # Sur echec : la ligne est `failed`, la politique RESTE active en base (le
    # sudoers est toujours en place sur la machine), et la reponse est une
    # erreur. Seule une reussite constatee supersede et desactive.
    reussi = _reussi(result)
    if reussi:
        _mark_supersede_previous(mid, server_user_id, 'sudo')
    deployment_id = _record_deployment(
        mid, server_user_id, 'sudo',
        {'username': username, 'preset': 'removed',
         'origine_avant': _origine_avant(mid, server_user_id)},
        result, _actor_id(), 'applied' if reussi else 'failed'
    )
    if reussi:
        _upsert_policy_row(
            'server_user_sudo_policies', mid, server_user_id, _actor_id(),
            enabled=False, last_deployed_path=result.get('target_path', '')
        )
    _audit_log(_actor_id(),
        f"sudo_remove machine_id={mid} server_user_id={server_user_id} username={username} "
        f"status={'applied' if reussi else 'failed'}",
        f"target={result.get('target_path', '?')}")
    if not reussi:
        return jsonify({**result, 'deployment_id': deployment_id,
                        **_corps_d_echec(
                            result, "Retrait non constate : la politique sudo reste active.")}), 502
    return jsonify({**result, 'success': True, 'deployment_id': deployment_id})


# ── Routes SFTP ─────────────────────────────────────────────────────────────

@bp.route('/policy/sftp/deploy', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sftp_deploy():
    """Deploie une politique SFTP/SSH sur un serveur pour un user."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400
    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    policy = {
        'username': username,
        'sftp_only': bool(data.get('sftp_only', False)),
        'chroot_dir': data.get('chroot_dir') or None,
        'working_dir': data.get('working_dir') or None,
        'allow_password_auth': bool(data.get('allow_password_auth', True)),
        'allow_tcp_forwarding': bool(data.get('allow_tcp_forwarding', True)),
        'allow_agent_forwarding': bool(data.get('allow_agent_forwarding', True)),
        'x11_forwarding': bool(data.get('x11_forwarding', False)),
    }

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            result, refus = _geste('policy/sftp/deploy', sftp_manager.deploy_policy,
                                   client, root_pass, policy)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except Exception as e:
        logger.error("[policy/sftp/deploy] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500
    if refus:
        return jsonify(refus[0]), refus[1]

    reussi = _reussi(result)
    status = 'applied' if reussi else 'failed'
    if reussi:
        _mark_supersede_previous(mid, server_user_id, 'sftp')
        _upsert_policy_row(
            'server_user_sftp_policies', mid, server_user_id, _actor_id(),
            sftp_only=policy['sftp_only'],
            chroot_dir=policy['chroot_dir'],
            working_dir=policy['working_dir'],
            allow_password_auth=policy['allow_password_auth'],
            allow_tcp_forwarding=policy['allow_tcp_forwarding'],
            allow_agent_forwarding=policy['allow_agent_forwarding'],
            x11_forwarding=policy['x11_forwarding'],
            enabled=True,
            last_deployed_path=result.get('target_path', ''),
        )
        _date_politique('server_user_sftp_policies', mid, server_user_id)

    deployment_id = _record_deployment(
        mid, server_user_id, 'sftp', policy, result, _actor_id(), status)

    _audit_log(_actor_id(),
        f"sftp_deploy machine_id={mid} server_user_id={server_user_id} sftp_only={policy['sftp_only']} status={status}",
        f"target={result.get('target_path', '?')} chroot={policy.get('chroot_dir') or '-'}")

    reponse = {**result, 'success': reussi, 'deployment_id': deployment_id}
    if not reussi:
        reponse.update(_corps_d_echec(result, "Deploiement SFTP non constate."))
    return jsonify(reponse), (200 if reussi else 400)


@bp.route('/policy/sftp/audit', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sftp_audit():
    """Lit le fichier sshd_config.d/rootwarden-<user>.conf actuel."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400
    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            lu, refus = _geste('policy/sftp/audit', sftp_manager.audit_policy,
                               client, root_pass, username)
        if refus:
            return jsonify(refus[0]), refus[1]
        exists, content = lu
        return jsonify({'success': True, 'exists': exists, 'content': content,
                        'target_path': sftp_manager._target_path(username)})
    except Exception as e:
        logger.error("[policy/sftp/audit] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500


@bp.route('/policy/sftp/remove', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def sftp_remove():
    """Supprime le bloc Match User et reload sshd."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    server_user_id = data.get('server_user_id')
    if not server_user_id:
        return jsonify({'success': False, 'message': 'server_user_id requis'}), 400
    username = _get_username_from_server_user_id(server_user_id, mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            result, refus = _geste('policy/sftp/remove', sftp_manager.remove_policy,
                                   client, root_pass, username)
    except Exception as e:
        logger.error("[policy/sftp/remove] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500
    if refus:
        return jsonify(refus[0]), refus[1]

    # Meme regle que `sudo_remove` (audit n°2, L2-07).
    reussi = _reussi(result)
    if reussi:
        _mark_supersede_previous(mid, server_user_id, 'sftp')
    deployment_id = _record_deployment(
        mid, server_user_id, 'sftp',
        {'username': username, 'action': 'removed'},
        result, _actor_id(), 'applied' if reussi else 'failed'
    )
    if reussi:
        _upsert_policy_row(
            'server_user_sftp_policies', mid, server_user_id, _actor_id(),
            enabled=False, last_deployed_path=result.get('target_path', '')
        )
    _audit_log(_actor_id(),
        f"sftp_remove machine_id={mid} server_user_id={server_user_id} username={username} "
        f"status={'applied' if reussi else 'failed'}",
        f"target={result.get('target_path', '?')}")
    if not reussi:
        return jsonify({**result, 'deployment_id': deployment_id,
                        **_corps_d_echec(
                            result, "Retrait non constate : la politique SFTP reste active.")}), 502
    return jsonify({**result, 'success': True, 'deployment_id': deployment_id})


# ── Rollback + Historique ──────────────────────────────────────────────────





# ══ /policy/rollback — ROUVERTE le 2026-09-07 ═══════════════════════════════
#
# Retiree par `80c2057` au motif qu'elle etait ORPHELINE. Le critere employe
# etait « aucun appelant dans le portage » — or son appelant etait un LIEN VERS
# LE LEGACY, dans `acces-sftp.blade.php` et `politiques.blade.php`. **Une
# troisieme espece de dependance qu'une sonde du portage seul ne voit pas.**
#
# La capacite etait morte AVANT ce retrait : les deux pages `adm/` qui la
# servaient avaient deja ete archivees. Le geste etait donc juste en effet et
# faux en raisonnement — et c'est le raisonnement qu'on reutilise.
#
# ⚠ POURQUOI ON NE L'ARCHIVE PAS COMME `figlet` : c'est le FILET du geste le
# plus dangereux de ces pages. Un `sudoers` malforme retire `sudo` sur la
# machine, et cela ne se rattrape PAS par le meme canal. La table garde
# `previous_file_content`, donc le contenu exact existe ; sans cette route il
# faut le RETAPER dans un formulaire, ce qui remplace un filet par une saisie.
#
# La garde est celle de ses soeurs, verifiee decorateur par decorateur :
# `@require_api_key` + `@require_role(3)` + `@require_machine_access`. Et le
# motif de step-up `#^/policy/rollback$#` existe DEJA dans
# `RoutesBackend.php:321`, il est APPLIQUE (`:404`) et un test vivant l'exerce
# — la route rouverte est donc derriere le step-up par construction, pas par
# une intention qu'il faudrait se rappeler.

@bp.route('/policy/rollback', methods=['POST'])
@require_api_key
@require_role(3)
@require_machine_access
@threaded_route
def rollback():
    """Restaure le contenu d'un deployment passé.

    Body JSON : { machine_id, deployment_id, reason }
    """
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    deployment_id = data.get('deployment_id')
    if not deployment_id:
        return jsonify({'success': False, 'message': 'deployment_id requis'}), 400
    # Audit n°2, L2-23 : un identifiant non numerique est une faute de la
    # requete (400), pas une « Erreur BDD » 500.
    try:
        deployment_id = int(deployment_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'deployment_id invalide'}), 400
    reason = (data.get('reason') or '').strip()[:500]

    # Lookup le deployment cible
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT id, machine_id, server_user_id, policy_type, "
                "previous_file_content, new_file_content, policy_snapshot, target_path, status "
                "FROM policy_deployments WHERE id = %s",
                (int(deployment_id),))
            dep = cur.fetchone()
    except Exception as e:
        # Patch A09 : pas de detail SQL au client.
        logger.error("Erreur BDD rollback lookup: %s", e)
        return jsonify({'success': False, 'message': 'Erreur BDD'}), 500

    if not dep:
        return jsonify({'success': False, 'message': 'deployment introuvable'}), 404
    if int(dep['machine_id']) != int(mid):
        return jsonify({'success': False, 'message': 'deployment_id ne correspond pas a machine_id'}), 400

    username = _get_username_from_server_user_id(dep['server_user_id'], mid)
    if not username:
        return jsonify({'success': False, 'message': 'server_user introuvable'}), 404

    try:
        instantane = json.loads(dep.get('policy_snapshot') or '{}')
    except (TypeError, ValueError):
        instantane = {}
    # Une annulation inscrite avant l'audit n°3 (P2-08) ne garde ni l'etat d'avant
    # ni celui d'apres : la « annuler » supprimerait la politique en place.
    if (instantane.get('rollback_of') and dep['previous_file_content'] is None
            and not dep.get('new_file_content')):
        return jsonify({'success': False, 'message': (
            "Cette ligne ne garde pas la configuration d'avant : rien n'a ete modifie. "
            "Deployez la politique voulue, ou annulez une autre ligne.")}), 409

    previous = dep['previous_file_content'] or ''
    policy_type = dep['policy_type']
    manager = sudo_manager if policy_type == 'sudo' else sftp_manager

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            result, refus = _geste('policy/rollback', manager.rollback_policy,
                                   client, root_pass, username, previous)
    except Exception as e:
        logger.error("[policy/rollback] %s", e)
        return jsonify({'success': False, 'message': 'Erreur SSH'}), 500
    if refus:
        return jsonify(refus[0]), refus[1]
    reussi = _reussi(result)
    # Mark original deployment as rolled_back
    if reussi:
        try:
            conn = get_db_connection()
            cur = conn.cursor()
            cur.execute(
                "UPDATE policy_deployments SET status = 'rolled_back', "
                "rolled_back_by = %s, rolled_back_at = NOW(), rollback_reason = %s "
                "WHERE id = %s",
                (_actor_id() or None, reason or None, int(deployment_id)))
            conn.commit()
            conn.close()
        except Exception:
            pass

    # Record le rollback comme nouvelle entree. Les deploiements en vigueur ne
    # sont supersedes QUE si la restauration a abouti (audit n°2, L2-07) : un
    # retour arriere rate laisse la machine dans l'etat precedent, et la base
    # doit continuer de le dire.
    retabli = {'rollback_of': int(deployment_id), 'reason': reason}
    if policy_type == 'sudo':
        retabli['origine_avant'] = _origine_avant(mid, dep['server_user_id'])
    if reussi:
        _mark_supersede_previous(mid, dep['server_user_id'], policy_type)
        _inscrit_etat_retabli(policy_type, mid, dep['server_user_id'], previous,
                              instantane.get('origine_avant'), result.get('target_path', ''))
    new_deployment_id = _record_deployment(
        mid, dep['server_user_id'], policy_type, retabli,
        result, _actor_id(), 'applied' if reussi else 'failed'
    )

    _audit_log(_actor_id(),
        f"rollback type={policy_type} machine_id={mid} server_user_id={dep['server_user_id']} from_deployment={deployment_id}",
        f"reason={reason or '-'} success={reussi}")

    reponse = {
        **result,
        'success': reussi,
        'rolled_back_deployment_id': int(deployment_id),
        'new_deployment_id': new_deployment_id,
    }
    if not reussi:
        reponse.update(_corps_d_echec(result, "Retour arriere non constate."))
    return jsonify(reponse), (200 if reussi else 400)


@bp.route('/policy/list', methods=['GET'])
@require_api_key
@require_role(3)
@threaded_route
def policies_list():
    """Liste toutes les politiques configurees (lecture des 2 tables).
    Filtre optionnel : ?machine_id=X."""
    try:
        machine_id = request.args.get('machine_id')
        machine_id = int(machine_id) if machine_id else None
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)

        sudo_sql = (
            "SELECT p.*, sui.username AS server_username, m.name AS machine_name "
            "FROM server_user_sudo_policies p "
            "JOIN server_user_inventory sui ON sui.id = p.server_user_id "
            "JOIN machines m ON m.id = p.machine_id"
        )
        sftp_sql = (
            "SELECT p.*, sui.username AS server_username, m.name AS machine_name "
            "FROM server_user_sftp_policies p "
            "JOIN server_user_inventory sui ON sui.id = p.server_user_id "
            "JOIN machines m ON m.id = p.machine_id"
        )
        params = []
        if machine_id is not None:
            sudo_sql += " WHERE p.machine_id = %s"
            sftp_sql += " WHERE p.machine_id = %s"
            params = [machine_id]
        sudo_sql += " ORDER BY p.machine_id, sui.username"
        sftp_sql += " ORDER BY p.machine_id, sui.username"

        cur.execute(sudo_sql, params)
        sudo_rows = cur.fetchall()
        cur.execute(sftp_sql, params)
        sftp_rows = cur.fetchall()
        conn.close()
    except Exception as e:
        logger.error("[policy/list] %s", e)
        return jsonify({'success': False, 'message': 'Erreur BDD'}), 500

    # Stringify les timestamps
    for collection in (sudo_rows, sftp_rows):
        for r in collection:
            for k in ('created_at', 'updated_at', 'last_deployed_at'):
                if r.get(k):
                    r[k] = str(r[k])

    return jsonify({'success': True, 'sudo_policies': sudo_rows, 'sftp_policies': sftp_rows})
