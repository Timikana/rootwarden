"""
routes/admin.py - Routes d'administration.

Routes :
    GET  /admin/backups               - Liste les backups
    POST /admin/backups               - Cree un backup
    GET  /admin/backups/etat          - Etat de la sauvegarde automatique (supervision)
    POST /server_lifecycle            - Met a jour le statut lifecycle
    POST /exclude_user                - Exclut un user de la synchronisation
    GET  /admin/temp_permissions      - Liste les permissions temporaires actives
    POST /admin/temp_permissions      - Accorde une permission temporaire
    DELETE /admin/temp_permissions/<id> - Revoque une permission temporaire
    GET  /admin/notification_prefs    - Liste les preferences de notification par user
    POST /admin/notification_prefs    - Toggle une preference de notification
"""

import os
import re
from datetime import datetime

from flask import Blueprint, jsonify, request

from routes.helpers import (
    require_api_key, require_role, require_permission, threaded_route, get_db_connection,
    erreur_interne, get_current_user, corps_json, logger,
)
from audit_chain import journalise

bp = Blueprint('admin', __name__)


# ══ ENTREES BORNEES — audit n°2, L3-16 / L3-18 ═══════════════════════════════
#
# `int(machine_id)` sur une valeur non numerique levait au milieu de la route
# (500) ; le nom d'une permission temporaire, sa machine et les dates etaient
# ecrits tels que recus. Une valeur invalide rend desormais 400.
_MOTIF_PERMISSION = re.compile(r'can_[a-z][a-z_]{1,48}')


def _identifiant(valeur, facultatif=False):
    """Entier strictement positif, ou None si `facultatif` et absent ; ValueError sinon."""
    if facultatif and valeur in (None, ''):
        return None
    if isinstance(valeur, bool):
        raise ValueError('identifiant invalide')
    n = int(valeur)
    if n <= 0:
        raise ValueError('identifiant invalide')
    return n


def _date_ou_none(valeur):
    if valeur in (None, ''):
        return None
    datetime.strptime(str(valeur), '%Y-%m-%d')
    return str(valeur)


def _refus(message, code=400):
    return jsonify({'success': False, 'message': message}), code


@bp.route('/admin/backups', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')  # Audit 2026-11-24, FRT-1
@threaded_route
def list_backups():
    from db_backup import list_backups as _list, operation_en_cours
    # `en_cours` : une operation peut durer plus que la passerelle n'attend.
    return jsonify({'success': True, 'backups': _list(), 'en_cours': operation_en_cours()})


@bp.route('/admin/backups', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')  # Audit 2026-11-24, FRT-1
@threaded_route
def create_backup():
    from db_backup import create_backup as _create, cleanup_old_backups, OperationEnCours
    try:
        path = _create()
        cleanup_old_backups()
        # FRT-10 : le NOM du fichier, pas son chemin dans le conteneur — c'est
        # le nom que `/admin/backups/verify` et `/restore` attendent.
        return jsonify({'success': True, 'filename': os.path.basename(str(path))})
    except OperationEnCours as e:
        return _refus(str(e), 409)
    except Exception as e:
        return erreur_interne(e)


@bp.route('/admin/backups/etat', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')  # Audit 2026-11-24, FRT-1
@threaded_route
def etat_backups():
    """Etat de la sauvegarde automatique : derniere reussie, derniere tentative.

    Authentifiee, et pas dans `/test` : la sonde de vie n'est exemptee de cle
    que parce qu'elle ne rend AUCUN detail d'etat (voir routes/monitoring.py).
    """
    from db_backup import etat_sauvegarde
    return jsonify({'success': True, **etat_sauvegarde()})


@bp.route('/admin/backups/verify', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')  # Audit 2026-11-24, FRT-1
@threaded_route
def verify_backup_route():
    """Test de restauration non destructif : verifie integrite + lisibilite."""
    from flask import request
    from db_backup import verify_backup as _verify
    data = corps_json()
    try:
        res = _verify(data.get('filename', ''))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    return jsonify({'success': True, **res})


@bp.route('/admin/backups/restore', methods=['POST'])
@require_api_key
@require_role(3)
@threaded_route
def restore_backup_route():
    """Restaure la base depuis un backup. DESTRUCTIF -> superadmin uniquement.
    Un backup de securite est cree automatiquement avant ecrasement."""
    from flask import request
    from routes.helpers import get_current_user, logger as _logger
    from db_backup import restore_backup as _restore, OperationEnCours
    data = corps_json()
    filename = data.get('filename', '')
    # Restaurer sans sauvegarde de securite exige un booleen EXPLICITE (BUG-PY-12).
    sans_filet = data.get('sans_sauvegarde_securite') is True
    # Audit n°2, L3-14 : un dump sans empreinte sha256 ne se restaure que sur
    # demande explicite (meme booleen strict).
    sans_empreinte = data.get('sans_empreinte') is True
    try:
        res = _restore(filename, sans_sauvegarde_securite=sans_filet,
                       sans_empreinte=sans_empreinte)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except OperationEnCours as e:
        return _refus(str(e), 409)
    # Journal des commandes (trail bastion) : la restauration est une operation majeure
    try:
        from command_logger import log_command
        uid, _ = get_current_user()
        log_command(None, uid, f"DB restore from {filename}", context='db_restore',
                    success=res.get('success'),
                    detail=f"{res.get('statements', 0)} statements, safety={res.get('safety_backup')}")
    except Exception:
        pass
    if not res.get('success'):
        return jsonify({'success': False, 'message': res.get('error') or 'Restauration echouee',
                        'empreinte_absente': bool(res.get('empreinte_absente')),
                        'safety_backup': res.get('safety_backup')}), (
                            409 if res.get('empreinte_absente') else 500)
    return jsonify({'success': True, **res})


@bp.route('/server_lifecycle', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')  # Audit 2026-11-24, FRT-1
@threaded_route
def update_server_lifecycle():
    data = corps_json()
    machine_id = data.get('machine_id')
    lifecycle_status = data.get('lifecycle_status')
    retire_date = data.get('retire_date')
    if not machine_id or lifecycle_status not in ('active', 'retiring', 'archived'):
        return jsonify({'success': False, 'message': 'machine_id et lifecycle_status requis'}), 400
    try:
        machine_id = _identifiant(machine_id)
        retire_date = _date_ou_none(retire_date)
    except (ValueError, TypeError):
        return _refus('machine_id ou retire_date invalide')
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE machines SET lifecycle_status = %s, retire_date = %s WHERE id = %s",
                    (lifecycle_status, retire_date, machine_id))
        conn.commit()
        return jsonify({'success': True, 'updated': cur.rowcount > 0})
    finally:
        conn.close()


@bp.route('/exclude_user', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@threaded_route
def exclude_user():
    data = corps_json()
    machine_id = data.get('machine_id')
    username = (data.get('username') or '').strip()
    reason = (data.get('reason') or '').strip()
    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    try:
        machine_id = _identifiant(machine_id)
    except (ValueError, TypeError):
        return _refus('machine_id invalide')
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("INSERT IGNORE INTO user_exclusions (machine_id, username, reason) VALUES (%s, %s, %s)",
                    (machine_id, username, reason))
        conn.commit()
        return jsonify({'success': True, 'message': f"'{username}' exclu"})
    finally:
        conn.close()


@bp.route('/admin/temp_permissions', methods=['GET'])
@require_api_key
@require_role(3)  # Audit 2026-11-24, FRT-1
@threaded_route
def list_temp_permissions():
    """Liste les permissions temporaires actives (non expirees)."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT tp.*, u.name as user_name, g.name as granted_by_name, m.name as machine_name
            FROM temporary_permissions tp
            JOIN users u ON tp.user_id = u.id
            JOIN users g ON tp.granted_by = g.id
            LEFT JOIN machines m ON tp.machine_id = m.id
            WHERE tp.expires_at > NOW()
            ORDER BY tp.expires_at
        """)
        perms = cur.fetchall()
        for p in perms:
            for k in ('expires_at', 'created_at'):
                if p.get(k) and hasattr(p[k], 'isoformat'):
                    p[k] = p[k].isoformat()
        return jsonify({'success': True, 'permissions': perms})
    finally:
        conn.close()


@bp.route('/admin/temp_permissions', methods=['POST'])
@require_api_key
@require_role(3)
@threaded_route
def grant_temp_permission():
    """Accorde une permission temporaire a un utilisateur."""
    data = corps_json()
    user_id = data.get('user_id')
    permission = (data.get('permission') or '').strip()
    try:
        hours = int(data.get('hours', 24))  # robustesse : 500 evite sur valeur non-numerique
    except (ValueError, TypeError):
        hours = 24
    machine_id = data.get('machine_id')
    reason = (data.get('reason') or '').strip()
    # FRT-8 : l'identite RESOLUE (une cle d'API agit au nom de son createur),
    # jamais l'en-tete brut.
    granted_by, _ = get_current_user()

    if not user_id or not permission:
        return jsonify({'success': False, 'message': 'user_id et permission requis'}), 400
    if hours < 1 or hours > 720:
        return jsonify({'success': False, 'message': 'Duree entre 1h et 720h (30 jours)'}), 400
    if not _MOTIF_PERMISSION.fullmatch(permission):
        return _refus('permission invalide (forme attendue : can_...)')
    try:
        user_id = _identifiant(user_id)
        machine_id = _identifiant(machine_id, facultatif=True)
    except (ValueError, TypeError):
        return _refus('user_id ou machine_id invalide')
    # `granted_by or 1` etait du code mort (role 3 exige, donc un compte reel) et,
    # s'il avait servi, aurait attribue l'octroi au compte #1. On refuse plutot.
    if not granted_by:
        return jsonify({'success': False, 'message': 'Octroyeur non identifie'}), 403

    conn = get_db_connection()
    try:
        # L3-16 : une elevation de droits entre dans la chaine d'audit, dans la
        # transaction de l'octroi : pas de trace, pas d'octroi.
        try:
            journalise(int(granted_by),
                       f"[temp_permission] octroi '{permission}' a user #{user_id} pour {hours}h"
                       f" machine={machine_id or 'toutes'}", conn=conn)
        except Exception:
            return _refus("Permission NON accordee : le geste n'a pas pu etre inscrit au "
                          "journal d'audit. Reessayez.", 503)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO temporary_permissions (user_id, permission, machine_id, granted_by, reason, expires_at) "
            "VALUES (%s, %s, %s, %s, %s, DATE_ADD(NOW(), INTERVAL %s HOUR))",
            (user_id, permission, machine_id, granted_by, reason, hours)
        )
        conn.commit()
        # Notification pour l'utilisateur concerne
        try:
            from notify import notify
            notify(
                user_id=user_id, type='perm_granted',
                title=f"Permission temporaire accordee",
                message=f"'{permission}' pour {hours}h - {reason or 'sans raison'}",
                link='/adm/admin_page.php#permissions',
            )
        except Exception as e:
            logger.warning("Notification d'octroi de permission non envoyee : %s", e)
        return jsonify({'success': True, 'message': f"Permission '{permission}' accordee pour {hours}h"})
    finally:
        conn.close()


@bp.route('/admin/temp_permissions/<int:perm_id>', methods=['DELETE'])
@require_api_key
@require_role(3)  # Audit 2026-11-24, FRT-1
@threaded_route
def revoke_temp_permission(perm_id):
    """Revoque une permission temporaire."""
    revoque_par, _ = get_current_user()
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT user_id, permission FROM temporary_permissions WHERE id = %s", (perm_id,))
        ligne = cur.fetchone() or {}
        try:
            journalise(int(revoque_par or 0),
                       f"[temp_permission] retrait #{perm_id} '{ligne.get('permission', '?')}' "
                       f"de user #{ligne.get('user_id', '?')}", conn=conn)
        except Exception:
            return _refus("Permission NON retiree : le geste n'a pas pu etre inscrit au "
                          "journal d'audit. Reessayez.", 503)
        cur.execute("DELETE FROM temporary_permissions WHERE id = %s", (perm_id,))
        conn.commit()
        return jsonify({'success': True, 'deleted': cur.rowcount > 0})
    finally:
        conn.close()


# ── Notification preferences ────────────────────────────────────────────

VALID_EVENT_TYPES = (
    'cve_scan', 'ssh_audit', 'compliance_report',
    'security_alert', 'backup_status', 'update_status',
)


@bp.route('/admin/notification_prefs', methods=['GET'])
@require_api_key
@require_role(3)  # Audit 2026-11-24, FRT-1
@threaded_route
def list_notification_prefs():
    """Liste les preferences de notification de tous les users actifs."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT u.id AS user_id, u.name, u.email, u.role_id,
                   np.event_type, np.channel, np.enabled
            FROM users u
            LEFT JOIN notification_preferences np ON u.id = np.user_id
            WHERE u.active = 1
            ORDER BY u.role_id DESC, u.name, np.event_type
        """)
        rows = cur.fetchall()

        users = {}
        for r in rows:
            uid = r['user_id']
            if uid not in users:
                users[uid] = {
                    'user_id': uid,
                    'name': r['name'],
                    'email': r['email'] or '',
                    'role_id': r['role_id'],
                    'prefs': {},
                }
            if r['event_type']:
                users[uid]['prefs'][r['event_type']] = {
                    'enabled': bool(r['enabled']),
                    'channel': r['channel'] or 'both',
                }

        return jsonify({
            'success': True,
            'users': list(users.values()),
            'event_types': list(VALID_EVENT_TYPES),
        })
    finally:
        conn.close()


@bp.route('/admin/notification_prefs', methods=['POST'])
@require_api_key
@require_role(3)
@threaded_route
def toggle_notification_pref():
    """Toggle une preference de notification pour un user."""
    data = corps_json()
    user_id = data.get('user_id')
    event_type = (data.get('event_type') or '').strip()
    enabled = 1 if str(data.get('value', 0)) in ('1', 'true', 'True', 'on') else 0

    if not user_id or event_type not in VALID_EVENT_TYPES:
        return jsonify({'success': False, 'message': 'user_id et event_type valides requis'}), 400
    try:
        user_id = _identifiant(user_id)
    except (ValueError, TypeError):
        return _refus('user_id invalide')

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO notification_preferences (user_id, event_type, enabled)
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE enabled = %s, updated_at = NOW()
        """, (user_id, event_type, enabled, enabled))
        conn.commit()
        return jsonify({'success': True, 'enabled': bool(enabled)})
    finally:
        conn.close()


# ── Server user inventory ───────────────────────────────────────────────

VALID_INVENTORY_STATUS = ('managed', 'excluded', 'unmanaged')


@bp.route('/admin/user_inventory/classify', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@threaded_route
def classify_inventory_user():
    """Classifie un user dans l'inventaire serveur."""
    data = corps_json()
    machine_id = data.get('machine_id')
    username = (data.get('username') or '').strip()
    status = (data.get('status') or '').strip()
    notes = (data.get('notes') or '').strip()

    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    if status not in VALID_INVENTORY_STATUS:
        return jsonify({'success': False, 'message': f"Statut invalide, doit etre : {', '.join(VALID_INVENTORY_STATUS)}"}), 400
    try:
        machine_id = _identifiant(machine_id)
    except (ValueError, TypeError):
        return _refus('machine_id invalide')

    reviewed_by, _ = get_current_user()   # FRT-8 : identite resolue, pas l'en-tete
    managed_by = 'rootwarden' if status == 'managed' else ('manual' if status == 'excluded' else 'external')

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE server_user_inventory
            SET status = %s, managed_by = %s, notes = %s,
                reviewed_by = %s, reviewed_at = NOW()
            WHERE machine_id = %s AND username = %s
        """, (status, managed_by, notes or None, reviewed_by, machine_id, username))
        conn.commit()
        if cur.rowcount == 0:
            return jsonify({'success': False, 'message': 'Utilisateur non trouve dans l\'inventaire'}), 404
        return jsonify({'success': True, 'status': status})
    finally:
        conn.close()


@bp.route('/admin/user_inventory/classify_bulk', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@threaded_route
def classify_inventory_bulk():
    """Classifie tous les pending_review d'une machine en un statut."""
    data = corps_json()
    machine_id = data.get('machine_id')
    status = (data.get('status') or '').strip()

    if not machine_id or status not in VALID_INVENTORY_STATUS:
        return jsonify({'success': False, 'message': 'machine_id et statut valide requis'}), 400
    try:
        machine_id = _identifiant(machine_id)
    except (ValueError, TypeError):
        return _refus('machine_id invalide')

    reviewed_by, _ = get_current_user()   # FRT-8 : identite resolue, pas l'en-tete
    managed_by = 'rootwarden' if status == 'managed' else ('manual' if status == 'excluded' else 'external')

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            UPDATE server_user_inventory
            SET status = %s, managed_by = %s, reviewed_by = %s, reviewed_at = NOW()
            WHERE machine_id = %s AND status = 'pending_review'
        """, (status, managed_by, reviewed_by, machine_id))
        conn.commit()
        return jsonify({'success': True, 'updated': cur.rowcount})
    finally:
        conn.close()
