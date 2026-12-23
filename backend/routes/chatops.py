"""
routes/chatops.py - ChatOps bidirectionnel : endpoint entrant + mapping users.

- POST /chatops/command : reçoit une commande depuis le chat (Slack slash command
  ou webhook Teams/generique). Auth par signature Slack OU jeton partage (pas de
  session). Atteignable via le passthrough public legacy/chatops/webhook.php.
- /chatops/users (GET/POST/DELETE) : gestion du mapping chat<->RootWarden,
  reserve admin, via le proxy authentifie classique. Chacun n'associe que SON
  compte : un identifiant de chat signe les decisions a quatre yeux.

Securite (OWASP) :
  - A01/A07 : /command exige une auth chat valide ; mapping CRUD = admin only.
  - A03 : requetes parametrees ; commandes en liste blanche (cf. chatops.dispatch).
"""
import logging

from flask import Blueprint, jsonify, request

import mysql.connector

from audit_chain import journalise
from routes.helpers import (
    require_api_key, require_role, require_permission, threaded_route,
    get_db_connection, get_current_user, corps_json, logger,
)
from config import Config
import chatops

bp = Blueprint('chatops', __name__)


# EXCEPTION DOCUMENTEE, et le docstring ci-dessous la porte : Slack et Teams ne
# fournissent pas de cle d'API, donc l'authentification est la SIGNATURE Slack ou
# un jeton partage, verifiee dans le corps. La route est en outre joignable
# uniquement par le passthrough PHP.
# nosemgrep: rw-flask-route-without-api-key
@bp.route('/chatops/command', methods=['POST'])
def chatops_command():
    """Endpoint entrant ChatOps. Auth : signature Slack OU jeton partage.
    PAS de require_api_key (Slack/Teams ne fournissent pas la cle) : l'auth est
    la signature/jeton. Backend joignable uniquement via le passthrough PHP."""
    if not Config.CHATOPS_ENABLED:
        return jsonify({'text': 'ChatOps desactive.'}), 403

    raw_body = request.get_data(as_text=True) or ''
    authed = False
    platform = 'slack'
    # SEC-PY-6 : seule la signature Slack couvre le corps, donc l'auteur. Le
    # jeton partage authentifie l'integration, pas la personne.
    identite_prouvee = False

    # 1) Signature Slack
    sig = request.headers.get('X-Slack-Signature', '')
    ts = request.headers.get('X-Slack-Request-Timestamp', '')
    if sig and chatops.verify_slack_signature(ts, raw_body, sig):
        authed = True
        platform = 'slack'
        identite_prouvee = True
    # 2) Jeton partage (Teams/generique)
    if not authed:
        token = request.headers.get('X-ChatOps-Token', '')
        if token and chatops.verify_token(token):
            authed = True
            platform = (request.headers.get('X-ChatOps-Platform') or 'generic').lower()[:16]

    if not authed:
        logger.warning("ChatOps : requete refusee (auth invalide) depuis %s", request.remote_addr)
        return jsonify({'text': 'Non autorise.'}), 401

    # Parsing : Slack envoie du form-urlencoded (text, user_id), generique du JSON.
    if request.form:
        text = request.form.get('text', '')
        chat_user = request.form.get('user_id', '') or request.form.get('user_name', '')
    else:
        data = request.get_json(silent=True) or {}
        text = data.get('text', '')
        chat_user = data.get('user_id', '') or data.get('user', '')

    try:
        reply = chatops.dispatch(text, chat_user, platform=platform,
                                 identite_prouvee=identite_prouvee)
    except Exception as e:
        logger.error("ChatOps dispatch error: %s", e)
        reply = "Erreur interne lors du traitement de la commande."

    # Format de reponse Slack (et compatible affichage Teams/generique)
    return jsonify({'response_type': 'ephemeral', 'text': reply})


# ── Mapping utilisateurs chat <-> RootWarden (admin, via proxy authentifie) ──

@bp.route('/chatops/users', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')
@threaded_route
def list_chatops_users():
    """Liste les mappings chat<->utilisateur."""
    moi, role = get_current_user()
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT c.platform, c.chat_user_id, c.user_id, c.label, c.created_at, "
            "c.confirmed_at, u.name AS user_name, u.role_id "
            "FROM chatops_users c LEFT JOIN users u ON c.user_id = u.id "
            "ORDER BY c.platform, c.label")
        rows = cur.fetchall()
        for r in rows:
            if r.get('created_at') and hasattr(r['created_at'], 'isoformat'):
                r['created_at'] = r['created_at'].isoformat()
            r['confirmee'] = r.pop('confirmed_at') is not None
            r['a_moi'] = r['user_id'] == moi
            r['retirable'] = _peut_retirer(moi, role, r['user_id'], r.pop('role_id'))
    return jsonify({'success': True, 'mappings': rows, 'enabled': Config.CHATOPS_ENABLED})


def _peut_retirer(moi, role, titulaire, role_titulaire):
    """Son association, celle d'un rang inferieur, ou toutes pour un superadmin."""
    return titulaire == moi or role >= 3 or role > int(role_titulaire or 0)


@bp.route('/chatops/users', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')
@threaded_route
def add_chatops_user():
    """Associe un identifiant de chat a SON PROPRE compte, ou confirme une
    association ancienne. Body : {platform, chat_user_id, label}.

    La signature Slack prouve l'identifiant de chat, pas son lien avec le compte.
    Qui pouvait poser ce lien pour autrui approuvait sa propre demande sous un
    autre nom. Un superadmin n'y fait pas exception : il voit et retire toutes les
    associations, il n'en pose que pour lui."""
    data = corps_json()
    platform = str(data.get('platform') or 'slack').lower()[:16]
    chat_user_id = str(data.get('chat_user_id') or '').strip()[:64]
    label = str(data.get('label') or '')[:100]
    moi, _ = get_current_user()
    if data.get('user_id') not in (None, '') and str(data.get('user_id')) != str(moi):
        return jsonify({'success': False, 'message':
                        "Vous ne pouvez associer que votre propre compte. Le titulaire doit "
                        "poser l'association lui-meme, depuis cette page."}), 403
    if not chat_user_id:
        return jsonify({'success': False, 'message': 'chat_user_id requis'}), 400
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT user_id FROM chatops_users WHERE platform=%s AND chat_user_id=%s",
                    (platform, chat_user_id))
        deja = cur.fetchone()
        pris = deja is not None and deja['user_id'] != moi
        if not pris:
            try:
                if deja is None:
                    cur.execute(
                        "INSERT INTO chatops_users (platform, chat_user_id, user_id, label, confirmed_at) "
                        "VALUES (%s,%s,%s,%s,NOW())", (platform, chat_user_id, moi, label))
                else:
                    cur.execute(
                        "UPDATE chatops_users SET label=%s, confirmed_at=NOW() "
                        "WHERE platform=%s AND chat_user_id=%s AND user_id=%s",
                        (label, platform, chat_user_id, moi))
            except mysql.connector.IntegrityError:
                pris = True      # pose par un autre entre la lecture et l'ecriture
        if pris:
            conn.rollback()
            return jsonify({'success': False, 'message':
                            "Cet identifiant est deja associe a un autre compte. Faites retirer "
                            "cette association d'abord."}), 409
        journalise(moi, f"[chatops] {platform}:{chat_user_id} associe a son propre compte", conn=conn)
        conn.commit()
    return jsonify({'success': True})


@bp.route('/chatops/users/<platform>/<chat_user_id>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')
@threaded_route
def delete_chatops_user(platform, chat_user_id):
    """Supprime un mapping."""
    moi, role = get_current_user()
    cle = (platform[:16], chat_user_id[:64])
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT c.user_id, u.role_id FROM chatops_users c LEFT JOIN users u "
                    "ON u.id = c.user_id WHERE c.platform=%s AND c.chat_user_id=%s", cle)
        ligne = cur.fetchone()
        if ligne is None:
            return jsonify({'success': True, 'deleted': False})
        if not _peut_retirer(moi, role, ligne['user_id'], ligne['role_id']):
            return jsonify({'success': False, 'message':
                            "Seul le titulaire ou un superadministrateur peut retirer "
                            "cette association."}), 403
        cur.execute("DELETE FROM chatops_users WHERE platform=%s AND chat_user_id=%s", cle)
        deleted = cur.rowcount > 0
        journalise(moi, f"[chatops] {cle[0]}:{cle[1]} dissocie du compte #{ligne['user_id']}", conn=conn)
        conn.commit()
    return jsonify({'success': True, 'deleted': deleted})
