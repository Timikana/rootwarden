"""
routes/tickets.py - Ticketing : creation (CVE -> ticket) + consultation.

Securite (OWASP) :
  - A01 : @require_role(2) + @require_permission('can_admin_portal').
  - A03 : requetes parametrees ; entrees bornees.
  - A10 (SSRF) : la creation distante passe par ticketing._post (guard SSRF).

Donnees personnelles (audit n°2, L2-35) :
  `summary` et `description` sont du TEXTE LIBRE. Quand un fournisseur de
  ticketing est active (`ticketing.is_enabled()`), ils sont transmis TELS QUELS
  a ce service externe : ils sortent du perimetre de RootWarden. Rien ici ne
  filtre leur contenu ; ne pas y saisir de donnees personnelles ni de secrets.
  L'ecran de creation doit le dire a l'operateur.
"""
import logging

from flask import Blueprint, jsonify, request

from routes.helpers import (
    require_api_key, require_role, require_permission, threaded_route,
    get_db_connection, get_current_user, logger,
)
import ticketing

bp = Blueprint('tickets', __name__)

_REF_MAX = 64   # tickets.ref VARCHAR(64), migration 060


def _chez_le_fournisseur(summary, description):
    """(provider, id externe, url) du ticket cree chez le fournisseur, ou None en cas d'echec."""
    try:
        return ticketing.create_ticket(summary, description)
    except Exception as e:
        logger.warning("Ticketing : echec fournisseur (%s), ticket local. %s",
                       getattr(__import__('config').Config, 'TICKETING_PROVIDER', '?'), e)
        return None


def create_or_get_ticket(source, ref, machine_id, summary, description, user_id, distant=True):
    """Cree un ticket, ou rend l'existant (dedup). Rend un dict :

        id, provider
        deduped   le ticket existait deja
        repli     un fournisseur est actif mais n'a pas repondu : le ticket n'est
                  que LOCAL, personne ne l'a recu
        transmis  un ticket local existant vient de partir chez le fournisseur

    Un ticket LOCAL se RETENTE quand le fournisseur est actif : le dedoublonnage le
    rendait indefiniment, et le ticket externe n'etait jamais cree (audit n°3,
    P4-18). `distant=False` : ne pas solliciter un fournisseur qui vient d'echouer.
    """
    actif = bool(ticketing.is_enabled())
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        # Dedup (source, ref, machine_id)
        cur.execute(
            "SELECT id, provider, summary FROM tickets WHERE source=%s AND (ref <=> %s) AND (machine_id <=> %s)",
            (source, ref, machine_id))
        existing = cur.fetchone()
    if existing and (existing['provider'] != 'local' or not actif):
        return {'id': existing['id'], 'provider': existing['provider'], 'deduped': True,
                'repli': False, 'transmis': False}

    # Le resume ENREGISTRE part pour un ticket existant : c'est de lui qu'il s'agit.
    cree = _chez_le_fournisseur((existing or {}).get('summary') or summary, description) \
        if actif and distant else None
    provider, ext_id, ext_url = cree or ('local', None, None)

    with get_db_connection() as conn:
        cur = conn.cursor()
        if existing:
            tid = existing['id']
            if cree:
                cur.execute("UPDATE tickets SET provider=%s, external_id=%s, external_url=%s WHERE id=%s",
                            (provider, ext_id, ext_url, tid))
        else:
            cur.execute(
                "INSERT INTO tickets (source, ref, machine_id, provider, external_id, external_url, summary, created_by) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (source, ref, machine_id, provider, ext_id, ext_url, summary[:255], user_id))
            tid = cur.lastrowid
        conn.commit()
    return {'id': tid, 'provider': provider, 'deduped': bool(existing),
            'repli': actif and not cree, 'transmis': bool(existing and cree)}


@bp.route('/tickets', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')
@threaded_route
def list_tickets():
    """Liste les tickets (filtre ?machine_id&source, limite 200)."""
    machine_id = request.args.get('machine_id')
    source = request.args.get('source')
    q = ("SELECT t.*, m.name AS machine_name, u.name AS creator FROM tickets t "
         "LEFT JOIN machines m ON t.machine_id = m.id "
         "LEFT JOIN users u ON t.created_by = u.id WHERE 1=1 ")
    params = []
    if machine_id:
        try:
            params.append(int(machine_id))
            q += "AND t.machine_id = %s "
        except (ValueError, TypeError):
            return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    if source:
        q += "AND t.source = %s "
        params.append(str(source)[:24])
    q += "ORDER BY t.id DESC LIMIT 200"
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(q, params)
        rows = cur.fetchall()
        for r in rows:
            if r.get('created_at') and hasattr(r['created_at'], 'isoformat'):
                r['created_at'] = r['created_at'].isoformat()
    return jsonify({'success': True, 'tickets': rows, 'provider_enabled': ticketing.is_enabled()})


@bp.route('/tickets', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal')
@threaded_route
def create_ticket_route():
    """Cree un ticket. Body : {source, ref, machine_id, summary, description}.
    Pour un CVE : source='cve', ref=cve_id, summary auto si absent."""
    data = request.get_json(silent=True) or {}
    # Audit n°2, L2-23 : `ref` n'etait pas borne (VARCHAR(64) : 500 en mode
    # strict) et une valeur non textuelle levait sur `[:24]` / `.strip()`.
    # `ref` trop long est REFUSE plutot que tronque : deux references
    # tronquees au meme prefixe se confondraient dans la deduplication.
    non_textuels = [c for c in ('source', 'ref', 'summary', 'description')
                    if data.get(c) is not None and not isinstance(data.get(c), str)]
    if non_textuels:
        return jsonify({'success': False,
                        'message': 'Valeur invalide : ' + ', '.join(non_textuels)}), 400
    source = (data.get('source') or 'manual')[:24]
    ref = (data.get('ref') or None)
    if ref is not None and len(ref) > _REF_MAX:
        return jsonify({'success': False,
                        'message': f'ref trop longue ({_REF_MAX} caracteres au plus)'}), 400
    machine_id = data.get('machine_id')
    try:
        machine_id = int(machine_id) if machine_id not in (None, '') else None
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    summary = (data.get('summary') or '').strip()
    description = (data.get('description') or '').strip()
    if source == 'cve' and ref and not summary:
        summary = f"[CVE] {ref}" + (f" sur machine #{machine_id}" if machine_id else '')
    if not summary:
        return jsonify({'success': False, 'message': 'summary requis'}), 400
    if not description:
        description = summary

    user_id, _ = get_current_user()
    ticket = create_or_get_ticket(source, ref, machine_id, summary, description, user_id)
    return jsonify({'success': True, **ticket})
