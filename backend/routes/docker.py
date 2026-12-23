"""
routes/docker.py - Inventaire & veille des conteneurs Docker des serveurs geres.

- POST /docker/scan       : detecte les conteneurs d'une machine (SSH) + veille
                            de mise a jour (image: digest distant ; git: commits).
- POST /docker/scan_all   : idem sur toutes les machines non archivees.
- GET  /docker/results    : etat stocke (toutes machines ou ?machine_id=).

Securite (OWASP) :
  - A01 : @require_api_key + @require_machine_access (scope machine, comme le scan CVE).
  - A03 : machine_id valide en int, requetes parametrees.
  - A10 : la veille registre passe par le guard SSRF (docker_registry).
"""
import logging

from flask import Blueprint, jsonify, request, Response
import json

from routes.helpers import (
    require_api_key, require_role, require_machine_access, threaded_route,
    get_db_connection, server_decrypt_password, get_current_user, logger,
    _ERREURS_DE_CONNEXION,
)
from ssh_utils import ssh_session, validate_machine_id

bp = Blueprint('docker', __name__)


def _scan_machine(m):
    """Scanne une machine et persiste l'inventaire Docker. Retourne un resume.

    Un scan qui n'a pas pu lire docker LEVE `docker_monitor.ScanDockerEchoue`
    AVANT toute ecriture (BUG-PY-8, audit 2026-11-24) : avant, une elevation
    root ratee ou un demon arrete rendaient zero conteneur, et `_persist`
    EFFACAIT l'inventaire de la machine. Seul un docker ABSENT, constate, vide
    l'inventaire.
    """
    import docker_monitor
    import docker_registry

    ssh_pass = server_decrypt_password(m.get('password', '')) or ''
    root_pass = server_decrypt_password(m.get('root_password', '')) or ''
    with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                     service_account=m.get('service_account_deployed', False)) as client:
        data = docker_monitor.collect(client, root_pass)

    if not data.get('docker'):
        _persist(m['id'], [])
        return {'machine_id': m['id'], 'docker': False, 'containers': 0, 'updates': 0}

    containers = data['containers']
    # Veille image : comparaison digest local <-> distant (cache par image dans ce scan)
    digest_cache = {}
    updates = 0
    for c in containers:
        img = c.get('image')
        local = c.get('local_digest')
        if img and local:
            if img not in digest_cache:
                digest_cache[img] = docker_registry.check_update(img, local)
            upd, remote = digest_cache[img]
            c['image_update'] = 1 if upd else 0
            c['remote_digest'] = remote
            c['update_source'] = img if upd else None
            if upd:
                updates += 1
        else:
            c['image_update'] = 0
            c['remote_digest'] = None
            c['update_source'] = None

    _persist(m['id'], containers)
    git_updates = sum(1 for c in containers if (c.get('git_behind') or 0) > 0)
    return {'machine_id': m['id'], 'docker': True, 'containers': len(containers),
            'updates': updates, 'git_updates': git_updates}


def _persist(machine_id, containers):
    """Snapshot : supprime les conteneurs disparus puis upsert les presents."""
    with get_db_connection() as conn:
        cur = conn.cursor()
        names = [c['container_name'] for c in containers]
        if names:
            ph = ','.join(['%s'] * len(names))
            cur.execute(
                f"DELETE FROM docker_inventory WHERE machine_id = %s AND container_name NOT IN ({ph})",
                [machine_id] + names)
        else:
            cur.execute("DELETE FROM docker_inventory WHERE machine_id = %s", (machine_id,))
        for c in containers:
            cur.execute(
                "INSERT INTO docker_inventory (machine_id, container_name, image, image_tag, "
                "local_digest, remote_digest, image_update, update_source, compose_project, "
                "git_dir, git_behind, git_changelog, state, status, checked_at) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,NOW()) "
                "ON DUPLICATE KEY UPDATE image=VALUES(image), image_tag=VALUES(image_tag), "
                "local_digest=VALUES(local_digest), remote_digest=VALUES(remote_digest), "
                "image_update=VALUES(image_update), update_source=VALUES(update_source), "
                "compose_project=VALUES(compose_project), git_dir=VALUES(git_dir), "
                "git_behind=VALUES(git_behind), git_changelog=VALUES(git_changelog), "
                "state=VALUES(state), status=VALUES(status), checked_at=NOW()",
                (machine_id, c['container_name'], c.get('image'), c.get('image_tag'),
                 c.get('local_digest'), c.get('remote_digest'), c.get('image_update', 0),
                 c.get('update_source'), c.get('compose_project'), c.get('git_dir'),
                 c.get('git_behind', 0), (c.get('git_changelog') or None),
                 c.get('state'), c.get('status')))
        conn.commit()


@bp.route('/docker/scan', methods=['POST'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def docker_scan():
    """Scanne une machine. Body : {machine_id}."""
    data = request.get_json(silent=True) or {}
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password, root_password, "
                    "service_account_deployed FROM machines WHERE id = %s", (machine_id,))
        m = cur.fetchone()
    if not m:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
    import docker_monitor
    try:
        res = _scan_machine(m)
    except docker_monitor.ScanDockerEchoue as e:
        logger.warning("docker_scan machine_id=%s: %s", machine_id, e)
        return jsonify({'success': False,
                        'message': f"Scan Docker en echec, inventaire conserve : {e}"}), 502
    except Exception as e:
        logger.error("docker_scan machine_id=%s: %s", machine_id, e)
        return jsonify({'success': False, 'message': 'Erreur lors du scan Docker'}), 500
    return jsonify({'success': True, **res})


def _message_d_echec(e):
    """Ce que le flux de `scan_all` montre d'un echec par machine."""
    import docker_monitor
    if isinstance(e, docker_monitor.ScanDockerEchoue) \
            or type(e).__name__ in _ERREURS_DE_CONNEXION:
        return str(e)[:200]
    return 'Erreur interne lors du scan Docker'


@bp.route('/docker/scan_all', methods=['POST'])
@require_api_key
@require_role(2)
@threaded_route
def docker_scan_all():
    """Scanne toutes les machines non archivees (flux JSON-lines)."""
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password, root_password, "
                    "service_account_deployed FROM machines "
                    "WHERE lifecycle_status IS NULL OR lifecycle_status <> 'archived'")
        machines = cur.fetchall()

    def stream():
        for m in machines:
            try:
                res = _scan_machine(m)
                yield json.dumps({'type': 'done', 'name': m['name'], **res}) + '\n'
            except Exception as e:
                logger.warning("docker scan_all %s: %s", m['name'], e)
                # Audit n°2, L2-30 : `str(e)` de N'IMPORTE QUELLE exception
                # (base, chemin) partait a l'ecran. Seuls sont dits, comme sur
                # `/docker/scan`, l'echec du scan lui-meme (`ScanDockerEchoue`,
                # message forme par docker_monitor) et une cause de connexion.
                yield json.dumps({'type': 'error', 'machine_id': m['id'],
                                  'name': m['name'],
                                  'message': _message_d_echec(e)}) + '\n'
    return Response(stream(), mimetype='text/plain')


@bp.route('/docker/results', methods=['GET'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def docker_results():
    """Etat stocke. Query : ?machine_id= (optionnel : sinon toutes les machines accessibles)."""
    machine_id = request.args.get('machine_id')
    q = ("SELECT d.*, m.name AS machine_name FROM docker_inventory d "
         # Comme le selecteur et `scan_all` : une machine archivee n'est plus relue.
         "JOIN machines m ON d.machine_id = m.id "
         "WHERE (m.lifecycle_status IS NULL OR m.lifecycle_status <> 'archived') ")
    params = []
    if machine_id:
        try:
            params.append(int(machine_id))
        except (ValueError, TypeError):
            return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
        q += "AND d.machine_id = %s "
    else:
        # A01/IDOR : sans machine_id, require_machine_access ne filtre rien.
        # Un operateur (role < 2) ne doit voir QUE ses machines accessibles ;
        # un admin (role >= 2) voit toute la flotte.
        #
        # Audit n°2, L2-38 : branche INATTEIGNABLE tant que `@require_role(2)`
        # (FRT-4) garde la route — sa mutation est un mutant equivalent. Elle
        # est CONSERVEE comme defense en profondeur : si la route s'ouvre un
        # jour au role 1, le filtrage par machine est deja la.
        uid, role = get_current_user()
        if (role or 0) < 2:
            q += ("AND d.machine_id IN (SELECT machine_id FROM user_machine_access "
                  "WHERE user_id = %s) ")
            params.append(uid)
    q += "ORDER BY m.name, d.container_name"
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(q, params)
        rows = cur.fetchall()
        for r in rows:
            if r.get('checked_at') and hasattr(r['checked_at'], 'isoformat'):
                r['checked_at'] = r['checked_at'].isoformat()
    return jsonify({'success': True, 'containers': rows})
