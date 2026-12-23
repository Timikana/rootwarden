"""
routes/monitoring.py - Routes de surveillance et d'etat du parc.

Routes :
    GET  /test              - Health check
    GET  /list_machines     - Liste des machines (hors archived)
    POST /server_status     - Statut online/offline
    POST /linux_version     - Version OS via SSH
    POST /last_reboot       - Dernier boot + reboot required
    POST /reboot_server     - Redemarrer le serveur distant (admin only)
    GET  /filter_servers    - Filtrage par env/criticality/tag
    GET  /cve_trends        - Tendances CVE 30 jours
"""

import re
import socket
from flask import Blueprint, jsonify, request

from routes.helpers import require_api_key, require_role, require_permission, require_machine_access, threaded_route, get_db_connection, server_decrypt_password, logger, get_current_user, erreur_interne

from ssh_utils import ssh_session, validate_machine_id
from server_checks import parse_os_release

bp = Blueprint('monitoring', __name__)


# Sonde de vie : elle rend une chaine STATIQUE, ne lit rien et n'ecrit rien.
# Aucune donnee ni geste derriere elle, donc rien a garder.
# ⚠ Elle reste NON AUTHENTIFIEE et joignable : si un jour elle rend un detail
# d'etat — version, nom d'hote, compte de machines — cette exemption cesse
# d'etre fondee et doit partir avec le changement.
# nosemgrep: rw-flask-route-without-api-key
@bp.route('/test', methods=['GET'])
@threaded_route
def test():
    return jsonify({"success": True, "message": "Serveur Flask fonctionne correctement !"})


@bp.route('/list_machines', methods=['GET'])
@require_api_key
@threaded_route
def list_machines():
    try:
        user_id, role_id = get_current_user()
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            if role_id >= 2:
                cursor.execute("SELECT id, name, ip, port, user, online_status FROM machines WHERE lifecycle_status IS NULL OR lifecycle_status != 'archived'")
            else:
                cursor.execute(
                    "SELECT m.id, m.name, m.ip, m.port, m.user, m.online_status FROM machines m "
                    "INNER JOIN user_machine_access uma ON m.id = uma.machine_id "
                    "WHERE uma.user_id = %s AND (m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived')",
                    (user_id,)
                )
            machines = cursor.fetchall()
        return jsonify({"success": True, "machines": machines}), 200
    except Exception as e:
        logger.error("[list_machines] Erreur: %s", e)
        return erreur_interne(e)


@bp.route('/server_status', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_admin_portal', 'can_update_linux')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def server_status():
    """Verifie la disponibilite TCP d'une machine du parc.

    Patch A01-02 : auparavant le endpoint acceptait n'importe quelle 'ip'
    brute (admin -> LAN scan). Desormais on resout machine_id puis on
    utilise l'IP enregistree en BDD. Defense en profondeur cote SSRF/LAN
    pivot meme si l'attaquant n'a pas pu inserer une machine arbitraire.
    """
    data = request.json or {}
    machine_id = data.get('machine_id')
    if machine_id is None:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400
    try:
        machine_id = int(machine_id)
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT id, ip, port, name, online_status FROM machines WHERE id = %s",
                (machine_id,)
            )
            machine = cursor.fetchone()
        if not machine:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
        ip = machine['ip']
        port = int(machine.get('port') or 22)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        result = sock.connect_ex((ip, port))
        sock.close()
        status = 'online' if result == 0 else 'offline'
        prev = machine
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("UPDATE machines SET online_status = %s WHERE id = %s",
                           (status.upper(), machine_id))
            conn.commit()
        # Notification si le serveur passe offline
        if status == 'offline' and prev and prev.get('online_status') == 'ONLINE':
            try:
                from notify import notify_admins
                notify_admins(
                    type='server_offline',
                    title=f"Serveur {prev.get('name', ip)} hors ligne",
                    message=f"Le serveur {ip} ne répond plus sur le port {port}",
                    link='/',
                )
            except Exception:
                pass
        return jsonify({'success': True, 'ip': ip, 'status': status})
    except Exception as e:
        logger.error("[server_status] Erreur: %s", e)
        return erreur_interne(e)


@bp.route('/linux_version', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def check_linux_version():
    data = request.json or {}
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({"success": False, "message": str(e)}), 400
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s", (machine_id,))
            row = cursor.fetchone()
        if not row:
            return jsonify({"success": False, "message": "Machine introuvable"}), 404
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            stdin, stdout, stderr = client.exec_command("cat /etc/os-release", timeout=15)
            output = stdout.read().decode('utf-8', errors='replace')
            # E-184, troisieme forme : le code de sortie n'etait pas lu.
            lecture_rc = stdout.channel.recv_exit_status()

        # ══ UNE SONDE QUI ECHOUE N'EFFACE PAS CE QU'ELLE N'A PAS PU REGARDER ══
        #
        # `parse_os_release('')` rend `'Inconnue'` — mesure. L'`UPDATE` ci-dessous
        # ECRASAIT donc une version connue-bonne par cette sentinelle des que la
        # lecture echouait, et rendait `success: True` par-dessus.
        #
        # Le garde porte sur la LECTURE, pas sur le resultat du parseur : une
        # machine dont l'`/etc/os-release` est reellement illisible merite bien
        # d'etre inventoriee « Inconnue », et c'est alors un fait sur la machine.
        # Ce qui n'en est pas un, c'est une sortie vide parce que la commande n'a
        # pas tourne.
        #
        # La consequence n'etait pas benigne : `linux_version` DECIDE ailleurs —
        # `generic_deploy` refuse un OS qui ne contient ni « Debian » ni
        # « Ubuntu ». Une sentinelle ecrite a tort faisait donc refuser un
        # deploiement legitime, jusqu'au prochain scan reussi.
        if lecture_rc != 0 or not output.strip():
            logger.warning(
                "[linux_version] lecture NON CONCLUANTE sur machine_id=%s (code=%s, "
                "sortie vide=%s) — `linux_version` n'est PAS modifiee",
                machine_id, lecture_rc, not output.strip())
            return jsonify({
                "success": False,
                "concluante": False,
                "message": "Lecture non concluante : la version de l'OS n'a pas pu être lue. "
                           "L'inventaire n'a pas été modifié.",
                "machine_id": machine_id,
                "version": None,
            })

        version_str = parse_os_release(output)
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE machines SET linux_version = %s, last_checked = NOW() WHERE id = %s", (version_str, machine_id))
            conn.commit()
        return jsonify({"success": True, "concluante": True, "machine_id": machine_id, "version": version_str})
    except Exception as e:
        logger.error("[linux_version] Erreur: %s", e)
        return erreur_interne(e)


@bp.route('/last_reboot', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def last_reboot():
    # Audit n°2, L2-23 : `request.json` vaut None sans corps JSON, et `.get`
    # levait hors de tout `try` (500 HTML).
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id manquant'}), 400
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute("SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s", (machine_id,))
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            # En UTC, comme toute la base : l'heure de la machine s'afficherait decalee.
            stdin, stdout, stderr = client.exec_command("TZ=UTC uptime -s", timeout=15)
            output = stdout.read().decode('utf-8', errors='replace')
            stdin2, stdout2, stderr2 = client.exec_command("test -f /var/run/reboot-required && echo YES || echo NO", timeout=10)
            # Ni YES ni NO : on ne sait pas, et « non » serait une affirmation.
            reboot_required = {'YES': True, 'NO': False}.get(stdout2.read().decode().strip())
        lines = output.strip().split("\n")
        valid_lines = [line.strip() for line in lines if re.match(r"\d{4}-\d{2}-\d{2}", line.strip())]
        if not valid_lines:
            return jsonify({'success': False, 'message': 'Aucune donnée de redémarrage trouvée'}), 500
        last_reboot_time = valid_lines[0]
        if not re.match(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}", last_reboot_time):
            # Audit n°2 : la sortie distante reste au journal, pas a l'ecran.
            logger.warning("[last_reboot] format inattendu machine_id=%s : %r",
                           machine_id, last_reboot_time[:80])
            return jsonify({'success': False, 'message': 'Format datetime invalide'}), 500
        with get_db_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE machines SET last_reboot = %s WHERE id = %s", (last_reboot_time, machine_id))
            conn.commit()
        return jsonify({'success': True, 'last_reboot': last_reboot_time, 'reboot_required': reboot_required}), 200
    except Exception as e:
        return erreur_interne(e)


@bp.route('/reboot_server', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_update_linux')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def reboot_server():
    """Redemarre le serveur distant.

    Action critique : double confirmation cote UI (le frontend demande deux
    confirms). Backend exige role admin (2+) + acces machine + audit log.

    Body JSON :
        machine_id (int)        : id du serveur (required)
        delay_minutes (int)     : differer le reboot via `shutdown -r +N`.
                                  Si 0 ou absent : `systemctl reboot` immediat.

    Returns :
        {success, message}. Differe : reussite si et seulement si le code
        retour vaut 0. Immediat : la coupure de connexion est l'issue attendue
        et vaut reussite, mais un code retour POSITIF (sudo refuse, commande
        absente) est un echec (502), journalise comme tel (audit n°2, L2-05).
    """
    from ssh_utils import execute_as_root
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    # Audit n°2, L2-23 : le cast etait hors de tout `try` -> 500 HTML.
    try:
        delay_minutes = max(0, min(int(data.get('delay_minutes') or 0), 1440))  # cap 24h
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'delay_minutes doit être un nombre'}), 400

    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id manquant'}), 400

    # ══ DEUX GARDES, ET TOUTES DEUX ECHOUENT FERMEES — audit 2026-11-24, FRT-11
    #
    # La fenetre de maintenance et l'approbation a quatre yeux LAISSAIENT PASSER
    # sur exception : la premiere en `logger.debug` (invisible en exploitation),
    # la seconde en journalisant « OUVERTE ». Un redemarrage hors fenetre et
    # sans second regard partait donc des qu'une base vacillait. Elles refusent
    # desormais (503), et `is_allowed` qui se replie lui-meme (`fail-open`) est
    # traite comme un echec.
    #
    # Sans base, `require_api_key` et `get_current_user` refusent deja : echouer
    # ferme ici ne coute aucune disponibilite que la route avait encore.
    try:
        from maintenance import is_allowed
        _uid, _role = get_current_user()
        allowed, reason = is_allowed(machine_id, role=_role)
    except Exception as e:
        logger.error("maintenance check (reboot) en echec : redemarrage REFUSE : %s", e)
        allowed, reason = None, 'fail-open'
    if reason == 'fail-open':
        return jsonify({'success': False,
                        'message': ("Reboot refusé : la fenêtre de maintenance n'a pas pu "
                                    "être vérifiée.")}), 503
    if not allowed:
        logger.info("Reboot bloque (hors fenetre de maintenance) machine_id=%s", machine_id)
        return jsonify({'success': False,
                        'message': "Reboot bloqué : hors fenêtre de maintenance autorisée.",
                        'reason': reason}), 423

    # Approbation 4-eyes : un reboot est une action destructive (coupure de service).
    try:
        from approvals import gate
        _uid, _role = get_current_user()
        _ap = gate('reboot_server', int(machine_id), 'reboot',
                   {'delay_minutes': delay_minutes}, _uid, role=_role)
    except Exception as e:
        logger.error("approval gate (reboot) en echec : redemarrage REFUSE : %s", e)
        return jsonify({'success': False,
                        'message': ("Reboot refusé : la vérification d'approbation a "
                                    "échoué.")}), 503
    if _ap is not None:
        msg = ("Demande d'approbation créée : un 2e administrateur doit valider avant le reboot."
               if _ap['status'] == 'created'
               else "Reboot déjà en attente d'approbation par un 2e administrateur.")
        return jsonify({'success': False, 'pending_approval': True,
                        'request_id': _ap['id'], 'message': msg}), 202

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT id, name, ip, port, user, password, root_password, "
                "service_account_deployed FROM machines WHERE id = %s",
                (machine_id,))
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row.get('root_password') or '', logger=logger)
        user_id, _ = get_current_user()

        if delay_minutes == 0:
            cmd = "systemctl reboot 2>&1 || /sbin/shutdown -r now 2>&1"
            msg_action = "Redémarrage immédiat envoyé"
        else:
            # `shutdown -r +N` differe ; broadcast un message aux users connectes
            cmd = f"/sbin/shutdown -r +{delay_minutes} 'Reboot programme par RootWarden dans {delay_minutes} min'"
            msg_action = f"Redémarrage programmé dans {delay_minutes} min"

        # ══ LE CODE RETOUR DECIDE — audit n°2, L2-05 ════════════════════════
        #
        # Le code d'`execute_as_root` etait JETE et toute exception rangee sous
        # « connexion coupee (attendu) ». Sur un `shutdown -r +N` differe, aucune
        # coupure n'est attendue : un sudo refuse ou une commande absente etait
        # annonce `success: True`, ecrit tel au journal des commandes et au
        # journal d'audit.
        #
        # Differe : seul le code 0 est une reussite, une exception est un echec.
        # Immediat : la coupure EST l'issue attendue — exception, ou canal ferme
        # sans statut (code negatif) — et 0 reste une reussite ; un code
        # POSITIF (sudo refuse, commande introuvable) est un echec constate.
        rc, cause = None, None
        with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger,
                         service_account=row.get('service_account_deployed', False)) as client:
            try:
                _out, _err, rc = execute_as_root(client, cmd, root_password, logger=logger,
                                                 timeout=15)
            except Exception as exec_err:
                cause = exec_err
                logger.info("reboot_server : connexion coupee pendant la commande : %s",
                            str(exec_err)[:120])

        if delay_minutes > 0:
            reussi = cause is None and rc == 0
        else:
            reussi = cause is not None or (isinstance(rc, int) and rc <= 0)

        # Journal des commandes (trail bastion)
        try:
            from command_logger import log_command
            log_command(machine_id, user_id, cmd, context='reboot', success=reussi,
                        detail=msg_action if reussi else f"echec (code {rc})")
        except Exception as e:
            logger.warning("reboot_server : journal des commandes non ecrit : %s", e)

        if not reussi:
            from audit_chain import journalise
            journalise(user_id, f"[reboot] ECHEC serveur '{row['name']}' (id={machine_id}) - "
                                f"code {rc if cause is None else type(cause).__name__}")
            return jsonify({
                'success': False,
                'message': (f"Redémarrage NON effectué sur {row['name']} : la commande a "
                            f"échoué (code {rc if cause is None else 'connexion perdue'})."),
                'delay_minutes': delay_minutes,
            }), 502

        # Audit log entry, CHAINE (`prev_hash`/`self_hash`) depuis le 2026-09-05 :
        # l'insertion nue precedente placait la ligne HORS de la chaine de hachage,
        # donc hors de la propriete d'inalterabilite qu'elle est censee porter.
        from audit_chain import journalise
        journalise(user_id, f"[reboot] serveur '{row['name']}' (id={machine_id}) - {msg_action}")

        # Webhook notification
        try:
            from webhooks import send_webhook
            send_webhook(f"Reboot : {row['name']}",
                         f"{msg_action} sur {row['name']} ({row['ip']})",
                         'server_reboot', 'warning')
        except Exception:
            pass

        return jsonify({
            'success': True,
            'message': f"{msg_action} sur {row['name']}",
            'delay_minutes': delay_minutes,
        }), 200
    except Exception as e:
        logger.error("reboot_server(%s): %s", machine_id, e)
        return erreur_interne(e)


@bp.route('/filter_servers', methods=['GET'])
@require_api_key
@threaded_route
def filter_servers_route():
    environment = request.args.get('environment')
    criticality = request.args.get('criticality')
    networkType = request.args.get('networkType')
    tag = request.args.get('tag')
    user_id, role_id = get_current_user()
    try:
        query = """SELECT m.id, m.name, m.ip, m.port, m.linux_version, m.last_checked,
                   m.online_status, m.zabbix_agent_version, m.environment, m.criticality,
                   m.network_type, m.maj_secu_date, m.maj_secu_last_exec_date, m.last_reboot
                   FROM machines m"""
        params = []
        if tag:
            query += " INNER JOIN machine_tags t ON m.id = t.machine_id AND t.tag = %s"
            params.append(tag)
        if role_id < 2:
            query += " INNER JOIN user_machine_access uma ON m.id = uma.machine_id AND uma.user_id = %s"
            params.append(user_id)
        query += " WHERE (m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived')"
        if environment:
            query += " AND m.environment = %s"
            params.append(environment)
        if criticality:
            query += " AND m.criticality = %s"
            params.append(criticality)
        if networkType:
            query += " AND m.network_type = %s"
            params.append(networkType)
        query += " ORDER BY m.name"
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params)
            machines = cursor.fetchall()
        for m in machines:
            # Date de PLANIFICATION, a l'heure de la machine : lui poser un
            # decalage UTC en ferait un autre instant.
            if hasattr(m.get('maj_secu_date'), 'strftime'):
                m['maj_secu_date'] = m['maj_secu_date'].strftime('%Y-%m-%d %H:%M:%S')
        return jsonify({"success": True, "machines": machines})
    except Exception as e:
        logger.error("[filter_servers] Erreur: %s", e)
        return erreur_interne(e)


@bp.route('/cve_trends', methods=['GET'])
@require_api_key
@threaded_route
def cve_trends():
    # ══ BORNE AU PERIMETRE DE L'APPELANT — audit 2026-11-24, FRT-5 ══════════
    #
    # La route n'avait que `@require_api_key` : tout compte connecte, role 1
    # compris, lisait les totaux CVE de TOUT le parc. Un role >= 2 voit tout
    # (meme regle que `check_machine_access` et que `machinesVisibles` cote
    # portail) ; en dessous, seules les machines de `user_machine_access`
    # comptent. Sans compte (role 0), la sous-requete ne rend rien : refus par
    # le vide, pas par une erreur. Une seule requete statique, deux parametres :
    # aucune chaine SQL assemblee.
    user_id, role_id = get_current_user()
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        # On ne retient que le DERNIER scan de chaque machine pour chaque jour
        # (rn = 1) avant de sommer entre machines : sinon plusieurs scans d'une
        # meme machine le meme jour (planification horaire, re-scans manuels)
        # gonfleraient le total journalier d'autant de fois qu'il y a eu de scans.
        cur.execute("""
            SELECT day,
                   SUM(cve_count) as total,
                   SUM(critical_count) as critical,
                   SUM(high_count) as high,
                   SUM(medium_count) as medium
            FROM (
                SELECT DATE(scan_date) as day, cve_count, critical_count,
                       high_count, medium_count,
                       ROW_NUMBER() OVER (
                           PARTITION BY machine_id, DATE(scan_date)
                           ORDER BY scan_date DESC
                       ) as rn
                FROM cve_scans
                WHERE status = 'completed'
                  AND scan_date >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                  AND (%s >= 2 OR machine_id IN (
                        SELECT machine_id FROM user_machine_access
                        WHERE user_id = %s))
            ) latest_per_day
            WHERE rn = 1
            GROUP BY day
            ORDER BY day
        """, (role_id, user_id))
        trends = cur.fetchall()
        for t in trends:
            for k in ('total', 'critical', 'high', 'medium'):
                t[k] = int(t[k] or 0)
        return jsonify({'success': True, 'trends': trends})
    finally:
        conn.close()
