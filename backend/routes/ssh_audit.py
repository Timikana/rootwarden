"""
routes/ssh_audit.py - Routes d'audit de configuration SSH (sshd_config).

Routes :
    POST /ssh-audit/scan        - Audit SSH d'un serveur unique
    POST /ssh-audit/scan-all    - Audit SSH de toutes les machines (admin)
    GET  /ssh-audit/results     - Historique des resultats d'audit
    POST /ssh-audit/config      - Recupere la config sshd_config brute
    POST /ssh-audit/fix         - Applique un correctif sur une directive
    GET  /ssh-audit/policies    - Liste les policies d'audit
    POST /ssh-audit/policies    - Definit une policy (audit/ignore)
"""

import json
import logging
import datetime
import threading
from flask import Blueprint, jsonify, request

from routes.helpers import resolve_ssh_creds as _resolve_ssh_creds, erreur_interne
from routes.helpers import (
    require_api_key, require_role, require_permission, require_machine_access,
    threaded_route, get_db_connection,
    server_decrypt_password, get_current_user, logger,
)
from ssh_utils import ssh_session
from ssh_audit import (
    get_sshd_config, get_ssh_version, audit_sshd_config,
    backup_sshd_config, apply_fix,
    save_sshd_config, toggle_directive, list_backups, restore_backup, reload_sshd,
    ALLOWED_DIRECTIVES, VALUE_RE,
)

bp = Blueprint('ssh_audit', __name__)


# ── Helper : resolution credentials SSH ────────────────────────────────────



def _auteur():
    """Qui agit, pour le journal et `audited_by` : l'identite RESOLUE.

    Audit 2026-11-24, FRT-8 : l'en-tete brut `X-User-ID` etait recopie tel
    quel, alors qu'une cle d'API d'ecran agit au nom de son createur.
    """
    uid, _ = get_current_user()
    return str(uid) if uid else 'admin'


def _texte(valeur) -> str:
    """Une valeur JSON lue comme texte ; tout le reste vaut '' (audit n°2, L1-30 :
    `.strip()` sur un nombre ou une liste levait, donc un 500)."""
    return valeur if isinstance(valeur, str) else ''


def _nom_machine(machine_id):
    """Le nom d'une machine LU EN BASE (audit n°2, L1-28 : il venait du client)."""
    try:
        conn = get_db_connection()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT name FROM machines WHERE id = %s", (int(machine_id),))
            ligne = cur.fetchone()
        finally:
            conn.close()
        if ligne and ligne.get('name'):
            return str(ligne['name'])
    except Exception as e:
        logger.debug("nom de machine #%s illisible : %s", machine_id, e)
    return f'machine #{machine_id}'


def _log_audit_action(machine_id, action, details, user_id='0'):
    """Insere une ligne dans user_logs pour tracer l'action d'audit.

    Audit n°2, L1-11 : `machine_id` absent ou nul faisait SORTIR la fonction.
    Une politique GLOBALE (ignorer `PermitRootLogin` sur tout le parc) et
    l'audit de tout le parc (`scan_all`) n'etaient donc jamais journalises —
    les deux gestes les plus larges du module. Ils le sont, avec la cible
    « tout le parc ».
    """
    try:
        cible = f'machine #{int(machine_id)}' if machine_id else 'tout le parc'
    except (TypeError, ValueError):
        cible = 'machine ?'
    try:
        uid = int(user_id) if user_id and user_id.isdigit() else 0
        # ⚠ Cette insertion visait une colonne `details` qui N'EXISTE PAS dans
        # `user_logs` : elle levait a chaque appel, et l'exception etait avalee
        # plus bas par un `logger.debug`. Mesure du 2026-09-05 : **0 ligne**
        # `ssh_audit_%` en base, alors que d'autres ecrivains y figurent (temoin :
        # 156 lignes `[graylog]`). Le detail rejoint donc `action`, seule colonne
        # qui existe, et l'ecriture est CHAINEE.
        from audit_chain import journalise
        journalise(uid, f'ssh_audit_{action} - ' + f'{details} sur {cible}')
    except Exception as e:
        logger.debug("ssh_audit action log insert failed: %s", e)


def _load_policies(machine_id=None):
    """Charge les policies d'audit depuis la BDD.

    Retourne un dict {directive: 'audit'|'ignore'}.
    Combine les policies globales (machine_id IS NULL) et celles de la machine.
    """
    policies = {}
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        # Policies globales
        cur.execute("SELECT directive, policy FROM ssh_audit_policies WHERE machine_id IS NULL")
        for row in cur.fetchall():
            policies[row['directive']] = row['policy']
        # Policies specifiques a la machine (ecrasent les globales)
        if machine_id:
            cur.execute("SELECT directive, policy FROM ssh_audit_policies WHERE machine_id = %s",
                        (int(machine_id),))
            for row in cur.fetchall():
                policies[row['directive']] = row['policy']
        conn.close()
    except Exception as e:
        logger.debug("Chargement policies ssh_audit echoue: %s", e)
    return policies


def _save_audit_result(machine_id, result, config_raw, ssh_version, audited_by):
    """Persiste un resultat d'audit en BDD.

    Retourne (ok: bool, error: str|None). Le caller peut remonter `error`
    dans la reponse du scan pour que l'admin voit immediatement pourquoi
    le dashboard / compliance resterait vide (sinon le swallow silencieux
    donne l'impression que tout marche, mais les rows ne s'ecrivent jamais).
    """
    try:
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO ssh_audit_results "
                "(machine_id, score, grade, critical_count, high_count, medium_count, low_count, "
                "findings_json, config_raw, ssh_version, audited_by, audited_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())",
                (int(machine_id), result['score'], result['grade'],
                 result['counts']['critical'], result['counts']['high'],
                 result['counts']['medium'], result['counts']['low'],
                 json.dumps(result['findings'], ensure_ascii=False),
                 config_raw, ssh_version, audited_by))
            conn.commit()
            return True, None
        finally:
            conn.close()
    except Exception as e:
        import traceback
        logger.error("Echec sauvegarde resultat ssh_audit (machine=%s) : %s\n%s",
                     machine_id, e, traceback.format_exc())
        # Audit n°2, L1-30 : le texte de l'exception (requete, schema) partait
        # dans la reponse. Il reste dans le journal.
        return False, "ecriture en base impossible (detail dans le journal du backend)"


class ConfigSshIllisible(RuntimeError):
    """`sshd_config` n'a pas pu etre lu : il n'y a rien a noter."""


def audite_machine(client, root_pass, machine_id, audited_by, previent=True):
    """Lit, note, enregistre et annonce l'audit d'UNE machine deja connectee.

    Point commun des trois chemins (a la demande, tout le parc, planifie) : ils
    donnaient des resultats differents. Une configuration illisible LEVE
    `ConfigSshIllisible` : le planificateur notait la chaine vide 90/100, grade A,
    et ce faux A remplacait la vraie note. Les politiques « ignorer » valent
    partout : la meme machine ne peut pas avoir deux scores.

    `previent=False` : le nouvel audit qui suit une correction n'annonce rien.
    Rend le resultat d'`audit_sshd_config` avec `ssh_version`, `persisted` et
    `persistence_error`.
    """
    config_text = get_sshd_config(client, root_pass)
    if not (config_text or '').strip():
        raise ConfigSshIllisible('Impossible de lire sshd_config')
    ssh_version = get_ssh_version(client, root_pass)
    result = audit_sshd_config(config_text, _load_policies(machine_id))
    persisted, erreur = _save_audit_result(machine_id, result, config_text, ssh_version, audited_by)
    if previent:
        _previent_audit(machine_id, result)
    return {**result, 'ssh_version': ssh_version, 'persisted': persisted,
            'persistence_error': erreur}


def _previent_audit(machine_id, result):
    """Notifie les abonnes. Ne leve pas : l'audit est deja enregistre."""
    try:
        from notify import notify_subscribed
        grade = result.get('grade', '?')
        score = result.get('score', 0)
        # Audit n°2, L1-28 : le nom venait du CLIENT (`machine_name` du corps) et
        # le compte des echecs d'une cle `fail` qui n'existe pas (toujours 0). Le
        # nom est lu en base, et les echecs sont la somme des constats par severite.
        machine_name = _nom_machine(machine_id)
        echecs = sum(result.get('counts', {}).get(k, 0)
                     for k in ('critical', 'high', 'medium', 'low'))
        notify_subscribed(
            event_type='ssh_audit',
            title=f"Audit SSH : {machine_name} - {grade} ({score}/100)",
            message=f"Grade {grade}, score {score}/100, {echecs} echec(s)",
            link='/ssh-audit/',
            machine_id=machine_id,
        )
        if grade in ('D', 'E', 'F'):
            notify_subscribed(
                event_type='security_alert',
                title=f"Audit SSH critique : {machine_name} - Grade {grade}",
                message=f"Score {score}/100 - Action requise",
                link='/ssh-audit/',
                machine_id=machine_id,
            )
    except Exception as e:
        logger.warning("Audit SSH : notification non emise (machine #%s) : %s", machine_id, e)


# ── Routes ──────────────────────────────────────────────────────────────────

@bp.route('/ssh-audit/scan', methods=['POST'])
@require_api_key
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_scan():
    """Audit SSH d'un serveur unique."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            audited_by = _auteur()
            result = audite_machine(client, root_pass, mid, audited_by)
            _log_audit_action(mid, 'scan', 'Audit SSH', audited_by)

            return jsonify({
                'success': True,
                'score': result['score'],
                'grade': result['grade'],
                'findings': result['findings'],
                'counts': result['counts'],
                'ssh_version': result['ssh_version'],
                'machine_id': mid,
                'persisted': result['persisted'],
                'persistence_error': result['persistence_error'],
            })
    except ConfigSshIllisible as e:
        return jsonify({'success': False, 'message': str(e)}), 500
    except Exception as e:
        logger.error("[ssh-audit/scan] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


def _run_scan_all_background(machines, audited_by, task_id):
    """Audite tout le parc en ARRIERE-PLAN (thread daemon), progression dans
    le centre de taches. Ne touche jamais au contexte de requete Flask."""
    from task_tracker import update_task
    results, errors = 0, []
    total = len(machines)
    for idx, machine in enumerate(machines, start=1):
        mid = machine['id']
        try:
            ip, port, user, ssh_pass, root_pass, svc, _, err = _resolve_ssh_creds({'machine_id': mid})
            if err:
                errors.append({'machine_id': mid, 'error': err})
                continue
            with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
                rendu = audite_machine(client, root_pass, mid, audited_by)
                if not rendu['persisted']:
                    errors.append({'machine_id': mid, 'error': rendu['persistence_error']})
                    continue
                results += 1
        except ConfigSshIllisible as e:
            errors.append({'machine_id': mid, 'error': str(e)})
        except Exception as e:
            logger.error("[ssh-audit/scan-all] machine #%s: %s", mid, e)
            errors.append({'machine_id': mid, 'error': f'echec de l audit ({type(e).__name__})'})
        finally:
            update_task(task_id, progress=int(idx * 100 / max(1, total)),
                        detail=f"{idx}/{total} - {machine.get('name') or mid} "
                               f"({results} OK, {len(errors)} erreur(s))")

    final_detail = f"{results} OK, {len(errors)} erreur(s) sur {total}"
    update_task(task_id,
                status='error' if errors else 'success',
                progress=100, detail=final_detail, finished=True)
    _log_audit_action(0, 'scan_all', f'Audit SSH global ({results} OK, {len(errors)} erreurs)', audited_by)
    logger.info("[ssh-audit/scan-all] termine : %s", final_detail)


def _spawn_scan_all_thread(machines, audited_by, task_id):
    """Cree et demarre le thread daemon du scan de parc.

    Isole dans un helper pour rester patchable en test SANS stubber
    threading.Thread globalement (le ThreadPoolExecutor de @threaded_route en
    depend pour creer ses workers : le stubber global = deadlock du pool)."""
    t = threading.Thread(target=_run_scan_all_background,
                         args=(machines, audited_by, task_id), daemon=True)
    t.start()
    return t


@bp.route('/ssh-audit/scan-all', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_scan_all():
    """Lance l'audit SSH de TOUT le parc en arriere-plan (centre de taches).

    Fix v1.37.13 : avant, la route bouclait en SSH sur toutes les machines DANS
    la requete HTTP -> connexion ouverte plusieurs minutes -> 504 des proxys
    intermediaires, saturation du ThreadPoolExecutor partage et 500/504 en
    cascade sur les autres pages (/update/). Pattern aligne sur groups.run :
    reponse immediate {queued, task_id}, progression via /tasks/list, resultats
    via GET /ssh-audit/fleet.
    """
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip FROM machines WHERE lifecycle_status IS NULL OR lifecycle_status != 'archived'")
        machines = cur.fetchall()
        conn.close()
    except Exception as e:
        logger.error("[ssh-audit/scan-all] BDD: %s", e)
        return erreur_interne(e)

    if not machines:
        return jsonify({'success': True, 'queued': 0, 'background': True,
                        'task_id': None, 'message': 'Aucune machine a auditer'})

    audited_by = _auteur()
    from task_tracker import create_task
    try:
        created_by = int(audited_by)
    except (TypeError, ValueError):
        created_by = None
    task_id = create_task('ssh_audit', f'Audit SSH global ({len(machines)} serveurs)',
                          created_by=created_by)

    _spawn_scan_all_thread(machines, audited_by, task_id)

    return jsonify({'success': True, 'queued': len(machines),
                    'background': True, 'task_id': task_id})


@bp.route('/ssh-audit/fleet', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_fleet():
    """Dernier resultat d'audit par machine (DB uniquement, aucun SSH).

    Alimente la vue "parc" de la page SSH Audit : appele au chargement et en
    polling pendant un scan-all (les resultats arrivent au fil de l'eau)."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT r.machine_id, m.name AS server, m.name, m.ip,
                   r.score, r.grade, r.critical_count, r.high_count,
                   r.ssh_version, r.audited_at AS last_scan
            FROM ssh_audit_results r
            JOIN (SELECT machine_id, MAX(id) AS max_id
                  FROM ssh_audit_results GROUP BY machine_id) latest
              ON r.id = latest.max_id
            JOIN machines m ON m.id = r.machine_id
            WHERE m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived'
            ORDER BY m.name
        """)
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            if r.get('last_scan') and hasattr(r['last_scan'], 'isoformat'):
                r['last_scan'] = r['last_scan'].isoformat()
        return jsonify({'success': True, 'results': rows, 'total': len(rows)})
    except Exception as e:
        logger.error("[ssh-audit/fleet] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/results', methods=['GET'])
@require_api_key
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_results():
    """Historique des resultats d'audit pour une machine."""
    machine_id = request.args.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400

    # Audit n°2, L1-28 : `int(limit)` sans `try` ni borne basse (500 sur
    # `limit=abc`, LIMIT negatif transmis a MySQL).
    try:
        limit = int(request.args.get('limit', 20))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'limit doit etre un entier'}), 400
    limit = max(1, min(limit, 100))

    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, machine_id, score, grade, critical_count, high_count, "
            "medium_count, low_count, findings_json, ssh_version, audited_at, audited_by "
            "FROM ssh_audit_results WHERE machine_id = %s "
            "ORDER BY audited_at DESC LIMIT %s",
            (int(machine_id), limit))
        rows = cur.fetchall()
        conn.close()

        # Parse findings_json
        for row in rows:
            if row.get('findings_json'):
                try:
                    row['findings'] = json.loads(row['findings_json'])
                except (json.JSONDecodeError, TypeError):
                    row['findings'] = []
            else:
                row['findings'] = []
            del row['findings_json']
            # Serialize datetime
            if row.get('audited_at'):
                row['audited_at'] = row['audited_at'].isoformat()

        return jsonify({'success': True, 'results': rows, 'total': len(rows)})
    except Exception as e:
        logger.error("[ssh-audit/results] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/config', methods=['POST'])
@require_api_key
# ══ E-390 : LE GESTE QUI ECRIT ETAIT GARDE, CELUI QUI LIT NON ══════════════
#
# `POST /ssh-audit/config` portait `@require_api_key` + `@require_machine_access`
# et rien d'autre, tandis que sa jumelle `POST /ssh-audit/save-config` porte
# `@require_role(2)`. Or les DEUX pages exigent la meme permission :
#   legacy  : legacy/ssh-audit/index.php:12-13  checkPermission('can_audit_ssh')
#   portage : laravel/routes/web.php:229        ['role:1', 'perm:can_audit_ssh']
#
# Ce que rendait ce trou : `legacy/documentation.php` est un forgeur de requetes
# graphique (champ d'endpoint libre, corps libre), au MENU, ouvert a tout compte
# connecte. Un role 1 SANS `can_audit_ssh` pouvait donc lire le `sshd_config`
# de ses machines assignees — `PermitRootLogin`, `AllowUsers`, les ports, les
# methodes d'authentification. Ce n'est pas un secret, c'est une carte.
#
# Une PERMISSION et pas `@require_role(2)` : les deux pages admettent un role 1
# qui la porte, et un role 2 backend aurait defait la page qu'il sert (meme
# raison qu'E-389 sur `updates.py`).
#
# ⚠ Court-circuit au role 3 (`helpers.py:338`) : un superadmin passe SANS porter
# la ligne. Voulu — mais ce garde ne s'applique donc pas a tous.
#
# ✅ E-391 : LES TROIS AUTRES ROUTES NUES DU MODULE SONT FERMEES (meme garde).
# `/ssh-audit/scan`, `/ssh-audit/results` et `/ssh-audit/backups` portent
# desormais `@require_permission('can_audit_ssh')`. Le module n'a plus de route
# sans role ni permission — verifie par le balayage AST, pas par cette liste.
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_config():
    """Recupere la config sshd_config brute d'un serveur."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            config_text = get_sshd_config(client, root_pass)
            if not config_text:
                return jsonify({'success': False, 'message': 'Impossible de lire sshd_config'}), 500
            return jsonify({'success': True, 'config': config_text, 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/config] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/fix', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def ssh_audit_fix():
    """Applique un correctif sur une directive sshd_config.

    Backup + modification + sshd -t + reload + re-scan automatique.
    """
    data = request.get_json(silent=True) or {}
    directive = _texte(data.get('directive')).strip()
    value = _texte(data.get('value')).strip()

    if not directive or not value:
        return jsonify({'success': False, 'message': 'directive et value requis'}), 400

    # Validation whitelist directive
    if directive not in ALLOWED_DIRECTIVES:
        return jsonify({'success': False, 'message': f"Directive '{directive}' non autorisee."}), 400

    # Validation valeur
    if not VALUE_RE.fullmatch(value):
        return jsonify({'success': False, 'message': f"Valeur '{value}' contient des caracteres non autorises."}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            success, message = apply_fix(client, root_pass, directive, value)

            audited_by = _auteur()
            _log_audit_action(mid, 'fix', f'{directive}={value} -> {message}', audited_by)

            if not success:
                return jsonify({'success': False, 'message': message}), 500

            # Re-scan automatique apres correction. Illisible : la correction est
            # faite, mais on ne note pas ce qu'on n'a pas lu.
            try:
                result = audite_machine(client, root_pass, mid, audited_by, previent=False)
            except ConfigSshIllisible:
                return jsonify({'success': True, 'message': message + ' Nouvel audit impossible : '
                                'sshd_config illisible.', 'findings': [], 'counts': {}})

            return jsonify({
                'success': True,
                'message': message,
                'new_score': result['score'],
                'new_grade': result['grade'],
                'findings': result['findings'],
                'counts': result['counts'],
            })
    except Exception as e:
        logger.error("[ssh-audit/fix] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/policies', methods=['GET'])
@require_api_key
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_policies_get():
    """Liste les policies d'audit pour une machine (ou globales).

    ══ E-211 : POURQUOI UNE PERMISSION, ET PAS UN PARAMETRE OBLIGATOIRE ═════

    `@require_machine_access` ne garde RIEN ici, mais PAS pour la raison qu'on
    croit — et cette precision compte, parce que la premiere redaction se
    trompait de mecanisme.

    Le decorateur LIT BIEN les parametres d'URL :

        single = (data.get('machine_id') or request.args.get('machine_id')
                  or data.get('server_id') or request.args.get('server_id'))

    Avec `?machine_id=5`, il trouve l'identifiant et il verifie l'acces. Ce qui
    le neutralise ici n'est pas la PROVENANCE du parametre, c'est son caractere
    FACULTATIF : quand il est absent, la liste `ids` reste vide, `denied` reste
    vide, et rien n'est refuse.

    La distinction n'est pas academique. « Le decorateur ne lit pas la
    query-string » aurait envoye corriger le decorateur — qui n'a rien a
    corriger — au lieu de la route.
    Quatrieme occurrence de « un garde sans objet ne garde rien » — et la pire
    de la famille, parce que le repli rend un jeu de donnees PARFAITEMENT
    COHERENT au lieu d'une erreur. Un repli permissif ressemble a de la
    robustesse : le chemin non garde est celui qui a l'air de bien se comporter.

    LA PORTEE EST ETROITE, ET IL FAUT LE DIRE. Sans `machine_id`, la requete ne
    rend QUE les politiques globales (`WHERE machine_id IS NULL`) : il n'y a
    AUCUNE lecture transverse du parc. La premiere redaction du releve des
    gardes affirmait le contraire — elle a ete corrigee.

    RENDRE `machine_id` OBLIGATOIRE aurait ete le reflexe, et il aurait ete
    FAUX : la page legacy garde par la PERMISSION (`ssh-audit/index.php:13`),
    pas par le parametre, et les politiques globales sont justement celles
    qu'on consulte sans machine. Exiger le parametre aurait supprime un usage
    legitime tout en laissant l'autorisation non verifiee.

    On reprend donc la garde de la page qu'on porte, plutot que d'en inventer
    une : c'est la meme lecon que les quatre implementations de
    `_validate_username` (E-204) — une regle de securite se DERIVE de sa
    source, elle ne se recopie pas.
    """
    machine_id = request.args.get('machine_id')

    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        if machine_id:
            cur.execute(
                "SELECT id, machine_id, directive, policy, reason, updated_by, updated_at "
                "FROM ssh_audit_policies WHERE machine_id = %s OR machine_id IS NULL "
                "ORDER BY machine_id IS NULL, directive",
                (int(machine_id),))
        else:
            cur.execute(
                "SELECT id, machine_id, directive, policy, reason, updated_by, updated_at "
                "FROM ssh_audit_policies WHERE machine_id IS NULL "
                "ORDER BY directive")
        rows = cur.fetchall()
        conn.close()

        for row in rows:
            if row.get('updated_at'):
                row['updated_at'] = row['updated_at'].isoformat()

        return jsonify({'success': True, 'policies': rows, 'total': len(rows)})
    except Exception as e:
        logger.error("[ssh-audit/policies] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/policies', methods=['POST'])
@require_api_key
@require_role(2)
# ══ E-402 : L'ECRITURE ETAIT MOINS GARDEE QUE LA LECTURE ═══════════════════
#
# ⚠ Le commit qui a pose cette garde (`356caea`) l'annonce sous « E-392 ».
# Ce numero etait DEJA PRIS (`PARITE.md:227`, le blocage 2FA par adresse IP).
# Le registre porte E-402 ; l'historique n'est pas reecrit pour un numero,
# donc c'est ici et au CHANGELOG que la correspondance se lit.
#
# Sa jumelle `GET /ssh-audit/policies` (l.476) porte
# `@require_permission('can_audit_ssh')`. Celle-ci portait `@require_role(2)`
# SEUL : un compte de role 2 sans la permission pouvait ECRIRE une politique
# SSH qu'il n'avait pas le droit de LIRE. C'est E-390 a l'envers — la, la
# lecture etait nue et l'ecriture gardee.
#
# Le balayage qui a ferme E-390/E-391 cherchait « ni role ni permission » : il
# ne POUVAIT pas voir cette route, qui porte un role. La classe qui la rend est
# « garde PLUS FAIBLE que celle de son jumeau » — meme chemin, autre methode.
#
# ⚠ LE ROLE EST CONSERVE, ET C'EST DELIBERE. Un miroir exact du jumeau
# retirerait `require_role(2)` : la lecture ne l'a pas. Mais la page legacy
# admet un role 1 porteur de la permission (`ssh-audit/index.php:12-13`), donc
# ce « miroir » OUVRIRAIT l'ecriture de politique a un role 1. Mesure du
# 2026-09-05 : `can_audit_ssh` est portee par 1 role 3 et 1 role 2, zero role 1
# (temoin : 12 comptes actifs) — l'elargissement serait donc invisible
# aujourd'hui et effectif au premier octroi. La garde est ADDITIVE : role 2 ET
# permission.
#
# ⚠ `@require_machine_access` NE PEUT REFUSER PERSONNE ICI, et il faut le dire
# plutot que de le laisser lire comme une protection : `machine_id` est
# OPTIONNEL sur cette route (`None` = politique globale), et
# `check_machine_access` rend `True` sans condition des `role_id >= 2`
# (`helpers.py:364`) — ce que la ligne au-dessus exige deja. Il est pose en
# miroir du jumeau, et il ne mordra que si le role venait a etre relache.
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_policies_set():
    """Definit une policy (audit/ignore) pour une directive."""
    data = request.get_json(silent=True) or {}
    directive = _texte(data.get('directive')).strip()
    policy = _texte(data.get('policy')).strip()
    reason = _texte(data.get('reason')).strip()
    machine_id = data.get('machine_id')  # None = policy globale

    if not directive or policy not in ('audit', 'ignore'):
        return jsonify({'success': False, 'message': 'directive et policy (audit/ignore) requis'}), 400

    if directive not in ALLOWED_DIRECTIVES:
        return jsonify({'success': False, 'message': f"Directive '{directive}' non reconnue."}), 400

    updated_by = _auteur()

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO ssh_audit_policies (machine_id, directive, policy, reason, updated_by) "
            "VALUES (%s, %s, %s, %s, %s) "
            "ON DUPLICATE KEY UPDATE policy = VALUES(policy), reason = VALUES(reason), "
            "updated_by = VALUES(updated_by)",
            (int(machine_id) if machine_id else None, directive, policy, reason or None, updated_by))
        conn.commit()
        conn.close()

        _log_audit_action(machine_id or 0, 'policy', f'{directive}={policy}', updated_by)

        return jsonify({'success': True, 'message': f"Policy '{directive}' definie a '{policy}'."})
    except Exception as e:
        logger.error("[ssh-audit/policies] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/save-config', methods=['POST'])
@require_api_key
@require_machine_access
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_save_config():
    """Remplace sshd_config avec un nouveau contenu (backup + validation)."""
    data = request.get_json(silent=True) or {}
    config = _texte(data.get('config')).strip()
    if not config:
        return jsonify({'success': False, 'message': 'config requis'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            success, message = save_sshd_config(client, root_pass, config)

            audited_by = _auteur()
            _log_audit_action(mid, 'save_config', message, audited_by)

            if not success:
                return jsonify({'success': False, 'message': message}), 500

            return jsonify({'success': True, 'message': message, 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/save-config] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/toggle', methods=['POST'])
@require_api_key
@require_machine_access
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_toggle():
    """Active ou desactive une directive dans sshd_config."""
    data = request.get_json(silent=True) or {}
    directive = _texte(data.get('directive')).strip()
    enable = data.get('enable')

    # Audit n°2, L1-16 : `bool(enable)` faisait de la chaine "false" un VRAI,
    # et reactivait la directive qu'on demandait de desactiver. Seul un
    # booleen JSON est accepte.
    if not directive or not isinstance(enable, bool):
        return jsonify({'success': False, 'message': 'directive et enable (booleen) requis'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            success, message = toggle_directive(client, root_pass, directive, enable)

            audited_by = _auteur()
            _log_audit_action(mid, 'toggle', f'{directive} enable={enable} -> {message}', audited_by)

            if not success:
                return jsonify({'success': False, 'message': message}), 500

            return jsonify({'success': True, 'message': message, 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/toggle] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/backups', methods=['POST'])
@require_api_key
@require_permission('can_audit_ssh')
@require_machine_access
@threaded_route
def ssh_audit_backups():
    """Liste les fichiers de backup sshd_config."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            backups = list_backups(client, root_pass)
            return jsonify({'success': True, 'backups': backups, 'total': len(backups), 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/backups] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/restore', methods=['POST'])
@require_api_key
@require_machine_access
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_restore():
    """Restaure un backup sshd_config."""
    data = request.get_json(silent=True) or {}
    backup_name = _texte(data.get('backup_name')).strip()
    if not backup_name:
        return jsonify({'success': False, 'message': 'backup_name requis'}), 400

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            success, message = restore_backup(client, root_pass, backup_name)

            audited_by = _auteur()
            _log_audit_action(mid, 'restore', f'{backup_name} -> {message}', audited_by)

            if not success:
                return jsonify({'success': False, 'message': message}), 500

            return jsonify({'success': True, 'message': message, 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/restore] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/reload', methods=['POST'])
@require_api_key
@require_machine_access
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_reload():
    """Recharge le service sshd."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            success, message = reload_sshd(client, root_pass)

            audited_by = _auteur()
            _log_audit_action(mid, 'reload', message, audited_by)

            if not success:
                return jsonify({'success': False, 'message': message}), 500

            return jsonify({'success': True, 'message': message, 'machine_id': mid})
    except Exception as e:
        logger.error("[ssh-audit/reload] %s", e)
        logger.error("[ssh_audit] %s", e)
        return erreur_interne(e)


# ── Routes : Planification scans SSH Audit ───────────────────────────────────

@bp.route('/ssh-audit/schedules', methods=['GET'])
@require_api_key
# ══ E-403 : LES QUATRE ROUTES DE PLANIFICATION D'AUDIT ═════════════════════
#
# Elles portaient `@require_role(2)` SEUL, alors que les deux pages du module
# exigent `can_audit_ssh` (`legacy/ssh-audit/index.php:12-13`,
# `laravel/routes/web.php:229`). Meme ecart qu'E-402 sur les politiques.
#
# `toggle` est la plus consequente malgre sa taille : elle ne DESARME pas, elle
# BASCULE. Un role 2 sans la permission pouvait donc RE-ARMER un releve SSH
# recurrent que quelqu'un avait suspendu.
#
# ⚠ ADDITIF, pas miroir — et PAS de `@require_machine_access` : la table
# `ssh_audit_schedules` n'a AUCUNE colonne `machine_id` (mesure du 2026-09-05,
# temoin `user_machine_access.machine_id` = 1). Un decorateur d'acces machine
# qui ne trouve pas d'identifiant laisse TOUT passer : ce serait une garde sans
# objet collee a une garde qui commande, et le lecteur suivant en compterait
# deux la ou il y en a une.
@require_role(2)
@require_permission('can_audit_ssh')
@threaded_route
def list_ssh_schedules():
    """Liste les planifications de scans SSH Audit."""
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM ssh_audit_schedules ORDER BY id")
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            if r.get('last_run'): r['last_run'] = str(r['last_run'])
            if r.get('next_run'): r['next_run'] = str(r['next_run'])
            if r.get('created_at'): r['created_at'] = str(r['created_at'])
        return jsonify({'success': True, 'schedules': rows})
    except Exception as e:
        logger.error("[ssh-audit/schedules] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/schedules', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')
@threaded_route
def create_ssh_schedule():
    """Cree une planification de scan SSH Audit."""
    data = request.get_json(silent=True) or {}
    name = (_texte(data.get('name')) or 'Scan SSH periodique').strip()[:100]
    cron_expr = _texte(data.get('cron_expression')).strip()
    if not cron_expr:
        return jsonify({'success': False, 'message': 'Expression cron requise'}), 400

    # Patch A04-INSEC-N1 : intervalle minimum 10 minutes. La MEME fonction que les
    # scans CVE : comparer les deux prochaines occurrences acceptait
    # `18,19 21 * * *` a 21:18 (audit n°3, P4-15).
    from routes.cve import _refus_cron, prochaine_echeance
    refus = _refus_cron(cron_expr)
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    next_run = prochaine_echeance(cron_expr)

    user_id, _ = get_current_user()
    # ══ E-280 : UNE PORTEE RESTREINTE SANS SA VALEUR N'EST PAS « TOUT » ═════
    #
    # `target_type` est deja un ENUM en base — `enum('all','tag','environment',
    # 'machines')`, et le mode SQL est STRICT sur InnoDB : une valeur inventee
    # est REFUSEE (`ERROR 1265`, eprouve). La liste fermee existe donc, et le
    # trou n'est pas la.
    #
    # Il est dans `target_value`, qui est `TEXT NULL` sans contrainte. Le
    # planificateur exige `and schedule.get('target_value')` sur ses trois
    # branches restreintes : une portee `tag` dont le champ est reste VIDE
    # retombait donc dans le `else`, c'est-a-dire SUR TOUT LE PARC. Par une case
    # laissee blanche, et sur une CRON — sessions SSH reelles, repetees, sans
    # personne devant l'ecran, `srv-prod` compris.
    #
    # On refuse ici plutot que de corriger en silence : une planification dont
    # la portee est vide n'a pas de sens, et la remplacer par « tout » serait
    # exactement le repli qu'on ferme.
    #
    # Le controle du type est REDONDANT avec l'ENUM, et il est garde quand meme :
    # sans lui la base leve et l'appelant recoit un 500 opaque, la ou un 400
    # nomme ce qui ne va pas. *Une garde redondante qui ameliore le message n'est
    # pas une garde inutile.*
    # ══ `'all'` N'EST PLUS UNE PORTEE ACCEPTABLE ═══════════════════════════
    #
    # `'all'` etait la SEULE portee n'exigeant aucun `target_value`, et le
    # planificateur la traite en prenant tout le parc non archive. Mesure du
    # 2026-09-04 : les TROIS machines du parc, `srv-prod` (id 1) comprise, dont
    # aucune n'est archivee. « Tout le parc » n'est donc pas une abstraction —
    # c'est la production.
    #
    # ET LA FERMETURE EST ICI, PAS DANS LE `<select>`. La regle invoquee pour
    # retirer `'all'` de l'ecran — *une entree libre ABSENTE ne se contourne pas,
    # une entree validee se contourne* — est vraie du SERVEUR. Un `<select>` se
    # contourne exactement comme un champ valide : par une requete forgee. Poser
    # la fermeture a l'ecran seul, c'est la poser la ou elle ne mord pas.
    #
    # AUCUNE COMPATIBILITE A PRESERVER : `ssh_audit_schedules` et
    # `cve_scan_schedules` portent 0 ligne (mesure, temoin `machines_total = 3`).
    # L'argument « garder `'all'` pour les planifications anterieures » n'avait
    # pas d'objet.
    #
    # `tag` rend le meme service — un tag peut couvrir le parc — en exigeant un
    # geste EXPLICITE. C'est la forme que V10a a imposee aux surcharges de
    # supervision, pour la meme raison.
    #
    # ⚠ ET LE DEFAUT IMPLICITE DISPARAIT AVEC. Sans ca,
    # `data.get('target_type') or 'all'` fabriquerait une valeur aussitot
    # refusee : un corps sans `target_type` recevrait un message parlant de
    # `'all'` qu'il n'a jamais envoye. **Une portee ne se devine plus.**
    PORTEES = ('tag', 'environment', 'machines')
    target_type = _texte(data.get('target_type')).strip()
    brut = data.get('target_value')
    target_value = brut if isinstance(brut, list) else (_texte(brut).strip() or None)

    if not target_type:
        return jsonify({
            'success': False,
            'message': ("target_type requis : une planification n'a plus de portee "
                        f"par defaut. Valeurs acceptees : {', '.join(PORTEES)}.")
        }), 400
    if target_type == 'all':
        # Message DISTINCT du type inconnu : `'all'` reste une valeur legale de
        # l'ENUM en base, et un appelant qui la lit dans le schema doit savoir
        # qu'elle est refusee par DECISION, pas par faute de frappe.
        return jsonify({
            'success': False,
            'message': ("La portee 'all' n'est plus acceptee : une planification "
                        "de relevé SSH ne peut plus viser tout le parc par defaut. "
                        f"Designez la portee ({', '.join(PORTEES)}) — un tag peut "
                        "couvrir le parc, mais il faut l'ecrire.")
        }), 400
    if target_type not in PORTEES:
        return jsonify({
            'success': False,
            'message': f"target_type doit valoir l'un de : {', '.join(PORTEES)}"
        }), 400
    if not target_value:
        # Les trois portees restantes l'exigent toutes : plus d'exception.
        return jsonify({
            'success': False,
            'message': (f"Une portee '{target_type}' exige target_value. "
                        "Sans valeur, la planification viserait tout le parc.")
        }), 400
    if target_type == 'machines':
        from routes.cve import portee_machines
        try:
            target_value = portee_machines(target_value)
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)}), 400
    elif not isinstance(target_value, str):
        return jsonify({'success': False, 'message': 'target_value doit etre un texte'}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO ssh_audit_schedules (name, cron_expression, target_type, target_value, next_run, created_by) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (name, cron_expr, target_type, target_value, next_run, user_id))
        conn.commit()
        conn.close()
        return jsonify({'success': True, 'message': 'Planification creee', 'next_run': str(next_run)})
    except Exception as e:
        logger.error("[ssh-audit/schedules POST] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/schedules/<int:schedule_id>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')
@threaded_route
def delete_ssh_schedule(schedule_id):
    """Supprime une planification de scan SSH Audit."""
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("DELETE FROM ssh_audit_schedules WHERE id = %s", (schedule_id,))
        deleted = cur.rowcount
        conn.commit()
        conn.close()
        # E-403 bis : `success` suit l'EFFET, pas l'absence d'exception. Cette
        # route rendait `True` sans regarder `rowcount` — donc « supprime » pour
        # un identifiant qui n'existait pas. `wazuh.delete_rule` (`:1167`) rend
        # deja `success: deleted > 0` : deux routes du meme depot repondaient de
        # facon opposee a « qu'est-ce que supprime veut dire ».
        #
        # Le message du cas zero est explicite A DESSEIN : les deux portails
        # affichent `corps.message` quand il existe et retombent sinon sur un
        # libelle d'erreur generique (`audit-ssh.js:1023`). Sans lui, une
        # suppression concurrente afficherait « erreur » pour une planification
        # qui a bel et bien disparu.
        if not deleted:
            # ⚠ 404 ET NON 200, contre la forme de `wazuh.delete_rule` (`:1167`)
            # qui rend `success: False` avec un 200. La difference n'est pas un
            # gout : `tests/test_verdicts_deux_cents.py` a REFUSE le 200 ici, et
            # le motif se verifie sur l'appelant —
            #   legacy/ssh-audit/js/main.js:775
            #     if (r.ok) { toast('Planification supprimee', 'success'); ... }
            # il ne lit QUE le statut. Un 200 porteur d'un refus lui aurait fait
            # annoncer une reussite. Le portage, lui, lit `corps.success`
            # (`audit-ssh.js:1023`) et affiche `corps.message` : les deux sont
            # donc corrects avec un 404, un seul l'etait avec un 200.
            return jsonify({
                'success': False, 'deleted': 0,
                'message': "Aucune planification supprimee : l'identifiant "
                           "n'existe plus (deja supprimee ?)"}), 404
        return jsonify({'success': True, 'deleted': deleted,
                        'message': 'Planification supprimee'})
    except Exception as e:
        logger.error("[ssh-audit/schedules DELETE] %s", e)
        return erreur_interne(e)


@bp.route('/ssh-audit/schedules/<int:schedule_id>/toggle', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')
@threaded_route
def toggle_ssh_schedule(schedule_id):
    """Active/desactive une planification."""
    try:
        from routes.cve import _refus_cron, prochaine_echeance
        conn = get_db_connection()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT enabled, cron_expression FROM ssh_audit_schedules WHERE id = %s",
                        (schedule_id,))
            ligne = cur.fetchone()
            # Audit n°2, L1-28 : « mise a jour » pour un identifiant inexistant.
            if not ligne:
                return jsonify({'success': False, 'message': 'Planification introuvable'}), 404
            if ligne['enabled']:
                cur.execute("UPDATE ssh_audit_schedules SET enabled = 0 WHERE id = %s", (schedule_id,))
            else:
                # L'echeance est RECALCULEE : celle d'avant la suspension est
                # passee, et le planificateur lancait l'audit dans la minute
                # (audit n°3, P4-11).
                refus = _refus_cron(ligne['cron_expression'])
                if refus:
                    return jsonify({'success': False, 'message': refus}), 400
                cur.execute("UPDATE ssh_audit_schedules SET enabled = 1, next_run = %s WHERE id = %s",
                            (prochaine_echeance(ligne['cron_expression']), schedule_id))
            conn.commit()
        finally:
            conn.close()
        return jsonify({'success': True, 'message': 'Planification mise a jour'})
    except Exception as e:
        logger.error("[ssh-audit/schedules toggle] %s", e)
        return erreur_interne(e)


# ── Route : Historique scores (tendances) ────────────────────────────────────

@bp.route('/ssh-audit/trends', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_audit_ssh')  # Audit 2026-11-24, FRT-1
@threaded_route
def ssh_audit_trends():
    """Retourne l'evolution des scores SSH Audit sur les 30 derniers jours."""
    machine_id = request.args.get('machine_id')
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        if machine_id:
            cur.execute("""
                SELECT DATE(audited_at) as day, AVG(score) as avg_score,
                       SUM(critical_count) as total_critical, SUM(high_count) as total_high,
                       COUNT(*) as scan_count
                FROM ssh_audit_results
                WHERE machine_id = %s AND audited_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                GROUP BY DATE(audited_at) ORDER BY day
            """, (int(machine_id),))
        else:
            cur.execute("""
                SELECT DATE(audited_at) as day, AVG(score) as avg_score,
                       SUM(critical_count) as total_critical, SUM(high_count) as total_high,
                       COUNT(*) as scan_count
                FROM ssh_audit_results
                WHERE audited_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                GROUP BY DATE(audited_at) ORDER BY day
            """)
        rows = cur.fetchall()
        conn.close()
        for r in rows:
            r['day'] = str(r['day'])
            r['avg_score'] = round(float(r['avg_score']), 1)
        return jsonify({'success': True, 'trends': rows})
    except Exception as e:
        logger.error("[ssh-audit/trends] %s", e)
        return erreur_interne(e)
