import json
import re
import time
import threading
from datetime import datetime
from urllib.parse import urlsplit
from flask import Blueprint, jsonify, request, Response
from routes.helpers import require_api_key, require_role, require_permission, require_machine_access, threaded_route, get_db_connection, server_decrypt_password, logger, get_current_user, message_public, corps_json
from ssh_utils import ssh_session, validate_machine_id
from config import Config
from cve_scanner import (scan_server, get_last_scan_results, get_scan_history, get_opencve_client,
                         enregistre_tentative_echouee)
from mail_utils import send_cve_report
from audit_chain import journalise

bp = Blueprint('cve', __name__)

# ══ UN SEUL SCAN CVE A LA FOIS, POUR LES QUATRE WORKERS — audit n°2, L3-09 ══
#
# Le verrou et l'anti-rafale vivaient dans la memoire du processus, sous un
# commentaire « OK car worker unique Hypercorn » : `hypercorn_config.py` fixe
# `workers = 4`. Quatre scans globaux pouvaient tourner ensemble, et la limite
# par utilisateur valait quatre fois moins que celle annoncee.
#
# Desormais la BASE arbitre :
#   - le verrou est un `GET_LOCK` MySQL tenu, sur une connexion dediee, pendant
#     tout le flux du scan, puis rendu (`RELEASE_LOCK`, ou la fermeture) ;
#   - l'anti-rafale est une ligne de `backend_rate_limits` (migration 075).
# Si la base ne sait pas repondre (verrou NULL, table absente, panne), on se
# replie sur les gardes du PROCESSUS : c'est l'ancien comportement, journalise —
# moins que promis, jamais moins qu'avant.
_scan_lock = threading.Lock()
_VERROU_SCAN = 'rootwarden_cve_scan'
_DELAI_ENTRE_SCANS_S = 60

# Repli de l'anti-rafale (base indisponible) : memoire du processus.
_user_scan_throttle: dict[int, float] = {}


def _prend_verrou_scan():
    """Rend une fonction qui libere le verrou, ou None si un scan tourne deja."""
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT GET_LOCK(%s, 0) AS verrou", (_VERROU_SCAN,))
        ligne = cur.fetchone()
        etat = ligne.get('verrou') if isinstance(ligne, dict) else None
        if etat == 1:
            def libere():
                try:
                    cur.execute("SELECT RELEASE_LOCK(%s) AS rendu", (_VERROU_SCAN,))
                    cur.fetchone()
                except Exception as e:
                    logger.warning("Verrou de scan CVE : RELEASE_LOCK en echec (%s), "
                                   "rendu a la fermeture de la connexion", e)
                finally:
                    conn.close()
            return libere
        conn.close()
        if etat == 0:
            return None
        logger.warning("Verrou de scan CVE : GET_LOCK sans reponse exploitable (%r), "
                       "repli sur le verrou du processus", etat)
    except Exception as e:
        logger.warning("Verrou de scan CVE en base indisponible (%s) : repli sur le "
                       "verrou du processus", e)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    if not _scan_lock.acquire(blocking=False):
        return None
    return _scan_lock.release


def _attente_avant_scan(user_id, maintenant=None):
    """Secondes a patienter avant un nouveau scan de `user_id` (0 : il passe, et
    le passage est enregistre). Partage par la base, repli sur la memoire."""
    maintenant = time.time() if maintenant is None else maintenant
    cle = f'cve_scan:{int(user_id)}'
    try:
        conn = get_db_connection()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT dernier_at FROM backend_rate_limits WHERE cle = %s FOR UPDATE",
                        (cle,))
            ligne = cur.fetchone()
            dernier = ligne.get('dernier_at') if isinstance(ligne, dict) else None
            if dernier is not None and maintenant - float(dernier) < _DELAI_ENTRE_SCANS_S:
                conn.rollback()
                return _DELAI_ENTRE_SCANS_S - (maintenant - float(dernier))
            cur.execute(
                "INSERT INTO backend_rate_limits (cle, dernier_at) VALUES (%s, %s) "
                "ON DUPLICATE KEY UPDATE dernier_at = VALUES(dernier_at)", (cle, maintenant))
            conn.commit()
            return 0
        finally:
            conn.close()
    except Exception as e:
        logger.warning("Anti-rafale CVE en base indisponible (%s) : repli sur la memoire "
                       "du processus", e)
    dernier = _user_scan_throttle.get(user_id, 0)
    if maintenant - dernier < _DELAI_ENTRE_SCANS_S:
        return _DELAI_ENTRE_SCANS_S - (maintenant - dernier)
    _user_scan_throttle[user_id] = maintenant
    return 0


def _refus_seuils(data):
    """(min_cvss, per_machine_cvss, refus) : refus est le message d'un 400.

    Audit n°2, L3-18 : `float(data['min_cvss'])` levait sur 'abc' -> 500, et un
    seuil par machine illisible levait plus tard, PENDANT le scan."""
    brut = data.get('min_cvss', Config.CVE_MIN_CVSS)
    refus = _refus_cvss(brut)
    if refus:
        return None, None, refus
    par_machine = data.get('per_machine_cvss', None)
    if par_machine is not None:
        if not isinstance(par_machine, dict):
            return None, None, 'per_machine_cvss doit etre un objet {machine_id: seuil}'
        for valeur in par_machine.values():
            refus = _refus_cvss(valeur)
            if refus:
                return None, None, f'per_machine_cvss : {refus}'
    return float(brut), par_machine, None


def _stream_cve_scan(machine_ids: list[int], min_cvss: float,
                      per_machine_cvss: dict = None,
                      scan_source: str = 'hybrid'):
    """
    Générateur commun pour les routes /cve_scan et /cve_scan_all.
    Chaque événement est une ligne JSON terminée par \\n.

    per_machine_cvss : dict optionnel {machine_id (int): min_cvss (float)}
                       Si fourni, le seuil par machine est prioritaire sur min_cvss global.
    """
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        if machine_ids:
            fmt = ','.join(['%s'] * len(machine_ids))
            cur.execute(
                f"SELECT id, name, ip, port, user, password, root_password, platform_key_deployed, service_account_deployed "
                f"FROM machines WHERE id IN ({fmt}) AND (lifecycle_status IS NULL OR lifecycle_status != 'archived')", machine_ids
            )
        else:
            # LES MACHINES ARCHIVEES SONT EXCLUES. Sans cette clause, un scan-all
            # se connectait EN SSH a des machines retirees du parc : l'interface
            # les masque et le chemin planifie les excluait deja, mais le
            # declenchement manuel les prenait toutes.
            cur.execute(
                "SELECT id, name, ip, port, user, password, root_password, platform_key_deployed, "
                "service_account_deployed FROM machines WHERE (lifecycle_status IS NULL OR lifecycle_status != 'archived')"
            )
        machines = cur.fetchall()
    finally:
        conn.close()

    if not machines:
        yield json.dumps({'type': 'error', 'message': 'Aucun serveur trouvé'}) + '\n'
        return

    for m in machines:
        ssh_user = m['user']
        ssh_pass = server_decrypt_password(m.get('password', '')) or ''
        root_pass = server_decrypt_password(m.get('root_password', '')) or ''
        has_keypair = m.get('service_account_deployed') or m.get('platform_key_deployed', False)
        if not ssh_pass and not has_keypair:
            enregistre_tentative_echouee(m['id'], min_cvss)
            yield json.dumps({'type': 'error', 'machine_id': m['id'],
                              'message': 'Ni mot de passe ni keypair disponible'}) + '\n'
            continue

        try:
            # Seuil par machine si fourni, sinon seuil global
            machine_cvss = float(per_machine_cvss.get(str(m['id']), per_machine_cvss.get(m['id'], min_cvss))) \
                if per_machine_cvss else min_cvss
            machine_cvss = max(0.0, min(10.0, machine_cvss))

            with ssh_session(m['ip'], m['port'], ssh_user, ssh_pass, logger=logger, service_account=m.get('service_account_deployed', False)) as client:
                all_findings = []
                for event in scan_server(client, m['id'], m['name'], machine_cvss, scan_source=scan_source):
                    yield json.dumps(event, default=str) + '\n'
                    if event['type'] == 'finding':
                        all_findings.append(event)
                    elif event['type'] == 'done' and all_findings:
                        # Envoyer rapport email via MAIL_TO global (legacy)
                        send_cve_report(
                            machine_name=m['name'],
                            ip=m['ip'],
                            findings=all_findings,
                            min_cvss=min_cvss,
                        )
                        # Notifications ciblees via preferences utilisateur
                        try:
                            from notify import notify_subscribed
                            notify_subscribed(
                                event_type='cve_scan',
                                title=f"Scan CVE : {len(all_findings)} finding(s) sur {m['name']}",
                                message=f"{m['name']} ({m['ip']}) - {len(all_findings)} CVE detectee(s)",
                                link='/security/',
                                machine_id=m['id'],
                            )
                        except Exception:
                            pass
                        # Alerte securite si CVE critiques
                        criticals = [f for f in all_findings if f.get('severity') == 'CRITICAL']
                        if criticals:
                            try:
                                from notify import notify_subscribed as _ns
                                _ns(
                                    event_type='security_alert',
                                    title=f"{len(criticals)} CVE critique(s) sur {m['name']}",
                                    message=f"{criticals[0].get('cve_id', '?')} (CVSS {criticals[0].get('cvss_score', '?')}) + {len(criticals)-1} autre(s)" if len(criticals) > 1 else f"{criticals[0].get('cve_id', '?')} - CVSS {criticals[0].get('cvss_score', '?')}",
                                    link='/security/',
                                    machine_id=m['id'],
                                )
                            except Exception:
                                pass
        except Exception as e:
            logger.error("CVE scan (%s) : %s", m['name'], e)
            enregistre_tentative_echouee(m['id'], min_cvss)
            # L3-05 : l'exception brute (base, chemins) n'est plus relayee ; une
            # cause de CONNEXION SSH reste dite, comme `erreur_interne`.
            yield json.dumps({'type': 'error', 'machine_id': m['id'],
                              'message': message_public(e)}) + '\n'


@bp.route('/cve_scan', methods=['POST'])
@require_api_key
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def cve_scan():
    """
    Scanne un serveur spécifique (ou une liste) pour les CVEs.
    Body JSON : {machine_id: int | [int], min_cvss: float}
    Retourne un flux JSON-lines (text/plain).
    """
    data = corps_json()
    raw_id = data.get('machine_id')
    min_cvss, per_machine_cvss, refus = _refus_seuils(data)
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    scan_source = str(data.get('scan_source', 'hybrid')).lower()
    if scan_source not in ('fast', 'hybrid', 'precise'):
        scan_source = 'hybrid'
    logger.info("CVE scan request: machine_id=%s, min_cvss=%s, scan_source=%s, raw_data=%s", raw_id, min_cvss, scan_source, {k: data[k] for k in ('machine_id', 'min_cvss', 'per_machine_cvss', 'scan_source') if k in data})

    # Seuils par serveur : {"per_machine_cvss": {"1": 4.0, "2": 9.0}} (valides plus haut)
    if raw_id is None:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400

    if isinstance(raw_id, list):
        try:
            ids = [validate_machine_id(i) for i in raw_id]
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)}), 400
    else:
        try:
            ids = [validate_machine_id(raw_id)]
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)}), 400

    # Patch A04-INSEC-N2 (OWASP A04) : rate-limit par utilisateur (60s entre scans),
    # partage par les workers depuis L3-09 (voir `_attente_avant_scan`).
    user_id, _role = get_current_user()
    if user_id:
        attente = _attente_avant_scan(user_id)
        if attente > 0:
            return jsonify({
                'success': False,
                'message': f"Patientez {int(attente) + 1}s avant un nouveau scan CVE."
            }), 429

    libere = _prend_verrou_scan()
    if libere is None:
        return jsonify({'success': False, 'message': 'Un scan CVE est deja en cours. Reessayez plus tard.'}), 429

    def locked_stream():
        try:
            yield from _stream_cve_scan(ids, min_cvss, per_machine_cvss, scan_source=scan_source)
        finally:
            libere()

    return Response(locked_stream(), mimetype='text/plain')


@bp.route('/cve_scan_all', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def cve_scan_all():
    """
    Scanne TOUS les serveurs.
    Body JSON : {min_cvss: float}
    Retourne un flux JSON-lines (text/plain).
    """
    data = corps_json()
    min_cvss, per_machine_cvss, refus = _refus_seuils(data)
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    scan_source = str(data.get('scan_source', 'hybrid')).lower()
    if scan_source not in ('fast', 'hybrid', 'precise'):
        scan_source = 'hybrid'

    libere = _prend_verrou_scan()
    if libere is None:
        return jsonify({'success': False, 'message': 'Un scan CVE est deja en cours. Reessayez plus tard.'}), 429

    def locked_stream():
        try:
            yield from _stream_cve_scan([], min_cvss, per_machine_cvss, scan_source=scan_source)
        finally:
            libere()

    return Response(locked_stream(), mimetype='text/plain')


@bp.route('/cve_results', methods=['GET'])
@require_api_key
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def cve_results():
    """
    Retourne les résultats du dernier scan pour un serveur.
    Query : ?machine_id=<int>
    """
    try:
        machine_id = validate_machine_id(request.args.get('machine_id'))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    results = get_last_scan_results(machine_id)
    if results is None:
        return jsonify({'success': True, 'scan': None, 'findings': []})
    return jsonify({'success': True, **results})


@bp.route('/cve_reprioritize', methods=['POST'])
@require_api_key
# `can_scan_cve` EXIGEE : cette route ECRIT — elle reecrit les six colonnes
# d'enrichissement de tous les findings du dernier scan, soit 1458 lignes sur la
# seule machine scannee du parc. Elle n'avait NI role NI permission : un role 1
# disposant d'une machine attribuee pouvait donc la declencher, alors que la page
# qui porte son bouton exige `can_scan_cve` depuis toujours
# (`legacy/security/index.php:38`). La garde protegeait la page, pas la requete.
#
# CE QUI SUIT ETAIT VRAI ET NE L'EST PLUS (audit 2026-11-24, FRT-4). On jugeait
# que les autres routes CVE ne pouvaient pas recevoir ce decorateur, parce qu'un
# appel par cle d'API n'avait pas d'identite (`get_current_user()` rendait (0,0)).
# Depuis B-1 (audit 2026-10-13), une cle agit au nom de son CREATEUR : elle porte
# les permissions de ce compte, et le motif « scope de cle + permission » existe.
# Les appelants cites (tuile CVE de `legacy/index.php`, `adm/health_check.php`)
# n'existent plus dans le depot. `cve_scan`, `cve_results`, `cve_history` et `cve_compare`
# exigent donc `can_scan_cve` ; `cve_trends` est borne aux machines de
# l'appelant (FRT-5, `routes/monitoring.py`).
@require_permission('can_scan_cve')
@require_machine_access
@threaded_route
def cve_reprioritize():
    """
    Re-enrichit (EPSS + CISA KEV) les findings du dernier scan d'une machine,
    SANS reconnexion SSH. Coeur de la boucle de priorisation : permet de
    rafraichir quotidiennement la probabilite d'exploitation et de remonter
    les CVE devenues "activement exploitees" (entrees au catalogue KEV) sans
    relancer un scan complet (lent).

    Body JSON : {machine_id: int}
    """
    data = corps_json()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        # Dernier scan complete de la machine
        cur.execute(
            "SELECT id FROM cve_scans WHERE machine_id = %s AND status = 'completed' "
            "ORDER BY scan_date DESC LIMIT 1",
            (machine_id,)
        )
        scan = cur.fetchone()
        if not scan:
            return jsonify({'success': False, 'message': 'Aucun scan a re-prioriser'}), 404

        cur.execute(
            "SELECT id, cve_id, cvss_score FROM cve_findings WHERE scan_id = %s",
            (scan['id'],)
        )
        rows = cur.fetchall()
        if not rows:
            return jsonify({'success': True, 'enriched': 0, 'kev': 0, 'epss': 0})

        findings = [{'cve_id': r['cve_id'], 'cvss': r['cvss_score'] or 0.0} for r in rows]
        try:
            from cve_enrich import enrich_findings
            stats = enrich_findings(findings)
        except Exception as e:
            logger.error("cve_reprioritize enrich failed: %s", e)
            return jsonify({'success': False, 'message': 'Enrichissement indisponible'}), 503

        # UNE PANNE RESEAU NE DOIT PAS DETRUIRE DES DONNEES.
        #
        # `enrich_findings` rattrape lui-meme les echecs EPSS et KEV et rend
        # normalement : la branche 503 ci-dessus etait donc inatteignable pour une
        # panne reseau. L'UPDATE qui suit ecrit `1 if f.get('kev') else 0`, soit
        # **kev = 0 pour TOUS les findings** quand le catalogue CISA n'a pas
        # repondu, `epss_score` a NULL, et un `priority_score` recalcule sur le
        # CVSS seul. Autrement dit : un clic pendant une coupure effacait le
        # drapeau des CVE reellement exploitees, et l'ecran affichait
        # « Re-priorisation terminee ».
        #
        # On refuse donc d'ECRIRE ce que l'on n'a pas pu LIRE. Les donnees en base
        # restent celles du dernier enrichissement reussi.
        if stats.get('kev_echoue') or stats.get('epss_echoue'):
            sources = [n for n, k in (('KEV', 'kev_echoue'), ('EPSS', 'epss_echoue'))
                       if stats.get(k)]
            logger.warning(
                "cve_reprioritize refuse d'ecrire : enrichissement indisponible (%s) "
                "pour machine_id=%s", ', '.join(sources), machine_id
            )
            return jsonify({
                'success': False,
                'message': ('Enrichissement indisponible (' + ', '.join(sources) +
                            ') : les donnees existantes ne sont pas ecrasees.')
            }), 503

        upd = conn.cursor()
        for r, f in zip(rows, findings):
            upd.execute(
                "UPDATE cve_findings SET epss_score=%s, epss_percentile=%s, kev=%s, "
                "kev_date_added=%s, priority_score=%s, priority_label=%s WHERE id=%s",
                (f.get('epss_score'), f.get('epss_percentile'),
                 1 if f.get('kev') else 0, f.get('kev_date_added'),
                 f.get('priority_score'), f.get('priority_label'), r['id'])
            )
        conn.commit()
        return jsonify({'success': True, 'enriched': len(rows),
                        'kev': stats.get('kev', 0), 'epss': stats.get('epss', 0)})
    finally:
        conn.close()


@bp.route('/cve_history', methods=['GET'])
@require_api_key
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def cve_history():
    """
    Retourne l'historique des scans pour un serveur.
    Query : ?machine_id=<int>&limit=<int>
    """
    try:
        machine_id = validate_machine_id(request.args.get('machine_id'))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    # L3-18 : `int('abc')` -> 500, et un LIMIT negatif passait a la base.
    try:
        limit = int(request.args.get('limit', 10))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'limit doit etre un entier'}), 400
    limit = max(1, min(limit, 50))
    history = get_scan_history(machine_id, limit)
    return jsonify({'success': True, 'history': history})


@bp.route('/cve_compare', methods=['GET'])
@require_api_key
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def cve_compare():
    """
    Compare 2 scans CVE et retourne les differences.
    Query : ?machine_id=<int>&scan1=<id>&scan2=<id>
    Si scan1/scan2 absents, compare les 2 derniers scans.
    """
    try:
        machine_id = validate_machine_id(request.args.get('machine_id'))
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        scan1_id = request.args.get('scan1')
        scan2_id = request.args.get('scan2')

        if not scan1_id or not scan2_id:
            cur.execute(
                "SELECT id, scan_date FROM cve_scans WHERE machine_id = %s AND status = 'completed' ORDER BY scan_date DESC LIMIT 2",
                (machine_id,)
            )
            scans = cur.fetchall()
            if len(scans) < 2:
                return jsonify({'success': False, 'message': 'Moins de 2 scans disponibles pour comparaison'})
            scan2_id = scans[0]['id']  # plus recent
            scan1_id = scans[1]['id']  # precedent

        # Patch A01 (IDOR) : verifier que les DEUX scans appartiennent bien a la
        # machine autorisee. Avant, scan1/scan2 fournis en query etaient requetes
        # directement -> un user pouvait lire les findings de scans d'une autre
        # machine en devinant des ids sequentiels.
        try:
            s1, s2 = int(scan1_id), int(scan2_id)
        except (ValueError, TypeError):
            return jsonify({'success': False, 'message': 'scan invalide'}), 400
        cur.execute(
            "SELECT id FROM cve_scans WHERE id IN (%s, %s) AND machine_id = %s",
            (s1, s2, machine_id)
        )
        owned = {r['id'] for r in cur.fetchall()}
        if s1 not in owned or s2 not in owned:
            return jsonify({'success': False, 'message': 'Scan introuvable pour cette machine'}), 403

        # CVE du scan 1 (ancien)
        cur.execute("SELECT cve_id, package_name, cvss_score, severity FROM cve_findings WHERE scan_id = %s", (int(scan1_id),))
        cves1 = {r['cve_id']: r for r in cur.fetchall()}

        # CVE du scan 2 (recent)
        cur.execute("SELECT cve_id, package_name, cvss_score, severity FROM cve_findings WHERE scan_id = %s", (int(scan2_id),))
        cves2 = {r['cve_id']: r for r in cur.fetchall()}

        # Diff
        added = [cves2[c] for c in cves2 if c not in cves1]
        removed = [cves1[c] for c in cves1 if c not in cves2]
        unchanged = len(set(cves1.keys()) & set(cves2.keys()))

        # Scan metadata
        cur.execute("SELECT id, scan_date, cve_count FROM cve_scans WHERE id IN (%s, %s)", (int(scan1_id), int(scan2_id)))
        meta = {r['id']: r for r in cur.fetchall()}
        for m in meta.values():
            if m.get('scan_date') and hasattr(m['scan_date'], 'isoformat'):
                m['scan_date'] = m['scan_date'].isoformat()

        return jsonify({
            'success': True,
            'scan1': meta.get(int(scan1_id)),
            'scan2': meta.get(int(scan2_id)),
            'added': added,
            'removed': removed,
            'added_count': len(added),
            'removed_count': len(removed),
            'unchanged': unchanged,
        })
    finally:
        conn.close()


def _masque_adresse_opencve(message, url):
    """Retire d'un message l'adresse de l'instance OpenCVE (URL, hote:port, hote).

    Le message vient du client OpenCVE ou d'une exception de `requests`, qui
    citent l'adresse sous l'une de ces trois formes. Les remplacer de la plus
    longue a la plus courte evite de laisser un morceau d'URL derriere un hote.
    """
    if not isinstance(message, str) or not isinstance(url, str) or not url.strip():
        return message
    morceaux = {url.strip(), url.strip().rstrip('/')}
    try:
        decoupe = urlsplit(url.strip())
        morceaux |= {decoupe.netloc, decoupe.hostname or ''}
    except ValueError:
        pass
    for morceau in sorted((m for m in morceaux if m), key=len, reverse=True):
        message = message.replace(morceau, '<OpenCVE>')
    return message


@bp.route('/cve_test_connection', methods=['GET'])
@require_api_key
# ══ Audit 2026-11-24, FRT-5 ═════════════════════════════════════════════════
# La route n'avait que `@require_api_key` et rendait `Config.OPENCVE_URL` : tout
# compte connecte apprenait l'adresse INTERNE d'OpenCVE et pouvait faire emettre
# au backend une requete authentifiee vers elle. Elle exige desormais le role 2
# et `can_scan_cve`, et ne rend plus l'adresse — ni en champ, ni dans le message.
@require_role(2)
@require_permission('can_scan_cve')
@threaded_route
def cve_test_connection():
    """Teste la connectivité avec l'instance OpenCVE configurée."""
    ok, msg = get_opencve_client().test_connection()
    msg = _masque_adresse_opencve(msg, getattr(Config, 'OPENCVE_URL', ''))
    return jsonify({'success': ok, 'message': msg})


@bp.route('/cve_schedules', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def list_cve_schedules():
    """Liste toutes les planifications de scans CVE."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM cve_scan_schedules ORDER BY created_at DESC")
        schedules = cur.fetchall()
        for s in schedules:
            for k in ('last_run', 'next_run', 'created_at'):
                if s.get(k):
                    s[k] = s[k].isoformat() if hasattr(s[k], 'isoformat') else str(s[k])
        return jsonify({'success': True, 'schedules': schedules})
    finally:
        conn.close()


@bp.route('/cron_preview', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
def cron_preview():
    """Previsualise les N prochains declenchements d'une expression cron.

    Aide l'admin non-expert : on appelle cet endpoint en live pendant qu'il
    tape, et l'UI affiche "Prochains : 22/04 07:30, 07:35, 07:40...". Les
    presets UI (toutes les 5 min, quotidien 3h...) utilisent aussi cette
    route pour valider avant soumission.
    """
    expr = (request.args.get('expr') or '').strip()
    if not expr:
        return jsonify({'valid': False, 'error': 'expression requise'})
    try:
        from croniter import croniter
        from datetime import timezone
        if not croniter.is_valid(expr):
            return jsonify({'valid': False, 'error': 'Expression cron invalide'})
        # L'apercu annonce le refus que l'enregistrement opposerait.
        refus = _refus_cron(expr)
        if refus:
            return jsonify({'valid': False, 'error': refus})
        # On fournit les datetimes en ISO 8601 UTC (suffixe Z) pour que le
        # frontend les convertisse automatiquement vers la TZ du navigateur
        # via new Date(iso).toLocaleString(). Evite le bug "il est 10h13
        # mais l'UI affiche 8h15" quand le container tourne en UTC.
        base = datetime.now(timezone.utc)
        it = croniter(expr, base)
        runs = []
        for _ in range(5):
            d = it.get_next(datetime)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
            runs.append(d.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'))
        # Description humaine basique (meilleure approche : python-crontab
        # descriptor, mais on evite une dep de plus).
        parts = expr.split()
        if len(parts) == 5:
            m, h, dom, mo, dow = parts
            if m.startswith('*/') or m.startswith('0/'):
                human = f"Toutes les {m.split('/')[-1]} minutes"
            elif m == '*' and h == '*':
                human = "Chaque minute"
            elif m.isdigit() and h == '*':
                human = f"A la minute {m} de chaque heure"
            elif m.isdigit() and h.isdigit() and dom == '*' and mo == '*' and dow == '*':
                human = f"Tous les jours a {int(h):02d}:{int(m):02d}"
            elif m.isdigit() and h.isdigit() and dow != '*':
                dn = {'0': 'dim', '1': 'lun', '2': 'mar', '3': 'mer', '4': 'jeu',
                      '5': 'ven', '6': 'sam', '7': 'dim'}.get(dow, dow)
                human = f"Tous les {dn} a {int(h):02d}:{int(m):02d}"
            else:
                human = f"Selon l'expression : {expr}"
        else:
            human = f"Selon l'expression : {expr}"
        return jsonify({'valid': True, 'next_runs': runs, 'human': human})
    except Exception as e:
        # L3-05 : le texte de l'exception n'est plus rendu ; il reste au journal.
        logger.warning("cron_preview : expression %r incalculable : %s", expr, e)
        return jsonify({'valid': False, 'error': 'Expression cron incalculable'})


# ══ LE PLAFOND ANTI-FREQUENCE, UNE SEULE FONCTION POUR TOUS LES CHEMINS ══
#
# Un scan planifie plus frequent que toutes les 10 minutes vaut un scan par
# minute : bannissement OpenCVE en amont, charge SSH sur le parc, production
# comprise. Deux defauts mesures, fermes ici :
#  - la MODIFICATION ne validait rien (ni l'expression, ni la frequence) et
#    avalait l'echec : `* * * * *` s'ecrivait par un simple PUT ;
#  - la CREATION ne comparait que les DEUX prochaines occurrences :
#    `0,59 * * * *` (ecarts alternes de 59 min puis 1 min) passait si on le
#    soumettait a la minute ou le grand ecart venait en premier.
# On mesure donc l'ecart MINIMAL sur 1000 occurrences successives, ce qui
# couvre les motifs horaires, quotidiens, mensuels et annuels (passage
# 23:59 -> 00:00, 31 -> 1, decembre -> janvier) quel que soit l'instant.
INTERVALLE_MIN_S = 600


def _refus_cron(expr):
    """Rend None si l'expression est acceptable, sinon le motif du refus."""
    from croniter import croniter
    expr = (expr or '').strip()
    if not expr or not croniter.is_valid(expr):
        return 'Expression cron invalide'
    try:
        it = croniter(expr, datetime.now())
        precedente = it.get_next(datetime)
        for _ in range(1000):
            suivante = it.get_next(datetime)
            if (suivante - precedente).total_seconds() < INTERVALLE_MIN_S:
                return 'Frequence cron trop elevee (intervalle minimum 10 minutes)'
            precedente = suivante
    except Exception as e:  # expression valide mais incalculable
        return f'Expression cron incalculable : {str(e)[:120]}'
    return None


def _refus_cvss(valeur):
    """min_cvss est un DECIMAL(3,1) : nombre de 0 a 10, sinon refus (et non 500)."""
    try:
        v = float(valeur)
    except (TypeError, ValueError):
        return 'min_cvss doit etre un nombre'
    if not 0 <= v <= 10:
        return 'min_cvss doit etre compris entre 0 et 10'
    return None


# Audit n°2, L3-16 / L3-18 : les valeurs ecrites en liste blanche et en
# remediation sont bornees. Le motif est celui du portail (ListeBlancheCve).
_MOTIF_CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
STATUTS_REMEDIATION = ('open', 'in_progress', 'accepted', 'wont_fix', 'resolved')


def _refus_cve_id(cve_id):
    if not _MOTIF_CVE.fullmatch(cve_id or ''):
        return 'cve_id invalide (forme attendue : CVE-AAAA-NNNN)'
    return None


def _refus_date(valeur, champ):
    """None, '' ou une date YYYY-MM-DD ; sinon le motif du refus."""
    if valeur in (None, ''):
        return None
    try:
        datetime.strptime(str(valeur), '%Y-%m-%d')
    except ValueError:
        return f'{champ} invalide (forme attendue : AAAA-MM-JJ)'
    return None


# Liste fermee des portees offertes a la creation (E-388). Releve du
# portage : PlanificationsCve::CIBLES. 'all' en est absent DES DEUX
# cotes — il reste lisible, il n'est plus proposable.
PORTEES = ('tag', 'machines')


def portee_machines(valeur):
    """La portee « machines » sous sa forme enregistree : `[3, 7]` en JSON.

    Leve ValueError si ce n'est pas une liste NON VIDE d'identifiants. L'ecran
    d'audit SSH envoyait `3` : la planification s'affichait active et ne relevait
    jamais rien. Acceptee ici, une portee illisible n'echoue qu'a l'echeance.
    """
    try:
        ids = json.loads(valeur) if isinstance(valeur, str) else valeur
        if not isinstance(ids, list) or not ids or any(isinstance(i, bool) for i in ids):
            raise ValueError
        return json.dumps([validate_machine_id(i) for i in ids])
    except (TypeError, ValueError):
        raise ValueError("Une portee 'machines' exige une liste d'identifiants, "
                         "par exemple [3, 7]") from None


@bp.route('/cve_schedules', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def create_cve_schedule():
    """Cree une planification de scan CVE."""
    data = corps_json()
    name = (data.get('name') or '').strip()
    cron_expr = (data.get('cron_expression') or '0 3 * * *').strip()
    refus = _refus_cvss(data.get('min_cvss', 7.0))
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    min_cvss = float(data.get('min_cvss', 7.0))
    # E-388 : pas de defaut FABRIQUE. `('target_type') or ''` et non
    # `.get(..., 'all')` : une cle presente a `null` rend None, et le
    # defaut ne se declenche pas. Un champ absent, vide ou nul tombe
    # donc hors de la liste fermee — le refus est obtenu SANS branche.
    target_type = (data.get('target_type') or '').strip()
    target_value = (data.get('target_value') or '').strip()
    scan_source = str(data.get('scan_source', 'hybrid')).lower()
    if scan_source not in ('fast', 'hybrid', 'precise'):
        scan_source = 'hybrid'

    # ══ E-388 : « TOUT LE PARC » N'EST PLUS OFFERT A LA CREATION ═════════
    #
    # `PORTEES` ne contient PAS 'environment' : ni l'ecran ni l'executeur
    # CVE ne le connaissent (`scheduler.py` n'a que tag et machines). Une
    # valeur que l'executeur ne sait pas lire finirait dans son echec
    # ferme — l'accepter ici ne creerait qu'une planification muette.
    #
    # Cette garde ferme la CREATION. Elle ne ferme ni la lecture ni
    # l'execution d'une ligne 'all' deja en base : `scheduler.py` porte
    # une branche 'all' explicite. Cesser d'offrir n'est pas cesser de
    # savoir lire.
    if target_type == 'all':
        return jsonify({'success': False, 'message':
            "Portee 'all' refusee a la creation : choisis 'tag' ou 'machines'. "
            "Les planifications 'all' existantes continuent de fonctionner."}), 400
    if target_type not in PORTEES:
        return jsonify({'success': False, 'message':
            f"target_type requis, parmi {', '.join(PORTEES)}"}), 400
    if not target_value:
        return jsonify({'success': False, 'message':
            f"target_value requis pour la portee '{target_type}'"}), 400
    if target_type == 'machines':
        try:
            target_value = portee_machines(target_value)
        except ValueError as e:
            return jsonify({'success': False, 'message': str(e)}), 400

    if not name:
        return jsonify({'success': False, 'message': 'Nom requis'}), 400

    # Patch A04-INSEC-N1 : la meme garde que la modification, voir _refus_cron.
    refus = _refus_cron(cron_expr)
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    from croniter import croniter
    next_run = croniter(cron_expr).get_next(datetime)

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO cve_scan_schedules (name, cron_expression, min_cvss, scan_source, target_type, target_value, next_run) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (name, cron_expr, min_cvss, scan_source, target_type, target_value, next_run)
        )
        conn.commit()
        return jsonify({'success': True, 'id': cur.lastrowid})
    finally:
        conn.close()


@bp.route('/cve_schedules/<int:schedule_id>', methods=['PUT'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def update_cve_schedule(schedule_id):
    """Met a jour une planification existante."""
    data = corps_json()
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM cve_scan_schedules WHERE id = %s", (schedule_id,))
        ligne = cur.fetchone()
        if not ligne:
            return jsonify({'success': False, 'message': 'Planification introuvable'}), 404

        # VALIDER AVANT D'ECRIRE. La modification acceptait n'importe quelle
        # expression et avalait l'echec : le plafond de la creation se
        # contournait par un simple PUT.
        if 'cron_expression' in data:
            refus = _refus_cron(data['cron_expression'])
            if refus:
                return jsonify({'success': False, 'message': refus}), 400
        if 'min_cvss' in data:
            refus = _refus_cvss(data['min_cvss'])
            if refus:
                return jsonify({'success': False, 'message': refus}), 400
        if 'name' in data and not str(data['name'] or '').strip():
            return jsonify({'success': False, 'message': 'Nom requis'}), 400
        if ('target_type' in data or 'target_value' in data) \
                and data.get('target_type', ligne.get('target_type')) == 'machines':
            try:
                data['target_value'] = portee_machines(
                    data.get('target_value', ligne.get('target_value')))
            except ValueError as e:
                return jsonify({'success': False, 'message': str(e)}), 400

        updates = []
        params = []
        for field in ('name', 'cron_expression', 'min_cvss', 'scan_source', 'target_type', 'target_value', 'enabled'):
            if field in data:
                val = data[field]
                if field == 'scan_source':
                    val = str(val).lower()
                    if val not in ('fast', 'hybrid', 'precise'):
                        val = 'hybrid'
                # E-388 : sans ceci la garde de creation serait DECORATIVE.
                # Cette boucle ecrivait `target_type` sans aucun controle :
                # une planification 'tag' se repointait sur 'all' — ou sur
                # n'importe quelle chaine — par une simple modification.
                # Le champ ABSENT du corps n'entre pas dans la boucle : une
                # ligne 'all' existante reste modifiable sur ses autres
                # colonnes, conformement a « fermer la creation, pas la
                # lecture ».
                if field == 'target_type' and (val or '') not in PORTEES:
                    return jsonify({'success': False, 'message':
                        f"target_type invalide : {val!r}. Attendu parmi "
                        f"{', '.join(PORTEES)}. La portee 'all' ne se pose "
                        "plus par modification."}), 400
                updates.append(f"{field} = %s")
                params.append(val)

        if 'cron_expression' in data:
            # Deja validee ci-dessus : le calcul ne peut plus echouer en silence.
            from croniter import croniter
            updates.append("next_run = %s")
            params.append(croniter(data['cron_expression'].strip()).get_next(datetime))

        if updates:
            params.append(schedule_id)
            cur.execute(f"UPDATE cve_scan_schedules SET {', '.join(updates)} WHERE id = %s", params)
            conn.commit()

        return jsonify({'success': True})
    finally:
        conn.close()


@bp.route('/cve_schedules/<int:schedule_id>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def delete_cve_schedule(schedule_id):
    """Supprime une planification."""
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM cve_scan_schedules WHERE id = %s", (schedule_id,))
        conn.commit()
        return jsonify({'success': True, 'deleted': cur.rowcount > 0})
    finally:
        conn.close()


@bp.route('/cve_whitelist', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def list_cve_whitelist():
    """Liste les CVE en whitelist."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT w.*, m.name as machine_name FROM cve_whitelist w "
            "LEFT JOIN machines m ON w.machine_id = m.id "
            "ORDER BY w.created_at DESC"
        )
        items = cur.fetchall()
        for i in items:
            for k in ('created_at', 'expires_at'):
                if i.get(k) and hasattr(i[k], 'isoformat'):
                    i[k] = i[k].isoformat()
        return jsonify({'success': True, 'whitelist': items})
    finally:
        conn.close()


@bp.route('/cve_whitelist', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def add_cve_whitelist():
    """Ajoute une CVE en whitelist (faux positif accepte)."""
    data = corps_json()
    cve_id = str(data.get('cve_id') or '').strip()
    reason = str(data.get('reason') or '').strip()
    machine_id = data.get('machine_id')  # None = global
    expires_at = data.get('expires_at')  # YYYY-MM-DD ou null

    if not cve_id or not reason:
        return jsonify({'success': False, 'message': 'cve_id et reason requis'}), 400
    # L3-16 / L3-18 : les entrees sont validees, comme le fait le portail
    # (`ListeBlancheCve::MOTIF_CVE`). Une faute de frappe creait une entree qui
    # ne blanchissait rien et avait l'air de proteger.
    refus = _refus_cve_id(cve_id) or _refus_date(expires_at, 'expires_at')
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    if machine_id is not None:
        try:
            machine_id = validate_machine_id(machine_id)
        except (ValueError, TypeError):
            return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    expires_at = expires_at or None

    # L'AUTEUR VIENT DE LA SESSION, PLUS DU CLIENT. Auparavant :
    #     whitelisted_by = (data.get('whitelisted_by') or 'admin').strip()
    # Le client choisissait donc le nom sous lequel une acceptation de risque
    # etait signee — n'importe quel nom, ou « admin » par defaut s'il omettait le
    # champ. Blanchir une CVE est une decision qui s'assume : elle doit porter le
    # nom de qui l'a prise. `tickets.created_by` (`tickets.py:114`) le fait deja
    # ainsi ; c'est le meme geste, applique ici.
    user_id, _role = get_current_user()
    whitelisted_by = str(user_id or 0)
    conn_nom = get_db_connection()
    try:
        # `dictionary=True` EXPLICITE : lire `ligne[0]` ferait dependre le code de
        # la forme par defaut du curseur, qui differe entre le pilote et le double
        # de test. On nomme la colonne qu'on veut.
        cur_nom = conn_nom.cursor(dictionary=True)
        cur_nom.execute("SELECT name FROM users WHERE id = %s", (user_id,))
        ligne = cur_nom.fetchone()
        if ligne and ligne.get('name'):
            whitelisted_by = str(ligne['name'])
    finally:
        conn_nom.close()

    conn = get_db_connection()
    try:
        # L3-16 : blanchir une CVE fait taire une alerte. Le geste entre dans la
        # chaine d'audit, dans la MEME transaction que l'ecriture.
        journalise(int(user_id or 0),
                   f"[cve_whitelist] ajout {cve_id} machine="
                   f"{machine_id if machine_id is not None else 'toutes'} "
                   f"expire={expires_at or 'jamais'}", conn=conn)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO cve_whitelist (cve_id, machine_id, reason, whitelisted_by, expires_at) "
            "VALUES (%s, %s, %s, %s, %s) "
            "ON DUPLICATE KEY UPDATE reason = VALUES(reason), whitelisted_by = VALUES(whitelisted_by), expires_at = VALUES(expires_at)",
            (cve_id, machine_id, reason, whitelisted_by, expires_at)
        )
        conn.commit()
        return jsonify({'success': True, 'id': cur.lastrowid})
    finally:
        conn.close()


@bp.route('/cve_whitelist/<int:whitelist_id>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def delete_cve_whitelist(whitelist_id):
    """Supprime une entree de la whitelist CVE."""
    user_id, _role = get_current_user()
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT cve_id, machine_id FROM cve_whitelist WHERE id = %s", (whitelist_id,))
        ligne = cur.fetchone() or {}
        # L3-16 : retirer une entree rallume une alerte ; le geste est trace.
        journalise(int(user_id or 0),
                   f"[cve_whitelist] retrait #{whitelist_id} {ligne.get('cve_id', '?')} "
                   f"machine={ligne.get('machine_id') or 'toutes'}", conn=conn)
        cur.execute("DELETE FROM cve_whitelist WHERE id = %s", (whitelist_id,))
        conn.commit()
        return jsonify({'success': True, 'deleted': cur.rowcount > 0})
    finally:
        conn.close()


@bp.route('/cve_remediation', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def list_cve_remediation():
    """Liste les remediations filtrees par statut."""
    status = request.args.get('status')
    machine_id = request.args.get('machine_id')
    # L3-18 : `int(machine_id)` levait (500) ; le statut n'etait pas borne.
    if status and status not in STATUTS_REMEDIATION:
        return jsonify({'success': False, 'message': 'status invalide'}), 400
    if machine_id:
        try:
            machine_id = validate_machine_id(machine_id)
        except (ValueError, TypeError):
            return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        query = """SELECT r.*, m.name as machine_name, u.name as assigned_name
                   FROM cve_remediation r
                   LEFT JOIN machines m ON r.machine_id = m.id
                   LEFT JOIN users u ON r.assigned_to = u.id
                   WHERE 1=1"""
        params = []
        if status:
            query += " AND r.status = %s"
            params.append(status)
        if machine_id:
            query += " AND r.machine_id = %s"
            params.append(int(machine_id))
        query += " ORDER BY FIELD(r.status,'open','in_progress','accepted','wont_fix','resolved'), r.deadline"
        cur.execute(query, params)
        items = cur.fetchall()
        for i in items:
            for k in ('opened_at', 'resolved_at', 'deadline'):
                if i.get(k) and hasattr(i[k], 'isoformat'):
                    i[k] = i[k].isoformat()
        return jsonify({'success': True, 'remediations': items})
    finally:
        conn.close()


@bp.route('/cve_remediation', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def upsert_cve_remediation():
    """Cree ou met a jour une remediation CVE."""
    data = corps_json()
    cve_id = str(data.get('cve_id') or '').strip()
    machine_id = data.get('machine_id')
    status = data.get('status', 'open')
    assigned_to = data.get('assigned_to')
    deadline = data.get('deadline')
    note = data.get('resolution_note', '')

    if not cve_id or not machine_id:
        return jsonify({'success': False, 'message': 'cve_id et machine_id requis'}), 400
    # L3-18 : statut, identifiants et echeance etaient ecrits tels que recus.
    if status not in STATUTS_REMEDIATION:
        return jsonify({'success': False, 'message': 'status invalide'}), 400
    refus = _refus_cve_id(cve_id) or _refus_date(deadline, 'deadline')
    if refus:
        return jsonify({'success': False, 'message': refus}), 400
    try:
        machine_id = validate_machine_id(machine_id)
        if assigned_to not in (None, ''):
            assigned_to = int(assigned_to)
            if assigned_to <= 0:
                raise ValueError
        else:
            assigned_to = None
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id ou assigned_to invalide'}), 400
    deadline = deadline or None

    resolved_at = None
    if status == 'resolved':
        from datetime import datetime as dt
        resolved_at = dt.now()

    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """INSERT INTO cve_remediation (cve_id, machine_id, status, assigned_to, deadline, resolution_note, resolved_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               ON DUPLICATE KEY UPDATE status = VALUES(status), assigned_to = VALUES(assigned_to),
                   deadline = VALUES(deadline), resolution_note = VALUES(resolution_note),
                   resolved_at = VALUES(resolved_at)""",
            (cve_id, machine_id, status, assigned_to, deadline, note, resolved_at)
        )
        conn.commit()
        return jsonify({'success': True, 'id': cur.lastrowid})
    finally:
        conn.close()


@bp.route('/cve_remediation/stats', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_scan_cve')  # Audit 2026-11-24, FRT-1
@threaded_route
def cve_remediation_stats():
    """Compteurs de remediation par statut."""
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT status, COUNT(*) as cnt FROM cve_remediation GROUP BY status ORDER BY status")
        rows = cur.fetchall()
        stats = {r['status']: r['cnt'] for r in rows}
        # Deadlines expirees
        cur.execute("SELECT COUNT(*) as cnt FROM cve_remediation WHERE deadline < CURDATE() AND status IN ('open','in_progress')")
        stats['overdue'] = cur.fetchone()['cnt']
        return jsonify({'success': True, 'stats': stats})
    finally:
        conn.close()
