"""
routes/services.py - Routes de gestion des services systemd sur serveurs distants.

Routes :
    POST /services/list     - Liste tous les services avec statut et categorie
    POST /services/status   - Statut detaille d'un service
    POST /services/start    - Demarrer un service
    POST /services/stop     - Arreter un service
    POST /services/restart  - Redemarrer un service
    POST /services/enable   - Activer un service au demarrage
    POST /services/disable  - Desactiver un service au demarrage
    POST /services/logs     - Logs journalctl d'un service
"""

import logging
from flask import Blueprint, jsonify, request

from routes.helpers import resolve_ssh_creds as _resolve_ssh_creds, erreur_interne
from routes.helpers import (
    require_api_key, require_role, require_permission, require_machine_access, threaded_route, get_db_connection,
    server_decrypt_password, logger, get_current_user, _ERREURS_DE_CONNEXION,
)
from ssh_utils import ssh_session
from services_manager import (
    list_services, get_service_status,
    start_service, stop_service, restart_service,
    enable_service, disable_service, get_service_logs,
    motif_refus_unite, ServiceEchec, UniteRefusee, DELAI_GESTE,
)
# Audit n°2, L2-37 : UN seul predicat de nom, celui du gestionnaire. La copie
# locale (`^[a-zA-Z0-9@._:-]+$`) admettait un `-` en tete : seule la regex du
# gestionnaire arretait une option glissee dans `systemctl`.
from services_manager import _SERVICE_RE as _SAFE_SERVICE_RE

bp = Blueprint('services', __name__)


def _validate_service_name(name):
    """Valide un nom de service systemd. Retourne (name, error_response)."""
    name = (name or '').strip()
    if not name:
        return None, (jsonify({'success': False, 'message': 'service requis'}), 400)
    if not _SAFE_SERVICE_RE.fullmatch(name) or len(name) > 200:
        return None, (jsonify({'success': False, 'message': 'Nom de service invalide'}), 400)
    return name, None


# ── Helper : resolution credentials SSH ────────────────────────────────────



def _auteur():
    """Qui agit, pour le journal : l'identite RESOLUE (audit 2026-11-24, FRT-8).

    Jamais l'en-tete brut `X-User-ID` : une cle d'API d'ecran agit au nom de
    son createur, et l'en-tete est choisi par l'appelant.
    """
    uid, _ = get_current_user()
    return str(uid) if uid else 'admin'


def _log_service_action(machine_id, service: str, action: str, user_id: str = '0',
                        resultat: str = 'ok'):
    """Le geste ET son resultat dans la chaine d'audit. Un echec d'ecriture se dit."""
    if not machine_id:
        return
    try:
        uid = int(user_id) if user_id and user_id.isdigit() else 0
        from audit_chain import journalise
        journalise(uid, f'service_{action} - Service {service} sur machine '
                        f'#{int(machine_id)} resultat={resultat}')
    except Exception as e:
        logger.warning("services : journal d'audit non ecrit (%s %s) : %s", action, service, e)


def _pilote(geste: str, agit, fait: str):
    """Les cinq gestes : memes gardes, meme journal, meme verdict.

    `agit(client, root_password, service, role=...)` rend (sortie, erreur, code).
    """
    data = request.get_json(silent=True) or {}
    service, svc_err = _validate_service_name(data.get('service'))
    if svc_err:
        return svc_err

    _uid, role = get_current_user()
    # SEC-PY-7 : avant toute session SSH. Audit n°2, L2-03 : selon le role.
    motif = motif_refus_unite(service, role)
    if motif:
        return jsonify({'success': False, 'message': motif}), 403

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    def journal(resultat):
        _log_service_action(mid, service, geste, _auteur(), resultat)

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            out, stderr, rc = agit(client, root_pass, service, role=role)
    except UniteRefusee as e:
        journal('refuse')
        return jsonify({'success': False, 'message': str(e)}), 403
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except ServiceEchec as e:
        journal('echec')
        return jsonify({'success': False, 'message': str(e)}), 502
    except TimeoutError:
        # systemd poursuit le geste : ce n'est ni une reussite ni un echec.
        journal('inconnu')
        return jsonify({'success': False, 'incertain': True, 'message':
                        f"{service} : la machine n'a pas fini en {DELAI_GESTE} secondes. "
                        "Vérifiez son état avant de recommencer."}), 504
    except Exception as e:
        journal('echec' if type(e).__name__ in _ERREURS_DE_CONNEXION else 'inconnu')
        logger.error("[services/%s] %s", geste, e)
        return erreur_interne(e)
    if rc != 0:
        journal('echec')
        return jsonify({'success': False, 'message': f'Erreur {geste}: {stderr or out}',
                        'output': out}), 502
    journal('ok')
    return jsonify({'success': True, 'message': f'{service} {fait}', 'output': out})


# ── Routes ──────────────────────────────────────────────────────────────────

# ══ E-149 : LES HUIT ROUTES N'AVAIENT NI ROLE NI PERMISSION ═══════════════
#
# `can_manage_services` ne protegeait que l'ECRAN. Les huit routes ci-dessous —
# dont `stop`, `disable` et `restart` — ne portaient que `@require_api_key` et
# `@require_machine_access`, ce dernier etant inerte des le role 2.
#
# Reel dans le code, non exploitable par aucun compte du parc au moment de la
# mesure — le seul role 2 detient la permission — mais trois gestes
# d'administration ordinaires le rendaient vivant.
#
# DEUX CHOIX QUI NE SONT PAS DES OUBLIS :
#
# 1. PAS de `@require_role`. Les deux pages admettent le ROLE 1 porteur de la
#    permission (`legacy/services/index.php:11-12`, et la route du portage).
#    En ajouter un serait un durcissement que personne n'a demande, et il
#    retirerait l'acces a des comptes qui l'ont legitimement.
#    `require_permission` porte deja `if role_id >= 3` : le decorateur EST
#    « cette permission OU role >= 3 ».
#
# 2. `/services/` n'est PAS ajoute a `ADMIN_SEULEMENT` cote passerelle. Cette
#    liste exige le role >= 2, or la page admet le role 1 : l'y mettre
#    CASSERAIT un chemin legitime. La passerelle n'a aucun mecanisme
#    « permission » — le seul bon endroit est ici, sur le decorateur.
#    Le mimetisme avec `/supervision/` serait une faute.
#
# L'ordre `permission` AVANT `machine_access` suit la convention du depot :
# 34 routes portent les deux, 34 dans cet ordre, zero dans l'autre.

@bp.route('/services/list', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_list():
    """Liste tous les services systemd sur un serveur."""
    data = request.get_json(silent=True) or {}
    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            _uid, role = get_current_user()
            services = list_services(client, root_pass, role=role)
            return jsonify({'success': True, 'services': services, 'total': len(services)})
    except ServiceEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[services/list] %s", e)
        return erreur_interne(e)


@bp.route('/services/status', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_status():
    """Statut detaille d'un service."""
    data = request.get_json(silent=True) or {}
    service, svc_err = _validate_service_name(data.get('service'))
    if svc_err:
        return svc_err

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            status = get_service_status(client, root_pass, service)
            return jsonify({'success': True, **status})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except ServiceEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[services/status] %s", e)
        return erreur_interne(e)


@bp.route('/services/start', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_start():
    """Demarre un service."""
    return _pilote('start', start_service, 'démarré')


@bp.route('/services/stop', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_stop():
    """Arrete un service."""
    return _pilote('stop', stop_service, 'arrêté')


@bp.route('/services/restart', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_restart():
    """Redemarre un service."""
    return _pilote('restart', restart_service, 'redémarré')


@bp.route('/services/enable', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_enable():
    """Active un service au demarrage."""
    return _pilote('enable', enable_service, 'activé au démarrage')


@bp.route('/services/disable', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_disable():
    """Desactive un service au demarrage."""
    return _pilote('disable', disable_service, 'désactivé au démarrage')


@bp.route('/services/logs', methods=['POST'])
@require_api_key
@require_permission('can_manage_services')  # E-149
@require_machine_access
@threaded_route
def services_logs():
    """Lit les dernieres lignes du journal d'un service."""
    data = request.get_json(silent=True) or {}
    service, svc_err = _validate_service_name(data.get('service'))
    if svc_err:
        return svc_err
    try:
        lines = max(10, min(500, int(data.get('lines', 50))))
    except (TypeError, ValueError):
        lines = 50

    ip, port, user, ssh_pass, root_pass, svc, mid, err = _resolve_ssh_creds(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400

    try:
        with ssh_session(ip, port, user, ssh_pass, logger=logger, service_account=svc) as client:
            logs = get_service_logs(client, root_pass, service, lines)
            return jsonify({'success': True, 'logs': logs})
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    except ServiceEchec as e:
        return jsonify({'success': False, 'message': str(e)}), 502
    except Exception as e:
        logger.error("[services/logs] %s", e)
        return erreur_interne(e)
