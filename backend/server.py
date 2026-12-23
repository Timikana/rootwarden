#!/usr/bin/env python3
"""
server.py - Coeur de l'API Flask du projet RootWarden.

Initialise l'application Flask, enregistre les Blueprints de routes,
configure CORS, les logs, les migrations et le scheduler.

Les routes sont decoupees en modules dans le dossier routes/ :
  - routes/monitoring.py  : health check, list machines, statuts, versions, trends
  - routes/updates.py     : APT update, scheduling, dry-run, pending
  - routes/supervision.py : deploiement et configuration agents Zabbix
  - routes/cve.py         : scans CVE, resultats, schedules, whitelist, remediation
  - routes/iptables.py    : regles firewall, validation, historique, rollback
  - routes/ssh.py         : deploy, logs, preflight, keypair plateforme, scan users
  - routes/admin.py       : backups, lifecycle serveur, exclusions
  - routes/ssh_audit.py   : audit sshd_config, fix, policies

Helpers partages dans routes/helpers.py :
  require_api_key, threaded_route, get_db_connection, server_decrypt_password
"""

import os
import logging

from flask import Flask, Response, request

from config import Config
from dates_json import installe as installe_dates_json

# ─────────────────────────────────────────────────────────────────────────────
# Migrations de base de donnees - executees au demarrage
# ─────────────────────────────────────────────────────────────────────────────
# Audit n°2, L3-13 : le resultat n'est plus ignore (CRITICAL si echec) et
# MIGRATIONS_STRICT=true fait echouer le demarrage, voir db_migrate.
try:
    from db_migrate import run_migrations_au_demarrage
    run_migrations_au_demarrage()
except Exception as _migrate_err:
    if os.getenv('MIGRATIONS_STRICT', 'false').strip().lower() in ('1', 'true', 'yes'):
        raise
    logging.getLogger(__name__).critical(
        "Impossible d'executer les migrations au demarrage : %s", _migrate_err
    )

# ─────────────────────────────────────────────────────────────────────────────
# Bootstrap auto de la legacy api_key (v1.21.6)
# ─────────────────────────────────────────────────────────────────────────────
# Si la table api_keys ne contient aucune ligne active dont le hash matche
# Config.API_KEY, on insere automatiquement la legacy 'proxy-internal-legacy-
# bootstrap-YYYYMMDD'. Evite que toutes les routes retournent 401 apres une
# maj.sh qui aurait skip l'etape 5c (script obsolete, container db down, etc.).
# Idempotent : ne fait rien si une cle active matche deja.
try:
    from bootstrap_api_key import bootstrap_legacy_api_key
    bootstrap_legacy_api_key()
except Exception as _boot_err:
    logging.getLogger(__name__).warning(
        "Impossible de bootstrap la legacy api_key : %s", _boot_err
    )

# ─────────────────────────────────────────────────────────────────────────────
# Generation de la keypair plateforme (auth SSH sans password)
# ─────────────────────────────────────────────────────────────────────────────
try:
    from ssh_key_manager import generate_platform_key
    generate_platform_key()
except Exception as _key_err:
    logging.getLogger(__name__).warning(
        "Impossible de generer la keypair plateforme : %s", _key_err
    )

# ─────────────────────────────────────────────────────────────────────────────
# Application Flask
# ─────────────────────────────────────────────────────────────────────────────
app = Flask(__name__)
installe_dates_json(app)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB max request body

# ─────────────────────────────────────────────────────────────────────────────
# Enregistrement des Blueprints
# ─────────────────────────────────────────────────────────────────────────────
from routes.monitoring import bp as monitoring_bp
from routes.iptables import bp as iptables_bp
from routes.admin import bp as admin_bp
from routes.cve import bp as cve_bp
from routes.ssh import bp as ssh_bp
from routes.updates import bp as updates_bp
from routes.fail2ban import bp as fail2ban_bp
from routes.services import bp as services_bp
from routes.ssh_audit import bp as ssh_audit_bp
from routes.supervision import bp as supervision_bp
from routes.bashrc import bp as bashrc_bp
from routes.graylog import bp as graylog_bp
from routes.wazuh import bp as wazuh_bp
from routes.policies import bp as policies_bp
from routes.drift import bp as drift_bp
from routes.tasks import bp as tasks_bp
from routes.groups import bp as groups_bp
from routes.maintenance import bp as maintenance_bp
from routes.approvals import bp as approvals_bp
from routes.commandlog import bp as commandlog_bp
from routes.chatops import bp as chatops_bp
from routes.settings import bp as settings_bp
from routes.tickets import bp as tickets_bp
from routes.search import bp as search_bp
from routes.docker import bp as docker_bp

app.register_blueprint(monitoring_bp)
app.register_blueprint(iptables_bp)
app.register_blueprint(admin_bp)
app.register_blueprint(cve_bp)
app.register_blueprint(ssh_bp)
app.register_blueprint(updates_bp)
app.register_blueprint(fail2ban_bp)
app.register_blueprint(services_bp)
app.register_blueprint(ssh_audit_bp)
app.register_blueprint(supervision_bp)
app.register_blueprint(bashrc_bp)
app.register_blueprint(graylog_bp)
app.register_blueprint(policies_bp)
app.register_blueprint(drift_bp)
app.register_blueprint(tasks_bp)
app.register_blueprint(groups_bp)
app.register_blueprint(maintenance_bp)
app.register_blueprint(approvals_bp)
app.register_blueprint(commandlog_bp)
app.register_blueprint(chatops_bp)
app.register_blueprint(settings_bp)
app.register_blueprint(tickets_bp)
app.register_blueprint(search_bp)
app.register_blueprint(docker_bp)

# Feature flag : blueprint Wazuh enregistre uniquement si WAZUH_ENABLED=true.
# Quand OFF, toutes les routes /wazuh/* retournent 404 nativement (Flask).
if Config.WAZUH_ENABLED:
    app.register_blueprint(wazuh_bp)
else:
    print("[INFO] WAZUH_ENABLED=false - blueprint Wazuh non enregistre", flush=True)

# ─────────────────────────────────────────────────────────────────────────────
# Erreur non traitee (audit n°2, L3-25 (i))
# ─────────────────────────────────────────────────────────────────────────────
# Sans gestionnaire global, une exception imprevue rendait la page HTML de
# Werkzeug (le portail attend du JSON) et sa trace n'etait reliee a aucune
# route dans le journal. Les erreurs HTTP voulues (abort(404), 405...) passent
# telles quelles ; le message rendu est generique, la cause va au journal.
from werkzeug.exceptions import HTTPException  # noqa: E402


@app.errorhandler(Exception)
def erreur_non_traitee(e):
    if isinstance(e, HTTPException):
        return e
    logging.getLogger('rootwarden').exception(
        "Erreur non traitee sur %s %s", request.method, request.path)
    return {'success': False, 'message': 'Erreur interne du serveur'}, 500


# ─────────────────────────────────────────────────────────────────────────────
# CORS manuel (compatible Hypercorn ASGI)
# ─────────────────────────────────────────────────────────────────────────────
allowed_origin = os.getenv("URL_HTTPS", "https://srv-docker:8443")
https_port = os.getenv("HTTPS_PORT", "8443")
allowed_origins = [allowed_origin, f"https://localhost:{https_port}"]


@app.route('/<path:path>', methods=['OPTIONS'])
@app.route('/', methods=['OPTIONS'])
def handle_preflight(path=''):
    """Repond aux requetes CORS preflight (OPTIONS)."""
    origin = request.headers.get('Origin', '')
    resp = Response('OK', status=200, content_type='text/plain')
    resp.vary.add('Origin')   # audit n°2, L3-25 (b), voir add_cors_headers
    if origin in allowed_origins:
        resp.headers['Access-Control-Allow-Origin'] = origin
        resp.headers['Access-Control-Allow-Headers'] = 'X-API-KEY, Content-Type'
        resp.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
        resp.headers['Access-Control-Max-Age'] = '3600'
    return resp


@app.after_request
def add_cors_headers(response):
    """Ajoute les headers CORS sur toutes les reponses.

    Audit n°2, L3-25 (b) : la reponse DEPEND de l'en-tete Origin (l'en-tete
    Allow-Origin n'est pose que pour une origine admise). Sans `Vary: Origin`,
    un cache intermediaire pouvait servir a une origine la reponse calculee pour
    une autre."""
    origin = request.headers.get('Origin', '')
    response.vary.add('Origin')
    if origin in allowed_origins:
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Headers'] = 'X-API-KEY, Content-Type'
    return response

# ─────────────────────────────────────────────────────────────────────────────
# Configuration des logs
# ─────────────────────────────────────────────────────────────────────────────
# Meme variable que routes/ssh.py : /app/logs dans le conteneur.
log_dir = os.getenv('LOG_DIR', '/app/logs')
os.makedirs(log_dir, exist_ok=True)

_paramiko_level = logging.DEBUG if Config.LOG_LEVEL == 'DEBUG' else logging.WARNING
logging.getLogger("paramiko").setLevel(_paramiko_level)

server_log_file = os.path.join(log_dir, "server.log")

_log_level = getattr(logging, Config.LOG_LEVEL, logging.INFO)
_log_format = (
    '%(asctime)s [%(levelname)s] %(name)s %(funcName)s:%(lineno)d - %(message)s'
    if Config.DEBUG else
    '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)


# Patch A09-04 + A09-NEW-01 : scrubber centralise via log_scrub.py applique
# au root logger (et donc a TOUS les handlers ajoutes ensuite, dont
# deployment.log / iptables.log / update_servers.log via configure_servers.py).
from log_scrub import attach_scrub, install_scrub_on_root

_handlers = [logging.StreamHandler(), logging.FileHandler(server_log_file)]

# Patch A09-NEW-03 (OWASP A09) : forwarding GELF optionnel vers Graylog
# pour centraliser les logs applicatifs hors du container (en cas de
# compromission, les logs locaux peuvent etre effaces). Active si
# GRAYLOG_HOST defini en env. Compat lib graypy (pas de fallback : si la
# lib n'est pas dispo, on log juste un warning).
_graylog_host = os.getenv('GRAYLOG_HOST', '').strip()
if _graylog_host:
    try:
        import graypy
        _graylog_port = int(os.getenv('GRAYLOG_PORT', '12201'))
        _gh = graypy.GELFTCPHandler(_graylog_host, _graylog_port,
                                     facility='rootwarden-backend')
        _handlers.append(_gh)
        logging.getLogger(__name__).info(
            "GELF forwarding active vers %s:%d", _graylog_host, _graylog_port
        )
    except ImportError:
        logging.getLogger(__name__).warning(
            "GRAYLOG_HOST defini mais graypy non installe : "
            "pip install graypy -- forwarding GELF desactive"
        )
    except Exception as _gelf_err:
        logging.getLogger(__name__).warning(
            "GELF handler init echoue : %s", _gelf_err
        )

# Audit n°2, L8-12 : CR/LF neutralises dans TOUT message, quel que soit le
# journal emetteur (le filtre est aussi pose sur le journal `rootwarden`).
from routes.helpers import FiltreRetoursLigne

for _h in _handlers:
    attach_scrub(_h)
    _h.addFilter(FiltreRetoursLigne())

logging.basicConfig(level=_log_level, format=_log_format, handlers=_handlers)
install_scrub_on_root()  # auto-scrub sur les futurs handlers (modules tiers)
logger = logging.getLogger(__name__)

if Config.DEBUG:
    logger.warning(
        "⚠️  DEBUG_MODE activé - NE PAS utiliser en production. "
        "Les traces détaillées et les informations sensibles sont visibles dans les logs."
    )

# Init des fichiers de log
for _lf in ['deployment.log', 'iptables.log', 'server.log', 'update_servers.log']:
    _path = os.path.join(log_dir, _lf)
    if not os.path.exists(_path):
        with open(_path, 'w') as f:
            pass
    try:
        os.chmod(_path, 0o640)
    except OSError:
        pass

# ─────────────────────────────────────────────────────────────────────────────
# Demarrage du scheduler (scans CVE planifies, purge logs, backups)
# ─────────────────────────────────────────────────────────────────────────────
try:
    from scheduler import start_scheduler
    start_scheduler()
except Exception as _sched_err:
    logging.getLogger(__name__).warning(
        "Impossible de demarrer le scheduler : %s", _sched_err
    )


if __name__ == '__main__':
    ssl_context = ("ssl/srv-docker.pem", "ssl/srv-docker-key.pem")
    print("Demarrage du serveur Flask en HTTPS sur le port 5000...")
    app.run(host='0.0.0.0', port=5000, debug=False, ssl_context=ssl_context)
