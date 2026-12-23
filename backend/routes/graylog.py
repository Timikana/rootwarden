"""
routes/graylog.py - Module Graylog : forwarding rsyslog + templates editables.

Maintenu : Equipe Admin.Sys RootWarden
Version  : 1.15.0
Modifie  : 2026-04-20

Approche rsyslog (pas de sidecar) :
    On configure rsyslog cote client pour forward les logs vers le serveur
    Graylog. Les streams/extractors/dashboards sont geres par l'admin
    directement sur le serveur Graylog.

    Sur chaque serveur on ecrit deux fichiers dans /etc/rsyslog.d/ :
      - 99-rootwarden-graylog-forward.conf : la regle de forwarding globale
        (*.* @host:port) generee depuis graylog_config
      - 50-rootwarden-<template>.conf : un fichier par snippet pousse
        depuis graylog_templates (enabled=TRUE)

Routes :
    GET  /graylog/config           - Lit la config serveur
    POST /graylog/config           - Sauvegarde (host, port, protocol, TLS)
    GET  /graylog/servers          - Liste machines + etat forwarding
    POST /graylog/deploy           - Installe rsyslog si manquant + ecrit confs
    POST /graylog/test             - Envoie un logger test au serveur
    POST /graylog/uninstall        - Retire les confs RootWarden (garde rsyslog)
    GET  /graylog/templates        - Liste templates rsyslog
    GET  /graylog/templates/<name> - Contenu d'un template
    POST /graylog/templates        - Cree ou sauvegarde un template
    DELETE /graylog/templates/<n>  - Supprime un template

Securite :
    - Zero trust : @require_api_key + @require_role(2) + @require_permission
      + @require_machine_access (si machine_id) + @threaded_route
    - Contenu rsyslog transmis exclusivement en base64 vers le serveur
    - Validation stricte host (ip ou fqdn), port 1..65535
    - Audit log prefix [graylog] sur chaque action
"""

import re
import json
import base64
import hashlib
import datetime
from flask import Blueprint, jsonify, request

from routes.helpers import (
    require_api_key, require_role, require_machine_access, require_permission,
    threaded_route, get_db_connection, server_decrypt_password, get_current_user, logger,
    erreur_interne,
)
from ssh_utils import ssh_session, validate_machine_id, execute_as_root

bp = Blueprint('graylog', __name__)

_NAME_RE = re.compile(r'^[a-zA-Z0-9_-]{1,100}$')
_HOST_RE = re.compile(r'^[a-zA-Z0-9._-]{1,253}$')
_VALID_PROTOCOLS = {'udp', 'tcp', 'tls', 'relp'}

# ⛔ `tls_ca_path` N'AVAIT PAS DE CLASSE, ET SON PUITS N'EST PAS UN SHELL.
#
#    Sa seule validation etait `len <= 255 and startswith('/')`. Aucune classe,
#    aucune ancre — donc un SAUT DE LIGNE interieur passait, et le `.strip()`
#    d'en face ne retire que les bords.
#
#    Cote shell la valeur est irreprochable : elle est encodee en base64, dont
#    l'alphabet ne peut pas porter d'apostrophe. Mais le PUITS n'est pas un
#    shell : c'est `/etc/rsyslog.d/99-rootwarden-graylog-forward.conf`, relu par
#    rsyslog EN ROOT, et sa grammaire est celle de rsyslog.
#
#    MESURE du 2026-09-09, en logique pure, hors service. L'ancienne garde
#    ACCEPTAIT les quatre charges suivantes, ou le saut de ligne ferme la
#    directive attendue et en ouvre une autre :
#      desarmer la verification du pair TLS
#      charger un module arbitraire
#      faire EXECUTER un binaire PAR ROOT
#      reexpedier TOUS les journaux vers un tiers
#    La MEME batterie sur `server_host`, qui a une classe ancree, refusait les
#    quatre. Le temoin positif (le chemin de CA par defaut) passait des deux
#    cotes.
#
#    > Le defaut n'etait pas une garde contournee : c'etait une garde qui DOMINE
#    > et qui est trop faible pour l'un de ses deux champs — faible precisement
#    > dans la dimension du PUITS. `server_host` etait traite comme une valeur
#    > hostile, ce champ-ci comme un chemin de confiance, et rien ne disait
#    > pourquoi la distinction.
#
#    La classe ci-dessous est batie sur le modele du motif d'hote : ancree aux
#    deux bouts, employee en `fullmatch`. Le champ est un chemin absolu de bundle
#    CA, donc `/` initial obligatoire et 254 caracteres apres — la borne de 255
#    de l'ancienne garde est CONSERVEE.
#    Contre-epreuve sur des chemins REELS, tous acceptes :
#      /etc/ssl/certs/ca-certificates.crt · /etc/pki/tls/certs/ca-bundle.crt
#      /usr/local/share/ca-certificates/ma-ca.crt · /opt/graylog/ca-2026.pem
#
#    Trouve par `gestion-ssh-key-4f` en qualifiant les commandes root indirectes
#    de ce fichier : les DEUX sites sont surs cote shell, et celui-ci est
#    exploitable quand meme. Verifie independamment avant reprise — les SEPT
#    valeurs qui atteignent le fichier de conf ont ete DERIVEES de l'AST de
#    `_build_forward_conf`, et ce champ est le seul sans classe.
#
#    ⛔ ET `fullmatch` EST PORTEUR — CE N'EST PAS UN DETAIL DE STYLE.
#       En python, `$` s'apparie AUSSI juste avant un saut de ligne TERMINAL.
#       Donc `_CA_PATH_RE.match('/etc/ssl/ca.crt\n')` ACCEPTERAIT, avec ce motif
#       exact et inchange — c'est-a-dire le caractere MEME du defaut, dans une
#       classe par ailleurs juste.
#       `fullmatch` doit consommer TOUTE la chaine, et c'est lui qui ferme ce
#       cas. Si quelqu'un « simplifie » un jour l'appel en `match`, la classe
#       reste identique et la faille revient SANS QUE CETTE LIGNE BOUGE.
#       Releve par `gestion-ssh-key-4f` en eprouvant le correctif — y compris
#       la partie qui suivait sa propre recommandation.
#       (C'est la meme classe que les 58 conversions de `c869144b`.)
_CA_PATH_RE = re.compile(r'^/[A-Za-z0-9._/-]{0,254}$')

_RSYSLOG_D = '/etc/rsyslog.d'
_RW_CONF_PREFIX = _RSYSLOG_D + '/50-rootwarden-'
_NOM_FORWARD = '99-rootwarden-graylog-forward.conf'
_RW_FORWARD_CONF = f'{_RSYSLOG_D}/{_NOM_FORWARD}'

# Le paquet que chaque protocole ajoute a rsyslog.
_PAQUETS = {'tls': 'rsyslog-gnutls', 'relp': 'rsyslog-relp'}

# Un seul script distant : sauvegarde, pose, controle (`rsyslogd -N1`),
# redemarrage — et REMISE des fichiers precedents a tout echec. Un transfert qui
# marchait ne doit pas s'arreter parce que le suivant est refuse. Une coupure de
# la session ne peut pas laisser la machine entre deux etapes.
_SCRIPT_POSE = r"""trap '' HUP
avait=non; remis=sans_objet; reste=inconnu; relance=sans_objet
sauvegarde=$(mktemp -d "$d/.rootwarden.XXXXXX") || { echo "RW_ISSUE=sauvegarde"; exit 0; }
issue() {
  copie=
  if [ "$remis" = non ]; then copie=$sauvegarde
  else rm -f "$sauvegarde"/*.conf; rmdir "$sauvegarde"; fi
  printf 'RW_ISSUE=%s AVAIT=%s REMIS=%s RESTE=%s RELANCE=%s COPIE=%s\n' \
    "$1" "$avait" "$remis" "$reste" "$relance" "$copie"
  printf '%s\n' "$2" | head -n 40
  exit 0
}
retire() { rm -f "$d"/50-rootwarden-*.conf "$d/$forward"; }
remet() {
  remis=non
  retire || return
  for f in "$sauvegarde"/*.conf; do
    [ -e "$f" ] || continue
    cp -p "$f" "$d"/ || return
  done
  remis=oui
  if rsyslogd -N1 >/dev/null 2>&1; then reste=valide; else reste=refuse; fi
}
pose() { printf '%s' "$2" | base64 -d > "$d/$1" && chmod 644 "$d/$1"; }
for f in "$d"/50-rootwarden-*.conf "$d/$forward"; do
  [ -e "$f" ] || continue
  cp -p "$f" "$sauvegarde"/ || issue sauvegarde
done
[ ! -e "$d/$forward" ] || avait=oui
"""

_SCRIPT_POSE_FIN = r"""
sortie=$(rsyslogd -N1 2>&1) || { remet; issue controle "$sortie"; }
sortie=$(systemctl restart rsyslog 2>&1 && systemctl is-active rsyslog 2>&1) || {
  remet
  if systemctl restart rsyslog >/dev/null 2>&1; then relance=oui; else relance=non; fi
  issue redemarrage "$sortie"
}
issue ok
"""


# ── Helpers ──────────────────────────────────────────────────────────────────

def _audit(user_id, action, details):
    """Journalise une action CHAINEE dans `user_logs`.

    Le chainage passe par `audit_chain.journalise` : avant, cette fonction
    inserait sans `prev_hash` ni `self_hash`, et ses 156 lignes etaient donc
    hors chaine (mesure du 2026-09-05).
    """
    from audit_chain import journalise
    journalise(user_id, f"[graylog] {action} - {details}")


# Audit 2026-11-24, FRT-10 : colonnes NOMMEES. `SELECT *` rendait aussi, par
# `GET /graylog/config`, les colonnes de l'ancien schema que la migration 033
# laisse en place sur une base mise a jour (`server_url`, `api_token`) — un
# jeton d'API Graylog relaye au navigateur.
# Requete LITTERALE, sans f-string : rien n'y est interpole (cliquet semgrep
# rw-sql-fstring-execute).
_SELECT_CONFIG = ('SELECT id, server_host, server_port, protocol, tls_ca_path, '
                  'ratelimit_burst, ratelimit_interval, updated_by, updated_at '
                  'FROM graylog_config ORDER BY id DESC LIMIT 1')


def _get_config():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(_SELECT_CONFIG)
        return cur.fetchone()


def _resolve_machine(machine_id):
    try:
        mid = validate_machine_id(machine_id)
    except ValueError as e:
        return None, (jsonify({'success': False, 'message': str(e)}), 400)
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, ip, port, user, password, root_password, "
            "service_account_deployed FROM machines WHERE id = %s", (mid,))
        row = cur.fetchone()
    if not row:
        return None, (jsonify({'success': False, 'message': 'Machine introuvable'}), 404)
    return row, None


def _get_ssh_creds(row):
    return (
        row['ip'], row['port'], row['user'],
        server_decrypt_password(row['password'], logger=logger),
        server_decrypt_password(row['root_password'], logger=logger),
        bool(row.get('service_account_deployed', False)),
    )


def _upsert_state(machine_id, **fields):
    if not fields:
        return
    cols = list(fields.keys())
    vals = list(fields.values())
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO graylog_rsyslog (machine_id) VALUES (%s) "
            "ON DUPLICATE KEY UPDATE machine_id = machine_id", (machine_id,))
        placeholders = ', '.join(f"{c} = %s" for c in cols)
        cur.execute(
            f"UPDATE graylog_rsyslog SET {placeholders} WHERE machine_id = %s",
            (*vals, machine_id))
        conn.commit()


def _build_forward_conf(cfg):
    """Construit le fichier 99-rootwarden-graylog-forward.conf depuis la config."""
    host = cfg['server_host']
    port = int(cfg['server_port'])
    proto = cfg['protocol']
    rl_burst = int(cfg.get('ratelimit_burst') or 0)
    rl_interval = int(cfg.get('ratelimit_interval') or 0)

    # rsyslog syntax :
    #   UDP :  *.* @host:port
    #   TCP :  *.* @@host:port
    #   TLS :  *.* @@(o)host:port;RSYSLOG_SyslogProtocol23Format (+ settings TLS)
    #   RELP : action(type="omrelp" target="host" port="port")
    lines = [
        "# Configuration rsyslog geree par RootWarden - ne pas editer a la main",
        f"# Serveur Graylog : {host}:{port} ({proto})",
        f"# Genere le {datetime.datetime.now().isoformat(timespec='seconds')}",
        "",
    ]
    # La limite porte sur le TRANSFERT (`omfwd`), pas sur la collecte. Les
    # directives `$SystemLogRateLimit*` sont refusees par rsyslog des que
    # `imuxsock` est charge par `module(...)`, ce que fait Debian.
    limite = ''
    if rl_burst > 0 and rl_interval > 0 and proto != 'relp':
        limite = f' ratelimit.interval="{rl_interval}" ratelimit.burst="{rl_burst}")'

    if limite and proto in ('udp', 'tcp'):
        lines.append(f'*.* action(type="omfwd" target="{host}" port="{port}" '
                     f'protocol="{proto}"{limite}')
    elif proto == 'udp':
        lines.append(f'*.* @{host}:{port}')
    elif proto == 'tcp':
        lines.append(f'*.* @@{host}:{port}')
    elif proto == 'tls' and limite:
        ca = cfg.get('tls_ca_path') or '/etc/ssl/certs/ca-certificates.crt'
        lines.extend([
            '# TLS : necessite rsyslog-gnutls installe',
            f'$DefaultNetstreamDriverCAFile {ca}',
            f'*.* action(type="omfwd" target="{host}" port="{port}" protocol="tcp" '
            'tcp_framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format" '
            'StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name" '
            f'StreamDriverPermittedPeers="{host}"{limite}',
        ])
    elif proto == 'tls':
        ca = cfg.get('tls_ca_path') or '/etc/ssl/certs/ca-certificates.crt'
        lines.extend([
            '# TLS : necessite rsyslog-gnutls installe',
            '$DefaultNetstreamDriver gtls',
            f'$DefaultNetstreamDriverCAFile {ca}',
            '$ActionSendStreamDriverMode 1',
            '$ActionSendStreamDriverAuthMode x509/name',
            f'$ActionSendStreamDriverPermittedPeer {host}',
            f'*.* @@(o){host}:{port};RSYSLOG_SyslogProtocol23Format',
        ])
    elif proto == 'relp':
        lines.extend([
            'module(load="omrelp")',
            f'action(type="omrelp" target="{host}" port="{port}")',
        ])

    lines.append('')
    # ⛔ GARDE AU PUITS, et c'est le point de la nuit : la validation d'entree est
    #    a soixante-dix lignes d'ici et sur un autre objet. Celle-ci est ICI, sur
    #    ce que la fonction rend, et elle ne depend d'aucune classe de
    #    caracteres : une ligne de directive ne peut pas en CACHER une seconde.
    #
    #    Elle est redondante avec la classe d'entree AUJOURD'HUI. C'est voulu :
    #    une garde d'entree se perime quand quelqu'un elargit sa classe pour un
    #    besoin legitime, et ce quelqu'un n'a aucune raison de venir lire ici.
    for i, ligne in enumerate(lines):
        if '\n' in ligne or '\r' in ligne:
            raise ValueError(
                f'directive rsyslog multiligne a l index {i} : une valeur porte '
                f'un saut de ligne et injecterait une directive non demandée'
            )
    return '\n'.join(lines)


def _script_pose(fichiers):
    """Le script qui pose `fichiers` ({nom: contenu}) dans /etc/rsyslog.d."""
    # Les noms passent `_NAME_RE` ou sont des constantes ; base64 n'a pas d'apostrophe.
    poses = ' && '.join(
        f"pose '{nom}' '{base64.b64encode(contenu.encode('utf-8')).decode('ascii')}'"
        for nom, contenu in fichiers.items())
    return (f"d='{_RSYSLOG_D}'; forward='{_NOM_FORWARD}'\n" + _SCRIPT_POSE
            + '{ sortie=$({ retire && ' + poses + '; } 2>&1); } '
            '|| { remet; issue ecriture "$sortie"; }\n' + _SCRIPT_POSE_FIN)


def _message_echec(v):
    """Ce qui s'est passe, et dans quel etat est la machine."""
    debut = {
        'sauvegarde': "Les fichiers en place n'ont pas pu être sauvegardés : rien n'a été modifié.",
        'ecriture': "La configuration n'a pas pu être écrite ; rsyslog n'a pas été redémarré.",
        'controle': "rsyslog refuse cette configuration ; il n'a pas été redémarré.",
        'redemarrage': "rsyslog n'a pas redémarré avec cette configuration.",
    }.get(v['ISSUE'])
    if debut is None:
        return "Issue inconnue : vérifiez rsyslog sur la machine avant de recommencer."
    if v['ISSUE'] == 'sauvegarde':
        return debut
    if v['REMIS'] == 'non':
        return (f"{debut} ATTENTION : les fichiers précédents n'ont PAS pu être remis ; "
                f"leur copie est dans {v['COPIE']} sur la machine.")
    if v['RELANCE'] == 'non':
        return (f"{debut} Les fichiers précédents sont remis, mais rsyslog EST ARRÊTÉ : cette "
                "machine n'enregistre plus ses journaux.")
    suite = ("Les fichiers précédents sont remis : le transfert en place continue."
             if v['AVAIT'] == 'oui' else
             "Les fichiers posés sont retirés ; aucun transfert n'était en place.")
    if v['RESTE'] == 'refuse':
        suite += (" rsyslog refuse aussi la configuration qui reste sur cette machine : "
                  "corrigez-la avant de redéployer.")
    return f'{debut} {suite}'


# ── Config ───────────────────────────────────────────────────────────────────

@bp.route('/graylog/config', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def get_config():
    cfg = _get_config() or {}
    return jsonify({'success': True, 'config': cfg})


@bp.route('/graylog/config', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def save_config():
    data = request.get_json(silent=True) or {}
    # Audit n°2, L2-23 : `.strip()`/`.lower()` sur un nombre et `int()` des
    # limites hors de tout `try` levaient : 500 HTML au lieu d'un 400.
    non_textuels = [c for c in ('server_host', 'protocol', 'tls_ca_path')
                    if data.get(c) is not None and not isinstance(data.get(c), str)]
    if non_textuels:
        return jsonify({'success': False,
                        'message': 'Valeur invalide : ' + ', '.join(non_textuels)}), 400
    host = (data.get('server_host') or '').strip()
    try:
        port = int(data.get('server_port') or 514)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'Port invalide'}), 400
    protocol = (data.get('protocol') or 'udp').lower()
    tls_ca = (data.get('tls_ca_path') or '').strip() or None
    try:
        rl_burst = int(data.get('ratelimit_burst') or 0)
        rl_interval = int(data.get('ratelimit_interval') or 0)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'Rate limit invalide'}), 400

    if not _HOST_RE.fullmatch(host):
        return jsonify({'success': False, 'message': 'Host invalide'}), 400
    if not (1 <= port <= 65535):
        return jsonify({'success': False, 'message': 'Port hors bornes'}), 400
    if protocol not in _VALID_PROTOCOLS:
        return jsonify({'success': False, 'message': f'Protocole invalide : {protocol}'}), 400
    # ⚠ DEUX POINTS NOMMES PAR `gestion-ssh-key-4f`, NI L'UN NI L'AUTRE UN DEFAUT.
    #    Ils sont ecrits parce qu'un silence les rendrait indiscernables d'un
    #    oubli.
    #
    #    ① `/../../etc/shadow` reste ACCEPTE par la classe. Ce n'est pas une
    #       elevation : rsyslog lit ce fichier en root de toute facon, et un
    #       bundle de CA illisible fait ECHOUER l'emission TLS au lieu de la
    #       degrader en clair. Disponibilite, pas confidentialite — et le durcir
    #       demanderait un `realpath` DISTANT, qui coute plus que ca ne rapporte.
    #    ② `fullmatch` est employe A DESSEIN, cf. l'avertissement au motif.
    if tls_ca and not _CA_PATH_RE.fullmatch(tls_ca):
        return jsonify({'success': False, 'message': 'tls_ca_path invalide'}), 400
    if rl_burst < 0 or rl_interval < 0 or rl_burst > 1_000_000 or rl_interval > 86400:
        return jsonify({'success': False, 'message': 'Rate limit hors bornes'}), 400
    if protocol == 'relp' and rl_burst and rl_interval:
        return jsonify({'success': False, 'message':
                        "rsyslog ne sait pas limiter le débit en RELP : mettez la rafale et "
                        "l'intervalle à zéro, ou choisissez un autre protocole"}), 400

    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT id FROM graylog_config ORDER BY id DESC LIMIT 1")
            existing = cur.fetchone()
            cur2 = conn.cursor()
            if existing:
                cur2.execute(
                    "UPDATE graylog_config SET server_host=%s, server_port=%s, protocol=%s, "
                    "tls_ca_path=%s, ratelimit_burst=%s, ratelimit_interval=%s, updated_by=%s "
                    "WHERE id=%s",
                    (host, port, protocol, tls_ca, rl_burst, rl_interval,
                     user_id or None, existing['id']))
            else:
                cur2.execute(
                    "INSERT INTO graylog_config (server_host, server_port, protocol, "
                    "tls_ca_path, ratelimit_burst, ratelimit_interval, updated_by) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                    (host, port, protocol, tls_ca, rl_burst, rl_interval, user_id or None))
            conn.commit()
        _audit(user_id, 'save_config', f"host={host}:{port}/{protocol}")
        return jsonify({'success': True})
    except Exception as e:
        logger.exception("Erreur save_config graylog : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal


# ── Servers ──────────────────────────────────────────────────────────────────

@bp.route('/graylog/servers', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def list_servers():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT m.id, m.name, m.ip, m.port, m.environment, m.online_status,
                   r.rsyslog_version, r.forward_deployed, r.last_deploy_at
            FROM machines m
            LEFT JOIN graylog_rsyslog r ON r.machine_id = m.id
            WHERE m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived'
            ORDER BY m.name
        """)
        servers = cur.fetchall()
    return jsonify({'success': True, 'servers': servers})


@bp.route('/graylog/deploy', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@require_machine_access
@threaded_route
def deploy():
    """Deploie rsyslog + push forward conf + push templates enabled."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    cfg = _get_config()
    if not cfg or not cfg.get('server_host'):
        return jsonify({'success': False, 'message': 'Config Graylog absente (onglet Configuration)'}), 400

    # Charger les templates enabled
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT name, content FROM graylog_templates WHERE enabled = TRUE ORDER BY name")
        templates = cur.fetchall()

    user_id, _ = get_current_user()
    ip, port, ssh_user, pwd, root_pwd, svc = _get_ssh_creds(row)
    forward_conf = _build_forward_conf(cfg)

    paquet = _PAQUETS.get(cfg['protocol'])
    install_cmd = (
        "export DEBIAN_FRONTEND=noninteractive; "
        "present() { dpkg-query -W -f='${Status}' \"$1\" 2>/dev/null | grep -q 'ok installed'; }; "
        "manque=; command -v rsyslogd >/dev/null 2>&1 || manque=rsyslog; "
        + (f"present {paquet} || manque=\"$manque {paquet}\"; " if paquet else '')
        + '[ -z "$manque" ] || { apt-get update -qq; apt-get install -y $manque; }'
    )

    try:
        with ssh_session(ip, port, ssh_user, pwd, logger, service_account=svc) as client:
            # Install rsyslog si absent
            out, err_out, code = execute_as_root(client, install_cmd, root_pwd, logger=logger, timeout=180)
            if code != 0:
                _audit(user_id, 'deploy_fail_install', f"machine_id={row['id']} code={code}")
                return jsonify({'success': False, 'message': 'Installation rsyslog échouée',
                                'stderr': (err_out or '')[-1500:]}), 500

            # Detection version
            v_out, _, _ = execute_as_root(client,
                "rsyslogd -v 2>&1 | head -1 || echo unknown",
                root_pwd, logger=logger, timeout=5)
            version = (v_out or '').strip()[:40]

            fichiers = {_NOM_FORWARD: forward_conf}
            fichiers.update((f"50-rootwarden-{t['name']}.conf", t['content'] or '')
                            for t in templates if _NAME_RE.fullmatch(t['name']))
            script = _script_pose(fichiers)
            out, err_out, code = execute_as_root(client, script, root_pwd,
                                                 logger=logger, timeout=90)

        tete, _, detail = (out or '').partition('\n')
        v = {'ISSUE': 'inconnue', 'AVAIT': '', 'REMIS': '', 'RESTE': '', 'RELANCE': '', 'COPIE': ''}
        if code == 0 and tete.startswith('RW_ISSUE='):
            v.update(x.split('=', 1) for x in tete[3:].split())
        else:
            detail = err_out or out
        actif = v['ISSUE'] == 'ok'

        # ══ L'ETAT PERSISTE SUIT LE VERDICT ═════════════════════════════════
        #
        # `forward_deployed` signifie « la configuration RootWarden est ACTIVE
        # sur cette machine ». Apres un echec, elle l'est si celle d'avant a ete
        # remise et que rsyslog l'accepte. `last_deploy_at` ne date qu'une
        # reussite. Une issue inconnue ne touche pas a l'etat.
        etat = {'rsyslog_version': version}
        if v['ISSUE'] != 'inconnue' and v['ISSUE'] != 'sauvegarde':
            etat['forward_deployed'] = actif or (
                v['AVAIT'] == 'oui' and v['REMIS'] == 'oui' and v['RESTE'] == 'valide'
                and v['RELANCE'] != 'non')
        if actif:
            etat['last_deploy_at'] = datetime.datetime.now()
        _upsert_state(row['id'], **etat)
        modeles = sorted(n[len('50-rootwarden-'):-len('.conf')]
                         for n in fichiers if n != _NOM_FORWARD)
        # rsyslog cite le fichier fautif : c'est lui qui nomme le modele a corriger.
        cites = [m for m in modeles if f'50-rootwarden-{m}.conf' in detail]
        _audit(user_id, 'deploy',
               f"machine_id={row['id']} version={version} templates={len(modeles)} "
               f"resultat={v['ISSUE']} anciens_fichiers_remis={v['REMIS'] or 'inconnu'}")
        return jsonify({
            'success': actif,
            'message': '' if actif else _message_echec(v),
            'rsyslog_version': version,
            'templates_pushed': modeles if actif else [],
            'templates_failed': [] if actif else cites,
            'syntax_ok': v['ISSUE'] in ('ok', 'redemarrage'),
            'restart_ok': actif,
            'stderr': '' if actif else detail[-1000:],
        })
    except Exception as e:
        logger.exception("Erreur deploy graylog : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal


@bp.route('/graylog/test', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@require_machine_access
@threaded_route
def test_forward():
    """Envoie un logger test depuis le serveur distant vers Graylog."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err
    user_id, _ = get_current_user()
    ip, port, ssh_user, pwd, root_pwd, svc = _get_ssh_creds(row)
    tag = f"rootwarden-test-{datetime.datetime.now().strftime('%Y%m%d%H%M%S')}"
    try:
        # Patch A04-03/A03-CMD-01 : shlex.quote sur row['name'] (input user
        # potentiellement non valide si machine creee/importee sans regex).
        import shlex
        msg = shlex.quote(f"ping depuis RootWarden {row['name']}")
        tag_q = shlex.quote(tag)
        with ssh_session(ip, port, ssh_user, pwd, logger, service_account=svc) as client:
            #   Les DEUX operandes sont DEJA passees par `shlex.quote`, trois lignes
            #   plus haut (`msg` et `tag_q`), et le commentaire de :404 documente ce
            #   patch. La regle les signale quand meme parce que sa
            #   `pattern-not-regex: shlex\.quote` ne regarde que les lignes APPARIEES —
            #   elle est aveugle a une protection posee en amont.
            #   ⚠ C'est une limite de l'INSTRUMENT, pas du code : `tag` est genere par
            #     le serveur (`rootwarden-test-` + horodatage) et `msg` contient
            #     `row['name']`, influence par l'utilisateur — mais quote.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err_out, code = execute_as_root(client,
                f"logger -t {tag_q} {msg}",
                root_pwd, logger=logger, timeout=5)
        _audit(user_id, 'test_forward',
               f"machine_id={row['id']} tag={tag} resultat={'ok' if code == 0 else 'echec'}")
        return jsonify({'success': code == 0, 'tag': tag,
                        'hint': "Cherche le tag ci-dessus dans Graylog Search"})
    except Exception as e:
        logger.exception("Erreur test_forward : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal


@bp.route('/graylog/uninstall', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@require_machine_access
@threaded_route
def uninstall():
    """Retire les fichiers RootWarden dans /etc/rsyslog.d/ (garde rsyslog)."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err
    user_id, _ = get_current_user()
    ip, port, ssh_user, pwd, root_pwd, svc = _get_ssh_creds(row)
    try:
        # ══ LE CODE DE RETOUR EST CAPTURE, ET IL DECIDE ════════════════════
        #
        # Cette route jetait entierement le resultat de sa commande, ecrivait
        # `forward_deployed=False` sans condition, et rendait `success: True`
        # quoi qu'il arrive. Un `rm` ou un `systemctl restart` en echec laissait
        # donc l'ecran affirmer que le transfert etait retire alors qu'il
        # CONTINUAIT.
        #
        # C'est le sens le plus grave des deux : quelqu'un qui retire le
        # transfert pour une raison de conformite recevait une confirmation
        # franche d'un geste qui pouvait n'avoir rien fait. Un deploiement rate
        # fait perdre des journaux ; un retrait rate fait croire qu'on a cesse
        # d'en envoyer.
        with ssh_session(ip, port, ssh_user, pwd, logger, service_account=svc) as client:
            #   Les DEUX interpolations sont des constantes de module, chacune avec UNE
            #   SEULE affectation dans tout `backend/` (mesure du 2026-09-08) :
            #     :58  _RW_CONF_PREFIX  = '/etc/rsyslog.d/50-rootwarden-'
            #     :59  _RW_FORWARD_CONF = '/etc/rsyslog.d/99-rootwarden-graylog-forward.conf'
            #   Aucune donnee de requete ne les atteint. C'est l'ORIGINE qui neutralise.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err_out, code = execute_as_root(client,
                f"rm -f {_RW_FORWARD_CONF} {_RW_CONF_PREFIX}*.conf && systemctl restart rsyslog",
                root_pwd, logger=logger, timeout=30)

        if code != 0:
            # L'etat n'est PAS touche : on ne sait pas ce qui reste en place, et
            # ecrire `False` affirmerait un retrait qui n'a pas eu lieu.
            _audit(user_id, 'uninstall_fail', f"machine_id={row['id']} code={code}")
            return jsonify({'success': False,
                            'message': 'Retrait échoué : le transfert peut être encore actif',
                            'stderr': (err_out or '')[-1500:]}), 500

        _upsert_state(row['id'], forward_deployed=False)
        _audit(user_id, 'uninstall', f"machine_id={row['id']}")
        return jsonify({'success': True})
    except Exception as e:
        logger.exception("Erreur uninstall graylog : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal


# ── Templates ────────────────────────────────────────────────────────────────

@bp.route('/graylog/templates', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def list_templates():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT id, name, description, enabled, LENGTH(content) AS bytes,
                   SHA2(content, 256) AS sha_full, updated_at
            FROM graylog_templates ORDER BY name
        """)
        rows = cur.fetchall()
    for r in rows:
        r['sha8'] = (r.pop('sha_full') or '')[:8]
    return jsonify({'success': True, 'templates': rows})


@bp.route('/graylog/templates/<name>', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def get_template(name):
    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide'}), 400
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM graylog_templates WHERE name = %s", (name,))
        row = cur.fetchone()
    if not row:
        return jsonify({'success': False, 'message': 'Template introuvable'}), 404
    return jsonify({'success': True, 'template': row})


@bp.route('/graylog/templates', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def save_template():
    data = request.get_json(silent=True) or {}
    name = (data.get('name') or '').strip()
    description = (data.get('description') or '').strip()[:255]
    content = data.get('content', '')
    enabled = bool(data.get('enabled', False))

    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide (^[a-zA-Z0-9_-]{1,100}$)'}), 400
    if not isinstance(content, str):
        return jsonify({'success': False, 'message': 'Contenu invalide'}), 400
    if len(content) > 128 * 1024:
        return jsonify({'success': False, 'message': 'Contenu trop volumineux (128 Ko max)'}), 400

    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO graylog_templates (name, description, content, enabled, updated_by) "
                "VALUES (%s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE description=VALUES(description), "
                "content=VALUES(content), enabled=VALUES(enabled), updated_by=VALUES(updated_by)",
                (name, description or None, content, enabled, user_id or None))
            conn.commit()
        sha8 = hashlib.sha256(content.encode('utf-8')).hexdigest()[:8]
        _audit(user_id, 'save_template',
               f"name={name} enabled={enabled} sha8={sha8} bytes={len(content)}")
        return jsonify({'success': True, 'name': name, 'sha8': sha8,
                        'bytes': len(content.encode('utf-8'))})
    except Exception as e:
        logger.exception("Erreur save_template graylog : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal


@bp.route('/graylog/templates/<name>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_manage_graylog')
@threaded_route
def delete_template(name):
    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide'}), 400
    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM graylog_templates WHERE name = %s", (name,))
            deleted = cur.rowcount
            conn.commit()
        _audit(user_id, 'delete_template', f"name={name} deleted={deleted}")
        return jsonify({'success': deleted > 0, 'deleted': deleted})
    except Exception as e:
        logger.exception("Erreur delete_template : %s", e)
        return erreur_interne(e)   # FRT-10 : le detail reste au journal
