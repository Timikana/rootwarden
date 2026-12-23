"""
routes/supervision.py - Routes du module Supervision (deploiement et configuration agents Zabbix).

Routes :
    GET  /supervision/config              - Recupere la configuration globale
    POST /supervision/config              - Sauvegarde la configuration globale
    POST /supervision/zabbix/deploy       - Deploie l'agent Zabbix sur une ou plusieurs machines
    POST /supervision/zabbix/version      - Detecte la version de l'agent Zabbix installe
    POST /supervision/zabbix/uninstall    - Desinstalle l'agent Zabbix
    POST /supervision/zabbix/reconfigure  - Re-pousse la config sans reinstaller
    POST /supervision/zabbix/config/read  - Lit le fichier de config agent sur un serveur
    POST /supervision/zabbix/config/save  - Sauvegarde le fichier de config agent sur un serveur
    POST /supervision/zabbix/backups      - Liste les backups de config agent
    POST /supervision/zabbix/restore      - Restaure un backup de config agent
    GET  /supervision/overrides/<mid>     - Liste les overrides pour une machine
    POST /supervision/overrides/<mid>     - Sauvegarde les overrides pour une machine
    GET  /supervision/machines            - Liste des machines avec statut agent
"""

import re
import shlex
import json
import threading
import base64
import logging
import datetime
from flask import Blueprint, jsonify, request, Response

from routes.helpers import (
    require_api_key, require_role, require_machine_access, require_permission,
    threaded_route, get_db_connection, server_decrypt_password, get_current_user, logger,
    check_machine_access, erreur_interne, _ERREURS_DE_CONNEXION,
)
from ssh_utils import ssh_session, validate_machine_id, execute_as_root, execute_as_root_stream

bp = Blueprint('supervision', __name__)

# ── Regex de validation ──────────────────────────────────────────────────────
_VERSION_RE = re.compile(r'^\d+\.\d+(\.\d+)?$')
_BACKUP_NAME_RE = re.compile(r'^[\w.-]+\.bak\.\d{8}_\d{6}$')
_SAFE_PARAM_RE = re.compile(r'^[a-zA-Z0-9_.:-]+$')

# CORRECTIF v1.37.41 - LA VALEUR D'UN OVERRIDE N'ETAIT PAS VALIDEE.
#
# `_SAFE_PARAM_RE` ne porte que sur le NOM du parametre. La valeur, elle, partait
# en `f"{key}={value}\n"` puis en base64, ajoutee au fichier de configuration :
# une valeur portant un saut de ligne produisait donc UNE DIRECTIVE AUTONOME, que
# personne n'avait demandee par aucun parametre nomme.
#
# Mesure du 2026-08-22 sur Test-Server-Debian, charge deliberement inoffensive.
# `POST /supervision/overrides/2` avec {"Timeout": "3\nLIGNE_INJECTEE=temoin"} a
# ete accepte (saut de ligne 0A retenu en base), et la reconfiguration a ecrit :
#
#     7  Timeout=3
#     8  LIGNE_INJECTEE_PAR_LA_MESURE=temoin      <- directive autonome
#
# Sur un agent Zabbix reel, cette ligne peut etre un `UserParameter` - donc
# l'execution d'une commande arbitraire par l'agent, sur la machine supervisee.
# La route d'ecriture est atteignable par tout role 2 portant
# `can_manage_supervision`, sans etre administrateur du portail. Voir
# docs/migration/PARITE.md, E-85.
#
# Une valeur de configuration agent tient sur UNE ligne : le motif refuse donc
# tout caractere de controle, saut de ligne compris. Il est applique DEUX FOIS -
# a l'ecriture ET a la relecture - parce que la base peut deja contenir des
# lignes posees avant ce correctif, et qu'une validation qui ne protege que le
# chemin d'entree laisse le fichier a la merci de l'historique.
_SAFE_VALUE_RE = re.compile(r'^[^\x00-\x1f\x7f]*$')
_VALID_PLATFORMS = {'zabbix', 'centreon', 'prometheus', 'telegraf'}

# ══ LA MEME GARDE SUR LA CONFIGURATION GLOBALE ET LES PROFILS ═══════════════
#
# Audit 2026-11-24, SEC-PY-2 / INJ-6. `_SAFE_VALUE_RE` n'etait posee que sur les
# overrides PAR MACHINE. La configuration globale (`save_config`) et les profils
# (`_profile_fields`) stockaient `zabbix_server`, `zabbix_server_active`,
# `zabbix_proxy`, `host_metadata`, `host_metadata_template`, `hostname_pattern`,
# `tls_connect`, `tls_accept` et `tls_psk_identity` SANS validation, et
# `_build_config_lines` les ecrit `cle=valeur` dans `zabbix_agent2.conf` : un saut
# de ligne dans `host_metadata` y produisait une directive autonome
# (`AllowKey=system.run[*]`, donc l'execution de commandes par l'agent). Les
# routes de profils n'exigeaient alors que `can_manage_supervision` ; elles
# exigent aussi le role 2 depuis FRT-1 (audit n°2, L2-28 : commentaire mis a jour).
#
# `extra_config` n'est PAS concerne : c'est un champ libre multiligne PAR
# CONCEPTION, reserve au role 2, comme l'ecriture brute du fichier.
#
# Trois formes :
#   ligne     une seule ligne, aucun caractere de controle (E-85) ;
#   serveurs  liste d'hotes / IP / CIDR, separes par `,` (et `;` pour les
#             grappes de ServerActive), port et crochets IPv6 admis ;
#   tls       une valeur de l'`enum` de la colonne.
_SERVEUR_ATOME = r'[A-Za-z0-9.:\[\]/_{}-]+'
_SERVEURS_RE = re.compile(r'^' + _SERVEUR_ATOME + r'(?:\s*[,;]\s*' + _SERVEUR_ATOME + r')*$')
_TLS_VALEURS = ('unencrypted', 'psk', 'cert')
_LONGUEURS_MAX = {'tls_psk_identity': 128}


def _cause_affichable(e, contexte):
    """Ce qu'un flux montre d'une exception. Audit n°2, L2-12.

    Les flux relayaient `Exception: {e}` a l'ecran : message `mysql.connector`
    (schema, requete), chemin, detail paramiko. Meme regle qu'`erreur_interne` :
    une cause de CONNEXION SSH est dite (l'operateur doit savoir que la machine
    est injoignable), toute autre reste au journal du backend.
    """
    logger.error("[supervision] %s : %s", contexte, e)
    if isinstance(e, ConfigurationInvalide) or type(e).__name__ in _ERREURS_DE_CONNEXION:
        return str(e)[:300]
    return "erreur interne (detail au journal du backend)"


def _champs_non_textuels(data, cles):
    """Audit n°2, L2-23 : les cles de `cles` presentes et non textuelles.

    `(data.get(cle) or '').strip()` levait `AttributeError` hors de tout `try`
    sur un nombre ou une liste : 500 HTML. Une valeur absente ou `None` passe
    (la route applique son defaut).
    """
    return [cle for cle in cles if data.get(cle) is not None
            and not isinstance(data.get(cle), str)]


def _port_ou_none(valeur, defaut):
    """Entier dans [1, 65535], ou None si la valeur n'en est pas un."""
    if valeur is None or valeur == '':
        return defaut
    if isinstance(valeur, bool):
        return None
    try:
        port = int(valeur)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def _version_tuple(texte):
    """`'7.2'` -> `(7, 2)`, `'7.0.1rc1'` -> `(7, 0, 1)`, `'7'` -> `(7,)`.

    Audit n°8, L8-02 : remplace `packaging.version.parse`, absent en production.
    Chaque segment pointe garde ses chiffres DE TETE ; la lecture s'arrete au
    premier segment qui n'en a pas (`'7.x'` -> `(7,)`). Un texte sans chiffre
    rend `()`, plus petit que toute version. `(7,) < (7, 2)` : `7` vaut `7.0`.
    """
    parties = []
    for segment in str(texte or '').strip().split('.'):
        tete = re.match(r'\d+', segment)
        if not tete:
            break
        parties.append(int(tete.group(0)))
    return tuple(parties)


def _champs_agent_invalides(data, formes):
    """Rend la liste des champs de `data` dont la valeur ne respecte pas sa forme.

    `formes` : {champ: 'ligne' | 'serveurs' | 'tls'}. Une valeur absente ou vide
    est acceptee (la colonne prend alors son defaut ou NULL) ; une valeur non
    textuelle est refusee.
    """
    invalides = []
    for champ, forme in formes.items():
        valeur = data.get(champ)
        if valeur is None or valeur == '':
            continue
        if not isinstance(valeur, str) or not _SAFE_VALUE_RE.fullmatch(valeur) \
                or len(valeur) > _LONGUEURS_MAX.get(champ, 255):
            invalides.append(champ)
            continue
        valeur = valeur.strip()
        if forme == 'serveurs' and not _SERVEURS_RE.fullmatch(valeur):
            invalides.append(champ)
        elif forme == 'tls' and valeur not in _TLS_VALEURS:
            invalides.append(champ)
    return invalides
_SAFE_HOSTNAME_RE = re.compile(r'^[a-zA-Z0-9._-]+$')

# CORRECTIF v1.37.44 - LA DESINSTALLATION NE POUVAIT PAS ECHOUER.
#
# Les quatre commandes finissaient CHACUNE par `|| true`, et jetaient leur
# stderr : la chaine ne pouvait pas sortir autrement qu'en 0. Un verrou apt, un
# dpkg casse, un depot injoignable etaient avales, puis `SUCCESS_MACHINE::`
# etait emis inconditionnellement — et `_remove_agent` effacait l'inventaire
# quoi qu'il arrive. Mesure du 2026-08-23 : « Agent Zabbix desinstalle » sur une
# machine ou il n'avait JAMAIS ete installe, inventaire passe de 1 a 0 ligne.
# Voir docs/migration/PARITE.md, E-88.
#
# CE QUI RESTE TOLERANT, ET POURQUOI. `systemctl stop` garde son `|| true` : un
# service deja arrete, ou un systeme sans systemd, n'est PAS un echec de la
# desinstallation. La purge, elle, EST l'operation : son code de sortie et son
# stderr remontent desormais intacts.
#
# POURQUOI UNE GARDE `dpkg-query` PLUTOT QU'UN SIMPLE RETRAIT DU `|| true`.
# Mesure : `apt-get purge -y zabbix-agent` rend **100** quand le paquet n'est pas
# dans l'index du depot — pas seulement quand il n'est pas installe. Retirer le
# `|| true` sans plus ferait donc echouer la desinstallation sur toute machine ou
# le depot Zabbix n'est pas configure, ce qui est le cas general. On demande donc
# d'abord a `dpkg-query` ce qui est REELLEMENT installe, et on ne purge que cela :
#   - rien d'installe        -> `RIEN_A_PURGER`, code 0 HONNETE (l'agent n'est pas la) ;
#   - des paquets installes  -> la purge tourne, et son vrai code remonte.
#
# `apt-get autoremove -y` A ETE RETIRE DES QUATRE COMMANDES. Il retire tout paquet
# que le systeme juge devenu inutile — pas seulement les dependances de l'agent —
# et une desinstallation d'agent n'a pas a decider cela pour l'administrateur.
# `apt-get purge` suffit a retirer l'agent ET sa configuration.
def _commande_desinstallation(paquets, services):
    """Construit la commande de desinstallation d'un agent.

    `paquets` peut contenir des motifs `dpkg-query` (`nom-*`). `services` sont
    arretes de facon tolerante : leur echec n'est pas celui de la purge.
    """
    # ⛔ SURE PAR CONTINGENCE DE SES APPELANTS, ET C'EST TOUT.
    #
    #    Cette fonction n'a AUCUNE garde. Elle citait ses paquets naivement
    #    (`f"'{p}'"` — une apostrophe dans un nom en sortirait) et ne citait PAS
    #    ses services du tout. Elle accepte n'importe quelle liste.
    #    Ses quatre appelants passent aujourd'hui des listes LITTERALES
    #    (:146 :155 :166 :174, verifie par AST). Donc rien n'est ouvert.
    #
    #    > Mais la surete vient de l'APPELANT, pas de la fonction — et le jour
    #    > ou l'un passe une valeur venue d'ailleurs, AUCUN instrument ne le
    #    > verra : la commande est batie au niveau MODULE, rangee dans un dict,
    #    > relue par INDICE, et executee trois indirections plus loin.
    #    (releve par `gestion-ssh-key-5f`, confirme par `gestion-ssh-key-ec`)
    #
    #    `shlex.quote` la rend sure PAR CONSTRUCTION. Le rendu reste
    #    SEMANTIQUEMENT identique pour les quatre appelants — mesure par
    #    `shlex.split`, PAS par egalite d'octets : `shlex.quote('zabbix-agent')`
    #    rend `zabbix-agent` SANS apostrophes la ou l'ancienne forme en mettait.
    #    Meme mot pour le shell, chaine differente.
    #    Un motif `dpkg-query` comme `zabbix-agent2-plugin-*` reste entoure,
    #    donc l'etoile reste litterale pour le shell et c'est `dpkg-query` qui
    #    la developpe — comportement inchange.
    arrets = ''.join(
        f"systemctl stop {shlex.quote(s)} 2>/dev/null || true\n" for s in services)
    liste = ' '.join(shlex.quote(p) for p in paquets)

    return (
        "export DEBIAN_FRONTEND=noninteractive\n"
        f"{arrets}"
        f"P=$(dpkg-query -W -f='${{Package}} ${{Status}}\\n' {liste} 2>/dev/null"
        " | awk '$NF==\"installed\"{print $1}')\n"
        "if [ -n \"$P\" ]; then\n"
        "  echo \"PAQUETS_A_PURGER: $P\"\n"
        "  apt-get purge -y $P\n"
        "else\n"
        "  echo 'RIEN_A_PURGER'\n"
        "fi\n"
    )


# ── Registre des agents : specs par plateforme ───────────────────────────────

AGENT_REGISTRY = {
    'zabbix': {
        'service': 'zabbix-agent2',
        'config_path': '/etc/zabbix/zabbix_agent2.conf',
        # E-186. La forme precedente etait une chaine `A && B || C && D || E`
        # SANS parentheses. `sh` evalue `&&` et `||` a EGALE precedence, de
        # gauche a droite : la sonde d'agentd partait donc AUSSI quand celle
        # d'agent2 avait reussi. Mesure du 2026-08-27 avec deux faux binaires —
        # agent2 seul : 1 ligne · agentd seul : 1 ligne · aucun : 1 ligne ·
        # LES DEUX INSTALLES : **2 lignes**.
        #
        # Un `if/elif/else` plutot que des parentheses : la precedence cesse
        # d'etre une chose a savoir, et l'intention se lit.
        'version_cmd': (
            "if command -v zabbix_agent2 >/dev/null 2>&1; then "
            "zabbix_agent2 -V 2>/dev/null | head -1; "
            "elif command -v zabbix_agentd >/dev/null 2>&1; then "
            "zabbix_agentd -V 2>/dev/null | head -1; "
            "else echo 'NOT_INSTALLED'; fi"
        ),
        'uninstall_cmd': _commande_desinstallation(
            ['zabbix-agent', 'zabbix-agent2', 'zabbix-agent2-plugin-*'],
            ['zabbix-agent2', 'zabbix-agent'],
        ),
    },
    'centreon': {
        'service': 'centreon-monitoring-agent',
        'config_path': '/etc/centreon-monitoring-agent/centagent.yaml',
        'version_cmd': "command -v centreon-monitoring-agent >/dev/null 2>&1 && centreon-monitoring-agent --version 2>/dev/null | head -1 || echo 'NOT_INSTALLED'",
        'uninstall_cmd': _commande_desinstallation(
            ['centreon-monitoring-agent'], ['centreon-monitoring-agent'],
        ),
    },
    'prometheus': {
        'service': 'prometheus-node-exporter',
        'config_path': '/etc/default/prometheus-node-exporter',
        # node_exporter ecrit sa version sur stderr -> on MERGE (2>&1) mais on
        # vérifie d'abord que le binaire existe, sinon `sh: 1: not found` fuit
        # dans la sortie et est interprete comme version.
        #
        # DEUX NOMS : le paquet Debian installe `prometheus-node-exporter`, une
        # pose manuelle `node_exporter`. N'en chercher qu'un concluait « absent »
        # et retirait de l'inventaire un agent installe.
        'version_cmd': (
            "if command -v prometheus-node-exporter >/dev/null 2>&1; then "
            "prometheus-node-exporter --version 2>&1 | head -1; "
            "elif command -v node_exporter >/dev/null 2>&1; then "
            "node_exporter --version 2>&1 | head -1; "
            "else echo 'NOT_INSTALLED'; fi"
        ),
        'uninstall_cmd': _commande_desinstallation(
            ['prometheus-node-exporter'], ['prometheus-node-exporter'],
        ),
    },
    'telegraf': {
        'service': 'telegraf',
        'config_path': '/etc/telegraf/telegraf.conf',
        'version_cmd': "command -v telegraf >/dev/null 2>&1 && telegraf --version 2>/dev/null | head -1 || echo 'NOT_INSTALLED'",
        'uninstall_cmd': _commande_desinstallation(['telegraf'], ['telegraf']),
    },
}


# ── Helper : credentials SSH ─────────────────────────────────────────────────

def _resolve_machine(machine_id):
    """Lookup credentials SSH en BDD. Retourne (row, error_response)."""
    try:
        mid = validate_machine_id(machine_id)
    except ValueError as e:
        return None, (jsonify({'success': False, 'message': str(e)}), 400)

    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, ip, port, user, password, root_password, "
            "linux_version, network_type, zabbix_agent_version, "
            "service_account_deployed, environment "
            "FROM machines WHERE id = %s", (mid,))
        row = cur.fetchone()
    if not row:
        return None, (jsonify({'success': False, 'message': 'Machine introuvable'}), 404)
    return row, None


def _get_ssh_creds(row):
    """Extrait et dechiffre les credentials SSH d'une row machine."""
    return (
        row['ip'], row['port'], row['user'],
        server_decrypt_password(row['password'], logger=logger),
        server_decrypt_password(row['root_password'], logger=logger),
        row.get('service_account_deployed', False),
    )


def _get_global_config(platform='zabbix'):
    """Charge la configuration globale de supervision depuis la BDD pour une plateforme."""
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM supervision_config WHERE platform = %s ORDER BY id DESC LIMIT 1",
                    (platform,))
        return cur.fetchone()


def _get_overrides(machine_id):
    """Charge les overrides pour une machine."""
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT param_name, param_value FROM supervision_overrides WHERE machine_id = %s",
            (int(machine_id),))
        return {row['param_name']: row['param_value'] for row in cur.fetchall()}


def _get_machine_profile(machine_id, platform='zabbix'):
    """Charge le profil de supervision assigne a une machine (ou None)."""
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT p.* FROM supervision_metadata_profiles p "
                "INNER JOIN machine_supervision_profile m ON m.profile_id = p.id "
                "WHERE m.machine_id = %s AND m.platform = %s LIMIT 1",
                (int(machine_id), platform))
            return cur.fetchone()
    except Exception as e:
        logger.debug("Chargement profil supervision echoue: %s", e)
        return None


def _sanitize_hostname(name):
    """Nettoie un hostname pour eviter toute injection shell/config."""
    sanitized = re.sub(r'[^a-zA-Z0-9._-]', '-', name)
    return sanitized[:255]


def _interpolate(value, machine_row):
    """Remplace {machine.name} et {machine.ip} dans une valeur d'override."""
    if not isinstance(value, str):
        return value
    safe_name = _sanitize_hostname(machine_row.get('name') or '')
    safe_ip = machine_row.get('ip') or ''
    return (value
            .replace('{machine.name}', safe_name)
            .replace('{machine.ip}', safe_ip))


def _build_config_lines(global_cfg, machine_row, overrides=None, profile=None):
    """Construit les lignes de configuration agent : profil -> overrides -> global.

    Ordre de precedence (fort > faible) :
      1. overrides par machine (supervision_overrides)
      2. profil assigne a la machine (supervision_metadata_profiles)
      3. config globale (supervision_config)

    Substitution `{machine.name}` et `{machine.ip}` appliquee sur TOUTES les
    valeurs string (overrides ET profil ET config globale).
    """
    overrides = overrides or {}
    profile = profile or {}

    def _pick(key_override, key_profile=None, default=None):
        """Retourne la valeur selon la precedence override > profil > default."""
        v = overrides.get(key_override)
        if v:
            return _interpolate(v, machine_row)
        if key_profile and profile.get(key_profile):
            return _interpolate(profile[key_profile], machine_row)
        if default is not None:
            return _interpolate(default, machine_row) if isinstance(default, str) else default
        return None

    # Audit n°3, P5-13 : `valeur or defaut`, jamais `get(cle, defaut)`. Une colonne
    # NULL est PRESENTE dans la ligne : `get` rend alors None, ecrit tel quel.
    hostname_default = (global_cfg.get('hostname_pattern') or '{machine.name}').replace(
        '{machine.name}', _sanitize_hostname(machine_row['name']))
    hostname = _pick('Hostname', default=hostname_default)

    server_default = global_cfg['zabbix_server']
    server = _pick('Server', 'zabbix_server', default=server_default)

    server_active_default = global_cfg.get('zabbix_server_active') or server_default
    server_active = _pick('ServerActive', 'zabbix_server_active', default=server_active_default)

    host_metadata = _pick('HostMetadata', 'host_metadata',
                          default=global_cfg.get('host_metadata_template') or '')

    listen_port = (overrides.get('ListenPort')
                   or profile.get('listen_port')
                   or global_cfg.get('listen_port') or 10050)

    lines = {
        'Server': server,
        'ServerActive': server_active,
        'Hostname': hostname,
        'ListenPort': str(listen_port),
    }
    # Les cles ci-dessus et les TLS ci-dessous sont soumises a la garde de
    # RELECTURE en fin de fonction (SEC-PY-2) : la base peut contenir des
    # valeurs posees avant la validation a l'ecriture.

    if host_metadata:
        lines['HostMetadata'] = host_metadata

    # TLS - precedence overrides > profil > global
    tls_connect = (overrides.get('TLSConnect')
                   or profile.get('tls_connect')
                   or global_cfg.get('tls_connect') or 'unencrypted')
    tls_accept = (overrides.get('TLSAccept')
                  or profile.get('tls_accept')
                  or global_cfg.get('tls_accept') or 'unencrypted')
    lines['TLSConnect'] = tls_connect
    lines['TLSAccept'] = tls_accept

    if tls_connect == 'psk' or tls_accept == 'psk':
        psk_identity = overrides.get('TLSPSKIdentity') or global_cfg.get('tls_psk_identity') or ''
        if psk_identity:
            lines['TLSPSKIdentity'] = _interpolate(psk_identity, machine_row)
            lines['TLSPSKFile'] = _FICHIER_PSK

    # Overrides libres non pris en charge ci-dessus : injection directe avec interpolation.
    _handled = {'Hostname', 'Server', 'ServerActive', 'HostMetadata', 'ListenPort',
                'TLSConnect', 'TLSAccept', 'TLSPSKIdentity'}
    for key, value in overrides.items():
        if key in _handled or not value:
            continue
        if not _SAFE_PARAM_RE.fullmatch(key):
            continue  # cle invalide (anti-injection)
        valeur = _interpolate(value, machine_row)
        if not isinstance(valeur, str) or not _SAFE_VALUE_RE.fullmatch(valeur):
            # Une valeur multiligne produirait une directive supplementaire : on
            # la refuse ICI AUSSI, pour les lignes posees avant le correctif.
            logger.warning(
                "Override refuse a la relecture (valeur non conforme) : machine=%s cle=%s",
                machine_row.get('id'), key)
            continue
        lines[key] = valeur

    # SEC-PY-2 : la meme garde a la RELECTURE, sur toutes les cles — y compris
    # celles venues du profil et de la configuration globale. Une valeur
    # multiligne y produirait une directive autonome ; elle est ecartee (le
    # fichier garde alors sa valeur precedente pour cette cle).
    for key in list(lines):
        valeur = lines[key]
        if not isinstance(valeur, str) or not _SAFE_VALUE_RE.fullmatch(valeur):
            logger.warning(
                "Valeur de configuration refusee a la relecture (non conforme) : "
                "machine=%s cle=%s", machine_row.get('id'), key)
            del lines[key]

    return lines


def _write_config_stream(client, root_password, file_path, config_lines):
    """Met a jour un fichier de config Zabbix en streaming (base64 safe).

    RENVOIE le nombre de cles dont l'ecriture a ECHOUE — 0 si tout est passe,
    et `None` si la fonction s'est interrompue sur une exception. Un appelant
    qui fait `yield from` sans affectation ne voit aucun changement : l'ajout
    est ADDITIF, comme celui d'`execute_as_root_stream`.

    Avant, cette fonction jetait les trois valeurs de retour d'`execute_as_root`
    (`(sortie, erreur, code)`) et annoncait « mis a jour avec succes » quoi qu'il
    arrive. Un `sed` refuse — fichier absent, disque plein, droits — donnait donc
    exactement le meme flux qu'une reussite, et les deux routes qui l'appellent
    concluaient au deploiement. E-90.
    """
    echecs = 0
    try:
        for key, value in config_lines.items():
            # ⚠ `re.escape` ECHAPPE POUR UNE REGEX PYTHON, PAS POUR LE SHELL.
            #    Il ne protege donc PAS la ligne suivante.
            #
            #    Le fragment construit ici atterrit dans un `sed -i -E '/.../d'`, entre
            #    APOSTROPHES de shell. Mesure du 2026-09-09, python 3.13 : `re.escape`
            #    laisse INTACTS l'apostrophe, la barre oblique, le guillemet double et le
            #    backtick — les quatre qui comptent ici. Il echappe `$`, `&`, `|`, `(`,
            #    `.`, `*`, l'espace et le saut de ligne.
            #
            #    CE QUI PROTEGE CETTE LIGNE est `_SAFE_PARAM_RE` (:337), TRENTE LIGNES PLUS
            #    HAUT et sur un AUTRE objet — `^[a-zA-Z0-9_.:-]+$`, eprouve dans les deux
            #    sens : `Timeout` accepte (temoin positif), `a'b` `a;b` `a/d` `a b` `a$b`
            #    refuses.
            #
            #    ⚠ Elargir `_SAFE_PARAM_RE` — pour accepter les directives d'un nouvel
            #    agent, par exemple — rendrait cette ligne injectable SANS la toucher, et
            #    `re.escape` continuerait d'y donner l'apparence d'une protection.
            #
            #    Releve conjointement par `gestion-ssh-key-c1` et par moi, sur DEUX fichiers
            #    differents : c'est une CLASSE, pas un site. Voir `DOSSIER-62` §ⓐ.
            #    Le nom n'est PAS change ici : `grep_regex` dit « regex », il ne promet pas
            #    d'echappement de shell. C'est l'ancien nom de `ssh_audit.py` qui le
            #    promettait, et il est devenu `motif_cle_regex`.
            grep_regex = f"^[#[:space:]]*{re.escape(key)}[[:space:]]*="
            delete_cmd = f"sed -i -E '/{grep_regex}/d' {file_path}"
            _, _, rc_purge = execute_as_root(client, delete_cmd, root_password)
            if rc_purge != 0:
                echecs += 1
                yield f"ERROR: Cle '{key}' : purge refusee (code {rc_purge}).\n"
                continue
            yield f"INFO: Cle '{key}' purgee.\n"

            line = f"{key}={value}\n"
            # ══ CE `base64` EST UNE PROTECTION, PAS UNE COMMODITE ═════════════
            #
            # `line` porte une valeur d'override, donc une valeur venue du
            # CLIENT. Ce qui est interpole dans la commande n'est jamais cette
            # valeur : c'est son ENCODAGE, dont l'alphabet est [A-Za-z0-9+/=].
            # Aucun caractere de la valeur n'atteint donc le shell distant, quel
            # qu'il soit.
            #
            # C'est la MOITIE de ce qui ferme E-85, et c'est la moitie qu'on ne
            # voit pas. `_SAFE_VALUE_RE` (`:67`) refuse les caracteres de
            # controle, mais son ancre `$` admet en Python UN saut de ligne en
            # toute fin de chaine. Ce residu est inoffensif — il produit une
            # ligne vide, pas une directive — et ce qui le rend inoffensif
            # jusqu'au bout n'est pas la regex : c'est cet encodage.
            #
            # Donc : remplacer ce `printf | base64 -d` par un `printf` direct
            # « pour la lisibilite » ROUVRIRAIT le trou, et AUCUN test ne
            # bougerait. Mesure de la session 5, 2026-08-27 : la protection est
            # double et independante, et cette moitie-ci n'etait ecrite nulle
            # part.
            encoded = base64.b64encode(line.encode('utf-8')).decode('ascii')
            _, _, rc_ecrit = execute_as_root(client,
                f"printf '%s' '{encoded}' | base64 -d >> {file_path}", root_password)
            if rc_ecrit != 0:
                echecs += 1
                yield f"ERROR: Cle '{key}' : ecriture refusee (code {rc_ecrit}).\n"
                continue
            yield f"INFO: Cle '{key}' definie a '{value}'.\n"

        if echecs:
            yield (f"ERROR: Fichier {file_path} : {echecs} cle(s) sur "
                   f"{len(config_lines)} n'ont pas ete ecrites.\n")
        else:
            yield f"INFO: Fichier {file_path} mis a jour avec succes.\n"
        return echecs
    except Exception as e:
        yield f"ERROR: write_config_stream: {_cause_affichable(e, 'write_config_stream')}\n"
        return None


def _lignes_supplementaires(global_cfg):
    """La configuration supplementaire, en lignes Unix terminees, ou ''.

    Un formulaire envoie des fins de ligne CRLF : le `\\r` finissait dans la
    valeur ecrite sur la machine.
    """
    texte = (global_cfg or {}).get('extra_config') or ''
    lignes = [l for l in texte.replace('\r\n', '\n').replace('\r', '\n').split('\n')
              if l not in (_DEBUT_SUPPLEMENT, _FIN_SUPPLEMENT)]
    texte = '\n'.join(lignes).strip('\n')
    return texte + '\n' if texte.strip() else ''


# Le fichier Zabbix appartient au paquet : le portail n'y remplace que SES cles.
# Les lignes supplementaires vivent donc dans un bloc delimite, le seul moyen de
# les REMPLACER a la reconfiguration (audit n°3, P5-11).
_DEBUT_SUPPLEMENT = '# --- configuration supplementaire (portail) : debut ---'
_FIN_SUPPLEMENT = '# --- configuration supplementaire (portail) : fin ---'
_FICHIER_PSK = '/etc/zabbix/zabbix_agent2.d/server.key'

# Retire le bloc precedent, et les lignes identiques posees HORS bloc par une
# version anterieure (un `UserParameter` en double empeche l'agent de demarrer).
# Un bloc sans sa ligne de fin est GARDE : le retirer emporterait la suite du
# fichier. `FILENAME == ARGV[1]` et non `NR == FNR` : le premier fichier peut
# etre vide. `[ \t]` et non `[[:space:]]` : l'ancien mawk ne la connait pas.
_AWK_SUPPLEMENT = (
    'FILENAME == ARGV[1] { if ($0 !~ /^[ \\t]*(#|$)/) pose[$0] = 1; next } '
    '$0 == debut { if (dans) printf "%s", tampon; dans = 1; tampon = $0 "\\n"; next } '
    'dans && $0 == fin { dans = 0; tampon = ""; next } '
    'dans { tampon = tampon $0 "\\n"; next } '
    '{ ligne = $0; sub(/\\r$/, "", ligne); if (!(ligne in pose)) print } '
    'END { if (dans) printf "%s", tampon }'
)


def _ecrit_bloc_supplementaire(client, root_pass, chemin, supplement):
    """Met a jour le bloc supplementaire de `chemin` ('' le retire). Rend le code.

    Les valeurs passent par `base64` : voir la note de `_write_config_stream`.
    Le fichier est reecrit par `cat` : ses droits et son proprietaire restent.
    """
    bloc = f"{_DEBUT_SUPPLEMENT}\n{supplement}{_FIN_SUPPLEMENT}\n" if supplement else ''
    lignes_b64 = base64.b64encode(supplement.encode('utf-8')).decode('ascii')
    bloc_b64 = base64.b64encode(bloc.encode('utf-8')).decode('ascii')
    _, _, rc = execute_as_root(
        client,
        "posees=$(mktemp) && neuf=$(mktemp) && "
        f"printf '%s' '{lignes_b64}' | base64 -d > \"$posees\" && "
        f"awk -v debut={shlex.quote(_DEBUT_SUPPLEMENT)} -v fin={shlex.quote(_FIN_SUPPLEMENT)} "
        f"{shlex.quote(_AWK_SUPPLEMENT)} \"$posees\" {shlex.quote(chemin)} > \"$neuf\" && "
        f"printf '%s' '{bloc_b64}' | base64 -d >> \"$neuf\" && "
        f"cat \"$neuf\" > {shlex.quote(chemin)}\n"
        "rc=$?; rm -f \"$posees\" \"$neuf\"; [ \"$rc\" -eq 0 ]",
        root_pass, logger=logger)
    return rc


def _psk_a_poser(global_cfg, config_lines):
    """La cle PSK a ecrire, et si la configuration calculee en DEPEND.

    Rend `(cle, requise, illisible)`. Audit n°3, P5-12 : le deploiement ecrivait
    `TLSPSKFile`, ne posait pas une cle devenue indechiffrable et concluait a la
    reussite. L'appelant tranche AVANT d'ouvrir la session. Une cle illisible
    dont le chiffrement ne se sert pas n'arrete rien : l'ecran ne permet pas de
    l'effacer.
    """
    requise = 'psk' in (config_lines.get('TLSConnect'), config_lines.get('TLSAccept'))
    chiffree = global_cfg.get('tls_psk_value')
    if not chiffree:
        return None, requise, False
    from encryption import Encryption
    try:
        cle = Encryption().decrypt_password(chiffree)
    except Exception as e:
        logger.warning("Dechiffrement de la cle PSK de supervision echoue : %s", e)
        cle = None
    return cle or None, requise, not cle


def _pose_psk(client, root_pass, cle, requise):
    """Ecrit la cle PSK, ou controle qu'une cle requise est deja la. Rend les echecs.

    Le service tourne sous l'utilisateur `zabbix` : un fichier `root:root` en 640
    lui est illisible. Le groupe n'est pose que s'il existe.
    """
    if cle:
        b64 = base64.b64encode(cle.encode('utf-8')).decode('ascii')
        _, _, rc = execute_as_root(
            client,
            f"umask 077 && mkdir -p -m 755 {_FICHIER_PSK.rsplit('/', 1)[0]} && rm -f {_FICHIER_PSK} && "
            f"printf '%s' '{b64}' | base64 -d > {_FICHIER_PSK} && "
            f"if getent group zabbix >/dev/null 2>&1; then chgrp zabbix {_FICHIER_PSK}; fi && "
            f"chmod 640 {_FICHIER_PSK}",
            root_pass, logger=logger, sensible=True)
        if rc == 0:
            yield "INFO: Cle PSK deployee.\n"
        return _echec("ecriture de la cle PSK", rc)
    if requise:
        _, _, rc = execute_as_root(client, f"test -s {shlex.quote(_FICHIER_PSK)}", root_pass,
                                   logger=logger)
        return _echec("cle PSK absente du portail et du serveur", rc)
    return []


def _config_file_path(agent_type, platform='zabbix'):
    """Retourne le chemin du fichier de config selon la plateforme et le type d'agent."""
    if platform != 'zabbix':
        return AGENT_REGISTRY.get(platform, {}).get('config_path', '')
    if agent_type == 'zabbix-agent':
        return '/etc/zabbix/zabbix_agentd.conf'
    return '/etc/zabbix/zabbix_agent2.conf'


def _get_install_commands(platform, global_cfg, os_version):
    """Retourne les commandes d'installation pour une plateforme donnee."""
    if platform == 'centreon':
        return [
            "export DEBIAN_FRONTEND=noninteractive && "
            # Audit n°2, L2-34 : `curl -s | gpg ... || true` masquait l'echec de
            # la cle (et `gpg -o` sur un fichier existant echouait toujours en
            # redeploiement, masque lui aussi). La cle est telechargee dans un
            # fichier temporaire, `curl -f` echoue sur un code HTTP d'erreur,
            # `gpg --yes` remplace l'ancienne : un echec arrete la chaine.
            # Le depot reste fige sur `bookworm` : le changer selon la machine
            # supposerait que Centreon publie chaque distribution, ce que rien
            # ici ne verifie. Limite documentee, non modifiee.
            "k=$(mktemp) && curl -fsSL https://packages.centreon.com/api/security/keypair/default/public -o \"$k\" && "
            "gpg --batch --yes --dearmor -o /usr/share/keyrings/centreon-archive-keyring.gpg \"$k\"; "
            "rc=$?; rm -f \"$k\"; [ \"$rc\" -eq 0 ] && "
            "echo 'deb [signed-by=/usr/share/keyrings/centreon-archive-keyring.gpg] https://packages.centreon.com/apt-standard-24.10-stable/ bookworm main' > /etc/apt/sources.list.d/centreon.list && "
            "apt-get update -y && "
            "apt-get install -y centreon-monitoring-agent"
        ]
    elif platform == 'prometheus':
        return [
            "export DEBIAN_FRONTEND=noninteractive && "
            "apt-get update -y && "
            "apt-get install -y prometheus-node-exporter"
        ]
    elif platform == 'telegraf':
        return [
            "export DEBIAN_FRONTEND=noninteractive && "
            "k=$(mktemp) && curl -fsSL https://repos.influxdata.com/influxdata-archive_compat.key -o \"$k\" && "
            "gpg --batch --yes --dearmor -o /usr/share/keyrings/influxdata-archive-keyring.gpg \"$k\"; "
            "rc=$?; rm -f \"$k\"; [ \"$rc\" -eq 0 ] && "
            "echo 'deb [signed-by=/usr/share/keyrings/influxdata-archive-keyring.gpg] https://repos.influxdata.com/debian stable main' > /etc/apt/sources.list.d/influxdata.list && "
            "apt-get update -y && "
            "apt-get install -y telegraf"
        ]
    return []


# ══ LE TOKEN TELEGRAF — audit du 2026-10-13, M-5 (DOSSIER-66) ══════════════
#
# Il etait ecrit EN CLAIR (`save_platform_config`, dont le commentaire « Chiffrer
# le token Telegraf si fourni » etait faux depuis l'origine) et relu tel quel, a
# cote d'un PSK Zabbix, lui, chiffre. Chiffrer sans dechiffrer a la relecture
# aurait envoye `gcm:...` a l'agent distant, qui echouerait a s'authentifier :
# les DEUX bouts changent ensemble.
_PREFIXES_CHIFFRES = ('gcm:', 'sodium:', 'aes:')


def _chiffre_token_telegraf(token, enc):
    """Valeur a ECRIRE en base. `None` = garder l'existant (masque d'affichage)."""
    if token == '********':
        return None
    if not token:
        return ''            # vider le champ reste possible
    return enc.encrypt_password(token)


def _dechiffre_token_telegraf(stocke, enc):
    """Valeur a ENVOYER a l'agent.

    Un token sans prefixe de chiffrement est un CLAIR HISTORIQUE, ecrit avant ce
    correctif : il est rendu tel quel — sinon le prochain deploiement casserait —
    et le journal demande de le re-enregistrer pour qu'il soit chiffre.
    """
    if not stocke:
        return ''
    if stocke.startswith(_PREFIXES_CHIFFRES):
        return enc.decrypt_password(stocke)
    logger.warning("Token Telegraf stocke EN CLAIR (ecrit avant le chiffrement) : "
                   "re-enregistrer la configuration Telegraf pour le chiffrer.")
    return stocke


# ══ LES VALEURS ECRITES DANS UN FICHIER D'AGENT — audit n°2, L2-21 ══════════
#
# `centreon_host`, `prometheus_listen`, `prometheus_collectors`, `telegraf_*` et
# `hostname_pattern` n'etaient valides NULLE PART : un saut de ligne passait dans
# le YAML Centreon, l'env Prometheus ou le TOML Telegraf et y posait une
# directive autonome. Le portail ecrit `supervision_config` directement : la
# garde est donc posee la ou le fichier se FABRIQUE, quel que soit l'auteur de
# la ligne, et une seconde fois a l'ecriture par la route de ce module.
#
# Une valeur tient sur une ligne, sans `"` ni `\` (elle est ecrite entre
# guillemets). Une liste (collecteurs, entrees) est faite d'identifiants.
# `extra_config` reste libre PAR CONCEPTION (champ multiligne du role 2).
_VALEUR_GENEREE_RE = re.compile(r'^[^\x00-\x1f\x7f"\\]*$')
_LISTE_IDENTIFIANTS_RE = re.compile(r'^\s*[A-Za-z0-9_.-]+(?:\s*,\s*[A-Za-z0-9_.-]+)*\s*$')
_CHAMPS_LISTE = ('prometheus_collectors', 'telegraf_inputs')
# Formes plus etroites pour les valeurs qui ne sont pas entre guillemets ou qui
# sont collees a un argument : une espace dans `prometheus_listen` ajoutait un
# drapeau a `ARGS="--web.listen-address=..."`.
_HOTE_PORT_RE = re.compile(r'^[A-Za-z0-9.:\[\]_-]+$')
_FORMES_STRICTES = {
    'centreon_host': _HOTE_PORT_RE,
    'prometheus_listen': _HOTE_PORT_RE,
    'centreon_port': re.compile(r'^\d{1,5}$'),
    'telegraf_output_url': re.compile(r'^\S+$'),
}


class ConfigurationInvalide(ValueError):
    """Une valeur de configuration ne peut pas etre ecrite dans le fichier de
    l'agent. Son message ne nomme que des CHAMPS : il est montre a l'ecran."""


def _champs_generes_invalides(valeurs):
    """Noms des champs de `valeurs` qui ne peuvent pas entrer dans un fichier."""
    invalides = []
    for champ, valeur in valeurs.items():
        if valeur is None or valeur == '':
            continue
        if isinstance(valeur, bool) or not isinstance(valeur, (str, int)):
            invalides.append(champ)
            continue
        texte = str(valeur)
        if len(texte) > 1024:
            invalides.append(champ)
        elif champ in _CHAMPS_LISTE:
            if not _LISTE_IDENTIFIANTS_RE.fullmatch(texte):
                invalides.append(champ)
        elif not _VALEUR_GENEREE_RE.fullmatch(texte):
            invalides.append(champ)
        elif champ in _FORMES_STRICTES and not _FORMES_STRICTES[champ].fullmatch(texte):
            invalides.append(champ)
    return invalides


def _exige_valeurs_generables(platform, valeurs):
    invalides = _champs_generes_invalides(valeurs)
    if invalides:
        raise ConfigurationInvalide(
            f"configuration {platform} invalide, champ(s) : {', '.join(sorted(invalides))}")


def _build_agent_config_content(platform, global_cfg, machine_row, overrides=None):
    """Genere le contenu du fichier de config pour un agent non-Zabbix.

    Leve `ConfigurationInvalide` si une valeur ne tient pas sur une ligne
    (audit n°2, L2-21) : rien n'est alors ecrit sur la machine.
    """
    overrides = overrides or {}
    hostname = (overrides.get('Hostname') or
                (global_cfg.get('hostname_pattern') or '{machine.name}').replace(
                    '{machine.name}', _sanitize_hostname(machine_row['name'])))

    if platform == 'centreon':
        host = overrides.get('centreon_host') or global_cfg.get('centreon_host') or ''
        port = overrides.get('centreon_port') or global_cfg.get('centreon_port') or 4317
        log_level = overrides.get('log_level') or 'info'
        _exige_valeurs_generables(platform, {'hostname_pattern': hostname,
                                             'centreon_host': host, 'centreon_port': port,
                                             'log_level': log_level})
        # Audit n°2, L2-22 : `insecure: true` etait ECRIT EN DUR. Le choix est
        # desormais porte par `centreon_tls_insecure` (migration 073) : les
        # configurations anterieures gardent 1, une nouvelle verifie (0). Une
        # valeur absente (colonne pas encore migree) vaut verification.
        insecure = 'true' if str(global_cfg.get('centreon_tls_insecure') or 0) == '1' else 'false'
        content = (
            f"name: {hostname}\n"
            f"host: \"{host}\"\n"
            f"port: {port}\n"
            f"log_level: \"{log_level}\"\n"
            f"tls:\n"
            f"  insecure: {insecure}\n"
        )
        return content + _lignes_supplementaires(global_cfg)

    elif platform == 'prometheus':
        listen = overrides.get('listen') or global_cfg.get('prometheus_listen') or ':9100'
        collectors = global_cfg.get('prometheus_collectors') or ''
        _exige_valeurs_generables(platform, {'prometheus_listen': listen,
                                             'prometheus_collectors': collectors})
        args = f'ARGS="--web.listen-address={listen}'
        if collectors:
            for c in collectors.split(','):
                c = c.strip()
                if c:
                    args += f' --collector.{c}'
        args += '"'
        content = f'{args}\n'
        return content + _lignes_supplementaires(global_cfg)

    elif platform == 'telegraf':
        interval = overrides.get('interval') or '10s'
        output_url = overrides.get('output_url') or global_cfg.get('telegraf_output_url') or ''
        from encryption import Encryption
        output_token = _dechiffre_token_telegraf(global_cfg.get('telegraf_output_token') or '', Encryption())
        output_org = global_cfg.get('telegraf_output_org') or ''
        output_bucket = global_cfg.get('telegraf_output_bucket') or ''
        inputs = global_cfg.get('telegraf_inputs') or 'cpu,mem,disk,diskio,net,system'
        _exige_valeurs_generables(platform, {
            'hostname_pattern': hostname, 'interval': interval,
            'telegraf_output_url': output_url, 'telegraf_output_token': output_token,
            'telegraf_output_org': output_org, 'telegraf_output_bucket': output_bucket,
            'telegraf_inputs': inputs})

        content = (
            f'[agent]\n'
            f'  interval = "{interval}"\n'
            f'  hostname = "{hostname}"\n'
            f'  round_interval = true\n'
            f'  flush_interval = "10s"\n\n'
        )
        if output_url:
            content += (
                f'[[outputs.influxdb_v2]]\n'
                f'  urls = ["{output_url}"]\n'
                f'  token = "{output_token}"\n'
                f'  organization = "{output_org}"\n'
                f'  bucket = "{output_bucket}"\n\n'
            )
        else:
            content += (
                f'[[outputs.prometheus_client]]\n'
                f'  listen = ":9273"\n\n'
            )
        for inp in inputs.split(','):
            inp = inp.strip()
            if inp:
                content += f'[[inputs.{inp}]]\n\n'
        return content + _lignes_supplementaires(global_cfg)

    return ''


def _upsert_agent(machine_id, platform, version=None, config_deployed=False):
    """Insert ou update un agent dans supervision_agents."""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO supervision_agents (machine_id, platform, agent_version, config_deployed)
            VALUES (%s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE agent_version = VALUES(agent_version),
            config_deployed = VALUES(config_deployed), installed_at = CURRENT_TIMESTAMP
        """, (int(machine_id), platform, version, config_deployed))
        conn.commit()


def _remove_agent(machine_id, platform):
    """Supprime un agent de supervision_agents."""
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute("DELETE FROM supervision_agents WHERE machine_id = %s AND platform = %s",
                    (int(machine_id), platform))
        conn.commit()


def _get_machine_agents(machine_id=None):
    """Retourne les agents installes, par machine ou pour toutes les machines."""
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        if machine_id:
            cur.execute("SELECT * FROM supervision_agents WHERE machine_id = %s", (int(machine_id),))
        else:
            cur.execute("SELECT * FROM supervision_agents")
        rows = cur.fetchall()
    result = {}
    for r in rows:
        mid = r['machine_id']
        if mid not in result:
            result[mid] = {}
        result[mid][r['platform']] = {
            'version': r['agent_version'],
            'config_deployed': bool(r.get('config_deployed', False)),
            'installed_at': str(r['installed_at']) if r.get('installed_at') else None,
        }
    return result


def _backup_agent_config(client, root_pass, config_path):
    """Cree un backup date du fichier de config agent.

    CORRECTIF v1.37.44 - `A && B || C` EFFACAIT LA DIFFERENCE ENTRE « RIEN A
    SAUVEGARDER » ET « SAUVEGARDE ECHOUEE ».

    La forme precedente etait
    `test -f X && cp X Y || echo 'NO_FILE'`. En shell, `||` se declenche si A OU
    B a echoue : un `cp` en echec empruntait donc la branche « pas de fichier ».
    Mesure du 2026-08-22 sur la machine de test, les trois cas :

        fichier absent              -> [NO_FILE]  rc=0     (voulu)
        fichier present, cp reussi  -> []         rc=0
        fichier present, cp ECHOUE  -> [NO_FILE]  rc=0     <- INDISCERNABLE

    La fonction rendait alors `None`, et les appelants qui gardent leur repli par
    `if backup_path:` **le desarmaient au moment precis ou il servait** : le `>`
    de l'ecriture tronque le fichier avant d'ecrire, donc un echec a ce stade
    laissait une configuration tronquee et rien pour la retablir. SIX routes en
    dependent, dont le deploiement. Voir docs/migration/PARITE.md, E-83.

    LA FORME CORRIGEE separe les deux constats au lieu de les confondre : on
    teste l'existence d'abord, et le `cp` n'est tente que dans la branche ou le
    fichier existe. Son echec remonte alors comme un echec.
    """
    filename = config_path.split('/')[-1]
    timestamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    backup_dir = '/'.join(config_path.split('/')[:-1])
    backup_path = f"{backup_dir}/{filename}.bak.{timestamp}"
    cmd = (
        f"if [ -f {config_path} ]; then\n"
        f"  cp {config_path} {backup_path}\n"
        "else\n"
        "  echo 'NO_FILE'\n"
        "fi\n"
    )
    out, stderr, rc = execute_as_root(client, cmd, root_pass, logger=logger)
    if rc != 0:
        # Le fichier existait et la copie a echoue : c'est un ECHEC, et il ne
        # doit plus pouvoir passer pour une absence de fichier.
        raise RuntimeError(f"Echec backup: {stderr or out}")
    if 'NO_FILE' in out:
        return None

    return backup_path


# ── Routes : Configuration globale ───────────────────────────────────────────

@bp.route('/supervision/config', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def get_config():
    """Recupere la configuration globale de supervision."""
    try:
        cfg = _get_global_config()
        if not cfg:
            return jsonify({'success': True, 'config': None})
        # Ne pas renvoyer le PSK en clair
        result = dict(cfg)
        if result.get('tls_psk_value'):
            result['tls_psk_value'] = '********'
        # Convertir les datetimes en string
        if result.get('updated_at'):
            result['updated_at'] = str(result['updated_at'])
        return jsonify({'success': True, 'config': result})
    except Exception as e:
        logger.error("[supervision/config GET] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/config', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@threaded_route
def save_config():
    """Sauvegarde la configuration globale de supervision."""
    data = request.get_json(silent=True) or {}

    non_textuels = _champs_non_textuels(data, ('zabbix_server', 'agent_version', 'agent_type'))
    listen_port = _port_ou_none(data.get('listen_port'), 10050)
    if listen_port is None:
        non_textuels.append('listen_port')
    if non_textuels:
        return jsonify({'success': False, 'champs_refuses': non_textuels,
                        'message': 'Valeur invalide : ' + ', '.join(non_textuels)}), 400

    zabbix_server = (data.get('zabbix_server') or '').strip()
    if not zabbix_server:
        return jsonify({'success': False, 'message': 'zabbix_server requis'}), 400
    # SEC-PY-2 : chaque valeur ecrite dans le fichier de l'agent tient sur une
    # ligne et a la forme attendue. `extra_config` reste libre (par conception).
    invalides = _champs_agent_invalides(data, {
        'zabbix_server': 'serveurs', 'zabbix_server_active': 'serveurs',
        'hostname_pattern': 'ligne', 'tls_connect': 'tls', 'tls_accept': 'tls',
        'tls_psk_identity': 'ligne', 'host_metadata_template': 'ligne',
    })
    if invalides:
        return jsonify({'success': False, 'champs_refuses': invalides,
                        'message': 'Valeur invalide : ' + ', '.join(invalides)}), 400

    agent_version = (data.get('agent_version') or '7.0').strip()
    if not _VERSION_RE.fullmatch(agent_version):
        return jsonify({'success': False, 'message': 'Version agent invalide'}), 400

    user_id, _ = get_current_user()

    # Chiffrer le PSK si fourni et non masque
    from encryption import Encryption
    enc = Encryption()
    psk_value = data.get('tls_psk_value', '')
    psk_encrypted = None
    if psk_value and psk_value != '********':
        psk_encrypted = enc.encrypt_password(psk_value)

    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            # Le filtre de plateforme : sans lui, la ligne la plus recente — celle
            # de Centreon ou de Telegraf — recevait la configuration Zabbix.
            cur.execute("SELECT id, tls_psk_value FROM supervision_config "
                        "WHERE platform = 'zabbix' ORDER BY id DESC LIMIT 1")
            existing = cur.fetchone()

            if existing:
                # UPDATE - conserver l'ancien PSK si non modifie
                if psk_value == '********' or not psk_value:
                    psk_final = existing.get('tls_psk_value')
                else:
                    psk_final = psk_encrypted

                cur.execute("""
                    UPDATE supervision_config SET
                        agent_type = %s, agent_version = %s, zabbix_server = %s,
                        zabbix_server_active = %s, listen_port = %s, hostname_pattern = %s,
                        tls_connect = %s, tls_accept = %s, tls_psk_identity = %s,
                        tls_psk_value = %s, host_metadata_template = %s, extra_config = %s,
                        updated_by = %s
                    WHERE id = %s
                """, (
                    data.get('agent_type') or 'zabbix-agent2',
                    agent_version,
                    zabbix_server,
                    data.get('zabbix_server_active') or None,
                    listen_port,
                    data.get('hostname_pattern') or '{machine.name}',
                    data.get('tls_connect') or 'unencrypted',
                    data.get('tls_accept') or 'unencrypted',
                    data.get('tls_psk_identity') or None,
                    psk_final,
                    data.get('host_metadata_template') or None,
                    data.get('extra_config') or None,
                    user_id,
                    existing['id'],
                ))
            else:
                # INSERT
                cur.execute("""
                    INSERT INTO supervision_config (
                        agent_type, agent_version, zabbix_server, zabbix_server_active,
                        listen_port, hostname_pattern, tls_connect, tls_accept,
                        tls_psk_identity, tls_psk_value, host_metadata_template,
                        extra_config, updated_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (
                    data.get('agent_type') or 'zabbix-agent2',
                    agent_version,
                    zabbix_server,
                    data.get('zabbix_server_active') or None,
                    listen_port,
                    data.get('hostname_pattern') or '{machine.name}',
                    data.get('tls_connect') or 'unencrypted',
                    data.get('tls_accept') or 'unencrypted',
                    data.get('tls_psk_identity') or None,
                    psk_encrypted,
                    data.get('host_metadata_template') or None,
                    data.get('extra_config') or None,
                    user_id,
                ))
            conn.commit()

        return jsonify({'success': True, 'message': 'Configuration sauvegardee'})
    except Exception as e:
        logger.error("[supervision/config POST] %s", e)
        return erreur_interne(e)


# ── Routes : Deploiement agent ───────────────────────────────────────────────

@bp.route('/supervision/zabbix/deploy', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_deploy():
    """Deploie l'agent Zabbix sur une ou plusieurs machines (streaming)."""
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        mid = data.get('machine_id')
        if mid:
            machine_ids = [mid]
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    global_cfg = _get_global_config()
    if not global_cfg:
        return jsonify({'success': False, 'message': 'Aucune configuration globale. Configurez d\'abord.'}), 400

    agent_type = global_cfg['agent_type']
    agent_version = global_cfg['agent_version']
    agent_pkg = 'zabbix-agent2' if agent_type == 'zabbix-agent2' else 'zabbix-agent'
    config_path = _config_file_path(agent_type)

    def generate():
        for machine_id in machine_ids:
            try:
                row, err = _resolve_machine(machine_id)
                if err:
                    yield f"ERROR_MACHINE::{machine_id}::Machine introuvable.\n"
                    continue

                machine_name = row['name']
                yield f"START_MACHINE::{machine_id}::Deploiement agent {agent_pkg} v{agent_version} sur {machine_name}.\n"

                ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
                linux_version = row.get('linux_version') or ''

                # Detection OS - generique, aligne sur repo.zabbix.com
                # Debian  : debianNN (11 min, pas de plafond)
                # Ubuntu  : ubuntuXX.04 LTS (snap sur l'annee paire la plus proche <=)
                if 'Debian' in linux_version:
                    _deb_match = re.search(r'(\d+)', linux_version)
                    _deb_ver = int(_deb_match.group(1)) if _deb_match else 12
                    os_version = f'debian{max(_deb_ver, 11)}'
                elif 'Ubuntu' in linux_version:
                    _ub_match = re.search(r'(\d+)\.(\d+)', linux_version)
                    if _ub_match:
                        _maj = int(_ub_match.group(1))
                        # LTS = annee paire .04 ; non-LTS retombe sur LTS precedente
                        _lts_major = _maj if _maj % 2 == 0 else _maj - 1
                        os_version = f'ubuntu{_lts_major}.04'
                    else:
                        os_version = 'ubuntu22.04'
                else:
                    yield f"ERROR_MACHINE::{machine_id}::OS non supporte: {linux_version}\n"
                    continue

                # URL du repo Zabbix. Audit n°8, L8-02 : `packaging` n'est dans
                # aucun requirements (il n'arrivait que par pytest) ; en
                # production l'import levait et le deploiement Zabbix echouait
                # toujours. Comparaison par tuple d'entiers, sans dependance.
                release_segment = 'release/' if _version_tuple(agent_version) >= (7, 2) else ''
                repo_url = (
                    f"https://repo.zabbix.com/zabbix/{agent_version}/{release_segment}debian/"
                    f"pool/main/z/zabbix-release/zabbix-release_latest_{agent_version}+{os_version}_all.deb"
                )

                # Commande d'installation du repo
                install_repo_cmd = (
                    f"export DEBIAN_FRONTEND=noninteractive UCF_FORCE_CONFFOLD=1 && "
                    f"mv {config_path} {config_path}.old 2>/dev/null || true && "
                    f"apt-get purge -y --allow-change-held-packages zabbix-agent zabbix-agent2 2>/dev/null || true && "
                    f"rm -f /etc/zabbix/zabbix_agent2.d/plugins.d/postgresql.conf "
                    f"/etc/zabbix/zabbix_agent2.d/plugins.d/mssql.conf "
                    f"/etc/zabbix/zabbix_agent2.d/plugins.d/mongodb.conf 2>/dev/null || true && "
                    # `mktemp` (SEC-PY-10, audit 2026-11-24) : sous le chemin fixe
                    # `/tmp/zabbix-release_latest.deb`, un compte local pouvait
                    # pre-creer le fichier et en changer le contenu avant
                    # `dpkg -i` — un paquet installe par root.
                    f"deb=$(mktemp --suffix=.deb) && "
                    f"wget --no-verbose {repo_url} -O \"$deb\" && "
                    f"while fuser /var/lib/dpkg/lock /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do sleep 3; done && "
                    f"echo 'N' | dpkg -i --force-confdef --force-confold \"$deb\"; "
                    f"rc=$?; rm -f \"$deb\"; [ \"$rc\" -eq 0 ]"
                )

                # Commande d'installation du paquet
                install_pkg_cmd = (
                    f"export DEBIAN_FRONTEND=noninteractive && "
                    f"apt-get update -y && "
                    f"apt-get install -y -o Dpkg::Options::='--force-confold' "
                    f"-o Dpkg::Options::='--force-confdef' "
                    # Audit n°2, L2-26 : `--allow-remove-essential` retire. Il
                    # laissait apt RETIRER un paquet essentiel pour satisfaire
                    # l'installation d'un agent. Restent `--allow-downgrades`
                    # (l'operateur choisit une version plus ancienne que celle
                    # en place) et `--allow-change-held-packages` (un agent
                    # gele par `apt-mark hold`, deja leve par la purge).
                    f"--allow-downgrades --allow-change-held-packages "
                    f"{agent_pkg}"
                )
                if agent_type == 'zabbix-agent2':
                    install_pkg_cmd += " zabbix-agent2-plugin-*"
                install_pkg_cmd += " && dpkg --configure -a --force-confold --force-confdef"

                overrides = _get_overrides(machine_id)
                profile = _get_machine_profile(machine_id, platform='zabbix')
                config_lines = _build_config_lines(global_cfg, row, overrides, profile)

                # Tranche AVANT la session : le deploiement purge l'agent en
                # place, il ne doit pas commencer pour echouer sur la cle.
                psk_value, psk_requise, psk_illisible = _psk_a_poser(global_cfg, config_lines)
                if psk_illisible and psk_requise:
                    yield "INFO: Aucune commande n'a ete envoyee au serveur.\n"
                    yield from _conclut_geste(machine_id, machine_name, "Deploiement",
                                              [("dechiffrement de la cle PSK", "illisible")])
                    continue
                if psk_illisible:
                    yield ("WARN: Cle PSK enregistree illisible : elle n'est pas utilisee "
                           "par cette configuration et n'a pas ete ecrite.\n")
                supplement = _lignes_supplementaires(global_cfg)

                # Les etapes DECISIVES sont collectees ici : le verdict se
                # compose, il ne se lit pas sur le dernier marqueur.
                echecs = []

                with ssh_session(ip, port, ssh_user, ssh_pass,
                                 logger=logger, service_account=svc_account) as client:
                    # Installation repo. NON decisive a elle seule, et c'est
                    # delibere : sur une machine dont le depot Zabbix est deja
                    # pose autrement, cette commande peut echouer sans que le
                    # deploiement soit compromis. Ce qui tranche est
                    # l'installation du paquet, juste apres — si le depot
                    # manquait vraiment, elle echouera et sera comptee, elle.
                    rc_repo = yield from execute_as_root_stream(
                        client, install_repo_cmd, root_pass, logger=logger)
                    if rc_repo != 0:
                        yield (f"WARN: Depot Zabbix : code {rc_repo}. L'installation "
                               f"du paquet dira si cela porte a consequence.\n")

                    # Installation paquet — DECISIVE.
                    rc_pkg = yield from execute_as_root_stream(
                        client, install_pkg_cmd, root_pass, logger=logger)
                    echecs += _echec("installation du paquet", rc_pkg)

                    # Cle PSK — DECISIVE : sans elle l'agent ne parle pas au
                    # serveur.
                    echecs += yield from _pose_psk(client, root_pass, psk_value, psk_requise)

                    # Configuration — DECISIVE.
                    nb_cles_ratees = yield from _write_config_stream(
                        client, root_pass, config_path, config_lines)
                    echecs += _echec("ecriture de la configuration", nb_cles_ratees)

                    # Extra config — DECISIVE : l'exploitant l'a saisie, la
                    # perdre en silence rendrait la machine differente de ce
                    # que l'ecran annonce.
                    if supplement:
                        rc_extra = _ecrit_bloc_supplementaire(
                            client, root_pass, config_path, supplement)
                        echecs += _echec("ajout de la configuration supplementaire", rc_extra)
                        if rc_extra == 0:
                            yield "INFO: Configuration supplementaire ajoutee.\n"

                    # Restart + enable — DECISIVE.
                    service_name = 'zabbix-agent2' if agent_type == 'zabbix-agent2' else 'zabbix-agent'
                    rc_svc = yield from execute_as_root_stream(client,
                        f"systemctl restart {service_name} && systemctl enable {service_name}",
                        root_pass, logger=logger)
                    echecs += _echec("redemarrage du service", rc_svc)

                yield from _conclut_geste(
                    machine_id, machine_name, "Deploiement", echecs,
                    lambda: _upsert_agent(machine_id, 'zabbix', agent_version,
                                          config_deployed=True))

            except Exception as e:
                yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


@bp.route('/supervision/zabbix/version', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : aligne sur les autres routes supervision (admin)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_version():
    """Detecte la version de l'agent Zabbix installe sur un serveur."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # Essayer zabbix_agent2 d'abord, fallback zabbix_agentd.
            # command -v evite "sh: not found" qui polluerait la sortie si absent.
            #
            # UNE SEULE SOURCE POUR LA COMMANDE — meme correctif que celui deja
            # applique a `uninstall_cmd`. Cette commande etait ecrite DEUX fois,
            # ici et dans le registre, et les deux copies sont VIVANTES : la
            # seconde sert `POST /supervision/scan-all` (`:1572`). E-186 vivait
            # donc en deux exemplaires, dont un qu'un correctif inattentif
            # aurait laisse. C'est le motif « a moitie corrige » que ce module a
            # deja paye cinq fois.
            out, _, rc = execute_as_root(client,
                AGENT_REGISTRY['zabbix']['version_cmd'],
                root_pass, timeout=15)
            out = out.strip()

            # E-184 : sans ce garde, une sonde qui n'a rien pu lire tombait
            # dans le `else`, ne trouvait pas de version, et faisait
            # `_remove_agent` — un incident SSH effacait l'agent de
            # l'inventaire. Voir `_sonde_concluante`.
            if not _sonde_concluante(rc, out):
                logger.warning(
                    "[supervision/zabbix/version] sonde NON CONCLUANTE sur machine_id=%s "
                    "(code=%s, sortie vide=%s) — l'inventaire n'est PAS modifie",
                    row['id'], rc, not out)
                return jsonify({
                    'success': False,
                    'concluante': False,
                    'message': "Sonde non concluante : la version n'a pas pu etre lue. "
                               "L'inventaire n'a pas ete modifie.",
                    'version': None,
                    'agent_type': None,
                    'machine_id': row['id'],
                })

            if 'NOT_INSTALLED' in out:
                version_str = None
                agent_type = None
            else:
                # Parse version from output like "zabbix_agent2 (Zabbix) 7.0.0"
                match = re.search(r'(\d+\.\d+\.\d+)', out)
                version_str = match.group(1) if match else out
                agent_type = 'zabbix-agent2' if 'agent2' in out else 'zabbix-agent'

        # MAJ BDD
        if version_str:
            _upsert_agent(row['id'], 'zabbix', version_str)
        else:
            _remove_agent(row['id'], 'zabbix')

        return jsonify({
            'success': True,
            'concluante': True,
            'version': version_str,
            'agent_type': agent_type,
            'machine_id': row['id'],
        })
    except Exception as e:
        logger.error("[supervision/zabbix/version] %s", e)
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


def _sonde_concluante(rc, sortie):
    """E-184 : une sonde qui echoue n'efface pas ce qu'elle n'a pas pu regarder.

    Les deux routes de version faisaient `_remove_agent` des que la version
    etait fausse. Or `version_str` est faux dans DEUX situations opposees :
    l'agent est absent — verdict, et l'effacement est alors VOULU, c'est ainsi
    qu'une desinstallation se verifie — ou la sonde n'a rien pu lire, ce qui
    n'est pas un verdict. Le second cas effacait l'inventaire sur un incident.

    La commande porte elle-meme son marqueur d'absence (`|| echo NOT_INSTALLED`)
    et ce marqueur sort avec un code nul : l'absence RESTE donc concluante, et
    l'effet voulu est conserve. Ce qui change est la troisieme issue, qui
    n'existait pas : « je ne sais pas ».
    """
    return rc == 0 and bool((sortie or '').strip())


def _echec(etape, code):
    """Rend `[(etape, code)]` si le code n'est pas un succes, `[]` sinon.

    `None` compte comme un ECHEC : c'est ce que rend `execute_as_root_stream`
    quand elle s'interrompt sur une exception, et « je ne sais pas » ne vaut
    pas « ca s'est bien passe ». Fail-closed.
    """
    return [] if code == 0 else [(etape, code)]


def _conclut_geste(machine_id, machine_name, libelle, echecs, effet_si_reussi=None):
    """Conclut un deploiement ou une reconfiguration SELON CE QUI S'EST PASSE.

    Meme regle que `_conclut_desinstallation` (E-88), etendue aux gestes qui
    ECRIVENT : l'inventaire suit le VERDICT, jamais l'intention.

    Avant ce correctif, les quatre routes de deploiement et de reconfiguration
    jetaient tous leurs codes de retour, appelaient `_upsert_agent(...,
    config_deployed=True)` **inconditionnellement** et emettaient
    `SUCCESS_MACHINE::` a la suite. Un `apt-get install` en echec inscrivait donc
    en base un agent qui n'existe pas, et le portail annoncait la reussite. E-90.

    C'est aussi le defaut « le dernier marqueur d'un flux n'est pas son
    verdict » : `systemctl restart` pouvait rendre 127 deux lignes plus haut,
    le marqueur concluait quand meme a la reussite.

    :param echecs: liste de `(etape, code)`, construite par `_echec`. Vide =
        toutes les etapes decisives ont rendu 0.
    :param effet_si_reussi: callable sans argument, joue UNIQUEMENT si `echecs`
        est vide — c'est la que vit `_upsert_agent`.
    """
    if echecs:
        detail = ', '.join(f"{etape} (code {code})" for etape, code in echecs)
        yield (f"ERROR_MACHINE::{machine_id}::{libelle} echouee sur {machine_name} — "
               f"{detail}. L'inventaire n'a pas ete modifie.\n")
        return

    if effet_si_reussi is not None:
        try:
            effet_si_reussi()
        except Exception as db_err:
            yield f"ERROR_MACHINE::{machine_id}::Echec MAJ BDD: {db_err}\n"
            return

    yield f"SUCCESS_MACHINE::{machine_id}::{libelle} reussie pour {machine_name}.\n"


def _conclut_desinstallation(machine_id, platform, machine_name, code):
    """Conclut une desinstallation SELON CE QUI S'EST PASSE — correctif v1.37.44.

    Avant, les deux routes emettaient `SUCCESS_MACHINE::` et appelaient
    `_remove_agent` **inconditionnellement**. Combine au `|| true` de la commande
    (qui rendait le code de sortie toujours nul), le portail ne pouvait ni
    rapporter un echec ni savoir s'il y avait quelque chose a desinstaller :
    mesure du 2026-08-23, « Agent Zabbix desinstalle » sur une machine ou il
    n'avait jamais ete installe, et inventaire vide dans la foulee. E-88.

    LA REGLE : l'inventaire suit CE QU'ON A PU CONSTATER.
      - code 0  -> soit la purge a reussi, soit il n'y avait rien a purger. Dans
                   les deux cas il n'y a PLUS d'agent : la ligne d'inventaire est
                   retiree, et c'est vrai ;
      - code != 0 ou inconnu -> on ne sait pas ce qui reste sur la machine.
                   L'inventaire n'est PAS touche, et le marqueur dit l'echec. Un
                   inventaire qui oublie un agent encore installe est pire qu'un
                   inventaire qui n'a pas su.
    """
    if code == 0:
        _remove_agent(machine_id, platform)
        yield f"SUCCESS_MACHINE::{machine_id}::{platform} desinstalle de {machine_name}.\n"

        return

    yield (f"ERROR_MACHINE::{machine_id}::Desinstallation {platform} echouee sur "
           f"{machine_name} (code {code}). L'inventaire n'a pas ete modifie.\n")


@bp.route('/supervision/zabbix/uninstall', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_uninstall():
    """Desinstalle l'agent Zabbix d'un serveur (streaming)."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    machine_name = row['name']
    machine_id = row['id']
    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)

    def generate():
        try:
            yield f"START_MACHINE::{machine_id}::Desinstallation agent Zabbix sur {machine_name}.\n"
            with ssh_session(ip, port, ssh_user, ssh_pass,
                             logger=logger, service_account=svc_account) as client:
                # UNE SEULE SOURCE POUR LA COMMANDE. Elle etait dupliquee ici,
                # a cote de celle du registre : deux exemplaires a corriger, et
                # le second oublie. Voir `_commande_desinstallation`.
                code = yield from execute_as_root_stream(
                    client, AGENT_REGISTRY['zabbix']['uninstall_cmd'],
                    root_pass, logger=logger)

            yield from _conclut_desinstallation(machine_id, 'zabbix', machine_name, code)
        except Exception as e:
            yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


@bp.route('/supervision/zabbix/reconfigure', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_reconfigure():
    """Re-pousse la configuration sans reinstaller l'agent (streaming)."""
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        mid = data.get('machine_id')
        if mid:
            machine_ids = [mid]
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    global_cfg = _get_global_config()
    if not global_cfg:
        return jsonify({'success': False, 'message': 'Aucune configuration globale.'}), 400

    agent_type = global_cfg['agent_type']
    config_path = _config_file_path(agent_type)
    service_name = 'zabbix-agent2' if agent_type == 'zabbix-agent2' else 'zabbix-agent'

    def generate():
        for machine_id in machine_ids:
            try:
                row, err = _resolve_machine(machine_id)
                if err:
                    yield f"ERROR_MACHINE::{machine_id}::Machine introuvable.\n"
                    continue

                machine_name = row['name']
                yield f"START_MACHINE::{machine_id}::Reconfiguration agent sur {machine_name}.\n"

                ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
                overrides = _get_overrides(machine_id)
                profile = _get_machine_profile(machine_id, platform='zabbix')
                config_lines = _build_config_lines(global_cfg, row, overrides, profile)

                # Meme regle qu'au deploiement : l'ancienne configuration reste
                # en place tant que la nouvelle ne peut pas etre complete.
                psk_value, psk_requise, psk_illisible = _psk_a_poser(global_cfg, config_lines)
                if psk_illisible and psk_requise:
                    yield "INFO: Aucune commande n'a ete envoyee au serveur.\n"
                    yield from _conclut_geste(machine_id, machine_name, "Reconfiguration",
                                              [("dechiffrement de la cle PSK", "illisible")])
                    continue
                if psk_illisible:
                    yield ("WARN: Cle PSK enregistree illisible : elle n'est pas utilisee "
                           "par cette configuration et n'a pas ete ecrite.\n")

                with ssh_session(ip, port, ssh_user, ssh_pass,
                                 logger=logger, service_account=svc_account) as client:
                    # Backup avant reconfiguration
                    try:
                        bkp = _backup_agent_config(client, root_pass, config_path)
                        if bkp:
                            yield f"INFO: Backup cree: {bkp}\n"
                    except RuntimeError as be:
                        yield f"WARN: Backup echoue: {be}\n"

                    echecs = []

                    nb_cles_ratees = yield from _write_config_stream(
                        client, root_pass, config_path, config_lines)
                    echecs += _echec("ecriture de la configuration", nb_cles_ratees)

                    # Le bloc supplementaire est REMPLACE, et retire s'il a ete
                    # vide : une reconfiguration pousse toute la configuration
                    # calculee.
                    rc_extra = _ecrit_bloc_supplementaire(
                        client, root_pass, config_path, _lignes_supplementaires(global_cfg))
                    echecs += _echec("mise a jour de la configuration supplementaire", rc_extra)

                    echecs += yield from _pose_psk(client, root_pass, psk_value, psk_requise)

                    # Restart
                    rc_svc = yield from execute_as_root_stream(client,
                        f"systemctl restart {service_name}", root_pass, logger=logger)
                    echecs += _echec("redemarrage du service", rc_svc)

                yield from _conclut_geste(machine_id, machine_name,
                                          "Reconfiguration", echecs)
            except Exception as e:
                yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


# ── Routes : Editeur de configuration ────────────────────────────────────────

@bp.route('/supervision/zabbix/config/read', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_config_read():
    """Lit le fichier de configuration Zabbix sur un serveur distant."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    global_cfg = _get_global_config()
    agent_type = (global_cfg or {}).get('agent_type') or 'zabbix-agent2'
    config_path = _config_file_path(agent_type)

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # ── ORIGINE LITTERALE : un CATALOGUE, pas une entree ────────────────────
            # `config_path` vient de `_config_file_path` (:768) : soit l'un de deux
            # litteraux (`/etc/zabbix/zabbix_agentd.conf`,
            # `/etc/zabbix/zabbix_agent2.conf`), soit `AGENT_REGISTRY[p]['config_path']`.
            # `AGENT_REGISTRY` a UNE SEULE affectation dans tout le depot — :125, un
            # dictionnaire litteral — et aucune mutation (`[..]=`, `.update`,
            # `.setdefault`, `.pop` : 0 occurrence, mesure sur `--include=*.py`).
            # `config_dir` et `filename` en DERIVENT par `split('/')`, donc ils heritent
            # de la propriete au lieu d'en reclamer une nouvelle.
            # `service_name` est soit un ternaire entre deux litteraux, soit
            # `agent_info['service']` — et `agent_info` est TOUJOURS `AGENT_REGISTRY[p]`
            # (7 affectations, :1610 :1808 :1901 :1964 :2005 :2150 :2259, aucune venant
            # d'une base ni d'une requete).
            # nosemgrep: rw-shell-fstring-execute-as-root
            out, stderr, rc = execute_as_root(client,
                f"cat {config_path} 2>/dev/null || echo 'FILE_NOT_FOUND'",
                root_pass, timeout=15)
            if 'FILE_NOT_FOUND' in out:
                return jsonify({'success': False, 'message': f'Fichier {config_path} introuvable'}), 404
            return jsonify({'success': True, 'config': out, 'path': config_path})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/zabbix/config/save', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_config_save():
    """Sauvegarde le fichier de configuration Zabbix sur un serveur distant.
    Backup automatique + ecriture + restart agent."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    new_config = data.get('config', '')
    if not isinstance(new_config, str):
        return jsonify({'success': False, 'message': 'config doit etre un texte'}), 400
    if not new_config.strip():
        return jsonify({'success': False, 'message': 'Configuration vide'}), 400

    global_cfg = _get_global_config()
    agent_type = (global_cfg or {}).get('agent_type') or 'zabbix-agent2'
    config_path = _config_file_path(agent_type)
    service_name = 'zabbix-agent2' if agent_type == 'zabbix-agent2' else 'zabbix-agent'

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # Backup
            backup_path = _backup_agent_config(client, root_pass, config_path)

            # Ecriture via base64
            new_config = new_config.replace('\r\n', '\n').replace('\r', '\n')
            b64 = base64.b64encode(new_config.encode('utf-8')).decode('ascii')
            cmd = f"printf '%s' '{b64}' | base64 -d > {config_path}"
            _, stderr, rc = execute_as_root(client, cmd, root_pass, logger=logger)
            if rc != 0:
                if backup_path:
                    # ── CALCULE PAR LE SERVEUR ──────────────────────────────────────────────
                    # `backup_path` sort ici de `_backup_agent_config` (:603) :
                    #   f"{backup_dir}/{filename}.bak.{timestamp}"
                    # ou `timestamp` est `datetime.now().strftime('%Y%m%d_%H%M%S')` et les deux
                    # autres derivent de `config_path` par `split('/')`. Aucun des trois ne
                    # traverse le reseau : la valeur est fabriquee ici, elle n'est pas recue.
                    # ⚠ A NE PAS CONFONDRE avec :1399 :1407 :2269 :2274, ou le MEME NOM porte
                    # une valeur venue de la REQUETE. Un nom de variable n'est pas une
                    # provenance.
                    # nosemgrep: rw-shell-fstring-execute-as-root
                    execute_as_root(client, f"cp {backup_path} {config_path}", root_pass)
                return jsonify({'success': False, 'message': f'Ecriture echouee: {stderr}'}), 500

            # Restart agent
            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr_r, rc_r = execute_as_root(client,
                f"systemctl restart {service_name}", root_pass, timeout=15)
            if rc_r != 0:
                return jsonify({
                    'success': True, 'restarted': False,
                    'message': f'Config sauvegardee mais restart echoue: {stderr_r}',
                    'backup': backup_path,
                })

            return jsonify({
                'success': True, 'restarted': True,
                'message': 'Configuration sauvegardee et agent redemarre.',
                'backup': backup_path,
            })
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/zabbix/backups', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_list_backups():
    """Liste les backups de configuration agent Zabbix sur un serveur."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    global_cfg = _get_global_config()
    agent_type = (global_cfg or {}).get('agent_type') or 'zabbix-agent2'
    config_path = _config_file_path(agent_type)
    config_dir = '/'.join(config_path.split('/')[:-1])
    filename = config_path.split('/')[-1]

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            out, _, rc = execute_as_root(client,
                f"LC_ALL=C ls -la {config_dir}/{filename}.bak.* 2>/dev/null || echo 'NONE'",
                root_pass, timeout=10)
            if 'NONE' in out or rc != 0:
                return jsonify({'success': True, 'backups': []})

            backups = []
            line_re = re.compile(r'(\S+)\s+(\d+)\s+\S+\s+\S+\s+(\d+)\s+(\S+\s+\d+\s+[\d:]+)\s+(.+)$')
            for line in out.strip().splitlines():
                m = line_re.search(line)
                if m:
                    fname = m.group(5).strip().split('/')[-1]
                    size = int(m.group(3))
                    date_str = m.group(4).strip()
                    backups.append({'filename': fname, 'size': size, 'date': date_str})

            return jsonify({
                'success': True,
                'backups': sorted(backups, key=lambda b: b['filename'], reverse=True),
            })
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/zabbix/restore', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def zabbix_restore_backup():
    """Restaure un backup de configuration agent Zabbix."""
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    backup_name = data.get('backup_name') or ''
    backup_name = backup_name.strip() if isinstance(backup_name, str) else ''
    if not backup_name or not _BACKUP_NAME_RE.fullmatch(backup_name):
        return jsonify({'success': False, 'message': 'Nom de backup invalide'}), 400

    global_cfg = _get_global_config()
    agent_type = (global_cfg or {}).get('agent_type') or 'zabbix-agent2'
    config_path = _config_file_path(agent_type)
    config_dir = '/'.join(config_path.split('/')[:-1])
    service_name = 'zabbix-agent2' if agent_type == 'zabbix-agent2' else 'zabbix-agent'

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            backup_path = f"{config_dir}/{backup_name}"

            # Verifier que le backup existe
            # ── REJET : la seule valeur qui vienne de la requete ────────────────────
            # `backup_path` = f"{config_dir}/{backup_name}" (:1396) et `backup_name` est
            # `data.get('backup_name')` — une entree. Elle est refusee par
            # `_BACKUP_NAME_RE.fullmatch` (:39, `^[\w.-]+\.bak\.\d{8}_\d{6}$`) AVANT
            # tout usage (:1383, :2256), et la garde DOMINE : elle rend 400 au lieu de
            # continuer.
            # ALLER-RETOUR mesure le 2026-09-09, contre le producteur de :603 :
            #   3 dates x 3 fichiers (1er janvier, 31 decembre 23:59:59, 29 fevrier
            #   bissextile) -> 9/9 ACCEPTES. Le validateur reconnait ce que le
            #   producteur ecrit. C'est le controle qui MANQUAIT a `ssh_audit.py`, ou un
            #   `\d{14}` refusait les 15 caracteres de `%Y%m%d_%H%M%S`.
            # CONTRE-EPREUVE, 10 formes hostiles, 10 refusees :
            #   `; id` · ` id` · `$(id)` · `` `id` `` · `../../etc/passwd`
            #   · `…/../../etc/shadow` · '' · `x.conf.bak.2026` (tronquee)
            #   · `…_003720\n`  <- refusee, et refusee TROIS fois independamment
            # ⚠ RECTIFICATION de ma propre premiere redaction : j'allais ecrire ici que
            # `fullmatch` FERME ce vecteur et que c'est celui de `routes/updates.py`.
            # C'est faux, et je l'ai mesure AVANT de le graver :
            #   `.strip()` (:1382, :2256) ramene `x…_003720\n` a `x…_003720`, qui est un
            #     nom VALIDE — le saut final n'arrivait donc jamais au regex ;
            #   `fullmatch` le refuserait de toute facon s'il arrivait ;
            #   un `\n` INTERNE est refuse par la classe `[\w.-]`, qui ne l'exprime pas.
            # Ce site n'a donc JAMAIS ete ouvert : la conversion `match`->`fullmatch` de
            # `c869144b` y etait de la defense en profondeur, pas un correctif. Le
            # rapprochement avec `routes/updates.py` aurait ete une ALARME FAUSSE gravee
            # dans un commentaire permanent — la ou l'origine, elle, n'avait ni `.strip()`
            # ni classe couvrant toute la chaine.
            # La classe `[\w.-]` n'exprime ni `/`, ni espace, ni `;`, ni `$`, ni
            # backtick : le rejet n'est pas une liste noire, c'est un alphabet.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, _, rc = execute_as_root(client, f"test -f {backup_path}", root_pass, timeout=5)
            if rc != 0:
                return jsonify({'success': False, 'message': f'Backup introuvable: {backup_name}'}), 404

            # Backup current avant restore
            _backup_agent_config(client, root_pass, config_path)

            # Restore
            # `backup_name` — entree, rejetee par `_BACKUP_NAME_RE.fullmatch` (:39), cf. :1399. `config_path` litteral.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr, rc = execute_as_root(client, f"cp {backup_path} {config_path}", root_pass)
            if rc != 0:
                return jsonify({'success': False, 'message': f'Restauration echouee: {stderr}'}), 500

            # Restart
            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr_r, rc_r = execute_as_root(
                client, f"systemctl restart {service_name}", root_pass, timeout=15)
            if rc_r != 0:
                return jsonify({
                    'success': True, 'restarted': False,
                    'message': f'Backup {backup_name} restaure mais restart echoue: {stderr_r}',
                })

            return jsonify({'success': True, 'restarted': True,
                            'message': f'Backup {backup_name} restaure et agent redemarre.'})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


# ── Routes : Overrides ───────────────────────────────────────────────────────

@bp.route('/supervision/overrides/<int:machine_id>', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def get_overrides(machine_id):
    """Liste les overrides de configuration pour une machine."""
    try:
        overrides = _get_overrides(machine_id)
        return jsonify({'success': True, 'overrides': overrides})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/overrides/<int:machine_id>', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@threaded_route
def save_overrides(machine_id):
    """Sauvegarde les overrides de configuration pour une machine."""
    data = request.get_json(silent=True) or {}
    overrides = data.get('overrides', {})

    # UN REFUS SILENCIEUX N'EST PAS UN REFUS. Avant ce correctif, un nom de
    # parametre invalide etait simplement saute : l'appelant recevait
    # « Overrides sauvegardes » et croyait avoir enregistre ce qu'il venait
    # d'ecrire. Les entrees refusees sont desormais NOMMEES dans la reponse.
    refuses = []
    retenus = {}
    for param, value in overrides.items():
        texte = str(value)
        if not _SAFE_PARAM_RE.fullmatch(str(param)):
            refuses.append({'param': str(param)[:100], 'raison': 'nom invalide'})
            continue
        if not _SAFE_VALUE_RE.fullmatch(texte):
            # Le cas mesure : un saut de ligne dans la valeur produisait une
            # directive autonome dans le fichier de configuration (E-85).
            refuses.append({'param': str(param)[:100],
                            'raison': 'valeur multiligne ou avec un caractere de controle'})
            continue
        retenus[str(param)] = texte

    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            # Supprimer les anciens
            cur.execute("DELETE FROM supervision_overrides WHERE machine_id = %s", (machine_id,))
            # Inserer les nouveaux
            for param, texte in retenus.items():
                cur.execute(
                    "INSERT INTO supervision_overrides (machine_id, param_name, param_value) "
                    "VALUES (%s, %s, %s)", (machine_id, param, texte))
            conn.commit()

        if refuses:
            return jsonify({
                'success': True, 'saved': len(retenus), 'rejected': refuses,
                'message': f'{len(retenus)} override(s) enregistre(s), {len(refuses)} refuse(s).',
            })

        return jsonify({'success': True, 'saved': len(retenus), 'rejected': [],
                        'message': 'Overrides sauvegardes'})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


# ── Routes : Liste des machines ──────────────────────────────────────────────

@bp.route('/supervision/machines', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def list_machines():
    """Liste des machines avec statut agent Zabbix."""
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute("""
                SELECT m.id, m.name, m.ip, m.port, m.environment, m.network_type,
                       m.zabbix_agent_version, m.online_status, m.linux_version
                FROM machines m
                WHERE m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived'
                ORDER BY m.name
            """)
            machines = cur.fetchall()
        return jsonify({'success': True, 'machines': machines})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/agents', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def get_all_agents():
    """Retourne tous les agents installes, groupes par machine_id."""
    try:
        agents = _get_machine_agents()
        # Convertir les cles int en str pour JSON
        return jsonify({'success': True, 'agents': {str(k): v for k, v in agents.items()}})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/agents/<int:machine_id>', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def get_machine_agents_route(machine_id):
    """Retourne les agents installes sur une machine."""
    try:
        agents = _get_machine_agents(machine_id)
        return jsonify({'success': True, 'agents': agents.get(machine_id, {})})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


# ══════════════════════════════════════════════════════════════════════════════
# Releve du parc en tache de fond
#
# POURQUOI CETTE ROUTE EXISTE. Le releve de parc n'existait que dans le
# navigateur : `scanAllAgents` (supervision/js/main.js) bouclait sur toutes les
# machines x 4 plateformes et lancait TOUTES les requetes en parallele, chacune
# ouvrant sa propre session SSH. Mesure sur le parc courant : 3 machines = 12
# sessions simultanees, sans etalement ni plafond ni file. Chaque requete etant
# `@threaded_route`, la rafale se payait sur le pool PARTAGE par toutes les
# routes — exactement ce que son propre commentaire interdit :
#
#     « les operations longues de parc (ex. /ssh-audit/scan-all) doivent elles
#       passer en tache de fond (centre de taches), jamais monopoliser ce pool »
#
# C'est le sinistre du fix v1.37.13 (504 en cascade sur toute l'interface).
# `ssh-audit` a ete corrige dans cette vague ; `supervision/` avait ete oublie.
#
# CE QUE LE PASSAGE EN TACHE DE FOND CHANGE VRAIMENT :
#   - la reponse HTTP est immediate (`{queued, task_id}`), plus aucune connexion
#     tenue ouverte pendant le balayage ;
#   - le balayage est SEQUENTIEL dans un unique thread demon : il ne consomme
#     AUCUN slot du pool partage, donc le reste du portail ne ralentit pas ;
#   - **une seule session SSH par machine** sert les quatre releves, au lieu
#     d'une par plateforme : 3 sessions au lieu de 12 sur le parc courant.
#
# Motif aligne sur `/ssh-audit/scan-all` (routes/ssh_audit.py), y compris le
# helper de creation de thread isole : il reste patchable en test SANS stubber
# `threading.Thread` globalement, ce qui interbloquerait le ThreadPoolExecutor
# de `@threaded_route` (il en depend pour creer ses workers).
#
# CE QUE CETTE ROUTE N'ENVOIE PAS, DELIBEREMENT. `/ssh-audit/scan-all` appelle
# `notify_subscribed` pour chaque machine auditee. Un releve de version n'est ni
# une alerte ni un verdict : aucune notification n'est emise ici. Un effet
# sortant ne se defait pas, et il n'y a rien a signaler a personne quand on
# constate qu'un agent est en 7.0.
# ══════════════════════════════════════════════════════════════════════════════

SCAN_ALL_PLATEFORMES = ('zabbix', 'centreon', 'prometheus', 'telegraf')

# Audit n°2, L2-06 : la troisieme issue d'une sonde, « je ne sais pas ». Une
# valeur distincte de `None` (absent, verdict) et de toute version (present) :
# un objet, qu'aucune sortie distante ne peut reproduire.
SONDE_INDETERMINEE = object()


def _releve_agents_machine(row, platforms):
    """Releve les versions d'agent d'UNE machine, en UNE session SSH.

    Retourne {plateforme: version | None | SONDE_INDETERMINEE}. La commande est celle de
    AGENT_REGISTRY, identique a celle des routes par machine : une lecture pure
    (`command -v <binaire> && <binaire> -V | head -1 || echo 'NOT_INSTALLED'`).
    Rien n'installe, rien n'ecrit, rien ne redemarre.

    Note : `execute_as_root` est conserve tel quel. Lire un numero de version
    n'exige aucun privilege (defaut declare en PARITE.md E-78), mais changer le
    niveau de privilege d'une commande distante est un changement de droits — il
    ne se fait pas au detour d'un portage, et une lecture qui echouerait sans
    root produirait un ecart de comportement avec les routes par machine.
    """
    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    trouve = {}
    with ssh_session(ip, port, ssh_user, ssh_pass,
                     logger=logger, service_account=svc_account) as client:
        for plateforme in platforms:
            agent_info = AGENT_REGISTRY.get(plateforme)
            if not agent_info:
                continue
            out, _, rc = execute_as_root(
                client, agent_info['version_cmd'], root_pass, timeout=15)
            out = (out or '').strip()
            # Audit n°2, L2-06 : le code retour etait JETE et une sortie vide
            # lue comme une absence ; `_run_scan_all_background` effacait alors
            # l'inventaire sur un sudo refuse ou un delai depasse. La regle est
            # desormais celle des routes par machine (`_sonde_concluante`).
            if not _sonde_concluante(rc, out):
                trouve[plateforme] = SONDE_INDETERMINEE
                continue
            if 'NOT_INSTALLED' in out:
                trouve[plateforme] = None
                continue
            match = re.search(r'(\d+\.\d+[\.\d]*)', out)
            trouve[plateforme] = match.group(1) if match else out[:30]
    return trouve


def _run_scan_all_background(machines, platforms, task_id):
    """Releve le parc en ARRIERE-PLAN. Ne touche jamais au contexte de requete.

    SEQUENTIEL par construction : une machine apres l'autre. C'est ce qui
    remplace la rafale du navigateur — et c'est aussi ce qui rend la
    progression lisible dans le centre de taches.
    """
    from task_tracker import update_task
    total = max(1, len(machines))
    ok, absents, erreurs = 0, 0, []

    for idx, row in enumerate(machines, start=1):
        nom = row.get('name') or row['id']
        try:
            trouve = _releve_agents_machine(row, platforms)
            for plateforme, version in trouve.items():
                # Meme regle que les routes par machine (`_sonde_concluante`) :
                # un agent dont l'absence est CONSTATEE disparait de
                # l'inventaire (desinstallations faites hors du portail) ; une
                # sonde non concluante ne touche a rien et compte en erreur.
                if version is SONDE_INDETERMINEE:
                    logger.warning("[supervision/scan-all] sonde non concluante "
                                   "machine #%s plateforme %s : inventaire inchange",
                                   row['id'], plateforme)
                    erreurs.append({'machine_id': row['id'], 'platform': plateforme,
                                    'error': 'sonde non concluante'})
                elif version:
                    _upsert_agent(row['id'], plateforme, version)
                    ok += 1
                else:
                    _remove_agent(row['id'], plateforme)
                    absents += 1
        except Exception as e:
            logger.error("[supervision/scan-all] machine #%s: %s", row['id'], e)
            erreurs.append({'machine_id': row['id'], 'error': str(e)})
        finally:
            update_task(task_id, progress=int(idx * 100 / total),
                        detail=f"{idx}/{len(machines)} - {nom} "
                               f"({ok} agent(s), {absents} absent(s), "
                               f"{len(erreurs)} erreur(s))")

    detail = (f"{ok} agent(s) releve(s), {absents} absent(s), "
              f"{len(erreurs)} erreur(s) sur {len(machines)} machine(s)")
    update_task(task_id,
                status='error' if erreurs and not ok else 'success',
                progress=100, detail=detail, finished=True)
    logger.info("[supervision/scan-all] termine : %s", detail)


def _spawn_scan_all_thread(machines, platforms, task_id):
    """Cree et demarre le thread demon du releve de parc.

    Isole dans un helper pour rester patchable en test SANS stubber
    `threading.Thread` globalement : le ThreadPoolExecutor de `@threaded_route`
    en depend pour creer ses workers, et le stubber globalement interbloque le
    pool."""
    t = threading.Thread(target=_run_scan_all_background,
                         args=(machines, platforms, task_id), daemon=True)
    t.start()
    return t


@bp.route('/supervision/scan-all', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def supervision_scan_all():
    """Releve les agents de supervision du parc, en tache de fond.

    Corps (tout est optionnel) :
      machine_ids : liste explicite de machines. ABSENT = tout le parc non
                    archive. Une portee explicite est ce qui permet de mesurer
                    cette route sans balayer le parc entier — et donc sans
                    joindre une machine de production.
      platforms   : liste de plateformes. ABSENT = les quatre.

    Reponse IMMEDIATE : {queued, background, task_id}. La progression se lit
    dans le centre de taches (`/tasks/list`), les resultats dans
    `GET /supervision/agents`.

    LE GARDE D'ACCES AUX MACHINES A BESOIN D'UN OBJET. `@require_machine_access`
    lit `machine_id`/`machine_ids` dans le corps et fail-close sur tout id
    refuse — mais quand le corps n'en porte AUCUN, sa liste est vide, donc rien
    n'est refuse : sur une route de parc, il aurait l'apparence d'un garde sans
    en etre un. Le parc implicite est donc filtre ICI, par `check_machine_access`
    machine par machine. Aujourd'hui ce filtre ne retire rien — la route exige
    deja le role 2, et `check_machine_access` rend True des le role 2 — et c'est
    dit plutot que sous-entendu : il est en place pour que le jour ou cette
    route s'ouvrirait plus bas, le parc implicite soit garde comme la liste
    explicite.
    """
    data = request.get_json(silent=True) or {}

    plateformes_demandees = data.get('platforms')
    if isinstance(plateformes_demandees, list) and plateformes_demandees:
        platforms = [p for p in plateformes_demandees if p in SCAN_ALL_PLATEFORMES]
        if not platforms:
            return jsonify({'success': False, 'message': 'Aucune plateforme connue'}), 400
    else:
        platforms = list(SCAN_ALL_PLATEFORMES)

    portee = data.get('machine_ids')
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            if isinstance(portee, list) and portee:
                try:
                    ids = [validate_machine_id(m) for m in portee]
                except ValueError as e:
                    return jsonify({'success': False, 'message': str(e)}), 400
                trous = ','.join(['%s'] * len(ids))
                cur.execute(
                    "SELECT id, name, ip, port, user, password, root_password, "
                    "service_account_deployed FROM machines "
                    f"WHERE id IN ({trous}) "
                    "AND (lifecycle_status IS NULL OR lifecycle_status != 'archived') "
                    "ORDER BY name", tuple(ids))
            else:
                cur.execute(
                    "SELECT id, name, ip, port, user, password, root_password, "
                    "service_account_deployed FROM machines "
                    "WHERE lifecycle_status IS NULL OR lifecycle_status != 'archived' "
                    "ORDER BY name")
            machines = cur.fetchall()
    except Exception as e:
        logger.error("[supervision/scan-all] BDD: %s", e)
        return erreur_interne(e)

    # Le parc IMPLICITE est filtre ici : voir la docstring.
    machines = [m for m in machines if check_machine_access(m['id'])]

    if not machines:
        return jsonify({'success': True, 'queued': 0, 'background': True,
                        'task_id': None, 'message': 'Aucune machine a relever'})

    from task_tracker import create_task
    try:
        cree_par = get_current_user()[0] or None   # FRT-8 : identite resolue
    except (TypeError, ValueError):
        cree_par = None
    task_id = create_task(
        'supervision_scan',
        f'Releve des agents de supervision ({len(machines)} machine(s), '
        f'{len(platforms)} plateforme(s))',
        created_by=cree_par)

    _spawn_scan_all_thread(machines, platforms, task_id)

    return jsonify({'success': True, 'queued': len(machines),
                    'platforms': platforms, 'background': True,
                    'task_id': task_id})


# ══════════════════════════════════════════════════════════════════════════════
# Routes generiques multi-agent (Centreon, Prometheus, Telegraf)
# ══════════════════════════════════════════════════════════════════════════════

def _validate_platform(platform):
    """Valide que la plateforme est supportee (hors zabbix qui a ses propres routes)."""
    if platform not in ('centreon', 'prometheus', 'telegraf'):
        return jsonify({'success': False, 'message': f'Plateforme inconnue: {platform}'}), 400
    return None


@bp.route('/supervision/<platform>/deploy', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_deploy(platform):
    """Deploie un agent (Centreon/Prometheus/Telegraf) sur une ou plusieurs machines."""
    if platform == 'zabbix':
        return zabbix_deploy()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        mid = data.get('machine_id')
        if mid:
            machine_ids = [mid]
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    global_cfg = _get_global_config(platform)
    agent_info = AGENT_REGISTRY[platform]
    service_name = agent_info['service']
    config_path = agent_info['config_path']

    def generate():
        for machine_id in machine_ids:
            try:
                row, merr = _resolve_machine(machine_id)
                if merr:
                    yield f"ERROR_MACHINE::{machine_id}::Machine introuvable.\n"
                    continue

                machine_name = row['name']
                yield f"START_MACHINE::{machine_id}::Deploiement {platform} sur {machine_name}.\n"

                ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
                linux_version = row.get('linux_version') or ''

                if 'Debian' not in linux_version and 'Ubuntu' not in linux_version:
                    yield f"ERROR_MACHINE::{machine_id}::OS non supporte: {linux_version}\n"
                    continue

                install_cmds = _get_install_commands(platform, global_cfg, linux_version)

                echecs = []

                # Audit n°2, L2-21 : la configuration est fabriquee AVANT toute
                # session. Une valeur refusee (`ConfigurationInvalide`) arrete
                # la machine avant l'installation, au lieu de laisser un agent
                # installe sans son fichier.
                config_content = None
                if global_cfg:
                    overrides = _get_overrides(machine_id)
                    config_content = _build_agent_config_content(platform, global_cfg, row, overrides)

                with ssh_session(ip, port, ssh_user, ssh_pass,
                                 logger=logger, service_account=svc_account) as client:
                    for rang, cmd in enumerate(install_cmds, 1):
                        rc_inst = yield from execute_as_root_stream(
                            client, cmd, root_pass, logger=logger)
                        echecs += _echec(f"installation, commande {rang}", rc_inst)

                    if global_cfg:
                        if config_content:
                            config_dir = '/'.join(config_path.split('/')[:-1])
                            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
                            # nosemgrep: rw-shell-fstring-execute-as-root
                            _, _, rc_dir = execute_as_root(client, f"mkdir -p {config_dir}", root_pass)
                            echecs += _echec("creation du repertoire de configuration", rc_dir)
                            _backup_agent_config(client, root_pass, config_path)
                            # Le contenu passe par `base64` : c'est ce qui empeche une
                            # valeur d'override d'atteindre le shell distant. Voir la note
                            # longue sur `_write_config_stream`. Ne pas remplacer par un
                            # `printf` direct.
                            b64 = base64.b64encode(config_content.encode('utf-8')).decode('ascii')
                            _, _, rc_cfg = execute_as_root(client,
                                f"printf '%s' '{b64}' | base64 -d > {config_path}", root_pass)
                            echecs += _echec("ecriture de la configuration", rc_cfg)
                            if rc_cfg == 0:
                                yield f"INFO: Configuration deployee dans {config_path}\n"

                    # Les lignes supplementaires sont DEJA dans le contenu ecrit
                    # (`_build_agent_config_content`) : les ajouter ici les
                    # doublait.
                    rc_svc = yield from execute_as_root_stream(client,
                        f"systemctl restart {service_name} && systemctl enable {service_name}",
                        root_pass, logger=logger)
                    echecs += _echec("redemarrage du service", rc_svc)

                yield from _conclut_geste(
                    machine_id, machine_name, f"Deploiement {platform}", echecs,
                    lambda: _upsert_agent(machine_id, platform, config_deployed=True))

            except Exception as e:
                yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


@bp.route('/supervision/<platform>/version', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : aligne sur les autres routes supervision (admin)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_version(platform):
    """Detecte la version d'un agent installe."""
    if platform == 'zabbix':
        return zabbix_version()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    agent_info = AGENT_REGISTRY[platform]
    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            out, _, rc = execute_as_root(client, agent_info['version_cmd'], root_pass, timeout=15)
            out = out.strip()
            # E-184, meme garde que `zabbix_version`.
            if not _sonde_concluante(rc, out):
                logger.warning(
                    "[supervision/%s/version] sonde NON CONCLUANTE sur machine_id=%s "
                    "(code=%s, sortie vide=%s) — l'inventaire n'est PAS modifie",
                    platform, row['id'], rc, not out)
                return jsonify({
                    'success': False,
                    'concluante': False,
                    'message': "Sonde non concluante : la version n'a pas pu etre lue. "
                               "L'inventaire n'a pas ete modifie.",
                    'version': None,
                    'platform': platform,
                    'machine_id': row['id'],
                })
            if 'NOT_INSTALLED' in out:
                version_str = None
            else:
                match = re.search(r'(\d+\.\d+[\.\d]*)', out)
                version_str = match.group(1) if match else out[:30]

        if version_str:
            _upsert_agent(row['id'], platform, version_str)
        else:
            _remove_agent(row['id'], platform)

        return jsonify({
            'success': True, 'concluante': True, 'version': version_str,
            'platform': platform, 'machine_id': row['id'],
        })
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/<platform>/uninstall', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_uninstall(platform):
    """Desinstalle un agent."""
    if platform == 'zabbix':
        return zabbix_uninstall()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    machine_name = row['name']
    machine_id = row['id']
    agent_info = AGENT_REGISTRY[platform]
    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)

    def generate():
        try:
            yield f"START_MACHINE::{machine_id}::Desinstallation {platform} sur {machine_name}.\n"
            with ssh_session(ip, port, ssh_user, ssh_pass,
                             logger=logger, service_account=svc_account) as client:
                code = yield from execute_as_root_stream(
                    client, agent_info['uninstall_cmd'], root_pass, logger=logger)
            yield from _conclut_desinstallation(machine_id, platform, machine_name, code)
        except Exception as e:
            yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


@bp.route('/supervision/<platform>/reconfigure', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_reconfigure(platform):
    """Reconfigure un agent sans reinstaller."""
    if platform == 'zabbix':
        return zabbix_reconfigure()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        mid = data.get('machine_id')
        if mid:
            machine_ids = [mid]
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    global_cfg = _get_global_config(platform)
    agent_info = AGENT_REGISTRY[platform]
    config_path = agent_info['config_path']
    service_name = agent_info['service']

    def generate():
        for machine_id in machine_ids:
            try:
                row, merr = _resolve_machine(machine_id)
                if merr:
                    yield f"ERROR_MACHINE::{machine_id}::Machine introuvable.\n"
                    continue
                machine_name = row['name']
                yield f"START_MACHINE::{machine_id}::Reconfiguration {platform} sur {machine_name}.\n"
                ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)

                echecs = []

                with ssh_session(ip, port, ssh_user, ssh_pass,
                                 logger=logger, service_account=svc_account) as client:
                    _backup_agent_config(client, root_pass, config_path)

                    # « Reconfigurer » sans configuration a ecrire n'est pas une
                    # reconfiguration reussie : c'est une reconfiguration qui
                    # n'a pas eu lieu. Sans configuration globale, ou avec un
                    # contenu vide, l'ancienne version redemarrait le service et
                    # annoncait « reussie » sans avoir touche un octet.
                    config_content = None
                    if global_cfg:
                        overrides = _get_overrides(machine_id)
                        config_content = _build_agent_config_content(platform, global_cfg, row, overrides)

                    if not config_content:
                        yield (f"ERROR_MACHINE::{machine_id}::Reconfiguration {platform} "
                               f"impossible sur {machine_name} : aucune configuration a "
                               f"ecrire (configuration globale absente ou vide). Rien n'a "
                               f"ete modifie.\n")
                        continue

                    # Le contenu passe par `base64` : c'est ce qui empeche une
                    # valeur d'override d'atteindre le shell distant. Voir la note
                    # longue sur `_write_config_stream`. Ne pas remplacer par un
                    # `printf` direct.
                    b64 = base64.b64encode(config_content.encode('utf-8')).decode('ascii')
                    _, _, rc_cfg = execute_as_root(client,
                        f"printf '%s' '{b64}' | base64 -d > {config_path}", root_pass)
                    echecs += _echec("ecriture de la configuration", rc_cfg)
                    if rc_cfg == 0:
                        yield f"INFO: Configuration mise a jour.\n"

                    rc_svc = yield from execute_as_root_stream(client,
                        f"systemctl restart {service_name}", root_pass, logger=logger)
                    echecs += _echec("redemarrage du service", rc_svc)

                yield from _conclut_geste(machine_id, machine_name,
                                          f"Reconfiguration {platform}", echecs)
            except Exception as e:
                yield f"ERROR_MACHINE::{machine_id}::Exception: {_cause_affichable(e, 'machine #' + str(machine_id))}\n"

    return Response(generate(), mimetype='text/plain')


@bp.route('/supervision/<platform>/config/read', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_config_read(platform):
    """Lit le fichier de config d'un agent distant."""
    if platform == 'zabbix':
        return zabbix_config_read()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    config_path = AGENT_REGISTRY[platform]['config_path']
    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            out, _, rc = execute_as_root(client,
                f"cat {config_path} 2>/dev/null || echo 'FILE_NOT_FOUND'", root_pass, timeout=15)
            if 'FILE_NOT_FOUND' in out:
                return jsonify({'success': False, 'message': f'{config_path} introuvable'}), 404
            return jsonify({'success': True, 'config': out, 'path': config_path})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/<platform>/config/save', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_config_save(platform):
    """Sauvegarde le fichier de config d'un agent distant.

    CORRECTIF v1.37.40 — CETTE ROUTE ANNONCAIT UNE REUSSITE QU'ELLE N'AVAIT PAS
    VERIFIEE. Mesure du 2026-08-22 sur Test-Server-Debian : un POST vers
    `/etc/telegraf/`, repertoire INEXISTANT, rendait
    `200 {"success": true, "message": "Config telegraf sauvegardee et agent
    redemarre."}` — rien n'avait ete ecrit, aucun agent redemarre. Les TROIS
    codes de retour etaient jetes : celui de la sauvegarde, celui de l'ecriture,
    celui du redemarrage. Cela valait pour Centreon, Prometheus et Telegraf, soit
    trois des quatre plateformes de la page ; seule `zabbix_config_save` disait la
    verite (voir docs/migration/PARITE.md, E-83).

    Alignee desormais sur elle, protection par protection :
      - l'ecriture qui echoue rend 500 ET restaure la sauvegarde ;
      - le redemarrage n'est pas meme TENTE si l'ecriture a echoue ;
      - un redemarrage qui echoue est un TROISIEME cas : la configuration EST
        ecrite, l'agent ne tourne pas, et la reponse le dit.

    `restarted` est un BOOLEEN, ajoute aux quatre routes de ce chemin : un client
    n'a pas a deviner l'issue en analysant une phrase francaise. Ajout ADDITIF —
    aucune valeur existante ne change.

    `_backup_agent_config` distingue desormais « rien a sauvegarder » de
    « sauvegarde echouee » (if/then/else, correctif v1.37.44) : la mention qui
    figurait ici d'un `test -f X && cp X Y || echo NO_FILE` non corrige etait
    perimee (audit n°2, L2-28).
    """
    if platform == 'zabbix':
        return zabbix_config_save()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    new_config = data.get('config', '')
    if not isinstance(new_config, str):
        return jsonify({'success': False, 'message': 'config doit etre un texte'}), 400
    if not new_config.strip():
        return jsonify({'success': False, 'message': 'Configuration vide'}), 400

    agent_info = AGENT_REGISTRY[platform]
    config_path = agent_info['config_path']
    service_name = agent_info['service']

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            backup_path = _backup_agent_config(client, root_pass, config_path)

            new_config = new_config.replace('\r\n', '\n').replace('\r', '\n')
            b64 = base64.b64encode(new_config.encode('utf-8')).decode('ascii')
            _, stderr, rc = execute_as_root(
                client, f"printf '%s' '{b64}' | base64 -d > {config_path}",
                root_pass, logger=logger)
            if rc != 0:
                # Meme repli que la route Zabbix : on remet la version d'avant.
                if backup_path:
                    # `backup_path` — calcule par le serveur (`_backup_agent_config`:603), cf. :1298.
                    # nosemgrep: rw-shell-fstring-execute-as-root
                    execute_as_root(client, f"cp {backup_path} {config_path}", root_pass)
                return jsonify({'success': False, 'restarted': False,
                                'message': f'Ecriture echouee: {stderr}'}), 500

            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr_r, rc_r = execute_as_root(
                client, f"systemctl restart {service_name}", root_pass, timeout=15)
            if rc_r != 0:
                return jsonify({
                    'success': True, 'restarted': False,
                    'message': f'Config {platform} sauvegardee mais restart echoue: {stderr_r}',
                    'backup': backup_path,
                })

            return jsonify({
                'success': True, 'restarted': True,
                'message': f'Config {platform} sauvegardee et agent redemarre.',
                'backup': backup_path,
            })
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/<platform>/backups', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_backups(platform):
    """Liste les backups de config d'un agent."""
    if platform == 'zabbix':
        return zabbix_list_backups()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    config_path = AGENT_REGISTRY[platform]['config_path']
    config_dir = '/'.join(config_path.split('/')[:-1])
    filename = config_path.split('/')[-1]

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            out, _, rc = execute_as_root(client,
                f"LC_ALL=C ls -la {config_dir}/{filename}.bak.* 2>/dev/null || echo 'NONE'",
                root_pass, timeout=10)
            if 'NONE' in out or rc != 0:
                return jsonify({'success': True, 'backups': []})
            backups = []
            line_re = re.compile(r'(\S+)\s+(\d+)\s+\S+\s+\S+\s+(\d+)\s+(\S+\s+\d+\s+[\d:]+)\s+(.+)$')
            for line in out.strip().splitlines():
                m = line_re.search(line)
                if m:
                    fname = m.group(5).strip().split('/')[-1]
                    backups.append({'filename': fname, 'size': int(m.group(3)), 'date': m.group(4).strip()})
            return jsonify({'success': True, 'backups': sorted(backups, key=lambda b: b['filename'], reverse=True)})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/<platform>/restore', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@require_machine_access
@threaded_route
def generic_restore(platform):
    """Restaure un backup de config agent."""
    if platform == 'zabbix':
        return zabbix_restore_backup()
    err = _validate_platform(platform)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    row, merr = _resolve_machine(data.get('machine_id'))
    if merr:
        return merr

    backup_name = data.get('backup_name') or ''
    backup_name = backup_name.strip() if isinstance(backup_name, str) else ''
    if not backup_name or not _BACKUP_NAME_RE.fullmatch(backup_name):
        return jsonify({'success': False, 'message': 'Nom de backup invalide'}), 400

    agent_info = AGENT_REGISTRY[platform]
    config_path = agent_info['config_path']
    config_dir = '/'.join(config_path.split('/')[:-1])
    service_name = agent_info['service']

    ip, port, ssh_user, ssh_pass, root_pass, svc_account = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, ssh_user, ssh_pass,
                         logger=logger, service_account=svc_account) as client:
            backup_path = f"{config_dir}/{backup_name}"
            # `backup_name` — entree, rejetee par `_BACKUP_NAME_RE.fullmatch` (:39), cf. :1399. `config_path` litteral.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, _, rc = execute_as_root(client, f"test -f {backup_path}", root_pass, timeout=5)
            if rc != 0:
                return jsonify({'success': False, 'message': f'Backup introuvable: {backup_name}'}), 404
            _backup_agent_config(client, root_pass, config_path)

            # `backup_name` — entree, rejetee par `_BACKUP_NAME_RE.fullmatch` (:39), cf. :1399. `config_path` litteral.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr, rc = execute_as_root(
                client, f"cp {backup_path} {config_path}", root_pass, logger=logger)
            if rc != 0:
                return jsonify({'success': False, 'restarted': False,
                                'message': f'Restauration echouee: {stderr}'}), 500

            # `config_path` / `config_dir` / `filename` / `service_name` — catalogue litteral `AGENT_REGISTRY:125`, cf. :1250.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, stderr_r, rc_r = execute_as_root(
                client, f"systemctl restart {service_name}", root_pass, timeout=15)
            if rc_r != 0:
                return jsonify({
                    'success': True, 'restarted': False,
                    'message': f'Backup {backup_name} restaure mais restart echoue: {stderr_r}',
                })

            return jsonify({'success': True, 'restarted': True,
                            'message': f'Backup {backup_name} restaure et {service_name} redemarre.'})
    except Exception as e:
        logger.error("[supervision] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/config/<platform>', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
def get_platform_config(platform):
    """Recupere la configuration globale pour une plateforme specifique."""
    if platform not in _VALID_PLATFORMS:
        return jsonify({'success': False, 'message': 'Plateforme inconnue'}), 400
    try:
        cfg = _get_global_config(platform)
        if not cfg:
            return jsonify({'success': True, 'config': None})
        result = dict(cfg)
        if result.get('tls_psk_value'):
            result['tls_psk_value'] = '********'
        if result.get('telegraf_output_token'):
            result['telegraf_output_token'] = '********'
        if result.get('updated_at'):
            result['updated_at'] = str(result['updated_at'])
        return jsonify({'success': True, 'config': result})
    except Exception as e:
        return erreur_interne(e)


@bp.route('/supervision/config/<platform>', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_supervision')
@threaded_route
def save_platform_config(platform):
    """Sauvegarde la configuration globale pour une plateforme specifique."""
    if platform not in _VALID_PLATFORMS:
        return jsonify({'success': False, 'message': 'Plateforme inconnue'}), 400
    if platform == 'zabbix':
        return save_config()

    data = request.get_json(silent=True) or {}
    user_id, _ = get_current_user()

    # Audit n°2, L2-21 / L2-23 : les champs qui finissent dans le fichier de
    # l'agent sont valides a l'ecriture (la generation les revalide), et le
    # port est un entier borne au lieu d'un `int()` hors `try` (500 HTML).
    champs_generes = {c: data.get(c) for c in (
        'hostname_pattern', 'centreon_host', 'prometheus_listen', 'prometheus_collectors',
        'telegraf_output_url', 'telegraf_output_org', 'telegraf_output_bucket',
        'telegraf_inputs')}
    invalides = _champs_generes_invalides(champs_generes)
    centreon_port = _port_ou_none(data.get('centreon_port'), 4317)
    if centreon_port is None:
        invalides.append('centreon_port')
    tls_insecure = data.get('centreon_tls_insecure')
    if tls_insecure is not None and tls_insecure not in (True, False, 0, 1):
        invalides.append('centreon_tls_insecure')
    if invalides:
        return jsonify({'success': False,
                        'message': 'Valeur invalide : ' + ', '.join(sorted(invalides))}), 400
    # Absent = valeur en base conservee (`COALESCE`) : le portail, qui ne
    # transmet pas encore ce choix, ne le remet pas a zero.
    tls_insecure = None if tls_insecure is None else int(bool(tls_insecure))

    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT id FROM supervision_config WHERE platform = %s LIMIT 1", (platform,))
            existing = cur.fetchone()

            # Chiffre (le commentaire le promettait depuis l'origine, le code ne le
            # faisait pas — audit 2026-10-13, M-5). `None` garde l'existant.
            from encryption import Encryption
            telegraf_token = _chiffre_token_telegraf(data.get('telegraf_output_token', ''), Encryption())

            if existing:
                cur.execute("""
                    UPDATE supervision_config SET
                        hostname_pattern = %s, extra_config = %s,
                        centreon_host = %s, centreon_port = %s,
                        centreon_tls_insecure = COALESCE(%s, centreon_tls_insecure),
                        prometheus_listen = %s, prometheus_collectors = %s,
                        telegraf_output_url = %s, telegraf_output_token = COALESCE(%s, telegraf_output_token),
                        telegraf_output_org = %s, telegraf_output_bucket = %s,
                        telegraf_inputs = %s, updated_by = %s
                    WHERE id = %s
                """, (
                    data.get('hostname_pattern') or '{machine.name}',
                    data.get('extra_config') or None,
                    data.get('centreon_host') or None,
                    centreon_port,
                    tls_insecure,
                    data.get('prometheus_listen') or ':9100',
                    data.get('prometheus_collectors') or None,
                    data.get('telegraf_output_url') or None,
                    telegraf_token,
                    data.get('telegraf_output_org') or None,
                    data.get('telegraf_output_bucket') or None,
                    data.get('telegraf_inputs') or None,
                    user_id, existing['id'],
                ))
            else:
                cur.execute("""
                    INSERT INTO supervision_config (
                        platform, hostname_pattern, extra_config,
                        centreon_host, centreon_port, centreon_tls_insecure,
                        prometheus_listen, prometheus_collectors,
                        telegraf_output_url, telegraf_output_token,
                        telegraf_output_org, telegraf_output_bucket,
                        telegraf_inputs, updated_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (
                    platform,
                    data.get('hostname_pattern') or '{machine.name}',
                    data.get('extra_config') or None,
                    data.get('centreon_host') or None,
                    centreon_port,
                    tls_insecure or 0,
                    data.get('prometheus_listen') or ':9100',
                    data.get('prometheus_collectors') or None,
                    data.get('telegraf_output_url') or None,
                    telegraf_token,
                    data.get('telegraf_output_org') or None,
                    data.get('telegraf_output_bucket') or None,
                    data.get('telegraf_inputs') or None,
                    user_id,
                ))
            conn.commit()
        return jsonify({'success': True, 'message': f'Configuration {platform} sauvegardee'})
    except Exception as e:
        logger.error("[supervision/config/%s POST] %s", platform, e)
        return erreur_interne(e)

# Routes Profils de supervision (catalogue metadata)
# Appendues a la fin de supervision.py
_PROFILE_NAME_RE = re.compile(r'^[A-Za-z][A-Za-z0-9_-]{0,99}$')


def _profile_fields(data):
    non_textuels = _champs_non_textuels(data, ('name', 'platform', 'description', 'notes'))
    if non_textuels:
        return None, 'Valeur invalide : ' + ', '.join(non_textuels)
    # `0` valait « absent » (`if data.get('listen_port')`) : conserve.
    brut = data.get('listen_port')
    listen_port = None if brut in (None, '', 0) else _port_ou_none(brut, None)
    if brut not in (None, '', 0) and listen_port is None:
        return None, 'Valeur invalide : listen_port'
    name = (data.get('name') or '').strip()
    if not _PROFILE_NAME_RE.fullmatch(name):
        return None, 'Nom de profil invalide (alphanumerique, _, -, commence par lettre).'
    platform = (data.get('platform') or 'zabbix').strip()
    if platform not in _VALID_PLATFORMS:
        return None, f'Plateforme invalide : {platform}'
    # SEC-PY-2 : ces champs finissent dans le fichier de l'agent
    # (`_build_config_lines`). `description` et `notes` n'y vont pas.
    invalides = _champs_agent_invalides(data, {
        'host_metadata': 'ligne', 'zabbix_server': 'serveurs',
        'zabbix_server_active': 'serveurs', 'zabbix_proxy': 'serveurs',
        'tls_connect': 'tls', 'tls_accept': 'tls',
    })
    if invalides:
        return None, 'Valeur invalide : ' + ', '.join(invalides)
    return {
        'platform': platform,
        'name': name,
        'description': (data.get('description') or None),
        'host_metadata': (data.get('host_metadata') or None),
        'zabbix_server': (data.get('zabbix_server') or None),
        'zabbix_server_active': (data.get('zabbix_server_active') or None),
        'zabbix_proxy': (data.get('zabbix_proxy') or None),
        'listen_port': listen_port,
        'tls_connect': (data.get('tls_connect') or None),
        'tls_accept': (data.get('tls_accept') or None),
        'notes': (data.get('notes') or None),
    }, None


@bp.route('/supervision/profiles', methods=['GET'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-1
@require_permission('can_manage_supervision')
def list_profiles():
    """Liste les profils de supervision d'une plateforme."""
    platform = request.args.get('platform', 'zabbix')
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT * FROM supervision_metadata_profiles WHERE platform = %s ORDER BY name",
                (platform,))
            profiles = cur.fetchall()
            cur.execute(
                "SELECT profile_id, COUNT(*) AS cnt FROM machine_supervision_profile "
                "WHERE platform = %s GROUP BY profile_id",
                (platform,))
            counts = {row['profile_id']: row['cnt'] for row in cur.fetchall()}
            for p in profiles:
                p['machine_count'] = counts.get(p['id'], 0)
        return jsonify({'success': True, 'profiles': profiles})
    except Exception as e:
        logger.error("[supervision/profiles GET] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/profiles', methods=['POST'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-1
@require_permission('can_manage_supervision')
def upsert_profile():
    """Cree ou met a jour un profil (id absent = create)."""
    data = request.get_json(silent=True) or {}
    fields, err = _profile_fields(data)
    if err:
        return jsonify({'success': False, 'message': err}), 400
    profile_id = data.get('id')
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            if profile_id:
                cur.execute(
                    "UPDATE supervision_metadata_profiles SET "
                    "name=%s, description=%s, host_metadata=%s, "
                    "zabbix_server=%s, zabbix_server_active=%s, zabbix_proxy=%s, "
                    "listen_port=%s, tls_connect=%s, tls_accept=%s, notes=%s "
                    "WHERE id=%s AND platform=%s",
                    (fields['name'], fields['description'], fields['host_metadata'],
                     fields['zabbix_server'], fields['zabbix_server_active'], fields['zabbix_proxy'],
                     fields['listen_port'], fields['tls_connect'], fields['tls_accept'], fields['notes'],
                     int(profile_id), fields['platform']))
            else:
                cur.execute(
                    "INSERT INTO supervision_metadata_profiles "
                    "(platform, name, description, host_metadata, zabbix_server, "
                    "zabbix_server_active, zabbix_proxy, listen_port, tls_connect, tls_accept, notes) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (fields['platform'], fields['name'], fields['description'], fields['host_metadata'],
                     fields['zabbix_server'], fields['zabbix_server_active'], fields['zabbix_proxy'],
                     fields['listen_port'], fields['tls_connect'], fields['tls_accept'], fields['notes']))
                profile_id = cur.lastrowid
            conn.commit()
        return jsonify({'success': True, 'id': profile_id})
    except Exception as e:
        logger.error("[supervision/profiles POST] %s", e)
        return jsonify({'success': False, 'message': 'Erreur interne (nom deja pris ?)'}), 500


@bp.route('/supervision/profiles/<int:pid>', methods=['DELETE'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-1
@require_permission('can_manage_supervision')
def delete_profile(pid):
    """Supprime un profil (cascade sur les assignations machine)."""
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM supervision_metadata_profiles WHERE id=%s", (int(pid),))
            conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        logger.error("[supervision/profiles DELETE] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/profiles/assignments', methods=['GET'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-1
@require_permission('can_manage_supervision')
def profile_assignments():
    """Map machine_id -> profile_id pour une plateforme (une seule requete).

    Alimente les dropdowns "Profil" du tableau de deploiement (fix v1.37.14 :
    les profils existaient mais AUCUNE UI ne permettait de les lier aux
    machines - assignProfileToMachine() n'etait appele nulle part, la table
    machine_supervision_profile restait vide et le deploy retombait toujours
    sur la config globale)."""
    platform = (request.args.get('platform') or 'zabbix')
    if platform not in _VALID_PLATFORMS:
        return jsonify({'success': False, 'message': 'Plateforme invalide'}), 400
    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT machine_id, profile_id FROM machine_supervision_profile "
                "WHERE platform = %s",
                (platform,))
            rows = cur.fetchall()
        return jsonify({'success': True,
                        'assignments': {str(r['machine_id']): r['profile_id'] for r in rows}})
    except Exception as e:
        logger.error("[supervision/profiles/assignments] %s", e)
        return erreur_interne(e)


@bp.route('/supervision/machines/<int:mid>/profile', methods=['GET', 'POST', 'DELETE'])
@require_api_key
@require_role(2)  # Patch A01 : require_machine_access est un no-op sur le mid d'URL -> require_role indispensable
@require_permission('can_manage_supervision')
@require_machine_access
def machine_profile(mid):
    """GET : profil assigne. POST {profile_id} : assigne. DELETE : desassigne."""
    platform = (request.args.get('platform') or 'zabbix')
    if platform not in _VALID_PLATFORMS:
        return jsonify({'success': False, 'message': 'Plateforme invalide'}), 400
    try:
        if request.method == 'GET':
            with get_db_connection() as conn:
                cur = conn.cursor(dictionary=True)
                cur.execute(
                    "SELECT p.* FROM supervision_metadata_profiles p "
                    "INNER JOIN machine_supervision_profile m ON m.profile_id = p.id "
                    "WHERE m.machine_id=%s AND m.platform=%s",
                    (int(mid), platform))
                row = cur.fetchone()
                return jsonify({'success': True, 'profile': row})
        if request.method == 'DELETE':
            with get_db_connection() as conn:
                cur = conn.cursor()
                cur.execute(
                    "DELETE FROM machine_supervision_profile WHERE machine_id=%s AND platform=%s",
                    (int(mid), platform))
                conn.commit()
            return jsonify({'success': True})
        # POST
        data = request.get_json(silent=True) or {}
        profile_id = data.get('profile_id')
        if not profile_id:
            return jsonify({'success': False, 'message': 'profile_id requis'}), 400
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO machine_supervision_profile (machine_id, platform, profile_id) "
                "VALUES (%s, %s, %s) "
                "ON DUPLICATE KEY UPDATE profile_id=VALUES(profile_id), assigned_at=CURRENT_TIMESTAMP",
                (int(mid), platform, int(profile_id)))
            conn.commit()
        return jsonify({'success': True})
    except Exception as e:
        logger.error("[supervision/machines/%s/profile] %s", mid, e)
        return erreur_interne(e)
