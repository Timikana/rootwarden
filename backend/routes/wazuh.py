"""
routes/wazuh.py - Module Wazuh : deploiement agent + rules/decoders/CDB editables.

Maintenu : Equipe Admin.Sys RootWarden
Version  : 1.15.0
Modifie  : 2026-04-20

Objectif :
    Installer / desinstaller l'agent Wazuh sur les serveurs du parc,
    enregistrer aupres du manager via agent-auth, gerer les options par
    serveur (FIM, active response, SCA, rootcheck) et les rules/decoders
    CDB editables en BDD (stockes seulement : voir « Limites connues »).

Routes :
    GET  /wazuh/config           - Config manager (IP, port, password, group)
    POST /wazuh/config           - Sauvegarde config
    GET  /wazuh/servers          - Liste machines + etat agent
    POST /wazuh/install          - Install agent + registration auprès du manager
    POST /wazuh/uninstall        - Desinstalle l'agent
    POST /wazuh/restart          - Restart agent
    POST /wazuh/group            - 501 : le groupe se change sur le manager (L2-10)
    GET  /wazuh/options          - Lit options par serveur (FIM, active response...)
    POST /wazuh/options          - Sauvegarde options
    GET  /wazuh/rules            - Liste rules/decoders/CDB
    GET  /wazuh/rules/<name>     - Lit un rule specifique
    POST /wazuh/rules            - Cree ou sauvegarde un rule (xmllint valide)
    DELETE /wazuh/rules/<name>   - Supprime un rule

Securite :
    - Zero trust : decorateurs standards
    - registration_password / api_password chiffres via Encryption (aes:)
    - Validation XML (subprocess xmllint, repli sur l'analyseur Python en echec
      ferme) pour rule_type in (rules, decoders)
    - fim_paths : JSON array stocke, chaque chemin valide (/ en prefix, pas de shell chars)

Limites connues (audit n°2, L2-29) - saisies et STOCKEES, jamais appliquees :
    - `api_url` / `api_user` / `api_password` de `wazuh_config` : aucun appel a
      l'API du manager n'existe dans ce module ;
    - `wazuh_rules` (rules, decoders, CDB) : aucun envoi au manager ;
    - `wazuh_machine_options` (FIM, active response, SCA, rootcheck) : aucun
      envoi a l'agent.
    L'ecran ne doit pas presenter ces valeurs comme actives. `POST /wazuh/group`
    rend 501 pour la meme raison (L2-10).
"""

import re
import os
import json
import base64
import hashlib
import shlex
import tempfile
import subprocess
import datetime
import xml.etree.ElementTree as ElementTree
from flask import Blueprint, jsonify, request

from routes.helpers import (
    require_api_key, require_role, require_machine_access, require_permission,
    threaded_route, get_db_connection, server_decrypt_password, get_current_user, logger,
    erreur_interne, _ERREURS_DE_CONNEXION,
)
from ssh_utils import ssh_session, validate_machine_id, execute_as_root
from encryption import Encryption

bp = Blueprint('wazuh', __name__)

_NAME_RE = re.compile(r'^[a-zA-Z0-9_-]{1,100}$')
_GROUP_RE = re.compile(r'^[a-zA-Z0-9_-]{1,100}$')
_IP_OR_FQDN_RE = re.compile(r'^[a-zA-Z0-9._-]{1,253}$')
_LOG_FORMATS = {'syslog', 'snort-full', 'squid', 'json', 'multi-line', 'eventlog', 'nmapg'}
_VALID_RULE_TYPES = {'rules', 'decoders', 'cdb'}


# ── Helpers ──────────────────────────────────────────────────────────────────

def _audit(user_id, action, details):
    """Journalise une action CHAINEE dans `user_logs`."""
    from audit_chain import journalise
    journalise(user_id, f"[wazuh] {action} - {details}")


def _get_config():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM wazuh_config ORDER BY id DESC LIMIT 1")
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


def _enc(pwd):
    if not pwd:
        return None
    return 'aes:' + Encryption().encrypt_password(pwd)


def _dec(enc_val):
    if not enc_val:
        return ''
    try:
        val = enc_val[4:] if enc_val.startswith('aes:') else enc_val
        return Encryption().decrypt_password(val) or ''
    except Exception as e:
        logger.warning("Dechiffrement wazuh echec : %s", e)
        return ''


def _lit_agent_id(client, root_pwd):
    """L'identifiant de l'agent : le premier champ de `client.keys`.

    Rend `(identifiant ou None, lecture faite)`. Une ligne y vaut `001 nom any
    cle`. L'ancienne commande cherchait `^ID:`, que ce fichier ne contient pas,
    et son repli apres `||` ne s'executait jamais : `awk` rend 0 sur une entree
    vide (audit n°3, P5-14).
    """
    out, _, code = execute_as_root(
        client, "awk '$1 ~ /^[0-9]+$/ { print $1; exit }' /var/ossec/etc/client.keys",
        root_pwd, logger=logger, timeout=10)
    return (out or '').strip()[:10] or None, code == 0


def _upsert_agent(machine_id, **fields):
    if not fields:
        return
    cols = list(fields.keys())
    vals = list(fields.values())
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO wazuh_agents (machine_id) VALUES (%s) "
            "ON DUPLICATE KEY UPDATE machine_id = machine_id",
            (machine_id,)
        )
        placeholders = ', '.join(f"{c} = %s" for c in cols)
        cur.execute(
            f"UPDATE wazuh_agents SET {placeholders} WHERE machine_id = %s",
            (*vals, machine_id)
        )
        conn.commit()


# ══ CE QUE L'AMORCAGE LAISSE DERRIERE LUI (E-225) ══════════════════════════
#
# L'installation ne pose pas que le paquet : elle etablit une RELATION DE
# CONFIANCE — une cle de signature et un depot — et la desinstallation ne les
# retire pas. Ce n'est pas forcement un defaut : un exploitant peut vouloir
# garder le depot pour reinstaller sans refaire l'amorcage. **Ce qui n'est pas
# defendable, c'est que le geste ne le DISE pas** : le bouton s'appelle
# « desinstaller ».
#
# Ces valeurs sont la SOURCE UNIQUE de la reponse d'`uninstall`. Elles decrivent
# ce que le script d'amorcage ecrit, par famille.
VESTIGES_AMORCAGE = {
    'debian': ['/usr/share/keyrings/wazuh.gpg', '/etc/apt/sources.list.d/wazuh.list'],
    'rhel':   ['cle GPG importee dans le trousseau RPM', '/etc/yum.repos.d/wazuh.repo'],
    'suse':   ['cle GPG importee dans le trousseau RPM', '/etc/zypp/repos.d/wazuh.repo'],
}


# Audit n°2, L2-25 : borne du nombre de machines d'un `install_all`.
INSTALL_ALL_MAX = 50


def _wazuh_pkg_specs(version: str):
    """Retourne (pkg_deb, pkg_rpm) selon la version Wazuh demandee.

    Format paquets Wazuh : <version>-1 (build number toujours -1).
    Si 'latest' ou format invalide -> pas de pinning, dernier paquet du repo.
    """
    version = (version or '').strip()
    if not version or version.lower() == 'latest':
        return ('wazuh-agent', 'wazuh-agent')
    # Accepte 4.14.5 ou 4.14.5-1 ; refuse tout caractere shell
    if not re.fullmatch(r'^[0-9]+(\.[0-9]+){1,3}(-[0-9]+)?$', version):
        return ('wazuh-agent', 'wazuh-agent')
    ver_with_build = version if '-' in version else f'{version}-1'
    return (f'wazuh-agent={ver_with_build}', f'wazuh-agent-{ver_with_build}')


def _validate_xml_python(content: str):
    """Repli de `_validate_xml` quand `xmllint` est absent. Echec FERME.

    Le contenu est enveloppe dans `<root>` : une declaration `<!DOCTYPE` (et
    donc toute `<!ENTITY`) ne peut preceder que l'element racine, elle est
    REFUSEE a l'interieur. Aucune expansion d'entite n'est donc possible.

    Les declarations sont AUSSI refusees avant l'analyse : la surete ne depend
    plus de l'enveloppe, qu'une modification de ce code pourrait retirer.
    """
    if re.search(r'<!\s*(DOCTYPE|ENTITY)', content, re.IGNORECASE):
        return False, 'XML invalide : declaration DOCTYPE ou ENTITY refusee'
    try:
        # Sans DOCTYPE ni ENTITY (refuses ci-dessus), et sous l'enveloppe <root>,
        # aucune entite ne peut etre declaree ni etendue
        # (tests/test_audit2_wazuh.py::TestValidationXmlSansXmllint).
        ElementTree.fromstring(f"<root>\n{content}\n</root>")  # nosec B314
    except ElementTree.ParseError as e:
        return False, f'XML invalide : {e}'[:500]
    return True, ''


def _validate_xml(content: str):
    """Valide un XML via xmllint. Retourne (ok, error_msg)."""
    if not content.strip():
        return True, ''
    try:
        with tempfile.NamedTemporaryFile('w', suffix='.xml', delete=False, encoding='utf-8') as tmp:
            # Wrap dans <root> pour autoriser multiple top-level elements
            tmp.write(f"<root>\n{content}\n</root>\n")
            p = tmp.name
        try:
            res = subprocess.run(['xmllint', '--noout', p],
                                 capture_output=True, text=True, timeout=10)
            if res.returncode != 0:
                return False, (res.stderr or 'XML invalide').strip()[:500]
            return True, ''
        finally:
            try:
                os.unlink(p)
            except OSError:
                pass
    except FileNotFoundError:
        # Audit n°2, L2-24 : sans `xmllint`, la validation etait SAUTEE (echec
        # ouvert). Repli sur l'analyseur de la bibliotheque standard, en echec
        # ferme.
        logger.warning("xmllint introuvable : validation XML par l'analyseur Python")
        return _validate_xml_python(content)
    except subprocess.TimeoutExpired:
        return False, 'xmllint timeout'
    except Exception as e:
        return False, f'Erreur xmllint : {e}'


# ── Config ───────────────────────────────────────────────────────────────────

@bp.route('/wazuh/config', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def get_config():
    cfg = _get_config() or {}
    cfg['registration_password_set'] = bool(cfg.get('registration_password'))
    cfg['api_password_set'] = bool(cfg.get('api_password'))
    cfg['registration_password'] = ''
    cfg['api_password'] = ''
    return jsonify({'success': True, 'config': cfg})


@bp.route('/wazuh/config', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def save_config():
    data = request.get_json(silent=True) or {}
    # Audit n°2, L2-23 : `.strip()` sur une valeur non textuelle levait (500 HTML).
    non_textuels = [c for c in ('manager_ip', 'default_group', 'agent_version',
                                'api_url', 'api_user')
                    if data.get(c) is not None and not isinstance(data.get(c), str)]
    if non_textuels:
        return jsonify({'success': False,
                        'message': 'Valeur invalide : ' + ', '.join(non_textuels)}), 400
    manager_ip = (data.get('manager_ip') or '').strip()
    # Robustesse : ports valides 1-65535, sinon valeur par defaut (pas de 500).
    def _safe_port(v, default):
        try:
            p = int(v)
            return p if 1 <= p <= 65535 else default
        except (ValueError, TypeError):
            return default
    manager_port = _safe_port(data.get('manager_port'), 1514)
    registration_port = _safe_port(data.get('registration_port'), 1515)
    reg_pwd = data.get('registration_password', '')
    default_group = (data.get('default_group') or 'default').strip()
    agent_version = (data.get('agent_version') or 'latest').strip()
    enable_ar = bool(data.get('enable_active_response', False))
    api_url = (data.get('api_url') or '').strip() or None
    api_user = (data.get('api_user') or '').strip() or None
    api_pwd = data.get('api_password', '')

    if not _IP_OR_FQDN_RE.fullmatch(manager_ip):
        return jsonify({'success': False, 'message': 'manager_ip invalide'}), 400
    if not (1 <= manager_port <= 65535 and 1 <= registration_port <= 65535):
        return jsonify({'success': False, 'message': 'Port invalide'}), 400
    if not _GROUP_RE.fullmatch(default_group):
        return jsonify({'success': False, 'message': 'default_group invalide'}), 400
    if not re.fullmatch(r'^[a-zA-Z0-9._-]{1,20}$', agent_version):
        return jsonify({'success': False, 'message': 'agent_version invalide'}), 400

    user_id, _ = get_current_user()

    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT id, registration_password, api_password FROM wazuh_config ORDER BY id DESC LIMIT 1")
            existing = cur.fetchone()
            # Preserve anciennes valeurs si nouveau mot de passe vide
            reg_pwd_enc = _enc(reg_pwd) if reg_pwd else (existing['registration_password'] if existing else None)
            api_pwd_enc = _enc(api_pwd) if api_pwd else (existing['api_password'] if existing else None)

            cur2 = conn.cursor()
            if existing:
                cur2.execute(
                    "UPDATE wazuh_config SET manager_ip=%s, manager_port=%s, registration_port=%s, "
                    "registration_password=%s, default_group=%s, agent_version=%s, "
                    "enable_active_response=%s, api_url=%s, api_user=%s, api_password=%s, "
                    "updated_by=%s WHERE id=%s",
                    (manager_ip, manager_port, registration_port, reg_pwd_enc, default_group,
                     agent_version, enable_ar, api_url, api_user, api_pwd_enc,
                     user_id or None, existing['id'])
                )
            else:
                cur2.execute(
                    "INSERT INTO wazuh_config (manager_ip, manager_port, registration_port, "
                    "registration_password, default_group, agent_version, enable_active_response, "
                    "api_url, api_user, api_password, updated_by) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (manager_ip, manager_port, registration_port, reg_pwd_enc, default_group,
                     agent_version, enable_ar, api_url, api_user, api_pwd_enc, user_id or None)
                )
            conn.commit()
        _audit(user_id, 'save_config', f"manager={manager_ip}:{manager_port} group={default_group}")
        return jsonify({'success': True})
    except Exception as e:
        logger.exception("Erreur save_config wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


# ── Servers / Agents ─────────────────────────────────────────────────────────

@bp.route('/wazuh/servers', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def list_servers():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT m.id, m.name, m.ip, m.port,
                   m.environment, m.criticality, m.network_type, m.online_status,
                   a.agent_id, a.agent_name, a.version, a.group_name, a.status, a.last_keep_alive
            FROM machines m
            LEFT JOIN wazuh_agents a ON a.machine_id = m.id
            WHERE m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived'
            ORDER BY
                CASE WHEN m.criticality = 'CRITIQUE' THEN 0 ELSE 1 END,
                m.name
        """)
        servers = cur.fetchall()
    return jsonify({'success': True, 'servers': servers})


@bp.route('/wazuh/install', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def install():
    data = request.get_json(silent=True) or {}
    if data.get('group') is not None and not isinstance(data.get('group'), str):
        return jsonify({'success': False, 'message': 'group invalide'}), 400
    group = (data.get('group') or '').strip()
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    cfg = _get_config()
    if not cfg:
        return jsonify({'success': False, 'message': 'Config Wazuh absente (onglet Configuration)'}), 400

    manager = cfg['manager_ip']
    reg_pwd = _dec(cfg.get('registration_password'))
    group = group or cfg['default_group']
    if not _GROUP_RE.fullmatch(group):
        return jsonify({'success': False, 'message': f'group invalide : {group}'}), 400

    user_id, _ = get_current_user()
    ip, port, user, pwd, root_pwd, svc = _get_ssh_creds(row)

    # Install multi-OS : detecte la famille via /etc/os-release puis branche
    # apt (Debian/Ubuntu) / yum-dnf (RHEL/Rocky/Alma/Fedora/Amazon/Oracle) /
    # zypper (SUSE/openSUSE). Avant v1.18.x c'etait apt-only -> fail silencieux
    # sur RHEL family. Le manager + group + registration_password sont passes
    # en env vars, communs aux 3 branches.
    # Patch A04-03 : quote toutes les valeurs interpolees dans le shell.
    # Sans shlex.quote, un mot de passe contenant ' ou $() permettait une
    # injection de commande root distante via 'WAZUH_REGISTRATION_PASSWORD'.
    env_vars = (
        f"WAZUH_MANAGER={shlex.quote(manager)} "
        f"WAZUH_AGENT_GROUP={shlex.quote(group)}"
    )
    if reg_pwd:
        env_vars += f" WAZUH_REGISTRATION_PASSWORD={shlex.quote(reg_pwd)}"

    # Version pinning depuis v1.20.x : si cfg['agent_version'] != 'latest',
    # on cible une version specifique pour aligner sur le manager (ex 4.14.5).
    # Format Wazuh : <version>-1 (build number toujours -1 pour les paquets).
    pkg_deb, pkg_rpm = _wazuh_pkg_specs(cfg.get('agent_version') or 'latest')

    install_cmd = f"""
set -e
. /etc/os-release 2>/dev/null || (echo "no /etc/os-release" >&2; exit 1)
ID_LC=$(echo "${{ID:-unknown}}" | tr 'A-Z' 'a-z')
LIKE_LC=$(echo "${{ID_LIKE:-}}" | tr 'A-Z' 'a-z')

is_deb() {{ case " $ID_LC $LIKE_LC " in *" debian "*|*" ubuntu "*) return 0;; esac; return 1; }}
is_rhel() {{ case " $ID_LC $LIKE_LC " in *" rhel "*|*" fedora "*|*" centos "*) return 0;; esac; return 1; }}
is_suse() {{ case " $ID_LC $LIKE_LC " in *" suse "*|*" opensuse "*|*" sles "*) return 0;; esac; return 1; }}

if is_deb; then
    export DEBIAN_FRONTEND=noninteractive
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
    chmod 644 /usr/share/keyrings/wazuh.gpg
    echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq
    {env_vars} apt-get install -y {pkg_deb}
elif is_rhel; then
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/yum.repos.d/wazuh.repo <<'REPOEOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
REPOEOF
    if command -v dnf >/dev/null 2>&1; then
        {env_vars} dnf install -y {pkg_rpm}
    else
        {env_vars} yum install -y {pkg_rpm}
    fi
elif is_suse; then
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/zypp/repos.d/wazuh.repo <<'REPOEOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=Wazuh repository
baseurl=https://packages.wazuh.com/4.x/yum/
type=rpm-md
REPOEOF
    {env_vars} zypper -n install {pkg_rpm}
else
    echo "OS non supporte par l'installeur Wazuh : ID=$ID_LC ID_LIKE=$LIKE_LC" >&2
    echo "Familles supportees : debian, ubuntu, rhel/centos/rocky/alma/fedora, suse/opensuse" >&2
    exit 2
fi

systemctl daemon-reload
systemctl enable --now wazuh-agent
""".strip()

    try:
        with ssh_session(ip, port, user, pwd, logger, service_account=svc) as client:
            out, err_out, code = execute_as_root(client, install_cmd, root_pwd, logger=logger, timeout=600)
            if code != 0:
                _audit(user_id, 'install_fail', f"machine_id={row['id']} code={code}")
                return jsonify({'success': False, 'message': 'Installation echouee',
                                'stderr': (err_out or '')[-1500:]}), 500

            v_out, _, _ = execute_as_root(client,
                "/var/ossec/bin/wazuh-control info 2>&1 | grep WAZUH_VERSION | cut -d= -f2 | tr -d '\"'",
                root_pwd, logger=logger, timeout=10)
            version = (v_out or '').strip()[:20] or 'unknown'

            agent_id, _ = _lit_agent_id(client, root_pwd)

        _upsert_agent(row['id'], agent_id=agent_id, version=version,
                      group_name=group, status='pending', installed_at=datetime.datetime.now())
        _audit(user_id, 'install', f"machine_id={row['id']} agent_id={agent_id} version={version} group={group}")
        return jsonify({'success': True, 'agent_id': agent_id, 'version': version, 'group': group})
    except Exception as e:
        logger.exception("Erreur install wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


@bp.route('/wazuh/install_all', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def install_all():
    """Installe Wazuh agent sur les serveurs DESIGNES qui n'ont pas d'agent.

    Boucle sequentielle (pas en parallele : chaque install fait apt-get update
    et tire des paquets, parallele ferait surcharge reseau + manager Wazuh).
    Renvoie un resume {ok, fail, skipped} avec details par machine.

    Body JSON :
        machine_ids (list[int], OBLIGATOIRE) : les machines a traiter
        group (str, optional)                : groupe Wazuh applique (sinon default)

    ══ E-224 : DEUX DEFAUTS QUI SE TENAIENT L'UN L'AUTRE ════════════════════

    La requete portait `AND a.id IS NULL` — or `wazuh_agents` n'a **aucune
    colonne `id`** (`034_wazuh.sql:42` : `machine_id INT NOT NULL PRIMARY KEY`).
    L'`execute()` n'etant protege par aucun `try`, la route rendait **500**.
    Elle n'a donc jamais rien installe, et personne ne l'a vu : la table porte
    zero ligne, le module n'a jamais servi.

    **Corriger ce SQL seul aurait ete plus dangereux que le laisser.** Sans
    agent en base, la requete corrigee rend TOUT LE PARC, et son
    `ORDER BY … CASE WHEN criticality = 'CRITIQUE' THEN 0` place la
    **production en premier**. Et il n'aurait pas fallu cliquer : la page de
    diagnostic `legacy/adm/health_check.php` POSTait sur cette route avec un
    **corps vide**, a chaque chargement, sous le commentaire « dry, vide la
    liste » — un mot qui decrivait un **accident** (la liste etait vide parce
    que la requete echouait), pas une conception.

    *Un defaut qui protege par accident cesse de proteger au moment exact ou on
    le corrige.* Les deux correctifs sont donc dans le meme commit.

    ══ LA BORNE : `machine_ids` OBLIGATOIRE ════════════════════════════════

    Absent ou vide -> **400**, aucune machine touchee. Trois raisons :

    1. **un appel a corps vide echoue FERME**, sans qu'il faille se souvenir de
       modifier quoi que ce soit ailleurs — et la memoire est precisement ce qui
       a manque ici pendant des mois ;
    2. **la page a deja la liste** : `wazuh.js` affiche le compte des machines
       sans agent. Le bouton « Installer sur tous » garde son sens, et ce sens
       devient EXPLICITE ;
    3. *ne pas offrir d'entree libre plutot que la valider* — **un perimetre
       absent n'est pas un perimetre**.

    ══ POURQUOI PAS LE PRECEDENT DE `/supervision/scan-all` ════════════════

    C'est la seule route de parc du produit qui se borne, par `machine_ids` plus
    `check_machine_access` dans le corps. **Le recopier ici donnerait une borne
    qui ne borne pas** : `check_machine_access` rend `True` sans condition des
    le role 2, et cette route porte `@require_role(2)` — le filtre serait inerte
    pour EXACTEMENT son public. Ce serait la cinquieme occurrence de « un garde
    sans objet ne garde rien », ecrite en croyant fermer un trou.

    Et **pas de filtre sur `criticality`** non plus : ce serait inventer une
    politique depuis une etiquette d'inventaire que rien ne garantit a jour.
    """
    data = request.get_json(silent=True) or {}
    if data.get('group') is not None and not isinstance(data.get('group'), str):
        return jsonify({'success': False, 'message': 'group invalide'}), 400
    requested_group = (data.get('group') or '').strip()

    machine_ids = data.get('machine_ids')
    # Audit n°2, L2-25 : le nombre n'etait pas borne. Installations
    # sequentielles de 600 s chacune dans un `threaded_route` : une liste du
    # parc entier occupait un fil du pool pendant des heures.
    if isinstance(machine_ids, list) and len(machine_ids) > INSTALL_ALL_MAX:
        return jsonify({
            'success': False,
            'message': (f"Au plus {INSTALL_ALL_MAX} machines par appel "
                        f"({len(machine_ids)} recues) : decoupe la liste."),
        }), 400
    if not isinstance(machine_ids, list) or not machine_ids:
        return jsonify({
            'success': False,
            'message': "machine_ids requis : cette route n'a plus de perimetre implicite. "
                       "Envoie la liste des machines a traiter."
        }), 400
    try:
        machine_ids = [int(x) for x in machine_ids]
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'machine_ids doit etre une liste d entiers'}), 400

    cfg = _get_config()
    if not cfg:
        return jsonify({'success': False, 'message': 'Config Wazuh absente (onglet Configuration)'}), 400

    # Parmi les machines DESIGNEES, celles qui n'ont pas encore d'agent.
    # `a.machine_id IS NULL` : c'est la colonne qui existe (cf E-224 ci-dessus).
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        fmt = ','.join(['%s'] * len(machine_ids))
        cur.execute(f"""
            SELECT m.id, m.name
            FROM machines m
            LEFT JOIN wazuh_agents a ON a.machine_id = m.id
            WHERE m.id IN ({fmt})
              AND (m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived')
              AND a.machine_id IS NULL
            ORDER BY
                CASE WHEN m.criticality = 'CRITIQUE' THEN 0 ELSE 1 END,
                m.name
        """, machine_ids)
        targets = cur.fetchall()

    if not targets:
        return jsonify({'success': True, 'ok': 0, 'fail': 0, 'skipped': 0,
                        'message': 'Aucun serveur sans agent', 'details': []})

    results = {'ok': 0, 'fail': 0, 'details': []}
    for t in targets:
        # Reutilise la logique de /wazuh/install via appel HTTP-like : on
        # appelle directement la fonction install() ne marche pas (decorateurs
        # require_api_key etc.). On reimplemente la logique core ici en mode
        # silencieux. Ceci evite de retraiter tout dans chaque endpoint.
        try:
            from flask import g
            row = {'id': t['id']}
            row_full, err = _resolve_machine(t['id'])
            if err:
                results['fail'] += 1
                results['details'].append({'id': t['id'], 'name': t['name'],
                                           'success': False, 'message': 'machine resolution failed'})
                continue

            manager = cfg['manager_ip']
            reg_pwd = _dec(cfg.get('registration_password'))
            group = requested_group or cfg['default_group']
            if not _GROUP_RE.fullmatch(group):
                results['fail'] += 1
                results['details'].append({'id': t['id'], 'name': t['name'],
                                           'success': False, 'message': f'group invalide : {group}'})
                continue

            ip, port, user, pwd, root_pwd, svc = _get_ssh_creds(row_full)
            # Patch A04-03 (cf install()) : quote shell pour eviter RCE root.
            env_vars = (
                f"WAZUH_MANAGER={shlex.quote(manager)} "
                f"WAZUH_AGENT_GROUP={shlex.quote(group)}"
            )
            if reg_pwd:
                env_vars += f" WAZUH_REGISTRATION_PASSWORD={shlex.quote(reg_pwd)}"

            # Version pinning (cf. install()) : aligne sur cfg.agent_version
            pkg_deb, pkg_rpm = _wazuh_pkg_specs(cfg.get('agent_version') or 'latest')

            install_cmd = f"""
set -e
. /etc/os-release 2>/dev/null || (echo "no /etc/os-release" >&2; exit 1)
ID_LC=$(echo "${{ID:-unknown}}" | tr 'A-Z' 'a-z')
LIKE_LC=$(echo "${{ID_LIKE:-}}" | tr 'A-Z' 'a-z')
is_deb() {{ case " $ID_LC $LIKE_LC " in *" debian "*|*" ubuntu "*) return 0;; esac; return 1; }}
is_rhel() {{ case " $ID_LC $LIKE_LC " in *" rhel "*|*" fedora "*|*" centos "*) return 0;; esac; return 1; }}
is_suse() {{ case " $ID_LC $LIKE_LC " in *" suse "*|*" opensuse "*|*" sles "*) return 0;; esac; return 1; }}
if is_deb; then
    export DEBIAN_FRONTEND=noninteractive
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
    chmod 644 /usr/share/keyrings/wazuh.gpg
    echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
    apt-get update -qq
    {env_vars} apt-get install -y {pkg_deb}
elif is_rhel; then
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/yum.repos.d/wazuh.repo <<'REPOEOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=EL-$releasever - Wazuh
baseurl=https://packages.wazuh.com/4.x/yum/
protect=1
REPOEOF
    if command -v dnf >/dev/null 2>&1; then
        {env_vars} dnf install -y {pkg_rpm}
    else
        {env_vars} yum install -y {pkg_rpm}
    fi
elif is_suse; then
    rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH
    cat > /etc/zypp/repos.d/wazuh.repo <<'REPOEOF'
[wazuh]
gpgcheck=1
gpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH
enabled=1
name=Wazuh repository
baseurl=https://packages.wazuh.com/4.x/yum/
type=rpm-md
REPOEOF
    {env_vars} zypper -n install {pkg_rpm}
else
    echo "OS non supporte" >&2; exit 2
fi
systemctl daemon-reload
systemctl enable --now wazuh-agent
""".strip()

            with ssh_session(ip, port, user, pwd, logger, service_account=svc) as client:
                out, err_out, code = execute_as_root(client, install_cmd, root_pwd, logger=logger, timeout=600)
                if code != 0:
                    results['fail'] += 1
                    results['details'].append({'id': t['id'], 'name': t['name'],
                                               'success': False,
                                               'message': (err_out or '')[-300:].strip() or f'exit={code}'})
                    continue

                v_out, _, _ = execute_as_root(client,
                    "/var/ossec/bin/wazuh-control info 2>&1 | grep WAZUH_VERSION | cut -d= -f2 | tr -d '\"'",
                    root_pwd, logger=logger, timeout=10)
                version = (v_out or '').strip()[:20] or 'unknown'

                agent_id, _ = _lit_agent_id(client, root_pwd)

            _upsert_agent(t['id'], agent_id=agent_id, version=version,
                          group_name=group, status='pending',
                          installed_at=datetime.datetime.now())
            results['ok'] += 1
            results['details'].append({'id': t['id'], 'name': t['name'],
                                       'success': True, 'agent_id': agent_id, 'version': version})
        except Exception as e:
            logger.exception("install_all : erreur sur %s : %s", t['name'], e)
            results['fail'] += 1
            results['details'].append({'id': t['id'], 'name': t['name'],
                                       'success': False,
                                       # L2-09 : seule une cause de connexion est dite.
                                       'message': (str(e)[:200]
                                                   if type(e).__name__ in _ERREURS_DE_CONNEXION
                                                   else 'Erreur interne')})

    user_id, _ = get_current_user()
    _audit(user_id, 'install_all',
           f"ok={results['ok']} fail={results['fail']} total={len(targets)}")
    return jsonify({
        'success': results['fail'] == 0,
        'ok': results['ok'],
        'fail': results['fail'],
        'skipped': 0,
        'total': len(targets),
        'message': f"{results['ok']}/{len(targets)} agent(s) installe(s)",
        'details': results['details'],
    })


@bp.route('/wazuh/detect', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def detect():
    """Detecte un agent Wazuh deja installe sur le serveur sans le reinstaller.

    Utile quand l'agent a ete deploye en dehors de RootWarden : on remplit la
    table `wazuh_agents` a partir de /var/ossec/* pour le voir dans l'UI.
    """
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    user_id, _ = get_current_user()
    ip, port, user, pwd, root_pwd, svc = _get_ssh_creds(row)

    try:
        with ssh_session(ip, port, user, pwd, logger, service_account=svc) as client:
            # /var/ossec/bin/wazuh-control n'existe que si l'agent est installe
            v_out, _, code = execute_as_root(
                client,
                "test -x /var/ossec/bin/wazuh-control && "
                "/var/ossec/bin/wazuh-control info 2>&1 | grep WAZUH_VERSION | cut -d= -f2 | tr -d '\"' "
                "|| echo NOT_INSTALLED",
                root_pwd, logger=logger, timeout=10)
            v_out = (v_out or '').strip()
            # Une sonde en echec n'est pas une absence : elle n'a rien lu.
            if code != 0:
                return jsonify({'success': False, 'detected': None,
                                'message': f"Lecture impossible sur {row['name']} : la presence "
                                           "d'un agent Wazuh n'est pas connue."}), 502
            if v_out == 'NOT_INSTALLED':
                return jsonify({'success': False, 'detected': False,
                                'message': f"Aucun agent Wazuh detecte sur {row['name']}."})

            version = v_out[:20] or 'unknown'

            agent_id, id_lu = _lit_agent_id(client, root_pwd)

            grp_out, _, _ = execute_as_root(client,
                "grep -oP '(?<=<groups>).*?(?=</groups>)' /var/ossec/etc/ossec.conf 2>/dev/null | head -1",
                root_pwd, logger=logger, timeout=10)
            grp = (grp_out or '').strip()[:80] or None

            status_out, _, _ = execute_as_root(client,
                "systemctl is-active wazuh-agent 2>/dev/null || echo unknown",
                root_pwd, logger=logger, timeout=10)
            # La premiere ligne : un service arrete rend « inactive » ET un code
            # non nul, donc le repli ajoute « unknown » derriere.
            sys_status = ((status_out or '').split() or [''])[0]
            agent_status = 'active' if sys_status == 'active' else (
                'disconnected' if sys_status in ('inactive', 'failed') else 'unknown')

        # Seul ce qui a ete LU s'ecrit : `group_name` n'accepte pas NULL (la
        # detection finissait en erreur 500), et un identifiant deja connu ne
        # s'efface pas sur une lecture ratee.
        lus = {'version': version, 'status': agent_status}
        if id_lu:
            lus['agent_id'] = agent_id
        if grp:
            lus['group_name'] = grp
        _upsert_agent(row['id'], **lus)
        _audit(user_id, 'detect', f"machine_id={row['id']} agent_id={agent_id} version={version}")
        return jsonify({'success': True, 'detected': True, 'agent_id': agent_id,
                        'version': version, 'group': grp, 'status': agent_status,
                        'message': f"Agent detecte sur {row['name']} (v{version})"})
    except Exception as e:
        logger.exception("Erreur detect wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


@bp.route('/wazuh/uninstall', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def uninstall():
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    user_id, _ = get_current_user()
    ip, port, user, pwd, root_pwd, svc = _get_ssh_creds(row)

    # ⚠ CETTE COMMANDE EST `apt`-ONLY, ALORS QUE L'INSTALLATION NE L'EST PLUS.
    #
    # Le commentaire de l'installation le dit lui-meme : « avant v1.18.x c'etait
    # apt-only -> fail silencieux sur RHEL family ». Ce defaut a ete corrige a
    # l'installation et **jamais reporte ici**. Sur RHEL et SUSE, `apt-get purge`
    # n'existe pas, le `|| true` avale l'echec, seul `rm -rf /var/ossec` agit —
    # le paquet reste installe, et `code == 0` fait annoncer une reussite.
    #
    # NON CORRIGE ICI : rendre cette commande multi-famille est un CHANGEMENT DE
    # COMPORTEMENT sur un geste destructeur distant, et E-225 demandait
    # explicitement de ne pas en faire. Signale, pas repare.
    cmd = (
        "export DEBIAN_FRONTEND=noninteractive && "
        "systemctl stop wazuh-agent 2>/dev/null || true && "
        "apt-get purge -y wazuh-agent 2>/dev/null || true && "
        "rm -rf /var/ossec"
    )
    # ══ E-225 (moitie deleguee) : CESSER D'ATTESTER ═════════════════════════
    #
    # `success` valait `code == 0`. Sur RHEL et SUSE, `apt-get purge` n'existe
    # pas, le `|| true` avale l'echec, `rm -rf /var/ossec` reussit — et la route
    # annoncait une REUSSITE sur un paquet reste installe. Fausse attestation de
    # la famille E-192.
    #
    # LA VERIFICATION EST EN LECTURE SEULE, ET C'EST CE QUI LA REND POSSIBLE
    # ICI. Elle interroge le gestionnaire de paquets present ; elle ne detruit
    # rien et ne rend le geste effectif nulle part. Le `purge` reste apt-only —
    # le rendre multi-famille serait un changement de comportement sur un geste
    # destructeur distant, et il est en arbitrage (DOSSIER-04).
    #
    # **Ca ne rencontre donc PAS le piege d'E-215**, ou poser la verification
    # seule armait le geste : ici il n'y a rien a armer, le geste ne devient pas
    # plus efficace, il cesse seulement d'etre annonce comme reussi.
    #
    # Controle par l'EFFET, pas par le code de sortie — et pas non plus par
    # l'absence de `/var/ossec`, qui serait trompeuse : `rm -rf` la produit
    # meme quand le paquet reste installe.
    verif_cmd = (
        "if command -v dpkg-query >/dev/null 2>&1 && "
        "dpkg-query -W -f='${Status}' wazuh-agent 2>/dev/null "
        "| grep -q 'install ok installed'; then exit 7; fi; "
        "if command -v rpm >/dev/null 2>&1 && rpm -q wazuh-agent >/dev/null 2>&1; "
        "then exit 7; fi; "
        "exit 0"
    )
    try:
        with ssh_session(ip, port, user, pwd, logger, service_account=svc) as client:
            _, err_out, code = execute_as_root(client, cmd, root_pwd, logger=logger, timeout=180)
            _, _, code_v = execute_as_root(client, verif_cmd, root_pwd, logger=logger, timeout=30)
        # ══ E-237 : L'INVENTAIRE SUIT LE VERDICT, PLUS L'INTENTION ══════════
        #
        # Cette ligne ecrivait `never_connected` INCONDITIONNELLEMENT, treize
        # lignes avant que `paquet_retire` n'existe. Sur RHEL et SUSE — ou
        # `apt-get purge` n'existe pas, ou le `|| true` avale l'echec et ou seul
        # `rm -rf /var/ossec` agit — l'etat reel est : paquet installe,
        # configuration partie, et un inventaire annoncant qu'il n'y a rien.
        # **Faux du cote qui MASQUE** : personne ne va chercher un paquet dont
        # l'inventaire dit qu'il n'existe pas.
        #
        # E-225 avait corrige le VERDICT et laisse l'ETAT PERSISTE. Les deux se
        # contredisaient donc — la reponse disait « echec », l'inventaire disait
        # « rien ici ». *Un correctif partiel ne laisse pas le systeme a
        # mi-chemin : il le rend INCOHERENT*, et une incoherence interne coute
        # plus cher qu'un mensonge unanime, parce qu'elle fait douter de la piece
        # qui dit vrai.
        #
        # ══ POURQUOI `unknown` ET PAS L'UNE DES DEUX AUTRES ════════════════
        #
        # Ecrire seulement en cas de reussite laisserait `active`, avec
        # identifiant et version, sur une machine videe — un agent mort annonce
        # comme fonctionnel, pire. Les deux options AFFIRMENT quelque chose de
        # faux : `never_connected` affirme « il n'y a rien », `active` affirme
        # « ca marche ». **`unknown` n'affirme RIEN**, et c'est la seule des
        # trois qui ne mente pas quand on ne sait effectivement pas.
        #
        # Ce n'est pas une valeur inventee : l'ENUM la porte (034_wazuh.sql:48),
        # le backend l'ecrit deja quand un statut systemd n'est pas reconnu
        # (:742), et l'interface la rend en badge gris avec un repli pour tout
        # statut non mappe (`legacy/wazuh/js/wazuh.js:102` et `:105`).
        #
        # ⚠ ELLE EST HONNETE MAIS FAIBLE, et il faut le savoir : elle ne dit pas
        # QU'UN PAQUET DEMEURE. Aucune autre route ne peut agir dessus, seulement
        # s'abstenir de conclure — et s'abstenir de conclure vaut mieux que
        # conclure faux. Le nom complet demande une colonne, et c'est un
        # arbitrage d'exploitant.
        _upsert_agent(row['id'],
                      status='never_connected' if code_v == 0 else 'unknown',
                      agent_id=None, version=None)
        _audit(user_id, 'uninstall',
               f"machine_id={row['id']} code={code} paquet_retire={code_v == 0}")
        # E-225 : la reponse NOMME ce qui subsiste. Aucun changement de
        # comportement — on ne retire pas le depot, on cesse de faire croire
        # qu'il est parti. Un geste reversible qui ne rend pas tout ce qu'il a
        # pris n'est pas reversible : il est partiel, et le reste est invisible.
        vestiges = {
            'retire': ['paquet wazuh-agent', '/var/ossec'],
            'subsiste': VESTIGES_AMORCAGE,
            'note': ("Le depot Wazuh et sa cle de signature ne sont PAS retires : "
                     "la machine continuera de les consulter a chaque mise a jour. "
                     "Retrait manuel si vous ne comptez pas reinstaller."),
        }
        paquet_retire = (code_v == 0)
        if not paquet_retire:
            logger.warning("wazuh uninstall : le paquet wazuh-agent est TOUJOURS "
                           "installe sur machine_id=%s (code_v=%s) — la commande "
                           "de purge est apt-only", row['id'], code_v)
        return jsonify({
            # Le verdict suit l'EFFET mesure, plus le code de sortie d'une
            # commande dont une moitie ne s'applique pas partout.
            'success': paquet_retire,
            'paquet_retire': paquet_retire,
            'message': None if paquet_retire else (
                "/var/ossec a ete retire, mais le paquet wazuh-agent est TOUJOURS "
                "installe : la commande de purge ne couvre que la famille Debian. "
                "Retrait manuel requis (rpm/zypper)."),
            'vestiges': vestiges,
        })
    except Exception as e:
        logger.exception("Erreur uninstall wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


@bp.route('/wazuh/restart', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def restart_agent():
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err
    user_id, _ = get_current_user()
    ip, port, user, pwd, root_pwd, svc = _get_ssh_creds(row)
    try:
        with ssh_session(ip, port, user, pwd, logger, service_account=svc) as client:
            _, err_out, code = execute_as_root(client,
                "systemctl restart wazuh-agent", root_pwd, logger=logger, timeout=30)
        _audit(user_id, 'restart', f"machine_id={row['id']} code={code}")
        return jsonify({'success': code == 0, 'stderr': (err_out or '')[-500:]})
    except Exception as e:
        logger.exception("Erreur restart wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


@bp.route('/wazuh/group', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def set_group():
    """Assignation de groupe : NON IMPLEMENTEE, refusee explicitement (501).

    Audit n°2, L2-10. La route n'ecrivait le groupe NULLE PART sur l'agent (ni
    `ossec.conf`, ni `agent-auth -G`, ni l'API du manager) : elle redemarrait
    `wazuh-agent`, ce qui ne change pas le groupe d'un agent deja inscrit, puis
    inscrivait le nouveau `group_name` en base et l'ecran confirmait. Le groupe
    d'un agent inscrit se change sur le MANAGER (`agent_groups` ou son API).

    Tant que ce geste n'existe pas, la route le dit : aucune session SSH, aucun
    redemarrage, aucune ecriture en base. Le groupe d'INSCRIPTION reste celui
    d'`install` / `install_all` (`agent-auth -G`).
    """
    data = request.get_json(silent=True) or {}
    group = data.get('group') if isinstance(data.get('group'), str) else ''
    group = group.strip()
    if not _GROUP_RE.fullmatch(group):
        return jsonify({'success': False, 'message': 'group invalide'}), 400

    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    user_id, _ = get_current_user()
    _audit(user_id, 'set_group_non_applique', f"machine_id={row['id']} group={group}")
    return jsonify({
        'success': False,
        'non_applique': True,
        'message': ("Changement de groupe non pris en charge : il se fait sur le manager "
                    "Wazuh (agent_groups ou API). Rien n'a ete modifie, ni sur l'agent "
                    "ni dans l'inventaire."),
    }), 501


# ── Options par serveur ──────────────────────────────────────────────────────

@bp.route('/wazuh/options', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def get_options():
    mid = request.args.get('machine_id')
    row, err = _resolve_machine(mid)
    if err:
        return err
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM wazuh_machine_options WHERE machine_id = %s", (row['id'],))
        opts = cur.fetchone() or {
            'machine_id': row['id'], 'fim_paths': None,
            'active_response_enabled': False, 'log_format': 'syslog',
            'sca_enabled': True, 'rootcheck_enabled': True,
            'syscheck_frequency': 43200,
        }
    if opts.get('fim_paths'):
        try:
            opts['fim_paths'] = json.loads(opts['fim_paths'])
        except Exception:
            opts['fim_paths'] = []
    else:
        opts['fim_paths'] = []
    return jsonify({'success': True, 'options': opts})


@bp.route('/wazuh/options', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@require_machine_access
@threaded_route
def save_options():
    data = request.get_json(silent=True) or {}
    row, err = _resolve_machine(data.get('machine_id'))
    if err:
        return err

    fim_paths = data.get('fim_paths', [])
    if not isinstance(fim_paths, list) or len(fim_paths) > 50:
        return jsonify({'success': False, 'message': 'fim_paths doit etre une liste (max 50)'}), 400
    for p in fim_paths:
        if not isinstance(p, str) or not p.startswith('/') or re.search(r'[;&|$`\n\r]', p):
            return jsonify({'success': False, 'message': f'Chemin FIM invalide : {p!r}'}), 400

    log_format = (data.get('log_format') or 'syslog').strip()
    if log_format not in _LOG_FORMATS:
        return jsonify({'success': False, 'message': f'log_format invalide : {log_format}'}), 400

    try:
        syscheck_freq = int(data.get('syscheck_frequency', 43200))
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'syscheck_frequency invalide'}), 400
    if not (60 <= syscheck_freq <= 86400 * 7):
        return jsonify({'success': False, 'message': 'syscheck_frequency hors bornes (60..604800)'}), 400

    ar = bool(data.get('active_response_enabled', False))
    sca = bool(data.get('sca_enabled', True))
    rk = bool(data.get('rootcheck_enabled', True))

    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO wazuh_machine_options (machine_id, fim_paths, "
                "active_response_enabled, log_format, sca_enabled, rootcheck_enabled, "
                "syscheck_frequency) VALUES (%s, %s, %s, %s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE fim_paths=VALUES(fim_paths), "
                "active_response_enabled=VALUES(active_response_enabled), "
                "log_format=VALUES(log_format), sca_enabled=VALUES(sca_enabled), "
                "rootcheck_enabled=VALUES(rootcheck_enabled), "
                "syscheck_frequency=VALUES(syscheck_frequency)",
                (row['id'], json.dumps(fim_paths), ar, log_format, sca, rk, syscheck_freq)
            )
            conn.commit()
        _audit(user_id, 'save_options',
               f"machine_id={row['id']} fim={len(fim_paths)} ar={ar} sca={sca} rootcheck={rk} format={log_format}")
        return jsonify({'success': True})
    except Exception as e:
        logger.exception("Erreur save_options wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


# ── Rules / Decoders / CDB ───────────────────────────────────────────────────

@bp.route('/wazuh/rules', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def list_rules():
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT id, name, rule_type, LENGTH(content) AS bytes,
                   SHA2(content, 256) AS sha_full, updated_at
            FROM wazuh_rules ORDER BY rule_type, name
        """)
        rows = cur.fetchall()
    for r in rows:
        r['sha8'] = (r.pop('sha_full') or '')[:8]
    return jsonify({'success': True, 'rules': rows})


@bp.route('/wazuh/rules/<name>', methods=['GET'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def get_rule(name):
    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide'}), 400
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM wazuh_rules WHERE name = %s", (name,))
        row = cur.fetchone()
    if not row:
        return jsonify({'success': False, 'message': 'Rule introuvable'}), 404
    return jsonify({'success': True, 'rule': row})


@bp.route('/wazuh/rules', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def save_rule():
    data = request.get_json(silent=True) or {}
    if any(data.get(c) is not None and not isinstance(data.get(c), str)
           for c in ('name', 'rule_type')):
        return jsonify({'success': False, 'message': 'Nom ou type invalide'}), 400
    name = (data.get('name') or '').strip()
    rtype = (data.get('rule_type') or 'rules').lower()
    content = data.get('content', '')

    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide'}), 400
    if rtype not in _VALID_RULE_TYPES:
        return jsonify({'success': False, 'message': f'rule_type invalide : {rtype}'}), 400
    if not isinstance(content, str):
        return jsonify({'success': False, 'message': 'Contenu invalide'}), 400
    if len(content) > 512 * 1024:
        return jsonify({'success': False, 'message': 'Contenu trop volumineux (512 Ko max)'}), 400

    # Validation XML pour rules/decoders
    if rtype in ('rules', 'decoders'):
        ok, err = _validate_xml(content)
        if not ok:
            return jsonify({'success': False, 'message': f'XML invalide : {err}'}), 400

    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute(
                "INSERT INTO wazuh_rules (name, rule_type, content, updated_by) "
                "VALUES (%s, %s, %s, %s) "
                "ON DUPLICATE KEY UPDATE rule_type=VALUES(rule_type), "
                "content=VALUES(content), updated_by=VALUES(updated_by)",
                (name, rtype, content, user_id or None)
            )
            conn.commit()
        sha8 = hashlib.sha256(content.encode('utf-8')).hexdigest()[:8]
        _audit(user_id, 'save_rule', f"name={name} type={rtype} sha8={sha8} bytes={len(content)}")
        return jsonify({'success': True, 'name': name, 'sha8': sha8, 'bytes': len(content.encode('utf-8'))})
    except Exception as e:
        logger.exception("Erreur save_rule wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal


@bp.route('/wazuh/rules/<name>', methods=['DELETE'])
@require_api_key
@require_role(2)
@require_permission('can_manage_wazuh')
@threaded_route
def delete_rule(name):
    if not _NAME_RE.fullmatch(name):
        return jsonify({'success': False, 'message': 'Nom invalide'}), 400
    user_id, _ = get_current_user()
    try:
        with get_db_connection() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM wazuh_rules WHERE name = %s", (name,))
            deleted = cur.rowcount
            conn.commit()
        _audit(user_id, 'delete_rule', f"name={name} deleted={deleted}")
        return jsonify({'success': deleted > 0, 'deleted': deleted})
    except Exception as e:
        logger.exception("Erreur delete_rule wazuh : %s", e)
        return erreur_interne(e)   # audit n°2, L2-09 : le detail reste au journal
