"""
services_manager.py - Helpers SSH pour la gestion des services systemd sur serveurs distants.

Fonctions pures qui prennent un client Paramiko + root_password et executent
des commandes systemctl via execute_as_root().
"""
import re
import logging

from ssh_utils import execute_as_root

_log = logging.getLogger(__name__)

# E-182 : le premier caractere ne peut etre ni `-` ni `.`.
# Audit n°2, L2-37 : c'est le SEUL predicat du nom. La route l'importe (elle
# avait sa propre copie, qui admettait un `-` en tete), et chaque `systemctl`
# porte en plus un `--` avant le nom : une option ne peut plus y entrer, meme
# si ce motif s'elargissait un jour.
# `-.mount` est le nom de l'unite du systeme de fichiers RACINE dans systemd, et
# `-.slice` la tranche racine. Tous deux franchissaient cette classe ET
# `_check_protected`. L'effet n'est PAS etabli et ne doit pas l'etre : le geste a
# eprouver serait un `systemctl stop` sur la racine.
# Aucun nom de service reel ne commence par l'un de ces deux caracteres.
_SERVICE_RE = re.compile(r'^[a-zA-Z0-9@_:][a-zA-Z0-9@._:-]*$')  # systemd unit names

PROTECTED_SERVICES = [
    'sshd', 'ssh', 'systemd-journald', 'systemd-logind',
    'dbus', 'dbus-broker',
]

# ══ CE QUE L'ECRAN SERVICES NE PILOTE PAS — audit 2026-11-24, SEC-PY-7 ═══════
#
# La liste ci-dessus ne protegeait que l'ACCES (ssh, journal, sessions, bus).
# Un role 1 porteur de `can_manage_services` pouvait donc :
#
#   - `start poweroff.target` / `reboot.target` / `rescue.target` : eteindre ou
#     redemarrer la machine, ou la basculer en mode mono-utilisateur — en
#     contournant le quatre-yeux ET la fenetre de maintenance de
#     `/reboot_server`, reserve au role 2 ;
#   - `start debug-shell` : un shell ROOT sans authentification sur tty9 ;
#   - `stop wazuh-agent` / `auditd` / un EDR : aveugler la detection avant
#     d'agir.
#
# DEUX REGLES, pas une liste qu'on allongerait a chaque incident :
#
# 1. LE TYPE D'UNITE. L'ecran liste des `.service` (`list-units
#    --type=service`) : seuls `.service`, `.socket` et `.timer` (et un nom sans
#    suffixe, que systemctl lit comme un `.service`) se pilotent ici. Les
#    `.target` — tous les etats du systeme —, `.mount`, `.swap`, `.slice`,
#    `.scope`, `.device`, `.automount` et `.path` sont refuses PAR
#    CONSTRUCTION : un `.target` ajoute demain par une distribution l'est
#    aussi.
# 2. LES UNITES SENSIBLES, par RADICAL (`_radical_unite` : `.socket`, `.timer`
#    et instances `@` compris) : les services qui realisent un changement
#    d'etat du systeme (`systemd-poweroff`...), le shell de depannage, et les
#    agents de securite. Les pare-feu (`ufw`, `firewalld`) n'y sont PAS : ils
#    ont un usage d'exploitation courant (rechargement), et les retirer de
#    l'ecran est une decision d'exploitant.
#
# La lecture (statut, journal) reste permise sur toutes ces unites.
_TYPES_UNITE = {'service', 'socket', 'device', 'mount', 'automount', 'swap',
                'target', 'path', 'timer', 'slice', 'scope'}
_TYPES_PILOTABLES = {'service', 'socket', 'timer'}

UNITES_SENSIBLES = frozenset({
    # changements d'etat du systeme (services et alias sans suffixe)
    'poweroff', 'reboot', 'halt', 'kexec', 'soft-reboot', 'shutdown', 'exit',
    'rescue', 'emergency', 'ctrl-alt-del', 'default',
    'suspend', 'hibernate', 'hybrid-sleep', 'suspend-then-hibernate', 'sleep',
    'systemd-poweroff', 'systemd-reboot', 'systemd-halt', 'systemd-kexec',
    'systemd-soft-reboot', 'systemd-suspend', 'systemd-hibernate',
    'systemd-hybrid-sleep', 'systemd-suspend-then-hibernate',
    # shell root sans authentification
    'debug-shell',
    # agents de securite : journal d'audit, HIDS/EDR, controle d'integrite, MAC
    'auditd', 'wazuh-agent', 'ossec', 'falcon-sensor', 'mdatp', 'osqueryd',
    'elastic-agent', 'elastic-endpoint', 'sysmon', 'aide', 'apparmor',
})

# ══ RESEAU ET JOURNAL : PAS PAR UN ROLE 1 — audit n°2, L2-03 ════════════════
#
# Un `stop networking` (ou `NetworkManager`, `systemd-networkd`) coupe la
# machine ET RootWarden, sans retour possible depuis le portail : le geste qui
# reparerait passe par le meme reseau. `systemd-resolved` casse la resolution de
# noms, `rsyslog`/`syslog-ng` aveuglent la journalisation distante. Ces unites
# restaient pilotables par un ROLE 1 porteur de `can_manage_services`.
#
# Elles ne sont pas rangees dans `UNITES_SENSIBLES` (refus pour TOUS) : un
# administrateur a un usage legitime du redemarrage d'un resolveur ou d'un
# journal. La regle est donc fonction du ROLE : refus en dessous du role 2.
# Un appel qui ne dit pas son role (`role=None`) est traite comme un role 1 —
# le defaut tombe du cote du refus.
UNITES_RESEAU_ET_JOURNAL = frozenset({
    'networking', 'networkmanager', 'systemd-networkd', 'systemd-resolved',
    'dhcpcd', 'rsyslog', 'syslog-ng',
    # Un `ifup@eth0` arrete execute `ifdown eth0`. Lien Wi-Fi et tunnel compris.
    'ifup', 'wpa_supplicant', 'wg-quick', 'connman', 'iwd',
})
ROLE_PILOTE_RESEAU = 2

# Une base de donnees peut mettre plus d'une minute a s'arreter. Reste sous le
# delai de la passerelle (120 s), pour que l'ecran recoive une vraie reponse.
DELAI_GESTE = 90

SERVICE_CATEGORIES = {
    'web':        ['nginx', 'apache2', 'httpd', 'caddy', 'lighttpd', 'traefik', 'haproxy'],
    'db':         ['mysql', 'mysqld', 'mariadb', 'postgresql', 'mongod', 'redis-server', 'redis', 'memcached'],
    'mail':       ['postfix', 'dovecot', 'sendmail', 'exim4', 'opendkim'],
    'security':   ['fail2ban', 'ufw', 'firewalld', 'apparmor', 'clamav-daemon', 'clamav-freshclam'],
    'monitoring': ['zabbix-agent', 'zabbix-agent2', 'prometheus', 'grafana-server', 'node_exporter', 'telegraf', 'collectd'],
    'ssh':        ['sshd', 'ssh'],
    'system':     ['cron', 'rsyslog', 'systemd-journald', 'systemd-logind', 'dbus', 'dbus-broker', 'ntp', 'chrony', 'systemd-timesyncd'],
    'network':    ['NetworkManager', 'networking', 'systemd-networkd', 'systemd-resolved', 'dnsmasq', 'bind9', 'named'],
    'containers': ['docker', 'containerd', 'podman', 'k3s'],
    'ftp':        ['vsftpd', 'proftpd', 'pure-ftpd'],
}

# Index inverse : service -> categorie
_CATEGORY_INDEX = {}
for _cat, _svcs in SERVICE_CATEGORIES.items():
    for _s in _svcs:
        _CATEGORY_INDEX[_s] = _cat


# ── Validation ─────────────────────────────────────────────────────────────

def _validate_service_name(name: str) -> str:
    """Valide le nom d'un service contre l'injection de commandes."""
    name = name.strip()
    if not _SERVICE_RE.fullmatch(name):
        raise ValueError(f"Nom de service invalide : {name!r}")
    return name


def _categorize(name: str) -> str:
    """Retourne la categorie d'un service, 'other' si inconnu."""
    # Retirer le suffixe .service si present
    base = name.replace('.service', '')
    return _CATEGORY_INDEX.get(base, 'other')


# ── Parsing ────────────────────────────────────────────────────────────────

def _parse_service_list(output: str) -> list[dict]:
    """
    Parse la sortie de systemctl list-units --type=service --plain.
    Retourne une liste de dicts : {name, load, active, sub, description}
    """
    services = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith('UNIT') or line.startswith('LOAD'):
            continue
        # Format : UNIT LOAD ACTIVE SUB DESCRIPTION...
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit = parts[0]
        if not unit.endswith('.service'):
            continue
        services.append({
            'name': unit,
            'load': parts[1],
            'active': parts[2],
            'sub': parts[3],
            'description': parts[4] if len(parts) > 4 else '',
        })
    return services


# ── Lecture qui ne se tait pas ─────────────────────────────────────────────

class ServiceEchec(RuntimeError):
    """Une lecture a echoue : son resultat est inconnu, pas vide."""


class UniteRefusee(ValueError):
    """Cette unite ne se pilote pas d'ici (ou pas avec ce role)."""


def _lit(client, root_password: str, commande: str, objet: str) -> str:
    out, err, rc = execute_as_root(client, commande, root_password, timeout=15)
    if rc != 0:
        lignes = (err or out or '').strip().splitlines()
        motif = f' : {lignes[0][:200]}' if lignes else ''
        raise ServiceEchec(f"Impossible de lire {objet} (code {rc}){motif}")
    return out


# ── Liste des services ─────────────────────────────────────────────────────

def list_services(client, root_password: str, role=None) -> list[dict]:
    """
    Liste tous les services systemd avec leur statut et categorie.
    Combine list-units (etat runtime) et list-unit-files (enabled/disabled).
    """
    # Etat runtime. Un echec se dit : « aucun service » serait une fausse lecture.
    out = _lit(client, root_password,
               'systemctl list-units --type=service --all --no-pager --plain',
               'la liste des services')
    services = _parse_service_list(out)

    # Statut enabled/disabled depuis unit-files
    out2, _, _ = execute_as_root(
        client,
        'systemctl list-unit-files --type=service --no-pager',
        root_password, timeout=15)

    enabled_map = {}
    for line in out2.splitlines():
        line = line.strip()
        if not line or line.startswith('UNIT') or 'unit files listed' in line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            enabled_map[parts[0]] = parts[1]

    # Enrichir chaque service
    for svc in services:
        base = svc['name'].replace('.service', '')
        svc['category'] = _categorize(base)
        svc['protected'] = motif_refus_unite(svc['name'], role) is not None
        svc['unit_file_state'] = enabled_map.get(svc['name'], 'unknown')

    return services


# ── Statut detaille d'un service ───────────────────────────────────────────

def get_service_status(client, root_password: str, service: str) -> dict:
    """
    Retourne les proprietes detaillees d'un service via systemctl show.
    """
    service = _validate_service_name(service)
    props = 'ActiveState,SubState,MainPID,MemoryCurrent,Description,LoadState,UnitFileState,ExecMainStartTimestamp'
    #   `service` est passe par `_validate_service_name` a la ligne 138. Ce
    #   validateur fait `.strip()` PUIS `_SERVICE_RE.fullmatch` (:52), sur
    #   `^[a-zA-Z0-9@_:][a-zA-Z0-9@._:-]*$` — le jeu de caracteres legal d'un nom
    #   d'unite systemd, et rien de plus.
    #
    #   EPREUVE du 2026-09-09, sur la fonction entiere et non sur le motif seul :
    #     ACCEPTE  sshd · nginx.service · getty@tty1.service · user@1000.service
    #     REFUSE   `sshd; id` · `sshd && id` · `sshd|id` · `$(id)` · backtick
    #              · `sshd\nid` · `../etc/passwd` · `sshd id` · `-sshd` · `.sshd` · ''
    #     NORMALISE `sshd\n` -> `sshd` : le `.strip()` precede le `fullmatch`,
    #              donc le piege du `$` python (qui accepte un `\n` final) est
    #              ferme DEUX fois ici.
    #   C'est le REJET qui neutralise. `shlex.quote` serait redondant.
    #   `props` (:139) est un litteral pose UNE ligne au-dessus : la liste des
    #   proprietes systemd demandees. Aucune donnee de requete n'y entre.
    out = _lit(client, root_password, f'systemctl show --property={props} -- {service}',
               f"l'état de {service}")

    result = {'service': service}
    for line in out.splitlines():
        line = line.strip()
        if '=' in line:
            key, val = line.split('=', 1)
            result[key] = val
    return result


# ── Actions ────────────────────────────────────────────────────────────────

def _radical_unite(service: str) -> str:
    """Rend le RADICAL d'une unite systemd : ce qui precede le premier `.` ou `@`.

    E-150. `_check_protected` comparait sur `service.replace('.service','')`, donc
    il ne connaissait qu'UNE forme d'unite. `ssh.socket`, `sshd.socket` et
    `ssh@.service` passaient au travers — et sur un hote a activation par socket,
    ce qui est le defaut sur Debian recente, arreter `ssh.socket` coupe l'acces
    SSH, **y compris celui de RootWarden**.

    Le radical ferme la famille ENTIERE, y compris les types d'unite qui
    n'existent pas encore dans ce code : `.socket`, `.timer`, `.path`,
    `.target`, et les instances `@`.

    Il SUR-protege legerement — un service nomme `ssh.quelquechose` serait
    refuse. C'est la bonne direction : le cout d'un refus est un message, celui
    d'une coupure est l'acces a la machine.
    """
    base = (service or '').strip()
    for separateur in ('@', '.'):
        base = base.split(separateur, 1)[0]
    return base


def motif_refus_unite(service: str, role=None):
    """Pourquoi cette unite ne se pilote pas d'ici, ou None si elle se pilote.

    Le SEUL predicat : les routes (refus avant toute session SSH), les fonctions
    de controle de ce module (`_check_protected`) et l'inventaire (drapeau
    `protected` de l'ecran) l'interrogent tous. Voir `UNITES_SENSIBLES`.
    """
    nom = (service or '').strip()
    base = _radical_unite(nom)
    if base in PROTECTED_SERVICES:
        return f"Service protege, action interdite : {base}"
    suffixe = nom.rsplit('.', 1)[1].lower() if '.' in nom else ''
    if suffixe in _TYPES_UNITE and suffixe not in _TYPES_PILOTABLES:
        return f"Unite .{suffixe} : non pilotable depuis la gestion des services"
    if base.lower() in UNITES_SENSIBLES:
        return f"Unite sensible, action interdite : {base}"
    if base.lower() in UNITES_RESEAU_ET_JOURNAL:
        try:
            niveau = int(role) if role is not None else 0
        except (TypeError, ValueError):
            niveau = 0
        if niveau < ROLE_PILOTE_RESEAU:
            return (f"Unite reseau ou journal, pilotage reserve aux administrateurs "
                    f"(role 2) : {base}")
    return None


def _check_protected(service: str, role=None):
    """Leve une ValueError si l'unite ne se pilote pas d'ici. Voir `motif_refus_unite`."""
    motif = motif_refus_unite(service, role)
    if motif:
        raise UniteRefusee(motif)


def _verifie_identite(client, root_password: str, service: str, role=None):
    """Juge l'unite REELLE que ce nom designe sur la machine.

    `syslog.service` est un autre nom de `rsyslog.service`, et
    `dbus-org.freedesktop.login1` de `systemd-logind` : juger le nom recu
    laisserait piloter par un alias ce qui est protege. systemd rend tous les
    noms d'une unite, meme inconnue ; une reponse sans nom est un refus.
    """
    out = _lit(client, root_password, f'systemctl show --property=Id,Names -- {service}',
               f"l'identité de {service}")
    noms = {n for ligne in out.splitlines() if ligne.startswith(('Id=', 'Names='))
            for n in ligne.split('=', 1)[1].split()}
    if not noms:
        raise ServiceEchec(f"Impossible de lire l'identité de {service} : rien n'a été fait")
    for nom in sorted(noms):
        motif = motif_refus_unite(nom, role)
        if motif:
            raise UniteRefusee(f"{service} désigne {nom} sur cette machine. {motif}")


def start_service(client, root_password: str, service: str, role=None) -> tuple[str, str, int]:
    """Demarre un service systemd."""
    service = _validate_service_name(service)
    _check_protected(service, role)
    _verifie_identite(client, root_password, service, role)
    #   `service` valide a la ligne 187 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client, f'systemctl start -- {service}',
        root_password, timeout=DELAI_GESTE)


def stop_service(client, root_password: str, service: str, role=None) -> tuple[str, str, int]:
    """Arrete un service systemd."""
    service = _validate_service_name(service)
    _check_protected(service, role)
    _verifie_identite(client, root_password, service, role)
    #   `service` valide a la ligne 196 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client, f'systemctl stop -- {service}',
        root_password, timeout=DELAI_GESTE)


def restart_service(client, root_password: str, service: str, role=None) -> tuple[str, str, int]:
    """Redemarre un service systemd."""
    service = _validate_service_name(service)
    _check_protected(service, role)
    _verifie_identite(client, root_password, service, role)
    #   `service` valide a la ligne 205 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client, f'systemctl restart -- {service}',
        root_password, timeout=DELAI_GESTE)


def enable_service(client, root_password: str, service: str, role=None) -> tuple[str, str, int]:
    """Active un service au demarrage."""
    service = _validate_service_name(service)
    _check_protected(service, role)
    _verifie_identite(client, root_password, service, role)
    #   `service` valide a la ligne 214 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client, f'systemctl enable -- {service}',
        root_password, timeout=DELAI_GESTE)


def disable_service(client, root_password: str, service: str, role=None) -> tuple[str, str, int]:
    """Desactive un service au demarrage."""
    service = _validate_service_name(service)
    _check_protected(service, role)
    _verifie_identite(client, root_password, service, role)
    #   `service` valide a la ligne 223 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client, f'systemctl disable -- {service}',
        root_password, timeout=DELAI_GESTE)


# ── Logs ───────────────────────────────────────────────────────────────────

def get_service_logs(client, root_password: str, service: str, lines: int = 50) -> str:
    """Lit les dernieres lignes du journal d'un service via journalctl."""
    service = _validate_service_name(service)
    lines = max(10, min(500, int(lines)))
    #   `service` valide a la ligne 234 — meme validateur que les six autres
    #   fonctions de controle de ce module, dont l'epreuve est detaillee au
    #   premier site annote (`get_service_status`). Ce qui est propre a CE site :
    #   la validation est bien PRESENTE, deux lignes avant l'appel.
    #   `lines` (:235) est `max(10, min(500, int(lines)))` : `int()` LEVE sur
    #   tout non-numerique et le clamp borne le reste. La valeur interpolee est
    #   un ENTIER de [10, 500] — c'est le TYPE qui neutralise, pas un rejet.
    return _lit(client, root_password, f'journalctl --unit={service} -n {lines} --no-pager',
                f'le journal de {service}')
