"""
fail2ban_manager.py - Helpers SSH pour la gestion Fail2ban sur serveurs distants.

Fonctions pures qui prennent un client Paramiko + root_password et executent
des commandes fail2ban-client via execute_as_root().
"""
import re
import shlex
import ipaddress
import logging

from ssh_utils import execute_as_root

_log = logging.getLogger(__name__)

_JAIL_RE = re.compile(r'^[a-zA-Z0-9_-]+$')


class Fail2banEchec(RuntimeError):
    """Une etape d'un geste fail2ban a echoue, ou un etat n'a pas pu etre lu.

    Audit n°2, L2-14 et L2-18 : les codes retour de `sed`, de l'ajout de bloc, du
    `systemctl restart` et des lectures d'etat etaient JETES. La route rendait
    « Jail X active » et le cache disait « installe » sur un sudo refuse. Le
    message nomme l'ETAPE et son code : il ne porte aucune sortie distante.
    """


def _etape(client, root_password: str, commande: str, etape: str, timeout: int = 10) -> str:
    """Execute UNE etape decisive ; leve `Fail2banEchec` si son code n'est pas nul."""
    out, _err, rc = execute_as_root(client, commande, root_password, timeout=timeout)
    if rc != 0:
        raise Fail2banEchec(f"{etape} : echec (code {rc})")
    return out


def _validate_jail(jail: str) -> str:
    """Valide le nom d'un jail contre l'injection de commandes."""
    jail = jail.strip()
    if not _JAIL_RE.fullmatch(jail):
        raise ValueError(f"Nom de jail invalide : {jail!r}")
    return jail


def _validate_ip(ip: str) -> str:
    """Valide une adresse IP (v4 ou v6) et rend sa forme NORMALISEE.

    E-174. L'ancienne version appelait `ipaddress.ip_address(ip)` pour son seul
    effet de bord, jetait l'objet, et rendait la chaine RECUE. Or l'identifiant
    de portee IPv6 — la partie qui suit un `%` — n'est soumis a aucune
    contrainte : mesure du 2026-08-27 dans `rootwarden_python`, sont acceptes
    `fe80::1%;id;`, `fe80::1%$(id)`, ``fe80::1%`id` ``, `fe80::1%'`, et
    `str()` les rend **verbatim**.

    La valeur repartait ensuite dans un f-string vers `fail2ban-client`, puis
    dans `sudo -S -p '' sh -c <commande entiere>` : `shlex.quote` y protege le
    shell EXTERIEUR et livre la commande intacte, en un seul argument, a un
    `sh -c` distant dont le travail est de l'interpreter. Execution de commande
    arbitraire en root, mesuree : `uid=0`.

    DEUX RAISONS DE REFUSER LE `%` PLUTOT QUE DE NORMALISER :

    1. **normaliser ne ferme rien ici.** La parade habituelle de ce chantier —
       « normaliser d'abord, comparer ensuite » (E-129, `//exemple.com`) — vaut
       quand la valeur sert a COMPARER. Ici elle sert a COMPOSER, et la forme
       normalisee conserve l'identifiant de portee tel quel ;
    2. **aucun appelant legitime n'en envoie.** Une adresse de lien-local avec
       sa portee n'a pas de sens comme cible de bannissement : fail2ban bannit
       ce qu'il a vu se connecter, et ce que les deux portails emettent est une
       adresse publique. Refuser est donc un durcissement, pas une perte de
       capacite — NON MESURE au navigateur, c'est a la suite E2E de l'etablir.
    """
    ip = ip.strip()
    if '%' in ip:
        raise ValueError(
            f"Adresse IP invalide : {ip!r} (identifiant de portee refuse)")
    return str(ipaddress.ip_address(ip))


def _entree_whitelist_sure(valeur: str) -> bool:
    """Vrai si `valeur` est une adresse OU un reseau, sans identifiant de portee.

    La liste blanche ne vient pas que du client : elle est RELUE dans
    `/etc/fail2ban/jail.local` puis recomposee. Une charge ecrite avant ce
    correctif, ou posee a la main dans le fichier, reviendrait donc par la
    relecture. C'est la lecon de V10a : valider aux DEUX bouts, l'ecriture ET
    la relecture.

    Accepte le format CIDR, que `_validate_ip` refuse : les deux entrees par
    defaut du module sont `127.0.0.1/8` et `::1`.
    """
    valeur = (valeur or '').strip()
    if not valeur or '%' in valeur:
        return False
    try:
        ipaddress.ip_network(valeur, strict=False)
        return True
    except ValueError:
        return False


# ── Detection / Installation ────────────────────────────────────────────────

def check_installed(client, root_password: str):
    """Fail2ban est-il installe ? True, False, ou None si on n'a PAS PU le lire.

    Audit n°2, L2-18. La commande porte son marqueur d'absence et sort en 0 ;
    un code non nul veut donc dire qu'elle n'a pas tourne (sudo refuse, session
    coupee). Ce n'est pas « installe » : c'est « je ne sais pas ».
    """
    out, _, rc = execute_as_root(
        client, 'fail2ban-client --version 2>&1 || echo __NOT_INSTALLED__',
        root_password, timeout=10)
    if '__NOT_INSTALLED__' in (out or ''):
        return False
    if rc != 0:
        return None
    return True


def install_fail2ban(client, root_password: str) -> tuple[str, str, int]:
    """Installe fail2ban via apt-get."""
    cmd = (
        'export DEBIAN_FRONTEND=noninteractive && '
        'apt-get update -qq && apt-get install -y fail2ban'
    )
    return execute_as_root(client, cmd, root_password, timeout=120)


# ── Statut global ───────────────────────────────────────────────────────────

def get_status(client, root_password: str) -> dict:
    """
    Retourne le statut global de fail2ban :
      {installed, running, jails: [{name, currently_banned, total_banned}]}
    """
    # Audit n°2, L2-18 : un etat ILLISIBLE leve, il ne se lit pas « installe ».
    # Le cache `fail2ban_status` (que la derive lit) n'est alors pas ecrit.
    installed = check_installed(client, root_password)
    if installed is None:
        raise Fail2banEchec("lecture de l'installation de fail2ban : etat indetermine")
    if not installed:
        return {'installed': False, 'running': False, 'jails': []}

    # Service actif ? (`|| echo inactive` sort en 0 : un code non nul est un echec)
    out = _etape(client, root_password,
                 'systemctl is-active fail2ban 2>/dev/null || echo inactive',
                 "lecture de l'etat du service fail2ban")
    running = out.strip() == 'active'

    if not running:
        return {'installed': True, 'running': False, 'jails': []}

    # Liste des jails
    out = _etape(client, root_password, 'fail2ban-client status 2>/dev/null',
                 'lecture de la liste des jails')

    jails = []
    for line in out.splitlines():
        if 'Jail list:' in line:
            names = line.split(':', 1)[1].strip()
            jails = [j.strip() for j in names.split(',') if j.strip()]
            break

    # Nombre de bans par jail
    jail_stats = []
    for jail in jails:
        try:
            info = get_jail_status(client, root_password, jail)
            jail_stats.append({
                'name': jail,
                'currently_banned': info.get('currently_banned', 0),
                'total_banned': info.get('total_banned', 0),
            })
        except Exception:
            jail_stats.append({'name': jail, 'currently_banned': 0, 'total_banned': 0})

    return {'installed': True, 'running': True, 'jails': jail_stats}


# ── Detail d'un jail ────────────────────────────────────────────────────────

def get_jail_status(client, root_password: str, jail: str) -> dict:
    """
    Retourne les details d'un jail :
      {jail, currently_banned, total_banned, banned_ips[], file_list[]}
    """
    jail = _validate_jail(jail)
    out = _etape(client, root_password,
                 f'fail2ban-client status {shlex.quote(jail)} 2>/dev/null',
                 f'lecture de la jail {jail}')

    result = {
        'jail': jail,
        'currently_banned': 0,
        'total_banned': 0,
        'banned_ips': [],
    }

    for line in out.splitlines():
        line = line.strip()
        if 'Currently banned:' in line:
            try:
                result['currently_banned'] = int(line.split(':')[1].strip())
            except (ValueError, IndexError):
                pass
        elif 'Total banned:' in line:
            try:
                result['total_banned'] = int(line.split(':')[1].strip())
            except (ValueError, IndexError):
                pass
        elif 'Banned IP list:' in line:
            ips = line.split(':', 1)[1].strip()
            result['banned_ips'] = [ip.strip() for ip in ips.split() if ip.strip()]

    return result


def get_jail_config(client, root_password: str, jail: str) -> dict:
    """
    Retourne la config d'un jail : {maxretry, bantime, findtime}.
    """
    jail = _validate_jail(jail)
    config = {}
    for key in ('maxretry', 'bantime', 'findtime'):
        out, _, _ = execute_as_root(
            client, f'fail2ban-client get {shlex.quote(jail)} {key} 2>/dev/null',
            root_password, timeout=10)
        val = out.strip()
        try:
            config[key] = int(val)
        except ValueError:
            config[key] = val
    return config


# ── Garde anti-coupure ──────────────────────────────────────────────────────
#
# Audit n°2, L2-02. Bannir dans la jail `sshd` l'adresse depuis laquelle
# RootWarden joint la machine coupe le canal SSH de la plateforme — et le
# debannissement passe lui-meme par SSH : la reprise exige la console.
# `fail2ban-client set <jail> banip` IGNORE `ignoreip`, la liste blanche ne
# protege donc rien sur ce chemin.
#
# L'adresse a proteger est celle que la MACHINE voit, pas celle que le
# conteneur croit avoir : derriere un NAT elles different. Deux sources, lues
# sur la session meme qui va bannir :
#   1. `$SSH_CONNECTION` du cote distant (premier champ : l'adresse source de
#      la session RootWarden, telle que sshd l'a acceptee) ;
#   2. l'adresse locale du socket de la session (le cas sans NAT).
# Une adresse de bouclage ou non specifiee est refusee sans autre lecture.
#
# ECHEC FERME : si AUCUNE des deux sources n'a pu etre lue, le bannissement est
# refuse. On ne sait pas alors si l'adresse demandee est celle qui nous relie a
# la machine, et l'erreur couterait l'acces a celle-ci.

def _normalise_adresse(valeur):
    try:
        adresse = ipaddress.ip_address(str(valeur).strip().split('%', 1)[0])
    except ValueError:
        return None
    mappee = getattr(adresse, 'ipv4_mapped', None)
    return mappee or adresse


def adresses_de_rootwarden(client) -> set:
    """Les adresses par lesquelles CETTE session joint la machine (voir ci-dessus)."""
    brutes = []
    try:
        _in, sortie, _err = client.exec_command('printf %s "$SSH_CONNECTION"', timeout=10)
        champs = sortie.read().decode('utf-8', 'replace').split()
        if champs:
            brutes.append(champs[0])
    except Exception as e:
        _log.warning("garde anti-coupure : $SSH_CONNECTION illisible (%s)", type(e).__name__)
    try:
        brutes.append(client.get_transport().sock.getsockname()[0])
    except Exception as e:
        _log.warning("garde anti-coupure : adresse locale illisible (%s)", type(e).__name__)
    return {a for a in (_normalise_adresse(b) for b in brutes) if a is not None}


def motif_refus_ban(client, ip: str):
    """Pourquoi bannir `ip` couperait RootWarden, ou None si le geste est sur."""
    cible = _normalise_adresse(_validate_ip(ip))
    if cible is None:
        return f"Adresse IP invalide : {ip!r}"
    if cible.is_loopback or cible.is_unspecified:
        return f"{cible} : adresse locale, jamais bannie (garde anti-coupure)."
    adresses = adresses_de_rootwarden(client)
    if not adresses:
        return ("Adresse de RootWarden indeterminable sur cette machine : bannissement "
                "refuse (garde anti-coupure).")
    if cible in adresses:
        return (f"{cible} est l'adresse par laquelle RootWarden joint cette machine : la "
                f"bannir couperait son acces SSH (garde anti-coupure).")
    return None


# ── Actions ─────────────────────────────────────────────────────────────────

def ban_ip(client, root_password: str, jail: str, ip: str) -> tuple[str, str, int]:
    """Ban une IP dans un jail."""
    jail = _validate_jail(jail)
    ip = _validate_ip(ip)
    # CEINTURE. Les validateurs ci-dessus ferment le vecteur connu ; ce
    # `shlex.quote` ferme la CLASSE. `execute_as_root` protege le shell qui
    # recoit la commande, pas les valeurs qui la composent : ce qui manquait
    # etait une citation A L'INTERIEUR de la commande, la seule qui sache que
    # `{ip}` est une donnee et non du code. E-174, et ce que
    # MODULE-FILTRAGE.md §5.6 reclamait — « un f-string sur une valeur venue
    # du client doit devenir impossible a ecrire par accident ».
    return execute_as_root(
        client, f'fail2ban-client set {shlex.quote(jail)} banip {shlex.quote(ip)}',
        root_password, timeout=10)


def unban_ip(client, root_password: str, jail: str, ip: str) -> tuple[str, str, int]:
    """Unban une IP d'un jail."""
    jail = _validate_jail(jail)
    ip = _validate_ip(ip)
    return execute_as_root(
        client, f'fail2ban-client set {shlex.quote(jail)} unbanip {shlex.quote(ip)}',
        root_password, timeout=10)


def restart_fail2ban(client, root_password: str) -> tuple[str, str, int]:
    """Redémarre le service fail2ban."""
    return execute_as_root(
        client, 'systemctl restart fail2ban',
        root_password, timeout=30)


# ── Configuration ───────────────────────────────────────────────────────────

def get_config_file(client, root_password: str) -> str:
    """Lit le contenu de /etc/fail2ban/jail.local."""
    out, _, _ = execute_as_root(
        client,
        'cat /etc/fail2ban/jail.local 2>/dev/null || echo "[FICHIER ABSENT]"',
        root_password, timeout=10)
    return out


_DOSSIER = '/etc/fail2ban'


# ── Whitelist (ignoreip) ─────────────────────────────────────────────────────

def manage_whitelist(client, root_password: str, action: str, ip: str = '') -> dict:
    """
    Gere la whitelist ignoreip dans jail.local [DEFAULT].
    action: 'list' | 'add' | 'remove'
    """
    # Lire ignoreip actuel
    # Audit n°2, L2-15 : la ligne lue est celle de la section `[DEFAULT]`, pas
    # le premier `ignoreip` venu (une jail peut porter le sien).
    out, _, _ = execute_as_root(
        client,
        "sed -n '/^\\[DEFAULT\\]/,/^\\[/p' /etc/fail2ban/jail.local 2>/dev/null "
        "| grep -E '^ignoreip\\s*=' | head -1 || echo ''",
        root_password, timeout=10)

    # ══ DIRE SI LA LISTE EST LUE OU SUPPOSEE ═════════════════════════════
    #
    # Quand le fichier distant n'a aucune ligne `ignoreip`, cette fonction en
    # SUPPOSE une. Elle rendait jusqu'ici la meme forme dans les deux cas :
    # l'interface affichait donc une liste blanche qui n'existe nulle part sur la
    # machine, sans pouvoir le savoir ni le dire (E-168, mesure le 2026-08-27).
    #
    # `lue` porte la difference. C'est la seule facon honnete pour une interface
    # de distinguer les deux — le deviner reviendrait a comparer la liste au
    # defaut, donc a supposer a son tour.
    current_line = out.strip()
    lue = current_line.startswith('ignoreip')
    if lue:
        current_ips = [x.strip() for x in current_line.split('=', 1)[1].strip().split() if x.strip()]
    else:
        current_ips = ['127.0.0.1/8', '::1']

    if action == 'list':
        return {'success': True, 'ips': current_ips, 'lue': lue}

    if action == 'add':
        ip = _validate_ip(ip)
        if ip not in current_ips:
            current_ips.append(ip)
    elif action == 'remove':
        ip = _validate_ip(ip)
        current_ips = [x for x in current_ips if x != ip]

    # ══ E-174, LA BRANCHE JUMELLE ════════════════════════════════════════
    #
    # `ban_ip` n'etait pas le seul vecteur, et celui-ci est PIRE : la ligne
    # composee ci-dessous part dans un `sed -i '/\[DEFAULT\]/a\<ligne>'`, ou
    # une apostrophe FERME l'argument de sed. Mesure du 2026-08-27, charge
    # `fe80::1%';echo … $(id -u);'` : le `sed` meurt sur « no input files » et
    # la commande injectee s'execute — `uid=0`.
    #
    # Deux verrous, et il en faut DEUX parce que la liste n'a pas qu'une
    # source : ce que le client envoie passe par `_validate_ip`, mais le reste
    # est RELU dans le fichier distant. Une charge posee avant ce correctif, ou
    # a la main, reviendrait par la relecture. Valider aux deux bouts (V10a).
    ecartees = [x for x in current_ips if not _entree_whitelist_sure(x)]
    if ecartees:
        _log.warning(
            "Whitelist : %d entree(s) illisible(s) ecartee(s) de jail.local sur %s",
            len(ecartees), 'la machine visee')
    current_ips = [x for x in current_ips if _entree_whitelist_sure(x)]

    # Ecrire la nouvelle ligne ignoreip
    new_line = 'ignoreip = ' + ' '.join(current_ips)

    # Garde FAIL-CLOSED, et elle n'est pas decorative : elle rend la propriete
    # verifiable au lieu d'etre deduite des deux filtres ci-dessus. Si un jour
    # un troisieme chemin alimente `current_ips`, c'est ici que ca s'arrete.
    if not re.fullmatch(r'ignoreip = [0-9a-fA-F:./ ]*', new_line):
        raise ValueError(
            "Composition de la liste blanche refusee : caractere inattendu")

    import base64
    # La section posee en tete quand `[DEFAULT]` manque. Calculee HORS de la
    # f-string : le saut de ligne y etait ecrit double-echappe, il valait donc
    # une barre oblique inverse suivie d'un `n`, et `jail.local` recevait
    # `[DEFAULT]`, `ignoreip` et la fin de ligne sur UNE SEULE ligne — une
    # section que fail2ban ne reconnait pas.
    entete_b64 = base64.b64encode(('[DEFAULT]\n' + new_line + '\n').encode()).decode()
    # Supprimer l'ancienne ligne ignoreip et ajouter la nouvelle dans [DEFAULT].
    #
    # Audit n°2, L2-15 : `sed -i '/^ignoreip/d'` effacait les `ignoreip` de
    # TOUTES les sections, jails comprises, et l'insertion `/\[DEFAULT\]/a\`
    # n'etait pas ancree (un commentaire citant `[DEFAULT]` la recevait aussi).
    # L'effacement est borne a la section `[DEFAULT]` (de son en-tete au
    # suivant), l'insertion ancree en debut de ligne. `if/then/else` plutot que
    # `A && B || C` : un `sed` d'insertion rate ne declenche plus l'ajout d'une
    # SECONDE section `[DEFAULT]` en tete.
    cmds = [
        ("sed -i '/^\\[DEFAULT\\]/,/^\\[/{/^ignoreip/d}' /etc/fail2ban/jail.local 2>/dev/null; "
         "touch /etc/fail2ban/jail.local"),
        # Ajouter apres [DEFAULT] ou en debut de fichier
        f"if grep -q '^\\[DEFAULT\\]' /etc/fail2ban/jail.local; then "
        f"sed -i '0,/^\\[DEFAULT\\]/s||&\\n{new_line}|' /etc/fail2ban/jail.local; else "
        # Fichier temporaire par `mktemp` DANS /etc/fail2ban (SEC-PY-10, audit
        # 2026-11-24) : `/tmp/f2b_tmp`, chemin fixe dans un dossier ouvert a
        # tous, pouvait etre pre-cree par un compte local, qui le modifiait
        # entre l'ecriture et le `mv` — et devenait proprietaire de
        # `jail.local`, dont les actions s'executent en root. Cree par root
        # dans un dossier de root : 0644 root:root apres `chmod`, comme avant.
        # Accolades : sans elles, `A && B || C && D` lance D meme quand A && B
        # a reussi (le `mv` de l'ancienne forme tournait apres un `sed` reussi).
        f"t=$(mktemp /etc/fail2ban/.jail.local.XXXXXX) && "
        f"printf '%s\\n' '{entete_b64}' | base64 -d | cat - /etc/fail2ban/jail.local > \"$t\" && "
        f"chmod 644 \"$t\" && mv -f \"$t\" /etc/fail2ban/jail.local ; fi",
    ]
    # Audit n°2, L2-14 : chaque etape est DECISIVE. Une ecriture ou un
    # redemarrage rate ne rend plus « Whitelist mise a jour ».
    etapes = ("retrait de l'ancienne liste blanche", "ecriture de la liste blanche")
    for cmd, etape in zip(cmds, etapes):
        _etape(client, root_password, cmd, etape)

    _o, _e, rc_restart = restart_fail2ban(client, root_password)
    if rc_restart != 0:
        raise Fail2banEchec(f"redemarrage de fail2ban : echec (code {rc_restart})")

    # Apres une ecriture, la liste EST dans le fichier : elle n'est plus supposee.
    return {'success': True, 'ips': current_ips, 'lue': True,
            'message': f'Whitelist mise a jour ({action} {ip})'}


def unban_all(client, root_password: str, jail: str) -> dict:
    """Debannit les adresses d'une jail, puis RELIT la jail pour le constater.

    `unbanip --all` n'existe pas : fail2ban y lit une adresse nommee « --all »,
    ne la trouve pas, et sort en 0. Rend {avant, debannies, restantes, nouvelles}.
    """
    jail = _validate_jail(jail)
    avant = get_jail_status(client, root_password, jail)['banned_ips']
    # Une adresse bannie peut etre un reseau ; rien d'autre ne part en commande.
    visees = [x for x in avant if _entree_whitelist_sure(x)]
    for i in range(0, len(visees), 200):
        lot = ' '.join(shlex.quote(x) for x in visees[i:i + 200])
        execute_as_root(client, f'fail2ban-client set {shlex.quote(jail)} unbanip {lot}',
                        root_password, timeout=60)
    apres = set(get_jail_status(client, root_password, jail)['banned_ips']) if avant else set()
    restantes = [x for x in visees if x in apres]
    if restantes:
        # Avant fail2ban 0.11, une commande ne prend qu'une adresse.
        lot = ' '.join(shlex.quote(x) for x in restantes)
        execute_as_root(
            client, f'for ip in {lot}; do fail2ban-client set {shlex.quote(jail)} '
                    'unbanip "$ip"; done', root_password, timeout=100)
        apres = set(get_jail_status(client, root_password, jail)['banned_ips'])
    restantes = [x for x in avant if x in apres]
    return {'avant': len(avant), 'debannies': len(avant) - len(restantes),
            'restantes': restantes, 'nouvelles': len(apres - set(avant))}


def get_fail2ban_logs(client, root_password: str, lines: int = 50) -> str:
    """Lit les dernieres lignes du log fail2ban."""
    lines = max(10, min(500, int(lines)))
    #   `lines` ne peut pas porter de metacaractere : la ligne precedente en
    #   fait `max(10, min(500, int(lines)))`. `int()` LEVE sur tout ce qui
    #   n'est pas numerique, et le clamp borne le reste a [10, 500]. La valeur
    #   interpolee est donc un ENTIER entre 10 et 500, jamais une chaine.
    #   `shlex.quote` sur un int n'ajouterait rien — c'est le TYPE qui neutralise.
    #   (`backend/routes/fail2ban.py:600` documente que la borne vit ici.)
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, _, _ = execute_as_root(
        client, f'tail -n {lines} /var/log/fail2ban.log 2>/dev/null || echo "[LOG ABSENT]"',
        root_password, timeout=10)
    return out


# ── Templates de configuration ──────────────────────────────────────────────

JAIL_TEMPLATES = {
    'permissive': {'maxretry': 10, 'bantime': 600,   'findtime': 600,  'label': 'Permissif (dev/test)'},
    'moderate':   {'maxretry': 5,  'bantime': 3600,  'findtime': 600,  'label': 'Modere (production)'},
    'strict':     {'maxretry': 3,  'bantime': 86400, 'findtime': 3600, 'label': 'Strict (serveur expose)'},
}


# ── GeoIP ───────────────────────────────────────────────────────────────────

import time as _time
import requests as _requests

_geoip_cache = {}
_GEOIP_TTL = 3600  # 1 heure
# Audit n°2, L2-36 : le cache n'etait borne que par un TTL verifie a la LECTURE,
# sans eviction. Il est borne en nombre : au-dela, les plus anciennes entrees
# partent.
_GEOIP_CACHE_MAX = 1024
# Audit n°2, L2-36 : HTTPS. Le service precedent (ip-api.com) n'offre pas HTTPS
# sur son offre gratuite : l'adresse bannie (donnee personnelle) partait en
# clair. Le service est change, pas le contrat : la fonction reste ETEINTE par
# defaut (`GEOIP_ENABLED`), aucune redirection n'est suivie, et la reponse
# n'est retenue que si elle est un 200 qui se dit reussi.
_GEOIP_URL = 'https://ipwho.is/{ip}'


def _geoip_memorise(ip, now, result):
    perimees = [k for k, (ts, _d) in _geoip_cache.items() if now - ts >= _GEOIP_TTL]
    for k in perimees:
        _geoip_cache.pop(k, None)
    while len(_geoip_cache) >= _GEOIP_CACHE_MAX:
        _geoip_cache.pop(next(iter(_geoip_cache)))
    _geoip_cache[ip] = (now, result)


def geoip_lookup(ip: str) -> dict:
    """Lookup GeoIP par HTTPS (ipwho.is). Cache 1h, borne en nombre."""
    ip = _validate_ip(ip)

    # Ne pas envoyer les IPs privees
    addr = ipaddress.ip_address(ip)
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        return {'country': 'Local', 'countryCode': 'LO', 'ip': ip}

    # ══ GEOIP_ENABLED : aucun appel sortant quand l'exploitant l'a eteint ══════
    #
    # ⚠ PLACEE ICI, ET PAS PLUS HAUT. Le controle d'adresse privee ci-dessus rend
    # `Local`/`LO` SANS aucun trafic : c'est une reponse EXACTE, pas un repli.
    # Mettre cette garde avant lui ferait dire « desactive » pour une adresse
    # locale — on perdrait une information juste, sur le cas le plus frequent en
    # reseau clos, et pour rien.
    #
    # ⚠ CODE NEUF, PAS `'??'`. L'ecran traduit PAR CODE : `'??'` y signifie « le
    # service n'a pas su repondre ». Reutiliser ce code afficherait un reglage
    # DELIBERE comme une panne du tiers — quelqu'un chercherait un incident
    # inexistant, ou rallumerait l'interrupteur en croyant reparer.
    from config import Config
    if not Config.GEOIP_ENABLED:
        return {'country': 'Desactive', 'countryCode': 'OFF', 'ip': ip}

    # Cache
    now = _time.time()
    if ip in _geoip_cache:
        ts, data = _geoip_cache[ip]
        if now - ts < _GEOIP_TTL:
            return data

    try:
        resp = _requests.get(
            _GEOIP_URL.format(ip=ip),
            params={'fields': 'success,country,country_code'},
            timeout=5, allow_redirects=False)
        data = resp.json() if resp.status_code == 200 else {}
        if isinstance(data, dict) and data.get('success') is True \
                and isinstance(data.get('country'), str) \
                and isinstance(data.get('country_code'), str):
            result = {'country': data['country'][:64],
                      'countryCode': data['country_code'][:2], 'ip': ip}
        else:
            result = {'country': 'Inconnu', 'countryCode': '??', 'ip': ip}
    except Exception:
        result = {'country': 'Erreur', 'countryCode': '??', 'ip': ip}

    _geoip_memorise(ip, now, result)
    return result


# ── Detection des services installés ────────────────────────────────────────

# Mapping : service_name → (check_command, jail_names, log_path)
KNOWN_SERVICES = {
    'sshd':       ('which sshd',                          ['sshd'],                          '/var/log/auth.log'),
    'vsftpd':     ('which vsftpd',                        ['vsftpd'],                        '/var/log/vsftpd.log'),
    'proftpd':    ('which proftpd',                       ['proftpd'],                       '/var/log/proftpd/proftpd.log'),
    'pure-ftpd':  ('which pure-ftpd',                     ['pure-ftpd'],                     '/var/log/syslog'),
    'apache2':    ('which apache2 || which httpd',        ['apache-auth', 'apache-badbots', 'apache-noscript'], '/var/log/apache2/error.log'),
    'nginx':      ('which nginx',                         ['nginx-http-auth', 'nginx-botsearch', 'nginx-bad-request'], '/var/log/nginx/error.log'),
    'postfix':    ('which postfix',                       ['postfix', 'postfix-sasl'],        '/var/log/mail.log'),
    'dovecot':    ('which dovecot',                       ['dovecot'],                        '/var/log/mail.log'),
}


def detect_services(client, root_password: str) -> list[dict]:
    """
    Detecte les services installés et les jails fail2ban disponibles.
    Retourne une liste de dicts : {service, installed, jails: [{name, available, enabled}]}
    """
    # Récupérer les jails actifs actuels
    active_jails = set()
    out, _, _ = execute_as_root(
        client, 'fail2ban-client status 2>/dev/null',
        root_password, timeout=10)
    for line in out.splitlines():
        if 'Jail list:' in line:
            names = line.split(':', 1)[1].strip()
            active_jails = {j.strip() for j in names.split(',') if j.strip()}
            break

    results = []
    for service, (check_cmd, jail_names, log_path) in KNOWN_SERVICES.items():
        #   `check_cmd` est l'un des HUIT litteraux de `KNOWN_SERVICES` (:438) :
        #   `which sshd`, `which vsftpd`, `which apache2 || which httpd`, etc.
        #   Aucune donnee de requete n'y entre, et le dictionnaire n'est MUTE
        #   nulle part (0 occurrence de `KNOWN_SERVICES[`, `.update(`, `.pop(`
        #   dans tout `backend/`). C'est l'ORIGINE qui neutralise, pas un
        #   echappement — et `shlex.quote` casserait la commande, puisque la
        #   valeur EST une commande et non un argument.
        # nosemgrep: rw-shell-fstring-execute-as-root
        out, _, _ = execute_as_root(
            client, f'{check_cmd} >/dev/null 2>&1 && echo INSTALLED || echo MISSING',
            root_password, timeout=5)
        installed = 'INSTALLED' in out

        jails = []
        for jn in jail_names:
            jails.append({
                'name': jn,
                'available': installed,
                'enabled': jn in active_jails,
            })
        results.append({
            'service': service,
            'installed': installed,
            'log_path': log_path,
            'jails': jails,
        })

    return results


def enable_jail(client, root_password: str, jail: str,
                maxretry: int = 5, bantime: int = 3600, findtime: int = 600) -> str:
    """
    Active un jail dans jail.local et redémarre fail2ban.
    Crée le fichier jail.local si absent. Ajoute/remplace la section [jail].
    """
    jail = _validate_jail(jail)
    maxretry = max(1, min(100, int(maxretry)))
    bantime = max(60, int(bantime))
    findtime = max(60, int(findtime))

    jail_block = (
        f"\n[{jail}]\n"
        f"enabled = true\n"
        f"maxretry = {maxretry}\n"
        f"bantime = {bantime}\n"
        f"findtime = {findtime}\n"
    )

    # Supprimer l'ancien bloc s'il existe, puis ajouter le nouveau
    # On utilise sed pour supprimer le bloc [jail] existant
    remove_cmd = (
        f"sed -i '/^\\[{jail}\\]/,/^\\[/{{/^\\[{jail}\\]/d;/^\\[/!d}}' "
        f"/etc/fail2ban/jail.local 2>/dev/null; "
        f"touch /etc/fail2ban/jail.local"
    )
    # Audit n°2, L2-14 : chaque etape est decisive (voir `Fail2banEchec`).
    _etape(client, root_password, remove_cmd, f"retrait de l'ancien bloc [{jail}]")

    # Ajouter le nouveau bloc via base64 pour éviter les problemes d'echappement
    import base64
    encoded = base64.b64encode(jail_block.encode()).decode()
    add_cmd = f"printf '%s' '{encoded}' | base64 -d >> /etc/fail2ban/jail.local"
    _etape(client, root_password, add_cmd, f"ajout du bloc [{jail}]")

    # Restart
    _o, _e, rc = restart_fail2ban(client, root_password)
    if rc != 0:
        raise Fail2banEchec(f"redemarrage de fail2ban : echec (code {rc})")
    return f"Jail {jail} active (maxretry={maxretry}, bantime={bantime}s, findtime={findtime}s)"


def disable_jail(client, root_password: str, jail: str) -> str:
    """Desactive un jail en mettant enabled=false dans jail.local."""
    jail = _validate_jail(jail)

    jail_block = f"\n[{jail}]\nenabled = false\n"

    remove_cmd = (
        f"sed -i '/^\\[{jail}\\]/,/^\\[/{{/^\\[{jail}\\]/d;/^\\[/!d}}' "
        f"/etc/fail2ban/jail.local 2>/dev/null; "
        f"touch /etc/fail2ban/jail.local"
    )
    _etape(client, root_password, remove_cmd, f"retrait de l'ancien bloc [{jail}]")

    import base64
    encoded = base64.b64encode(jail_block.encode()).decode()
    add_cmd = f"printf '%s' '{encoded}' | base64 -d >> /etc/fail2ban/jail.local"
    _etape(client, root_password, add_cmd, f"ajout du bloc [{jail}]")

    _o, _e, rc = restart_fail2ban(client, root_password)
    if rc != 0:
        raise Fail2banEchec(f"redemarrage de fail2ban : echec (code {rc})")
    return f"Jail {jail} desactive"
