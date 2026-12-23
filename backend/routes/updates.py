"""
routes/updates.py - Routes de mises a jour Linux (APT, scheduling).

Note: Les routes Zabbix ont ete deplacees dans routes/supervision.py.
L'ancienne route /update_zabbix redirige vers /supervision/zabbix/deploy.
"""
import os
import re
import time
import hmac
import hashlib
import logging
from flask import Blueprint, jsonify, request, Response
from config import Config
from routes.helpers import require_api_key, require_role, require_permission, require_machine_access, threaded_route, get_db_connection, server_decrypt_password, logger, get_current_user, erreur_interne

# ══ E-389 : LE BACKEND ETAIT PLUS PERMISSIF QUE LES DEUX PAGES QU'IL SERT ════
#
# Les 13 routes POST de ce module n'avaient NI role NI permission — seules
# `@require_api_key` et `@require_machine_access`. Or les deux portails
# exigent une permission a l'etage PAGE :
#   legacy  : checkPermission('can_update_linux')
#   portage : web.php:446  ->middleware(['role:1', 'perm:can_update_linux'])
# et `can_update_linux` n'apparaissait NULLE PART dans `backend/routes/`.
#
# Ce que ce trou rendait atteignable : `documentation.php` est un forgeur de
# requetes graphique (champ libre + corps libre), au MENU, ouvert a tout
# compte de role 1. Un compte role 1 actif SANS `can_update_linux`, mais
# assigne a une machine, pouvait donc declencher `apt full-upgrade` et
# `dpkg_repair` dessus en trois clics — et la machine assignee mesuree est
# `srv-prod`, en PRODUCTION.
#
# Pourquoi une PERMISSION et pas `@require_role(2)` : un role 1 porteur de
# `can_update_linux` a le DROIT de mettre a jour ses machines (web.php:442
# le dit et reprend le legacy). Un role 2 backend aurait defait la page qu'il
# protege. Le correctif ne fait que cesser d'etre plus permissif qu'elle.
#
# Trois routes NE recoivent PAS la permission, chacune pour une raison mesuree :
#   /apt_check_lock, /update_zabbix  -> seul appelant `adm/health_check.php`,
#       qui exige role 2 + `can_admin_portal` : `@require_role(2)` est le
#       miroir fidele, la permission serait un contresens.
#   /update_security_exec            -> AUCUN garde ajoute. Point d'entree
#       machine-a-machine appele par un cron sur la machine distante, avec son
#       propre HMAC borne au machine_id (`X-Update-Token`). Son docstring dit
#       qu'il REMPLACE les decorateurs de session « qu'un cron ne peut pas
#       satisfaire » : un role l'aurait casse. Son absence de
#       `@require_api_key` n'est pas un trou, c'est un autre schema.
#
# ⚠ `require_permission` court-circuite au role 3 (helpers.py:338) : un
# superadmin passe SANS porter la ligne. C'est voulu — mais ce garde ne
# s'applique donc pas a tous, et se lit de travers si on l'ignore.
from ssh_utils import ssh_session, validate_machine_id, execute_as_root, execute_as_root_stream


# ══ E-463 : `time_` ET `date` ATTEIGNAIENT UNE LIGNE DE `cron.d` EXECUTEE EN ROOT ══
#
# Les deux routes « advanced » construisaient leur expression cron par
# `time_.split(':')` et `date.split('-')`, sans AUCUNE validation de forme —
# `if not all([date, time_])` ne verifie que la PRESENCE. Le resultat part en
# base64 vers `/etc/cron.d/…`, puis `chmod 0644` et `systemctl restart cron`.
#
# ⚠ LE BASE64 N'EST PAS LE DEFAUT, IL EST LE TRANSPORTEUR. Cote shell il est
# irreprochable — alphabet `[A-Za-z0-9+/=]`, aucun metacaractere — et c'est
# pourquoi la regle semgrep de shell se tait A JUSTE TITRE. **Mais le puits n'est
# pas le shell** : le flux decode est un fichier `cron.d`, ou un saut de ligne
# suivi de n'importe quoi devient UNE LIGNE EXECUTEE EN ROOT.
#
# ══ POURQUOI DERIVER ET NON FILTRER ════════════════════════════════════════
#
# Une regex serait le mauvais remede, et pas seulement par gout : en Python, une
# ancre `$` accepte un `\n` FINAL. Une garde de ce type ne tient alors que par le
# `.strip()` voisin — et un `.strip()` voisin se retire par megarde.
#
# Ces deux fonctions RENDENT DES ENTIERS. La chaine recue n'est jamais reemise,
# donc rien de ce qu'elle contient ne peut survivre. C'est ce qui rend inoffensive
# la tolerance de `int()`, mesuree le 2026-09-08 :
#
#     int('14\n')  ->  14      le saut de ligne est avale... et jete avec la chaine
#     int('\u0661\u0664')   ->  14      chiffres arabes-indiens acceptes, meme resultat
#     int('14\n* * * * * root x')  ->  ValueError
#
# **Un filtre aurait du enumerer ce que `int()` tolere. Une derivation s'en
# moque** — elle n'emploie que la valeur produite.
#
# `strptime` refuse la queue (`'2026-01-05\n'` -> ValueError), et on rend quand
# meme `d.year/d.month/d.day` : la meme raison, deux fois.
#
# ⚠ Et la forme etait DEJA dans ce fichier : l'ancienne route `schedule_update`
# (retiree le 2026-11-16) ecrivait dans le meme puits et n'interpolait que
# `int(data.get('interval_minutes'))`.


def _cron_heure_minute(brut):
    """(heure, minute) bornes depuis « HH:MM ». Leve `ValueError` sinon.

    Rend des ENTIERS : la chaine recue n'atteint jamais le fichier `cron.d`.
    """
    parties = str(brut).split(':')
    if len(parties) != 2:
        raise ValueError('format horaire attendu : HH:MM')
    heure = int(parties[0])
    minute = int(parties[1])
    if not 0 <= heure <= 23:
        raise ValueError('heure hors bornes [0,23]')
    if not 0 <= minute <= 59:
        raise ValueError('minute hors bornes [0,59]')
    return heure, minute


def _cron_annee_mois_jour(brut):
    """(annee, mois, jour) depuis « YYYY-MM-DD ». Leve `ValueError` sinon.

    `strptime` valide ET decompose ; on rend ses composants ENTIERS, jamais la
    chaine — donc une queue eventuelle ne pourrait pas voyager.
    """
    import datetime as _dt
    d = _dt.datetime.strptime(str(brut), '%Y-%m-%d')
    return d.year, d.month, d.day


def _maintenance_block(machine_id, instants=None):
    """Retourne une reponse (json, 423) si une fenetre de maintenance interdit
    l'action mutante, sinon None. Best-effort (fail-open en cas d'erreur via
    maintenance.is_allowed).

    Sans `instants`, l'action est jugee MAINTENANT. Une planification donne les
    `instants` (heure du serveur) ou elle s'executera : juger l'heure du clic
    interdisait de planifier dans la fenetre, et autorisait de planifier hors
    d'elle (audit n°3, P4-07).

    Audit n°2, L3-04 : appelee par TOUTE route qui modifie les paquets ou leur
    planification (`/update`, `/security_updates`, `/custom_update`,
    `/apt_update`, `/dpkg_repair`, `/schedule_advanced_security_update`).
    `/scheduled_updates/remove` n'en est pas : retirer une execution a venir
    reduit le risque, a toute heure."""
    try:
        from maintenance import is_allowed
        uid, role = get_current_user()
        for instant in (instants or [None]):
            allowed, reason = is_allowed(machine_id, role=role, now=instant)
            if allowed and reason == 'superadmin-bypass':
                logger.warning("Fenetre de maintenance CONTOURNEE (superadmin) user_id=%s "
                               "machine_id=%s sur %s", uid, machine_id, request.path)
                return None
            if not allowed:
                logger.info("Action mutante bloquee (hors fenetre de maintenance) machine_id=%s", machine_id)
                message = "Action bloquee : hors fenetre de maintenance autorisee."
                if instant is not None:
                    message = ("Planification refusee : une execution le "
                               f"{_JOURS[instant.weekday()]} a {instant:%H:%M} (heure du serveur) "
                               "tomberait hors de la fenetre de maintenance. Choisissez une heure "
                               "et une recurrence qui restent dans la fenetre.")
                return jsonify({
                    'success': False,
                    'message': message,
                    'reason': reason,
                }), 423
    except Exception as e:
        logger.warning("Fenetre de maintenance non verifiee (fail-open) : %s", e)
    return None


_JOURS = ('lundi', 'mardi', 'mercredi', 'jeudi', 'vendredi', 'samedi', 'dimanche')


def _horloge_machine(client):
    """L'heure de la MACHINE, avec son decalage, ou None si elle est illisible.

    Le cron s'execute a l'heure de la machine ; le backend et les fenetres de
    maintenance sont a l'heure du serveur, souvent UTC.
    """
    import datetime as _dt
    _stdin, stdout, _stderr = client.exec_command("date '+%Y-%m-%dT%H:%M:%S%z'", timeout=15)
    try:
        return _dt.datetime.strptime(
            stdout.read().decode('utf-8', errors='replace').strip(), '%Y-%m-%dT%H:%M:%S%z')
    except (ValueError, AttributeError):
        return None


def _instants_planifies(horloge, annee, mois, jour, heure, minute, repeat):
    """Les executions a juger, en heure du SERVEUR (sans fuseau, comme `is_allowed`).

    Unique : l'instant demande. Hebdomadaire : la prochaine execution. Quotidienne
    et mensuelle : les sept jours de la semaine, car toutes finissent par y tomber.
    """
    import datetime as _dt
    if repeat in ('daily', 'monthly'):
        base = horloge.replace(hour=heure, minute=minute, second=0)
        locaux = [base + _dt.timedelta(days=n) for n in range(7)]
    elif repeat == 'weekly':
        base = horloge.replace(hour=heure, minute=minute, second=0)
        ecart = (_dt.date(annee, mois, jour).weekday() - base.weekday()) % 7
        locaux = [base + _dt.timedelta(days=ecart)]
    else:
        locaux = [_dt.datetime(annee, mois, jour, heure, minute, tzinfo=horloge.tzinfo)]
    return [d.astimezone().replace(tzinfo=None) for d in locaux]


def _log_cmd(machine_id, command, context):
    """Journalise une commande privilegiee (trail bastion). Best-effort.
    success=None car les updates streament (resultat connu cote client)."""
    try:
        from command_logger import log_command
        uid, _ = get_current_user()
        log_command(machine_id, uid, command, context=context, success=None)
    except Exception:
        pass

bp = Blueprint('updates', __name__)


def _corps() -> dict:
    """Le corps JSON s'il est un OBJET, sinon {} (audit n°2, L3-18).

    `request.json` valait None sans corps (`data.get` -> 500) et une LISTE si le
    client en envoyait une (meme 500). Un corps inutilisable donne {} : la route
    refuse alors proprement par 400 (`machine_id` requis).
    """
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


# ══ LE JETON DU RAPPEL CRON : PAR MACHINE, ALEATOIRE, HORS DE cron.d (L3-10) ══
#
# Le jeton etait `HMAC(SECRET_KEY, machine_id)` : STATIQUE, sans expiration, et
# ecrit en clair dans la ligne curl de `/etc/cron.d/...`, fichier en 0644. Tout
# compte local de la machine geree le lisait, et pouvait faire marquer la
# machine « mise a jour de securite executee » a volonte.
#
# Desormais chaque planification tire un jeton ALEATOIRE (256 bits) :
#   - sur la machine, il vit dans `_FICHIER_JETON` (0600 root, dossier 0700) ; le
#     script du cron le LIT a l'execution (`$(cat ...)`), il ne le porte plus ;
#   - en base, seule son EMPREINTE SHA-256 est gardee (`update_exec_tokens`),
#     avec une EXPIRATION pour une execution unique (date prevue + 2 jours) ;
#   - replanifier le REMPLACE (rotation), retirer la planification le REVOQUE.
# Il n'utilise plus SECRET_KEY : une cle, un usage (L3-15).
#
# RETROCOMPATIBILITE : une machine planifiee AVANT ce correctif porte encore
# l'ancien jeton HMAC. Tant qu'AUCUN jeton n'est enregistre pour elle, l'ancien
# est accepte, avec un avertissement qui demande de replanifier. Des qu'un jeton
# neuf existe, l'ancien est refuse.
_FICHIER_JETON = '/etc/rootwarden/update-token'
_DOSSIER_JETON = '/etc/rootwarden'
_SURSIS_JETON_UNIQUE_J = 2


def _empreinte_jeton(jeton: str) -> str:
    return hashlib.sha256(jeton.encode('utf-8')).hexdigest()


# L'empreinte d'une machine dont la planification est retiree : aucun jeton n'a cette
# empreinte. La ligne RESTE, sinon l'ancien jeton HMAC, lisible en 0644 avant L3-10,
# redevenait valable au retrait (audit n°3, P4-13).
_JETON_REVOQUE = '0' * 64


def _enregistre_jeton(cur, machine_id, empreinte, expire_le):
    """Pose l'empreinte du jeton de la machine (remplace l'ancienne). Sans commit."""
    cur.execute(
        "INSERT INTO update_exec_tokens (machine_id, token_hash, expires_at) "
        "VALUES (%s, %s, %s) ON DUPLICATE KEY UPDATE token_hash = VALUES(token_hash), "
        "expires_at = VALUES(expires_at), created_at = CURRENT_TIMESTAMP",
        (int(machine_id), empreinte, expire_le))


def _jeton_enregistre(machine_id):
    """(empreinte, encore_valide) du jeton de la machine, ou None s'il n'y en a pas.

    Leve l'exception de la base : l'appelant decide (une table absente n'est pas
    « aucun jeton » prouve, voir `update_security_exec`).
    """
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT token_hash, (expires_at IS NULL OR expires_at > NOW()) AS valide "
            "FROM update_exec_tokens WHERE machine_id = %s", (int(machine_id),))
        row = cur.fetchone()
    if not row or not row.get('token_hash'):
        return None
    return row['token_hash'], bool(row.get('valide'))


def _security_exec_token(machine_id) -> str:
    """Jeton HERITE (avant L3-10) : HMAC deterministe lie au machine_id, signe
    avec SECRET_KEY. N'est plus ECRIT ; seulement accepte pour une machine qui
    n'a pas encore de jeton enregistre (voir `_FICHIER_JETON`).

    Patch (bug/A07) : le callback cron /update_security_exec ne pouvait fournir
    ni cle API ni session role(2) -> 401 systematique, le suivi "derniere MAJ
    secu" restait faux. Ce token machine-to-machine, non forgeable sans
    SECRET_KEY et borne au machine_id, restaure la fonction sans rouvrir la
    faille A01-NEW-01 (un user role=1 ne peut pas marquer une machine arbitraire)."""
    msg = f"update_security_exec:{int(machine_id)}".encode('utf-8')
    return hmac.new(Config.SECRET_KEY.encode('utf-8'), msg, hashlib.sha256).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# Helper : détection apt/dpkg lock + réparation
# ─────────────────────────────────────────────────────────────────────────────

# ══ Audit 2026-11-24, BUG-PY-9 : LE VERROU APT SE LIT, S'ATTEND, ET NE SE FORCE
# QUE SUR DEMANDE ═════════════════════════════════════════════════════════════
#
# Avant : `fuser ... && echo LOCKED || echo FREE` puis `'LOCKED' in out`. En mode
# legacy (`su` sur PTY), la sortie contient l'ECHO de la commande, donc le mot
# LOCKED : le verrou etait vu tenu en permanence. Et un verrou vu tenu
# declenchait, dans les deux flux de mise a jour, `killall -9 apt apt-get dpkg`
# puis la suppression des verrous, SANS attendre : une mise a jour automatique
# (unattended-upgrades) en plein dpkg etait tuee net.
#
# Ensuite `dpkg --configure -a -o Dpkg::Options::=...` : `-o` est une option
# d'apt, pas de dpkg, qui refuse la ligne. La reparation echouait toujours, et
# seule la sortie standard etait rendue : l'erreur n'atteignait personne.
#
# Ce que fait ce module desormais :
# - la sonde rend un MARQUEUR assemble par concatenation et lu LIGNE PAR LIGNE :
#   l'echo de la commande ne peut pas l'imiter. Sans marqueur, l'etat est
#   « inconnu » et rien n'est lance (fail-closed) ;
# - un verrou tenu s'ATTEND, borne, en le disant toutes les `_PAS_VERROU_S` ;
# - les flux de mise a jour ne tuent PLUS rien : verrou toujours tenu apres
#   l'attente, ils s'arretent en renvoyant vers « Reparation dpkg » ;
# - `/dpkg_repair`, geste explicite, attend lui aussi, puis seulement arrete de
#   force ce qui tient encore le verrou, en nommant les processus arretes ;
# - `dpkg --configure -a --force-confold --force-confdef` (forme de
#   routes/supervision.py), code et erreur rendus.
_VERROUS_APT = (
    "/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock "
    "/var/lib/apt/lists/lock /var/cache/apt/archives/lock"
)
_MARQUE_VERROU_TENU = '__RW_VERROU_TENU__'
_MARQUE_VERROU_LIBRE = '__RW_VERROU_LIBRE__'
# `fuser` (psmisc) n'est pas installe partout : repli sur les processus, par `pgrep`
# (procps). `unattended-upgrade` se reconnait a sa LIGNE DE COMMANDE : son nom,
# tronque a 15 caracteres par le noyau, est aussi celui du demon permanent
# `unattended-upgrade-shutdown --wait-for-signal`, qui faisait voir le verrou tenu
# sans fin. Le `[u]` empeche le motif de se trouver lui-meme dans notre shell.
# Les marqueurs sont coupes en deux chaines shell : la ligne d'echo porte
# `"__RW_VERROU""_TENU__"`, jamais `__RW_VERROU_TENU__`.
_MOTIF_UNATTENDED = "[u]nattended-upgrade( |$)"
_SONDE_VERROU = (
    "if command -v fuser >/dev/null 2>&1; then "
    "if fuser " + _VERROUS_APT + " >/dev/null 2>&1; "
    "then echo \"__RW_VERROU\"\"_TENU__\"; else echo \"__RW_VERROU\"\"_LIBRE__\"; fi; "
    "elif command -v pgrep >/dev/null 2>&1; then "
    "if pgrep -x 'apt|apt-get|aptitude|dpkg' >/dev/null 2>&1 || "
    "pgrep -f '" + _MOTIF_UNATTENDED + "' >/dev/null 2>&1; "
    "then echo \"__RW_VERROU\"\"_TENU__\"; else echo \"__RW_VERROU\"\"_LIBRE__\"; fi; "
    "fi"
)
_DETAIL_VERROU = ("ps -eo pid,etime,args | grep -E '[a]pt|[d]pkg|[u]nattended' "
                  "| grep -v '[u]nattended-upgrade-shutdown' || true")
_ARRET_FORCE_APT = ("killall -9 apt apt-get aptitude dpkg 2>/dev/null; "
                    "pkill -9 -f '" + _MOTIF_UNATTENDED + "' 2>/dev/null; true")
_RETRAIT_VERROUS_APT = "rm -f " + _VERROUS_APT
_DPKG_CONFIGURE = (
    "export DEBIAN_FRONTEND=noninteractive && "
    "dpkg --configure -a --force-confold --force-confdef"
)
# Attente bornee : une mise a jour attend plus longtemps qu'une reparation, que
# l'on ne lance que lorsqu'on croit le verrou abandonne.
_ATTENTE_VERROU_MAJ_S = 120
_ATTENTE_VERROU_REPARATION_S = 30
_PAS_VERROU_S = 10
# Indirection pour que les tests n'attendent pas reellement.
_dors = time.sleep


def _check_apt_lock(client, root_password):
    """
    Etat du verrou apt/dpkg : ('tenu' | 'libre' | 'inconnu', details).

    `details` liste les processus apt/dpkg quand le verrou est tenu. « inconnu »
    veut dire qu'aucun marqueur n'est revenu (elevation en echec, ni `fuser` ni
    `pgrep`) : l'appelant ne doit RIEN lancer sur cette base.
    """
    sonde = _SONDE_VERROU
    out, _, _ = execute_as_root(client, sonde, root_password, timeout=15)
    lignes = {ligne.strip() for ligne in (out or '').splitlines()}
    if _MARQUE_VERROU_TENU in lignes:
        commande_detail = _DETAIL_VERROU
        ps_out, _, _ = execute_as_root(client, commande_detail, root_password, timeout=10)
        return 'tenu', (ps_out or '').strip()
    if _MARQUE_VERROU_LIBRE in lignes:
        return 'libre', ''
    return 'inconnu', ''


def _attend_verrou_apt(client, root_password, delai_max):
    """
    Generateur : attend au plus `delai_max` secondes que le verrou se libere.

    Cede des lignes « INFO: » pendant l'attente et REND `(etat, details)` final,
    a recuperer par `yield from`. Ne tue rien.
    """
    attendu = 0
    while True:
        etat, details = _check_apt_lock(client, root_password)
        if etat != 'tenu' or attendu >= delai_max:
            return etat, details
        if attendu == 0:
            yield (f"INFO: apt ou dpkg est deja en cours. Attente de la liberation "
                   f"du verrou, {delai_max} s au plus :\n{details}\n")
        else:
            yield f"INFO: verrou toujours tenu apres {attendu} s...\n"
        _dors(_PAS_VERROU_S)
        attendu += _PAS_VERROU_S


def _vide_generateur(generateur):
    """(elements cedes, valeur rendue) d'un generateur consomme entierement."""
    cedes = []
    while True:
        try:
            cedes.append(next(generateur))
        except StopIteration as fin:
            return cedes, fin.value


def _dpkg_configure(client, root_password):
    """
    Lance `dpkg --configure -a` pour terminer les installations interrompues.
    Rend `(sortie, erreur, code)` : l'appelant DOIT lire le code.
    """
    commande = _DPKG_CONFIGURE
    return execute_as_root(client, commande, root_password, timeout=300)


def _verrou_libere_pour_flux(client, root_password):
    """
    Generateur des flux de mise a jour : attend le verrou, puis REND True si la
    mise a jour peut partir. Verrou toujours tenu ou illisible : une ligne
    « ERREUR: » est cedee et rien n'est interrompu.
    """
    etat, details = yield from _attend_verrou_apt(client, root_password, _ATTENTE_VERROU_MAJ_S)
    if etat == 'tenu':
        yield (f"ERREUR: apt ou dpkg tient toujours le verrou apres {_ATTENTE_VERROU_MAJ_S} s. "
               f"Rien n'a ete interrompu ni lance. Si ce processus est bloque, utilisez "
               f"« Reparation dpkg ».\n{details}\n")
        return False
    if etat == 'inconnu':
        yield ("ERREUR: etat du verrou apt/dpkg illisible (elevation root en echec ?) : "
               "la mise a jour n'est pas lancee.\n")
        return False
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Route : vérifier le lock apt + réparer dpkg
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/apt_check_lock', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_update_linux')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def apt_check_lock():
    """Vérifie si apt/dpkg est verrouillé sur un serveur."""
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
            (machine_id,))
        row = cur.fetchone()
    if not row:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    ssh_pass = server_decrypt_password(row['password'], logger=logger)
    root_pass = server_decrypt_password(row['root_password'], logger=logger)
    try:
        with ssh_session(row['ip'], row['port'], row['user'], ssh_pass,
                         logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            etat, details = _check_apt_lock(client, root_pass)
            # `locked` vaut None quand l'etat n'a pas pu etre lu : « libre » serait
            # une affirmation que rien n'a verifiee.
            locked = {'tenu': True, 'libre': False}.get(etat)
            return jsonify({'success': True, 'locked': locked, 'etat': etat, 'details': details})
    except Exception as e:
        return erreur_interne(e)


@bp.route('/dpkg_repair', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def dpkg_repair():
    """
    Repare un apt/dpkg bloque : attend le verrou (borne), arrete de force ce qui
    le tient ENCORE en le nommant, supprime les verrous, puis lance
    `dpkg --configure -a`. Un echec de dpkg rend un statut d'erreur.
    """
    data = request.get_json(silent=True) or {}
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    blocked = _maintenance_block(machine_id)   # L3-04 : arret force + dpkg = geste mutant
    if blocked:
        return blocked

    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
            (machine_id,))
        row = cur.fetchone()
    if not row:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    ssh_pass = server_decrypt_password(row['password'], logger=logger)
    root_pass = server_decrypt_password(row['root_password'], logger=logger)
    try:
        with ssh_session(row['ip'], row['port'], row['user'], ssh_pass,
                         logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            # 1. Attendre, borne : un apt legitime a peut-etre bientot fini.
            journal, (etat, details) = _vide_generateur(
                _attend_verrou_apt(client, root_pass, _ATTENTE_VERROU_REPARATION_S))
            if etat == 'inconnu':
                return jsonify({'success': False,
                                'message': "Etat du verrou apt/dpkg illisible (elevation root en "
                                           "echec ?) : rien n'a ete arrete ni repare."}), 500
            if etat == 'tenu':
                # 2. Arret force, ANNONCE : ce qui tenait le verrou est nomme.
                journal.append(f"Verrou toujours tenu apres {_ATTENTE_VERROU_REPARATION_S} s : "
                               f"arret force de ces processus :\n{details}\n")
                commande_arret = _ARRET_FORCE_APT
                execute_as_root(client, commande_arret, root_pass, timeout=10)
                commande_verrous = _RETRAIT_VERROUS_APT
                execute_as_root(client, commande_verrous, root_pass, timeout=10)
            # 3. dpkg --configure -a, code lu.
            out, err, code = _dpkg_configure(client, root_pass)
            sortie = ''.join(journal) + (out or '') + (err or '')
            if code != 0:
                return jsonify({'success': False,
                                'message': f"dpkg --configure -a a echoue (code {code}) : "
                                           f"{(err or out or '').strip()[-500:]}",
                                'output': sortie[-3000:]}), 500
            return jsonify({'success': True, 'message': 'Réparation dpkg terminée', 'output': sortie[-3000:]})
    except Exception as e:
        logger.error("[dpkg_repair] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Zabbix agent update - DEPRECATED : redirect vers /supervision/zabbix/deploy
# Conserve pour retrocompatibilite temporaire.
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/update_zabbix', methods=['POST'])
@require_api_key
@require_role(2)
@require_machine_access
@threaded_route
def update_zabbix():
    """Redirect temporaire vers le nouveau module supervision."""
    from flask import redirect
    return redirect('/supervision/zabbix/deploy', code=307)


# ══ Audit 2026-11-24, BUG-PY-10 : « SECURITE » VOULAIT DIRE « TOUT » ══════════
#
# `/security_updates`, la methode 'security' de `/apt_update` et le cron de
# securite lancaient `apt-get upgrade --with-new-pkgs --only-upgrade -y` : AUCUN
# filtre de depot, donc toutes les mises a jour en attente. `--only-upgrade`
# empeche seulement d'installer un paquet absent.
#
# Methode retenue, sans paquet a installer et identique sur Debian et Ubuntu :
# simuler `dist-upgrade` puis ne garder que les lignes `Inst` dont l'ORIGINE
# nomme un depot de securite, et installer ces paquets-la par
# `apt-get install --only-upgrade`. Les origines lues dans `apt-get -s` :
#
#     Debian 11+ : (3.0.11-1~deb12u2 Debian-Security:12/stable-security [amd64])
#     Debian 10  : (1.1.1n-0+deb10u6 Debian-Security:10/oldoldstable [amd64])
#     Ubuntu     : (2.39-0ubuntu8.3 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
#
# « -security » en minuscules couvre les trois. Le NOM du paquet n'entre pas
# dans le filtre : seule la partie entre parentheses est lue.
#
# Ecartes : `unattended-upgrade` (absent des installations minimales, et sa
# liste d'origines est une configuration de la machine, pas de ce module) ;
# `-o Dir::Etc::SourceList=` (il faudrait ecrire une liste de sources par
# distribution, et un depot de securite deja configure en .sources deb822 y
# echapperait).
#
# Une simulation en echec n'est pas « rien a installer » : `|| echo` pose un
# marqueur que le programme awk transforme en code de sortie 1, ce qui arrete
# la chaine. Le marqueur part dans le tube, jamais dans la sortie lue.
#
# Ni `%` (le cron le transformerait en saut de ligne) ni saut de ligne : la
# meme chaine sert dans `/etc/cron.d`.
_ENV_APT = "export LC_ALL=C.UTF-8 LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive"
_DPKG_OPTS = "-o Dpkg::Options::='--force-confold' -o Dpkg::Options::='--force-confdef'"
_FILTRE_SECURITE_AWK = (
    '/^Inst / { p = tolower(substr($0, index($0, "("))); if (p ~ /-security/) print $2 } '
    '/^__RW_SIM_KO__$/ { ko = 1 } '
    'END { if (ko) exit 1 }'
)


# ══ Audit n°3, P7-02 : `apt-get update` REND 0 QUAND UN DEPOT NE REPOND PAS ══
#
# Un depot deja lu une fois puis injoignable n'est qu'un avertissement (« W: Some
# index files failed to download », code 0) : la liste perimee passait pour a jour
# et la mise a jour pour reussie. Mesure sur apt 2.6.1 et 3.0.3 :
# `APT::Update::Error-Mode=any` rend alors 100, meme pour UN depot sur plusieurs.
# Un apt trop ancien ignore l'option sans rien dire : le message est donc lu aussi
# (`LC_ALL` est pose par `_ENV_APT`). Aucun `%`, aucun saut de ligne.
_INDEX_AWK = (
    '/^__RW_INDEX_KO__$/ { ko = 1; next } '
    '/Some index files failed to download/ { ko = 1 } '
    '{ print; fflush() } END { exit ko }'
)
_INDEX_PERIME = ("ERREUR: un depot au moins ne repond pas, la liste des paquets peut etre perimee. "
                 "Verifiez les depots de ce serveur, puis relancez.")


def _maj_index(apt_get='apt-get', options=''):
    """`apt-get update` dont le code est 1 si UN SEUL depot n'a pas repondu."""
    return ("{ " + apt_get + " update " + options + "-o APT::Update::Error-Mode=any 2>&1 "
            "|| echo __RW_INDEX_KO__; } | awk '" + _INDEX_AWK + "'")


def _index_puis(action, apt_get='apt-get'):
    """Rafraichit l'index, puis `action` seulement si TOUS les depots ont repondu.

    Pour les gestes qui peuvent retirer un paquet (`full-upgrade`, `install`).
    """
    return ("{ " + _maj_index(apt_get) + " || { echo '" + _INDEX_PERIME
            + " Rien n a ete installe.'; false; }; } && " + action)


def _index_puis_quand_meme(action, apt_get='apt-get'):
    """Rafraichit l'index, joue `action` DANS TOUS LES CAS, et finit en erreur si un
    depot n'a pas repondu.

    Pour la securite : un depot tiers en panne ne doit pas priver la machine de ses
    correctifs, mais le resultat ne peut pas etre annonce reussi.
    """
    return ("rw_index=0; " + _maj_index(apt_get) + " || rw_index=1; "
            "{ " + action + "; }; rw_code=$?; "
            "if [ $rw_code -eq 0 ] && [ $rw_index -ne 0 ]; then echo '" + _INDEX_PERIME
            + "'; rw_code=100; fi; (exit $rw_code)")


def _chaine_securite(apt_get):
    """La chaine shell qui n'applique QUE les mises a jour de securite."""
    return _index_puis_quand_meme(
        "paquets=$({ " + apt_get + " -s dist-upgrade || echo __RW_SIM_KO__; } "
        "| awk '" + _FILTRE_SECURITE_AWK + "') && "
        "if [ -n \"$paquets\" ]; then "
        + apt_get + " install --only-upgrade -y " + _DPKG_OPTS + " $paquets; "
        "else echo 'Aucune mise a jour de securite en attente'; fi",
        apt_get)


_COMMANDE_SECURITE = _ENV_APT + " && " + _chaine_securite('apt-get')
# Le cron garde les chemins absolus : son PATH n'est pas celui d'une session.
_COMMANDE_SECURITE_CRON = _ENV_APT + " && " + _chaine_securite('/usr/bin/apt-get')


# ─────────────────────────────────────────────────────────────────────────────
# Full update (apt full-upgrade)
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/update', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def update_server():
    """
    Exécute une mise à jour complète du serveur (apt full-upgrade) en streaming.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    blocked = _maintenance_block(machine_id)
    if blocked:
        return blocked

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip           = row['ip']
        port         = row['port']
        ssh_user     = row['user']
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password= server_decrypt_password(row['root_password'], logger=logger)
        command = _ENV_APT + " && " + _index_puis("apt full-upgrade -y " + _DPKG_OPTS)
        _log_cmd(machine_id, command, 'full_update')

        def generate():
            with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
                # Pre-check : apt/dpkg déjà en cours ? On ATTEND, on ne tue pas.
                if not (yield from _verrou_libere_pour_flux(client, root_password)):
                    return
                yield from execute_as_root_stream(client, command, root_password, logger=logger)

        return Response(generate(), mimetype='text/plain')

    except Exception as e:
        logger.error("[update_server] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Security updates only
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/security_updates', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def apply_security_updates():
    """
    Applique uniquement les mises à jour de sécurité et renvoie le retour en streaming.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    blocked = _maintenance_block(machine_id)
    if blocked:
        return blocked

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip           = row['ip']
        port         = row['port']
        ssh_user     = row['user']
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password= server_decrypt_password(row['root_password'], logger=logger)
        command = _COMMANDE_SECURITE
        _log_cmd(machine_id, command, 'security_update')

        def generate():
            with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
                # Pre-check : apt/dpkg déjà en cours ? On ATTEND, on ne tue pas.
                if not (yield from _verrou_libere_pour_flux(client, root_password)):
                    return
                yield from execute_as_root_stream(client, command, root_password, logger=logger)

        return Response(generate(), mimetype='text/plain')

    except Exception as e:
        logger.error("[security_updates] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Package validation helper + targeted APT update
# ─────────────────────────────────────────────────────────────────────────────

_SAFE_PKG = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9.+_\-]*$')


def _validate_package_list(packages: list) -> list:
    """Valide une liste de noms de paquets : autorise uniquement les caractères sûrs."""
    validated = []
    for pkg in packages:
    # ⛔ `fullmatch` ET NON `match` : LE `$` DE PYTHON ACCEPTE UN `\n` FINAL.
    #
    #    Mesure du 2026-09-08. `_SAFE_PKG` est `^[a-zA-Z0-9][a-zA-Z0-9.+_\-]*$`,
    #    ancre aux deux bouts — et pourtant `re.match('nginx\n')` REND UN MATCH,
    #    parce que `$` s'apparie aussi juste AVANT un saut de ligne terminal.
    #    Contrairement a `_validate_username` du `sudo_manager`, il n'y a ici
    #    AUCUN `.strip()` pour le rattraper.
    #
    #    CE QUE CA OUVRAIT, reproduit localement :
    #      POST /custom_update  {"selected_packages": ["nginx\n", "reboot"]}
    #      les DEUX passent le filtre, et `' '.join(...)` rend "nginx\n reboot"
    #      interpole dans `f"{env_prefix} && apt-get install -y … {pkg_str}"` :
    #        [0] export … && apt-get install -y nginx
    #        [1]  reboot            <- LIGNE SEPAREE, EXECUTEE EN ROOT
    #      Meme mecanisme sur `hold_cmd`/`unhold_cmd` (:642, :643).
    #
    #    BORNES DE L'EXPLOITATION, mesurees et non supposees : la seconde
    #    entree doit elle-meme passer le motif, donc PAS d'espace, PAS
    #    d'argument, PAS de `;`. La charge est UNE commande NUE — `id`,
    #    `reboot`, `poweroff`, `halt`, `sync`, `nc` passent ; `rm -rf /`,
    #    `curl http://x`, `sh -c id` NON. Et la route exige `require_api_key`
    #    + `can_update_linux` + `require_machine_access` : c'est une
    #    ELEVATION de « peut mettre a jour des paquets » vers « execute une
    #    commande nue en root », pas une RCE non authentifiee.
    #
    #    `fullmatch` ferme la classe PAR CONSTRUCTION : il refuse tout `\n`
    #    final sans dependre d'un `.strip()` place au bon endroit.
        if isinstance(pkg, str) and _SAFE_PKG.fullmatch(pkg):
            validated.append(pkg)
    return validated


# ══ Audit 2026-11-24, BUG-PY-11 : UN CODE DE SORTIE SE LIT, UN HOLD SE REND ══
#
# `/apt_update` et `/custom_update` jetaient code et erreur de chaque commande
# et repondaient 200 + success:true quoi qu'il arrive. Le `apt-mark unhold`
# etait hors de tout `finally` (une exception laissait les exclusions bloquees
# pour toujours), et il debloquait AUSSI un paquet que l'administrateur avait
# bloque lui-meme avant : l'exclusion temporaire defaisait un blocage voulu.
#
# Desormais : `apt-mark showhold` d'abord ; seules les exclusions qui n'etaient
# pas deja bloquees sont bloquees, et seules celles-la sont debloquees, dans
# un `finally`. Un echec de blocage annule l'operation ; tout code non nul rend
# un statut d'erreur.
_LISTE_HOLDS = "apt-mark showhold"


class _EchecApt(Exception):
    """Une commande apt distante a echoue : son message est montrable tel quel."""


def _bloque_exclusions(client, root_password, exclusions):
    """
    Bloque (`apt-mark hold`) les exclusions qui ne l'etaient pas encore.

    Rend la liste de celles que CET appel a bloquees : les seules a debloquer
    ensuite. Leve `_EchecApt` si la lecture ou le blocage echoue (apres avoir
    rendu ce qui a pu etre bloque).
    """
    if not exclusions:
        return []
    commande_liste = _LISTE_HOLDS
    out, err, code = execute_as_root(client, commande_liste, root_password, logger=logger)
    if code != 0:
        raise _EchecApt(f"apt-mark showhold a echoue (code {code}) : {(err or '').strip()[:300]}")
    deja = {ligne.strip() for ligne in (out or '').splitlines()}
    a_bloquer = [p for p in exclusions if p not in deja]
    if not a_bloquer:
        return []
    #   `a_bloquer` est un sous-ensemble de `exclusions`, sortie de
    #   `_validate_package_list` (`_SAFE_PKG.fullmatch`).
    commande_hold = f"apt-mark hold {' '.join(a_bloquer)}"
    _, err, code = execute_as_root(client, commande_hold, root_password, logger=logger)
    if code != 0:
        # Un blocage partiel est possible : on rend ce qu'on a tente.
        _debloque_exclusions(client, root_password, a_bloquer)
        raise _EchecApt(f"apt-mark hold a echoue (code {code}) : {(err or '').strip()[:300]}")
    return a_bloquer


def _debloque_exclusions(client, root_password, bloques):
    """Debloque `bloques`. Rend un message d'erreur, ou None si tout va bien."""
    if not bloques:
        return None
    commande_unhold = f"apt-mark unhold {' '.join(bloques)}"
    try:
        _, err, code = execute_as_root(client, commande_unhold, root_password, logger=logger)
    except Exception as e:
        logger.error("apt-mark unhold %s : %s", bloques, e)
        return f"apt-mark unhold n'a pas pu etre lance : {', '.join(bloques)} restent bloques"
    if code != 0:
        return (f"apt-mark unhold a echoue (code {code}) : {', '.join(bloques)} restent "
                f"bloques. {(err or '').strip()[:200]}")
    return None


def _verdict_apt(sortie, erreur, code, deblocage):
    """Reponse JSON d'une commande apt : 200 seulement si TOUT a reussi."""
    texte = ((sortie or '') + (erreur or '')).strip()
    if code != 0:
        message = f"La commande apt a echoue (code {code}) : {texte[-1500:]}"
        if deblocage:
            message += f" -- {deblocage}"
        return jsonify({'success': False, 'message': message}), 500
    if deblocage:
        return jsonify({'success': False,
                        'message': f"Mise a jour faite, mais {deblocage}",
                        'output': texte[-2000:]}), 500
    return jsonify({'success': True, 'message': (sortie or '')[:2000]}), 200


@bp.route('/apt_update', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def apt_update():
    """
    Lance une mise à jour APT ciblée selon la méthode choisie :
      - 'full'     : apt full-upgrade (tous les paquets)
      - 'security' : les seules mises a jour venues d'un depot de securite
      - 'specific' : apt install <packages> (liste de paquets fournie)
    Les noms de paquets sont validés via liste blanche (regex) avant injection dans la commande.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    method      = data.get('method', 'full')
    packages    = _validate_package_list(data.get('packages', []))
    exclusions  = _validate_package_list(data.get('exclusions', []))

    if method not in ('full', 'security', 'specific'):
        return jsonify({'success': False, 'message': 'Méthode invalide (full|security|specific)'}), 400
    if method == 'specific' and not packages:
        return jsonify({'success': False, 'message': 'Liste de paquets vide pour méthode specific'}), 400

    # L3-04 : les trois methodes modifient les paquets ; `full` lancait le meme
    # `full-upgrade` que `/update` sans consulter la fenetre.
    blocked = _maintenance_block(machine_id)
    if blocked:
        return blocked

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip            = row['ip']
        port          = row['port']
        ssh_user      = row['user']
        ssh_password  = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row['root_password'], logger=logger)
        env_prefix = "export LC_ALL=C.UTF-8 LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive"
        dpkg_opts = "-o Dpkg::Options::='--force-confold' -o Dpkg::Options::='--force-confdef'"
        if method == 'full':
            command = f"{env_prefix} && " + _index_puis(f"apt-get full-upgrade -y {dpkg_opts}")
        elif method == 'security':
            command = _COMMANDE_SECURITE
        else:  # specific
            pkg_str = ' '.join(packages)
            command = f"{env_prefix} && " + _index_puis(f"apt-get install -y {dpkg_opts} {pkg_str}")
        _log_cmd(machine_id, command, 'custom_update')

        # Bloquer les paquets exclus le temps de la mise à jour, puis débloquer
        # ceux-la seulement, meme en cas d'exception (BUG-PY-11).
        try:
            with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
                bloques = _bloque_exclusions(client, root_password, exclusions)
                deblocage = None
                try:
                    output, erreur, code = execute_as_root(client, command, root_password,
                                                           logger=logger, timeout=300)
                finally:
                    deblocage = _debloque_exclusions(client, root_password, bloques)
            return _verdict_apt(output, erreur, code, deblocage)
        except _EchecApt as echec:
            return jsonify({'success': False, 'message': str(echec)}), 500
        except Exception as ssh_err:
            # L3-05 : `str(ssh_err)` relayait l'exception brute (base, chemins).
            logger.error("[apt_update] Erreur SSH: %s", ssh_err)
            return erreur_interne(ssh_err)

    except Exception as e:
        logger.error("[apt_update] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Custom update (specific packages + exclusions)
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/custom_update', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def custom_update():
    """
    Installe ou met à jour une liste de paquets spécifiques tout en excluant certains paquets.
    Les noms de paquets sont validés via liste blanche avant injection dans la commande.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    blocked = _maintenance_block(machine_id)
    if blocked:
        return blocked

    selected_packages = _validate_package_list(data.get('selected_packages', []))
    excluded_packages = _validate_package_list(data.get('excluded_packages', []))

    if not selected_packages and not excluded_packages:
        return jsonify({'success': False, 'message': 'Aucun paquet spécifié'}), 400

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip            = row['ip']
        port          = row['port']
        ssh_user      = row['user']
        ssh_password  = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row['root_password'], logger=logger)

        env_prefix = "export LC_ALL=C.UTF-8 LANG=C.UTF-8 DEBIAN_FRONTEND=noninteractive"

        try:
            with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
                bloques = _bloque_exclusions(client, root_password, excluded_packages)
                deblocage = None
                try:
                    output, erreur, code = _installe_selection(
                        client, root_password, env_prefix, selected_packages)
                finally:
                    deblocage = _debloque_exclusions(client, root_password, bloques)
            return _verdict_apt(output, erreur, code, deblocage)
        except _EchecApt as echec:
            return jsonify({'success': False, 'message': str(echec)}), 500
        except Exception as ssh_err:
            logger.error("[custom_update] Erreur SSH: %s", ssh_err)
            return erreur_interne(ssh_err)

    except Exception as e:
        logger.error("[custom_update] Erreur: %s", e)
        return erreur_interne(e)


def _installe_selection(client, root_password, env_prefix, selected_packages):
    """`apt-get update` puis installation de la selection. Rend (sortie, erreur, code).

    Un `apt-get update` en echec arrete tout, comme le `&&` des autres methodes.
    """
    #   `env_prefix` est un litteral pose dans `custom_update`, `_maj_index()` un
    #   litteral de ce module. Rien d'autre n'est interpole dans cette commande.
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(client, f"{env_prefix} && {_maj_index()} || {{ echo '{_INDEX_PERIME}'; false; }}",
                                     root_password, logger=logger, timeout=120)
    if code != 0:
        return out, err, code
    if not selected_packages:
        return "Aucun paquet à installer (exclusions uniquement appliquées).", '', 0
    pkg_str = ' '.join(selected_packages)
    #   DEUX interpolations, deux origines :
    #     `env_prefix` litteral pose dans `custom_update`
    #     `pkg_str` = ' '.join(selected_packages), et `selected_packages` sort de
    #     `_validate_package_list`, qui emploie `_SAFE_PKG.fullmatch`
    #   ⚠ C'EST LE SITE DE ee0ac1a0. Ce validateur employait `.match()`, et le
    #     `$` de python accepte un `\n` FINAL : ['nginx\n','reboot'] passait les
    #     DEUX, et le saut de ligne coupait CETTE commande en deux, la seconde
    #     s'executant en root. `fullmatch` l'a ferme le 2026-09-08.
    # nosemgrep: rw-shell-fstring-execute-as-root
    return execute_as_root(
        client,
        f"{env_prefix} && apt-get install -y -o Dpkg::Options::='--force-confold' -o Dpkg::Options::='--force-confdef' {pkg_str}",
        root_password, logger=logger, timeout=300
    )


# ─────────────────────────────────────────────────────────────────────────────
# Advanced scheduled security update
# ─────────────────────────────────────────────────────────────────────────────

# ══ LE CRON LANCE UN SCRIPT, ET LE SCRIPT LAISSE SON RESULTAT SUR LA MACHINE ══
#
# La derniere execution etait connue par un RAPPEL de la machine vers le backend
# (`API_URL`, port 5000), que le deploiement documente ne publie pas : la colonne
# restait vide alors que les mises a jour passaient (audit n°3, P4-09 et P6-08).
# Le script ecrit donc `date code` dans `_ETAT_SECU`, que le backend relit par SSH,
# le seul canal qui existe toujours. Le rappel reste, borne a 15 s, pour les
# installations qui publient `API_URL`.
#
# Un script et non une ligne cron : cron coupe une commande de plus de 998
# caracteres, et la chaine de securite approche cette taille a elle seule.
_SCRIPT_SECU = _DOSSIER_JETON + '/maj-secu.sh'
_JOURNAL_SECU = '/var/log/auto_security_update.log'
_ETAT_SECU = '/var/log/auto_security_update.etat'
_DATE_PASSEE = "Date ou heure deja passee : une execution unique ne partirait jamais."


def _script_maj_secu(machine_id, backend_url):
    return (
        "#!/bin/sh\n"
        "# Pose par RootWarden : reecrit a chaque planification, supprime au retrait.\n"
        f"( {_COMMANDE_SECURITE_CRON} ) >> {_JOURNAL_SECU} 2>&1\n"
        "code=$?\n"
        "umask 022\n"
        f"echo \"$(date +%s) $code\" > {_ETAT_SECU}\n"
        "[ \"$code\" -eq 0 ] && curl -s --max-time 15 -X POST "
        "-H 'Content-Type: application/json' "
        f"-H \"X-Update-Token: $(cat {_FICHIER_JETON} 2>/dev/null)\" "
        f"-d '{{\"machine_id\": {int(machine_id)}}}' {backend_url}/update_security_exec\n"
        "exit \"$code\"\n"
    )


def _lit_etat_secu(client):
    """{'epoque': int, 'code': int} de la derniere execution, ou None s'il n'y en a pas."""
    commande = "cat " + _ETAT_SECU + " 2>/dev/null"
    _stdin, stdout, _stderr = client.exec_command(commande, timeout=15)
    m = re.fullmatch(r'(\d{9,11}) (\d{1,3})',
                     stdout.read().decode('utf-8', errors='replace').strip())
    return {'epoque': int(m.group(1)), 'code': int(m.group(2))} if m else None


def _enregistre_execution(machine_id, etat):
    """Reporte en base une execution REUSSIE lue sur la machine. Un echec ne date rien.

    `GREATEST` : le rappel a pu l'inscrire avant ; `LEAST` : une horloge de machine en
    avance ne date pas une mise a jour dans le futur.
    """
    if not etat or etat['code'] != 0:
        return
    with get_db_connection() as conn:
        cur = conn.cursor()
        cur.execute(
            "UPDATE machines SET maj_secu_last_exec_date = "
            "GREATEST(COALESCE(maj_secu_last_exec_date, FROM_UNIXTIME(0)), "
            "LEAST(FROM_UNIXTIME(%s), NOW())) WHERE id = %s", (etat['epoque'], machine_id))
        conn.commit()


def releve_maj_secu(machine_id):
    """Relit par SSH la derniere execution d'UNE machine. Leve si elle est injoignable."""
    row = _machine_ssh(machine_id)
    if not row:
        raise ValueError('Machine introuvable')
    ssh_password = server_decrypt_password(row['password'], logger=logger)
    with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger,
                     service_account=row.get('service_account_deployed', False)) as client:
        etat = _lit_etat_secu(client)
    _enregistre_execution(machine_id, etat)
    return etat


@bp.route('/schedule_advanced_security_update', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def schedule_advanced_security_update():
    """
    Planifie une mise à jour de sécurité avancée pour une machine donnée.
    Les paramètres requis sont : machine_id, date (YYYY-MM-DD), time (HH:MM) et repeat ('none', 'daily', 'weekly', 'monthly').
    Le cron lance un script (`_script_maj_secu`) qui met à jour, note son résultat sur la machine et rappelle le serveur.
    """
    data = _corps()
    machine_id = data.get('machine_id')
    date = data.get('date')    # Format : YYYY-MM-DD
    time_ = data.get('time')   # Format : HH:MM
    repeat = data.get('repeat')  # 'none', 'daily', 'weekly' ou 'monthly'

    try:
        machine_id = validate_machine_id(machine_id)
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    if not all([date, time_]):
        return jsonify({'success': False, 'message': 'Paramètres manquants (date ou time)'}), 400

    # E-463 : la FORME est validee ICI, avant toute connexion (voir les
    # deriveurs en tete de module).
    # E-463 bis : DEUX blocs, pour que le message dise LAQUELLE des deux valeurs
    # est en cause. Un `try` commun disait « date ou heure », et l'appelant devait
    # deviner — un refus qui n'instruit pas se fait contourner.
    try:
        _heure, _minute = _cron_heure_minute(time_)
    except (ValueError, TypeError) as e:
        return jsonify({'success': False,
                        'message': f"Champ « time » invalide : {e}"}), 400
    try:
        _annee, _mois, _jour = _cron_annee_mois_jour(date)
    except (ValueError, TypeError) as e:
        return jsonify({'success': False,
                        'message': f"Champ « date » invalide : {e}"}), 400
    # BUG-PY-18 : une execution UNIQUE a une date passee ne partirait jamais.
    # Les repetitions, elles, ne se servent de la date que comme ancre. L'heure
    # exacte est jugee plus bas, sur l'horloge de la machine ; ce premier refus
    # evite une connexion pour une date qui est passee dans tous les fuseaux.
    _unique = repeat not in ('daily', 'weekly', 'monthly')
    import datetime as _dt
    if _unique and _dt.date(_annee, _mois, _jour) < _dt.date.today() - _dt.timedelta(days=1):
        return jsonify({'success': False, 'message': _DATE_PASSEE}), 400

    try:
        # Récupération des infos SSH depuis la BDD
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip = row['ip']
        port = row['port']
        ssh_user = row['user']
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row['root_password'], logger=logger)

        # E-463 : l'expression cron ne porte QUE des entiers derives. Les
        # `parts_date`/`parts_time` d'avant reemettaient la chaine recue.
        if repeat == 'daily':
            cron_time = f"{_minute} {_heure} * * *"
        elif repeat == 'weekly':
            import datetime
            # Le jour de semaine se derive des composants ENTIERS, pas de la
            # chaine : `date` n'atteint plus l'expression par aucun chemin.
            day_of_week = datetime.date(_annee, _mois, _jour).weekday() + 1  # lundi=1
            cron_time = f"{_minute} {_heure} * * {day_of_week}"
        elif repeat == 'monthly':
            cron_time = f"{_minute} {_heure} {_jour} * *"
        else:  # 'none' : execution UNIQUE, voir la ligne cron plus bas
            cron_time = f"{_minute} {_heure} {_jour} {_mois} *"

        # ⚠ E-463 ter : LA SEULE VALEUR DU SCRIPT QUI NE SOIT NI UN LITTERAL NI UN
        # ENTIER (`machine_id` sort de `validate_machine_id`). `backend_url` vient de
        # l'ENVIRONNEMENT, pose au deploiement et non par un appelant. *Si `API_URL`
        # devenait reglable depuis l'application ou la base, elle atterrirait ici SANS
        # AUCUNE GARDE, dans un script execute en root.*
        backend_url = os.environ.get("API_URL", "https://srv-docker:5000")
        script = _script_maj_secu(machine_id, backend_url)
        cron_file = _FICHIERS_PLANIFICATION['auto_security_update_advanced']
        if not _unique:
            cron_job = f"{cron_time} root /bin/sh {_SCRIPT_SECU}\n"
        else:
            # ══ Audit 2026-11-24, BUG-PY-18 ══════════════════════════════════
            # `M H J Mo *` ne veut pas dire « une fois » mais « chaque annee » :
            # l'execution unique se repetait tous les ans, et le fichier restait.
            # Deux gardes, choisies plutot que `at` (absent des installations
            # minimales, et une file `at` echappe a la lecture des planifications
            # que fait `/scheduled_updates`) :
            #   - l'annee : la ligne ne fait rien hors de l'annee demandee ;
            #   - le fichier se retire lui-meme apres l'execution, qu'elle ait
            #     reussi ou non.
            # `\%` : dans cron.d, un `%` nu devient un saut de ligne ; cron retire
            # la barre oblique avant de passer la commande au shell.
            cron_job = (
                f"{cron_time} root [ \"$(date +\\%Y)\" = \"{_annee:04d}\" ] && "
                f"{{ /bin/sh {_SCRIPT_SECU}; rm -f {cron_file}; }}\n"
            )
        # L3-10 : jeton ALEATOIRE par machine, lu par le script dans un fichier 0600
        # root. Une execution unique a un jeton qui expire ; une repetition garde le
        # sien jusqu'a la prochaine planification (rotation) ou au retrait.
        import secrets
        exec_token = secrets.token_hex(32)
        expire_le = (_dt.datetime(_annee, _mois, _jour, _heure, _minute)
                     + _dt.timedelta(days=_SURSIS_JETON_UNIQUE_J)) if _unique else None

        import base64
        encoded = base64.b64encode(cron_job.encode('utf-8')).decode('ascii')
        script_b64 = base64.b64encode(script.encode('utf-8')).decode('ascii')
        with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            # Tout se juge AVANT la premiere ecriture, sur l'horloge qui declenchera
            # le cron : celle de la machine (audit n°3, P4-07 et P4-14).
            horloge = _horloge_machine(client)
            if horloge is None:
                return jsonify({'success': False,
                                'message': "L'heure de la machine n'a pas pu etre lue : rien n'a "
                                           "ete planifie."}), 500
            if _unique and _dt.datetime(_annee, _mois, _jour, _heure, _minute,
                                        tzinfo=horloge.tzinfo) <= horloge:
                return jsonify({'success': False,
                                'message': f"{_DATE_PASSEE} Il est {horloge:%H:%M} le "
                                           f"{horloge:%d/%m/%Y} sur cette machine."}), 400
            blocked = _maintenance_block(machine_id, _instants_planifies(
                horloge, _annee, _mois, _jour, _heure, _minute, repeat))
            if blocked:
                return blocked

            # L3-10 : le jeton et le script d'abord, crees dans un dossier 0700 (umask
            # 077 avant toute ecriture : jamais lisibles, meme un instant).
            #   `exec_token` est un `secrets.token_hex` ([0-9a-f]{64}), `script_b64` du
            #   base64 ([A-Za-z0-9+/=]) ; les chemins sont des litteraux de ce module.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err, code = execute_as_root(client, f"umask 077 && mkdir -p {_DOSSIER_JETON} && chmod 0700 {_DOSSIER_JETON} && printf '%s' '{exec_token}' > {_FICHIER_JETON} && chmod 0600 {_FICHIER_JETON} && printf '%s' '{script_b64}' | base64 -d > {_SCRIPT_SECU} && chmod 0700 {_SCRIPT_SECU}", root_password)
            if code != 0:
                return jsonify({'success': False,
                                'message': f"Ecriture du script de mise a jour en echec (code {code}) : "
                                           f"{(err or '').strip()[:300]}"}), 500
            # BUG-PY-11 : les codes etaient jetes, et la base annoncait une
            # planification qu'aucun fichier ne portait. Un echec arrete tout
            # AVANT l'`UPDATE`.
            _, err, code = execute_as_root(client, f"printf '%s' '{encoded}' | base64 -d > {cron_file}", root_password)
            if code != 0:
                return jsonify({'success': False,
                                'message': f"Ecriture de {cron_file} en echec (code {code}) : "
                                           f"{(err or '').strip()[:300]}"}), 500
            #   `cron_file` est un litteral de `_FICHIERS_PLANIFICATION` : aucune donnee
            #   de requete dans le chemin.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err, code = execute_as_root(client, f"chmod 0644 {cron_file}", root_password)
            if code != 0:
                return jsonify({'success': False,
                                'message': f"chmod 0644 {cron_file} en echec (code {code}) : "
                                           f"{(err or '').strip()[:300]}"}), 500
            execute_as_root(client, "systemctl restart cron 2>/dev/null || service cron restart 2>/dev/null || true", root_password)

        # ══ E-463 ter : LA BASE AUSSI SE DERIVE ════════════════════════════
        #
        # Cette ligne reassemblait les CHAINES recues (`f"{date} {time_}:00"`)
        # alors que les entiers derives existaient dix lignes plus haut. J'avais
        # derive pour le cron et pas pour la base : cinq entrees sur six, POURTANT
        # ACCEPTEES, produisaient une ligne cron juste et une valeur de base
        # malformee — mesure du 2026-09-08 :
        #
        #     time_=' 14 : 30 '  -> cron '30 14 * * *'  base '2026-01-05  14 : 30 :00'
        #     time_='1_4:3_0'    -> cron '30 14 * * *'  base '2026-01-05 1_4:3_0:00'
        #     time_='14:\u0663\u0660'      -> cron '30 14 * * *'  base '2026-01-05 14:\u0663\u0660:00'
        #     time_='14\n:30'    -> cron '30 14 * * *'  base '2026-01-05 14\n:30:00'
        #     date='2026-1-5'    -> cron  '5 9 * * *'   base '2026-1-5 09:05:00'
        #
        # ⚠ ET L'ORDRE AGGRAVAIT : le `cron.d` est ecrit et cron redemarre AVANT
        # cet `UPDATE`. En mode strict MySQL refuse ces valeurs — donc la
        # planification est INSTALLEE sur la machine et la base n'en dit rien.
        # L'ecran et la machine divergent en silence, c'est-a-dire le mode d'echec
        # exact que ce correctif existait pour eviter.
        #
        # `%02d` sur des entiers : il n'y a plus de chaine recue nulle part.
        scheduled_datetime = (
            f"{_annee:04d}-{_mois:02d}-{_jour:02d} "
            f"{_heure:02d}:{_minute:02d}:00"
        )
        with get_db_connection() as conn:
            cursor = conn.cursor()
            # ⚠ RESIDU D'ORDRE, prealable a E-463 et plus etroit depuis : le `cron.d`
            # est ecrit et cron redemarre AVANT cette ligne. E-463 ter a ferme l'echec
            # de FORMAT (la valeur derive, MySQL ne peut plus la refuser), mais un echec
            # de la base pour une AUTRE raison — connexion perdue, verrou — laisse encore
            # la planification installee sur la machine et rien d'enregistre.
            # Inscrit et non corrige : intervertir demanderait de defaire le `cron.d` en
            # cas d'echec SQL, donc un chemin de rattrapage qui joint la machine une
            # seconde fois — un geste que ce lot n'a pas mandat d'ecrire.
            cursor.execute("UPDATE machines SET maj_secu_date = %s WHERE id = %s", (scheduled_datetime, machine_id))
            # L'empreinte APRES l'ecriture distante : une machine injoignable gardait
            # son ancien jeton, que la base refusait deja (audit n°3, P4-13).
            _enregistre_jeton(cursor, machine_id, _empreinte_jeton(exec_token), expire_le)
            conn.commit()

        return jsonify({'success': True, 'message': 'Mise à jour de sécurité planifiée avec succès'}), 200
    except Exception as e:
        logger.error("[schedule_advanced_security_update] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Planifications presentes sur la machine : lecture et retrait
# ─────────────────────────────────────────────────────────────────────────────
#
# Trois routes de ce module ont ecrit un fichier `cron.d`, et la base n'en garde
# qu'une trace (`maj_secu_date`, pour la seule planification de securite) :
#
#     /schedule_update                      -> /etc/cron.d/auto_update            (retiree)
#     /schedule_advanced_update             -> /etc/cron.d/auto_update_advanced   (retiree)
#     /schedule_advanced_security_update    -> /etc/cron.d/auto_security_update_advanced
#
# Les deux premieres sont RETIREES (2026-11-16) : plus aucun appelant depuis le
# 2026-11-15, et la passerelle les transmettait encore. Leurs fichiers restent
# sur les machines ou ils ont ete poses : ces deux routes les lisent sur la
# machine elle-meme, et retirent celui qu'on designe.
#
# LISTE FERMEE : la requete designe un fichier par sa CLE, jamais par un chemin.
# Les commandes sont des litteraux assembles ici, a l'import ; aucune donnee de
# requete n'atteint le shell.
_FICHIERS_PLANIFICATION = {
    'auto_update': '/etc/cron.d/auto_update',
    'auto_update_advanced': '/etc/cron.d/auto_update_advanced',
    'auto_security_update_advanced': '/etc/cron.d/auto_security_update_advanced',
}
_MARQUE_PRESENT = '__RW_PRESENT__'
_LECTURE_PLANIFICATION = {
    cle: "if [ -f " + chemin + " ]; then echo " + _MARQUE_PRESENT + "; cat " + chemin + "; fi"
    for cle, chemin in _FICHIERS_PLANIFICATION.items()
}
_RETRAIT_PLANIFICATION = {
    cle: "rm -f -- " + chemin for cle, chemin in _FICHIERS_PLANIFICATION.items()
}


# Le script et le jeton partent avec la planification ; l'etat de la derniere
# execution reste, il dit ce qui a eu lieu.
_MENAGE_SECU = "rm -f -- " + _SCRIPT_SECU + " " + _FICHIER_JETON


def _expressions_cron(contenu):
    """
    Les expressions de planification d'un fichier `cron.d`, SANS leur commande.

    La commande ne sort pas de la machine : celle de la planification de securite
    porte `X-Update-Token`, le jeton qui authentifie le rappel du cron. Seuls les
    cinq champs de date (ou un `@reboot`, `@daily`...) sont rendus. Les lignes
    vides, les commentaires et les affectations (`SHELL=...`) sont ecartes.
    """
    expressions = []
    for ligne in contenu.splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith('#'):
            continue
        champs = ligne.split()
        if '=' in champs[0]:
            continue
        if champs[0].startswith('@'):
            expressions.append(champs[0])
        elif len(champs) >= 6:
            expressions.append(' '.join(champs[:5]))
    return expressions


def _lit_planifications(client):
    """Lit les trois fichiers sur la machine. Rend {cle: [expressions] ou None si absent}."""
    lues = {}
    for cle, commande in _LECTURE_PLANIFICATION.items():
        _stdin, stdout, _stderr = client.exec_command(commande, timeout=15)
        sortie = stdout.read().decode('utf-8', errors='replace')
        lignes = sortie.splitlines()
        if not lignes or lignes[0].strip() != _MARQUE_PRESENT:
            lues[cle] = None
        else:
            contenu = '\n'.join(lignes[1:])
            lues[cle] = _expressions_cron(contenu)
            if cle == 'auto_security_update_advanced':
                # Une planification posee avant le script ne laisse pas de resultat.
                lues['suivi'] = _SCRIPT_SECU in contenu
    return lues


def _machine_ssh(machine_id):
    with get_db_connection() as conn:
        cursor = conn.cursor(dictionary=True)
        cursor.execute(
            "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
            (machine_id,)
        )
        return cursor.fetchone()


@bp.route('/scheduled_updates', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def scheduled_updates():
    """
    Les planifications de mise a jour presentes sur une machine.

    Rend `planifications` : une entree par fichier connu, `present` et ses
    `expressions` cron ; et `derniere_execution` (date et code) de la mise a jour de
    securite. Sur la machine, lecture seule : les fichiers sont en 0644, aucun root.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    try:
        row = _machine_ssh(machine_id)
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger,
                         service_account=row.get('service_account_deployed', False)) as client:
            lues = _lit_planifications(client)
            etat = _lit_etat_secu(client)
        _enregistre_execution(machine_id, etat)
        planifications = [
            {'fichier': cle, 'present': lues[cle] is not None, 'expressions': lues[cle] or []}
            for cle in _FICHIERS_PLANIFICATION
        ]
        import datetime as _dt
        return jsonify({
            'success': True, 'planifications': planifications,
            # `suivi` : la planification en place enregistre-t-elle ses resultats ?
            'suivi': bool(lues.get('suivi')),
            'derniere_execution': None if etat is None else {
                'le': _dt.datetime.fromtimestamp(etat['epoque'], _dt.timezone.utc).isoformat(),
                'code': etat['code'],
            },
        }), 200
    except Exception as e:
        logger.error("[scheduled_updates] Erreur: %s", e)
        return erreur_interne(e)


@bp.route('/scheduled_updates/remove', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def scheduled_updates_remove():
    """
    Retire UN fichier de planification, designe par sa cle, puis redemarre cron.

    Le retrait est VERIFIE : le fichier est relu apres `rm`, et la route echoue
    s'il est encore la. Retirer la planification de securite efface aussi
    `machines.maj_secu_date`, pour que la colonne du portail ne montre plus une
    date qui ne s'executera pas.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400
    cle = data.get('fichier')
    if not isinstance(cle, str) or cle not in _FICHIERS_PLANIFICATION:
        return jsonify({'success': False, 'message': 'Fichier de planification inconnu'}), 400
    # PAS de fenetre de maintenance ici (audit n°3, P4-07) : voir `_maintenance_block`.
    try:
        row = _machine_ssh(machine_id)
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row['root_password'], logger=logger)
        with ssh_session(row['ip'], row['port'], row['user'], ssh_password, logger=logger,
                         service_account=row.get('service_account_deployed', False)) as client:
            # Un litteral de la liste fermee, lie a un nom : le recensement des
            # commandes root (`test_commandes_root_indirectes.py`) le resout.
            commande_retrait = _RETRAIT_PLANIFICATION[cle]
            execute_as_root(client, commande_retrait, root_password)
            restant = _lit_planifications(client)[cle]
            if restant is not None:
                return jsonify({'success': False,
                                'message': 'Le fichier est toujours present apres le retrait'}), 500
            if cle == 'auto_security_update_advanced':
                commande_menage = _MENAGE_SECU
                execute_as_root(client, commande_menage, root_password)
            execute_as_root(client, "systemctl restart cron 2>/dev/null || service cron restart 2>/dev/null || true", root_password)
        if cle == 'auto_security_update_advanced':
            with get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("UPDATE machines SET maj_secu_date = NULL WHERE id = %s", (machine_id,))
                # L3-10 : plus de planification, plus de jeton valide.
                _enregistre_jeton(cursor, machine_id, _JETON_REVOQUE, None)
                conn.commit()
        return jsonify({'success': True, 'message': 'Planification retiree'}), 200
    except Exception as e:
        logger.error("[scheduled_updates_remove] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Security exec callback (called by cron after update)
# ─────────────────────────────────────────────────────────────────────────────

# EXCEPTION DOCUMENTEE : route SANS cle d'API, appelee par le cron de la machine.
# Sa seule garde est le jeton `X-Update-Token`, verifie dans le corps de la route
# (`_jeton_enregistre` + `hmac.compare_digest` sur son empreinte, 401 sinon) et
# eprouve par `tests/test_updates_jeton_et_fenetre.py` (un jeton faux, expire, ou
# d'une autre machine est refuse). Les anciens renvois a des numeros de ligne
# etaient faux (audit n°2, L3-29) : on nomme les fonctions.
# Un cron ne peut fournir ni cle d'API ni session : les decorateurs de session
# sont remplaces, pas retires.
# nosemgrep: rw-flask-route-without-api-key
@bp.route('/update_security_exec', methods=['POST'])
@threaded_route
def update_security_exec():
    """
    Endpoint appelé par le cron job sur la machine distante après l'exécution de la mise à jour de sécurité.
    Met à jour la colonne maj_secu_last_exec_date dans la BDD pour la machine concernée.

    Auth : jeton machine-to-machine (header X-Update-Token), aleatoire, propre a
    la machine et dont seule l'empreinte est en base (cf. _FICHIER_JETON). Remplace les
    decorateurs session (@require_role/@require_machine_access) qu'un cron ne peut
    pas satisfaire. Conserve la protection A01-NEW-01 : un user role=1 ne peut pas
    forger le token (pas de SECRET_KEY) donc ne peut pas marquer une machine
    arbitraire comme "a jour" pour masquer une CVE.
    """
    data = _corps()
    machine_id = data.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id manquant'}), 400
    provided = request.headers.get('X-Update-Token', '')
    try:
        machine_id = validate_machine_id(machine_id)
    except (ValueError, TypeError):
        return jsonify({'success': False, 'message': 'machine_id invalide'}), 400
    # Validation du jeton (temps constant). Jeton ENREGISTRE (L3-10) d'abord ;
    # jeton HMAC herite seulement si la machine n'en a aucun.
    try:
        enregistre = _jeton_enregistre(machine_id)
    except Exception as e:
        # Table absente (migration 074 pas encore jouee) : aucun jeton neuf n'a
        # pu etre ecrit, le jeton herite reste le seul. Toute AUTRE panne ferme.
        if getattr(e, 'errno', None) != 1146:
            logger.error("update_security_exec : jetons illisibles : %s", e)
            return jsonify({'success': False, 'message': 'Service indisponible'}), 503
        enregistre = None
    if enregistre is not None:
        empreinte, valide = enregistre
        accepte = bool(provided) and valide and hmac.compare_digest(
            _empreinte_jeton(provided), empreinte)
    else:
        accepte = bool(provided) and hmac.compare_digest(provided, _security_exec_token(machine_id))
        if accepte:
            logger.warning("update_security_exec : jeton HERITE (statique) accepte pour "
                           "machine_id=%s : replanifier pour le remplacer", machine_id)
    if not accepte:
        logger.warning("update_security_exec : token invalide pour machine_id=%s depuis %s",
                       machine_id, request.remote_addr)
        return jsonify({'success': False, 'message': 'Non autorise'}), 401
    try:
        with get_db_connection() as conn:
            cursor = conn.cursor()
            update_query = "UPDATE machines SET maj_secu_last_exec_date = NOW() WHERE id = %s"
            cursor.execute(update_query, (machine_id,))
            conn.commit()
        return jsonify({'success': True, 'message': 'Date de dernière exécution mise à jour'}), 200
    except Exception as e:
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# SSE - update logs streaming
# ─────────────────────────────────────────────────────────────────────────────

update_log_file = "/app/logs/update_servers.log"


@bp.route('/update-logs')
@require_api_key
@require_role(2)  # Patch A01-NEW-04 : SSE logs reservees admin (info disclosure)
@require_permission('can_update_linux')  # Audit 2026-11-24, FRT-1
@threaded_route
def stream_update_logs():
    """
    Stream en temps réel du fichier de log update_servers.log via SSE.
    """
    def generate_logs():
        # Patch (A04/robustesse) : flux borne dans le temps + heartbeat (cf.
        # iptables_logs). Evite un thread/contexte mobilise indefiniment par
        # connexion SSE.
        MAX_STREAM_S = 600
        start = time.monotonic()
        idle = 0
        try:
            with open(update_log_file, "r") as f:
                f.seek(0, os.SEEK_END)
                while time.monotonic() - start < MAX_STREAM_S:
                    line = f.readline()
                    if line:
                        yield f"data: {line.strip()}\n\n"
                        idle = 0
                    else:
                        time.sleep(0.5)
                        idle += 1
                        if idle % 20 == 0:
                            yield ": ping\n\n"
                yield "data: [Flux ferme apres 10 min - rechargez pour continuer]\n\n"
        except (GeneratorExit, BrokenPipeError):
            return
        except Exception as e:
            logging.error(f"Erreur lors du streaming des logs : {e}")
            yield "data: [Erreur de streaming]\n\n"
    return Response(generate_logs(), content_type='text/event-stream', headers={"Cache-Control": "no-cache"})


# ─────────────────────────────────────────────────────────────────────────────
# Dry-run APT - Simulation de mise a jour sans rien appliquer
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/dry_run_update', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def dry_run_update():
    """
    Simule la mise a jour COMPLETE (`dist-upgrade`) et diffuse la liste des paquets
    qui seraient mis a jour, ajoutes ou retires, sans rien installer.
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ip = row['ip']
        port = row['port']
        ssh_user = row['user']
        ssh_password = server_decrypt_password(row['password'], logger=logger)
        root_password = server_decrypt_password(row['root_password'], logger=logger)
        # `dist-upgrade`, comme la mise a jour complete (`full-upgrade`) : `upgrade`
        # taisait les paquets ajoutes ou retires, le noyau par exemple.
        command = _ENV_APT + " && " + _index_puis_quand_meme("apt-get -s dist-upgrade")

        def generate():
            with ssh_session(ip, port, ssh_user, ssh_password, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
                yield from execute_as_root_stream(client, command, root_password, logger=logger)

        return Response(generate(), mimetype='text/plain')

    except Exception as e:
        logger.error("[dry_run_update] Erreur: %s", e)
        return erreur_interne(e)


# ─────────────────────────────────────────────────────────────────────────────
# Pending packages - Liste des paquets upgradables sans rien toucher
# ─────────────────────────────────────────────────────────────────────────────

# Marqueurs coupes en deux chaines shell : l'echo PTY du mode legacy porte
# `"__RW_MAJ""_RC=$?"`, jamais `__RW_MAJ_RC=0`.
_LISTE_UPGRADABLES = (
    'export LC_ALL=C; ' + _maj_index(options='-qq ') + ' >/dev/null; echo "__RW_MAJ""_RC=$?"; '
    'LC_ALL=C apt list --upgradable 2>/dev/null; echo "__RW_LISTE""_RC=$?"'
)
_MARQUE_CODE = re.compile(r'__RW_(MAJ|LISTE)_RC=(\d+)')
# Format exact d'`apt list --upgradable` :
#   libssl3/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.11-1~deb12u2]
_LIGNE_UPGRADABLE = re.compile(
    r'(?P<nom>[A-Za-z0-9][A-Za-z0-9.+\-]*(?::[A-Za-z0-9]+)?)/(?P<source>\S+)\s+'
    r'(?P<version>\S+)\s+(?P<arch>\S+)'
    r'(?:\s+\[upgradable from: (?P<avant>[^\]]+)\])?'
)


def _codes_marques(flux):
    """(code apt-get update, code apt list), lus LIGNE PAR LIGNE ; None si absent."""
    codes = {}
    for ligne in flux.splitlines():
        m = _MARQUE_CODE.fullmatch(ligne.strip())
        if m:
            codes[m.group(1)] = int(m.group(2))
    return codes.get('MAJ'), codes.get('LISTE')


@bp.route('/pending_packages', methods=['POST'])
@require_api_key
@require_permission('can_update_linux')
@require_machine_access
@threaded_route
def pending_packages():
    """
    Retourne la liste des paquets upgradables (apt list --upgradable).
    Body JSON : {machine_id: int}
    Retourne JSON : {success, packages: [{name, current, available}], count}
    """
    data = _corps()
    try:
        machine_id = validate_machine_id(data.get('machine_id'))
    except ValueError as e:
        return jsonify({'success': False, 'message': str(e)}), 400

    try:
        with get_db_connection() as conn:
            cursor = conn.cursor(dictionary=True)
            cursor.execute(
                "SELECT ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s",
                (machine_id,)
            )
            row = cursor.fetchone()
        if not row:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        ssh_pass  = server_decrypt_password(row['password'], logger=logger)
        root_pass = server_decrypt_password(row['root_password'], logger=logger)

        with ssh_session(row['ip'], row['port'], row['user'], ssh_pass, logger=logger, service_account=row.get('service_account_deployed', False)) as client:
            # ══ E-461 : MEME DEFAUT, ET IL SE VOIT MOINS ══════════════════════
            #
            # `execute_as_root_stream` cede des FRAGMENTS de 4096 octets, pas des
            # lignes. La boucle d'analyse parsait chaque element comme une ligne de
            # paquet (`nom/source version arch`) : appliquee a un fragment qui en
            # contient des dizaines, `split('/')` ne rend que le PREMIER nom et
            # colle tout le reste.
            #
            # Mesure : sur une sortie de 3 paquets tenant dans un seul fragment,
            # le code rendait 1 paquet. **Sans aucun message.** Un exploitant lisant
            # cette page croyait qu'un paquet attendait une mise a jour quand trois
            # en attendaient — dont, le cas echeant, des correctifs de securite.
            commande = _LISTE_UPGRADABLES
            morceaux, code = _vide_generateur(
                execute_as_root_stream(client, commande, root_pass, logger=logger))
        flux = ''.join(morceaux)

        # ══ Audit 2026-11-24, BUG-PY-19 : UNE LISTE ILLISIBLE N'EST PAS VIDE ══
        #
        # Une elevation refusee ou un `apt list` en echec rendait un flux sans
        # aucune ligne de paquet, donc `success: true, count: 0` : « rien a
        # mettre a jour ». Le code du flux et les deux marqueurs disent
        # maintenant ce qui a vraiment tourne, et seules les lignes au format
        # exact d'`apt list` sont comptees.
        rc_maj, rc_liste = _codes_marques(flux)
        if code != 0 or rc_liste is None or rc_liste != 0:
            raison = (f"code {code}" if code != 0 else
                      'marqueur absent' if rc_liste is None else f"apt list code {rc_liste}")
            logger.warning("[pending_packages] liste illisible machine_id=%s (%s)", machine_id, raison)
            return jsonify({'success': False,
                            'message': f"La liste des paquets en attente n'a pas pu etre lue ({raison}).",
                            'machine_id': machine_id}), 500

        packages = []
        for line in flux.splitlines():
            m = _LIGNE_UPGRADABLE.fullmatch(line.strip())
            if m:
                packages.append({
                    'name': m.group('nom'),
                    'current': (m.group('avant') or '').strip(),
                    'available': m.group('version'),
                })

        reponse = {
            'success': True,
            'packages': packages,
            'count': len(packages),
            'machine_id': machine_id,
        }
        if rc_maj != 0:
            reponse['avertissement'] = (
                "Un depot au moins ne repond pas : la liste peut etre perimee. "
                "Verifiez les depots de ce serveur (apt-get update).")
        return jsonify(reponse)

    except Exception as e:
        logger.error("[pending_packages] Erreur: %s", e)
        return erreur_interne(e)
