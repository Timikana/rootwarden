"""
approvals.py - Workflow d'approbation 4-eyes (double validation).

Certaines actions destructives exigent l'aval d'un SECOND administrateur avant
de s'executer (au-dela du step-up 2FA, qui ne protege que contre le vol de
session). Modele "store-and-replay" :

  1. L'admin A declenche l'action -> gate() ne trouve pas d'approbation -> cree
     une demande 'pending' et renvoie un signal (l'action n'est PAS executee).
  2. L'admin B (different de A) approuve la demande via l'UI.
  3. L'admin A rejoue exactement la meme action -> gate() trouve une demande
     'approved' correspondante -> la marque 'executed' -> l'action s'execute.

« Exactement la meme action » veut dire le meme CONTENU, pas seulement la meme
cle (action, machine, cible, demandeur) : voir `empreinte_contenu`.

Regle 4-eyes : approved_by != requested_by (impose cote route d'approbation).

Interrupteur : `APPROVAL_ENABLED`. Son defaut est celui de `config.py`
(active, `'true'`) ; `srv-docker.env.example` le pose a false pour un
deploiement neuf mono-administrateur. Ce module ne suppose ni l'un ni l'autre :
il lit `Config.APPROVAL_ENABLED`. La liste des actions concernees est
configurable (`APPROVAL_ACTIONS`).
Echec FERME : toute erreur BDD leve, et l'appelant REFUSE l'action (audit
2026-11-24, FRT-11). Voir le bloc « LE REPLI » ci-dessous.
"""
import hashlib
import json
import logging
from datetime import datetime, timedelta

import mysql.connector
from config import Config

_log = logging.getLogger(__name__)

ROLE_SUPERADMIN = 3
# Role minimal de la route d'approbation (`routes/approvals.py` : `@require_role(2)`).
ROLE_APPROBATEUR_MIN = 2

# ══ DEUX ACTIONS NE SE CONTOURNENT PAS ET NE SE REPLIENT PAS ════════════════
#
# E-201. Cette liste gouvernait DEUX regles — le contournement du role 3 et le
# repli sur erreur de base. Depuis FRT-11 (audit 2026-11-24) elle n'en gouverne
# plus qu'UNE, le contournement : le repli ouvert a disparu pour TOUTES les
# actions (voir « LE REPLI » plus bas). Le nom est garde : il est cite par les
# tests et par les routes, et le renommer ne protegerait rien de plus.
#
# ┌─ LE CONTOURNEMENT DU ROLE 3 EST LEVE ICI SCIEMMENT ─────────────────────┐
# │                                                                          │
# │ Il n'etait PAS un oubli : sa docstring dit qu'il existe parce que « sur   │
# │ un deploiement avec un seul administrateur, la regle 4-eyes ne pourrait   │
# │ jamais etre satisfaite et bloquerait toute action ».                      │
# │                                                                          │
# │ Or ces deux routes sont `@require_role(3)` : brancher la porte dessus     │
# │ REPRODUIT EXACTEMENT le cas pour lequel le contournement a ete ecrit. La  │
# │ brancher sans lever le contournement aurait donc pose une ligne qui ne    │
# │ peut jamais rien faire — une garde presente qui ne garde pas.            │
# │                                                                          │
# │ La levee est donc une DECISION, prise le 2026-08-27, et elle a une        │
# │ condition : l'exploitant cree un second compte d'administration reel.     │
# │ Sans lui, ces deux gestes deviennent impossibles.                         │
# │                                                                          │
# │ ET L'APPROBATEUR N'A PAS BESOIN DU ROLE 3 : `routes/approvals.py:28-29`   │
# │ exige `role(2)` + `can_admin_portal`, avec `approved_by != requested_by`. │
# │ Un role 2 porteur de la permission approuve donc une action de role 3 —   │
# │ separation des taches SANS escalade. Ne pas supposer l'inverse.          │
# └──────────────────────────────────────────────────────────────────────────┘
#
# LE REPLI : il etait OUVERT pour `delete_remote_user` et `reboot_server` — sur
# erreur de base, `gate()` rendait `None` et le geste partait sans second
# regard. Il est FERME pour toutes les actions depuis FRT-11 : une porte qui
# ECHOUE REFUSE.
#
# L'argument qui le rend sans cout : sans base, `require_api_key` refuse deja
# toute cle (hors mode `API_KEY_BOOTSTRAP=1`), et `get_current_user` rend
# (0, 0) — les routes concernees ne passent plus leurs gardes de role. Le repli
# ouvert ne servait donc que dans le cas INTERMEDIAIRE : la base repond a
# l'authentification puis echoue sur `approval_requests` (table absente,
# verrou, coupure). C'est exactement la ou une porte a quatre yeux ne doit pas
# s'effacer.
ACTIONS_SANS_REPLI = frozenset({'regenerate_platform_key', 'revoke_service_account'})


def _conn():
    return mysql.connector.connect(**Config.DB_CONFIG)


def is_required(action_type):
    """True si action_type est soumise a approbation (et la feature activee)."""
    if not getattr(Config, 'APPROVAL_ENABLED', False):
        return False
    return action_type in Config.APPROVAL_ACTIONS


# ══ UNE APPROBATION PORTE SUR UN CONTENU, PAS SUR UNE CLE ═════════════════
#
# Audit 2026-11-24, SEC-PY-4. Le rapprochement se faisait sur (action, machine,
# cible, demandeur) seulement. Le `payload` etait STOCKE — l'approbateur le voit —
# mais jamais COMPARE au moment de consommer. Trois rejeux en decoulaient :
#
#   revoke_service_account   approuve pour `machine_ids: [5]`, rejoue avec tout
#                            le parc (la cle ne retient que `machine_ids[0]`, la
#                            cible est le texte fixe 'compte de service') ;
#   delete_remote_user       approuve avec `remove_home: false`, rejoue avec true ;
#   reboot_server            approuve avec `delay_minutes: 1440`, rejoue avec 0.
#
# Le second administrateur approuvait donc un geste et en autorisait un autre.
#
# L'empreinte est calculee sur le JSON CANONIQUE (cles triees, sans espaces) du
# contenu demande. A la consommation, celui de la demande stockee est recalcule
# depuis la colonne `payload` elle-meme : c'est ce que l'approbateur a vu qui
# fait foi, et aucune seconde colonne ne peut diverger de lui. Un contenu
# different n'est PAS une erreur : c'est une NOUVELLE demande.
#
# Une demande dont le `payload` est illisible ou absent ne correspond a rien :
# elle ne peut plus etre consommee (fail-closed), seulement expirer.
_CANDIDATS_MAX = 50


def empreinte_contenu(payload):
    """SHA-256 du JSON canonique de `payload` (None vaut {})."""
    canon = json.dumps(payload if payload is not None else {}, sort_keys=True,
                       separators=(',', ':'), ensure_ascii=False, default=str)
    return hashlib.sha256(canon.encode('utf-8')).hexdigest()


def _empreinte_stockee(valeur):
    """Empreinte du `payload` tel qu'il est en base, ou None s'il est illisible."""
    if valeur is None:
        return None
    if isinstance(valeur, (bytes, bytearray)):
        valeur = bytes(valeur).decode('utf-8', 'replace')
    if isinstance(valeur, str):
        try:
            valeur = json.loads(valeur)
        except ValueError:
            return None
    return empreinte_contenu(valeur)


# ══ UNE APPROBATION A UNE DATE DE PEREMPTION ═════════════════════════════════
#
# Audit 2026-11-24, SEC-PY-13. Seules les demandes `pending` passaient a
# `expired`, et ni la decision ni la consommation ne regardaient `expires_at` :
# une demande approuvee restait utilisable SANS LIMITE de temps, et une demande
# en attente pouvait encore etre approuvee si personne n'avait appele `gate()`
# depuis son echeance.
#
# Une seule echeance, posee a la creation (`APPROVAL_TTL_HOURS`) : il faut
# DECIDER et CONSOMMER avant elle. La comparaison se fait en Python, contre
# l'horloge qui a ECRIT l'echeance (`gate()` la calcule par `datetime.now()`).
# Une demande sans echeance est tenue pour expiree : aucun chemin du code n'en
# cree, et une approbation sans fin est precisement le defaut corrige.
def est_expiree(demande, maintenant=None):
    """True si la demande a depasse son echeance, ou n'en a pas."""
    echeance = (demande or {}).get('expires_at')
    if isinstance(echeance, str):
        try:
            echeance = datetime.fromisoformat(echeance)
        except ValueError:
            return True
    if not isinstance(echeance, datetime):
        return True
    if echeance.tzinfo is not None:
        echeance = echeance.replace(tzinfo=None)
    return echeance <= (maintenant or datetime.now())


def find_request(cur, action_type, machine_id, target, requested_by, status, empreinte=None):
    """Retourne la demande la plus recente correspondant a la cle ET au contenu.

    `empreinte` : celle de `empreinte_contenu(payload)`. None = la cle seule
    (lecture, jamais pour decider d'executer).
    """
    cur.execute(
        "SELECT * FROM approval_requests WHERE action_type=%s AND "
        "(machine_id <=> %s) AND target=%s AND (requested_by <=> %s) AND status=%s "
        "ORDER BY id DESC LIMIT " + str(_CANDIDATS_MAX),
        (action_type, machine_id, target, requested_by, status))
    for ligne in cur.fetchall() or []:
        if est_expiree(ligne):
            continue   # SEC-PY-13 : une demande perimee ne sert plus a rien
        if empreinte is None or _empreinte_stockee(ligne.get('payload')) == empreinte:
            return ligne
    return None


def _compte_approbateurs_eligibles(cur, requested_by):
    """Combien de comptes pourraient approuver une demande de `requested_by`.

    L'ELIGIBILITE SE COMPTE, ELLE NE SE SUPPOSE PAS. Sans ce comptage, `gate()`
    cree une demande que PERSONNE ne peut approuver et l'action reste bloquee
    sans que rien ne dise pourquoi — un fail-closed qui masque son motif est un
    fail-closed qu'on finit par croire casse.

    LE CRITERE EST MESURE, PAS RECOPIE. La consigne disait
    « role_id >= 2 ET can_admin_portal ». C'est TROP ETROIT :
    `routes/approvals.py:88-91` garde l'approbation par `@require_role(2)` +
    `@require_permission('can_admin_portal')`, et `require_permission` porte
    `if role_id >= 3: return func(...)` (`helpers.py`). **Un role 3 SANS la
    permission peut donc approuver**, et le critere etroit ne l'aurait pas
    compte — donc aurait refuse alors qu'une approbation etait possible.

    Aujourd'hui les deux comptes de role 3 portent la permission, donc les deux
    criteres coincident PAR ACCIDENT. Retirer `can_admin_portal` a un superadmin
    suffirait a les separer.

    `id <> requested_by` : la regle 4-eyes est appliquee a la DECISION
    (`routes/approvals.py:72`), et il faut la refleter ici — sinon un
    administrateur seul se compterait lui-meme et le blocage redeviendrait muet.
    """
    # Audit n°2, L2-19. Le critere comptait `role_id >= 3 OR can_admin_portal`
    # SANS exiger le role 2 : un role 1 porteur de la permission etait compte,
    # alors que `@require_role(2)` lui ferme l'approbation. Et un octroi
    # TEMPORAIRE de la permission, que `require_permission` accepte, etait
    # ignore. C'est la regle EXACTE de la route d'approbation qui est comptee :
    # role >= 2 ET (role >= 3 OU permission permanente OU temporaire non
    # expiree). L'echeance est comparee a l'horloge de la BASE, comme dans
    # `get_current_user` : la meme borne, evaluee au meme endroit.
    cur.execute(
        "SELECT COUNT(*) AS n FROM users u "
        "LEFT JOIN permissions p ON p.user_id = u.id "
        "WHERE u.active = 1 AND u.id <> %s AND u.role_id >= %s "
        "AND (u.role_id >= %s OR COALESCE(p.can_admin_portal, 0) = 1 "
        "OR EXISTS (SELECT 1 FROM temporary_permissions t WHERE t.user_id = u.id "
        "AND t.permission = 'can_admin_portal' AND t.expires_at > NOW()))",
        (requested_by, ROLE_APPROBATEUR_MIN, ROLE_SUPERADMIN))
    ligne = cur.fetchone()
    if ligne is None:
        raise RuntimeError("comptage des approbateurs : aucune ligne rendue")
    return int(ligne['n'] if isinstance(ligne, dict) else ligne[0])


class AucunApprobateur(RuntimeError):
    """Levee quand aucun compte ne peut approuver la demande.

    Porte son MOTIF et la marche a suivre : un blocage lisible vaut infiniment
    mieux qu'une fonctionnalite briquee en silence.
    """


def gate(action_type, machine_id, target, payload, requested_by, role=None):
    """
    Verrou d'approbation. Retourne :
      - None                          -> l'action peut s'executer (pas requise,
                                         superadmin, ou approbation consommee).
      - {'status': 'pending', 'id'}   -> demande deja en attente (re-tentative).
      - {'status': 'created', 'id'}   -> demande creee a l'instant (1re tentative).

    target : chaine identifiant la cible exacte (username, 'reboot'...). Le
    rapprochement demande<->retentative se fait sur (action, machine, target,
    requested_by) ET sur l'empreinte du `payload` : une approbation ne vaut que
    pour le contenu exact qui a ete approuve (SEC-PY-4).

    Le SUPERADMIN (role 3) contourne l'approbation : sur un deploiement avec un
    seul administrateur, la regle 4-eyes (approbation par un 2e admin) ne pourrait
    jamais etre satisfaite et bloquerait toute action. Le contournement est
    journalise.
    """
    if not is_required(action_type):
        return None

    if (role is not None and int(role) >= ROLE_SUPERADMIN
            and action_type not in ACTIONS_SANS_REPLI):
        _log.info("Approbation 4-eyes contournee (superadmin) action=%s cible=%s",
                  action_type, target)
        return None

    # Un geste de flotte ne vise aucune machine. La colonne est une cle etrangere :
    # 0 y est refuse, et la rotation de la cle de plateforme rendait 500.
    machine_id = machine_id or None
    target = (target or '')[:255]
    empreinte = empreinte_contenu(payload)
    try:
        conn = _conn()
        try:
            cur = conn.cursor(dictionary=True)

            # Purge defensive des demandes expirees : en attente OU approuvees
            # au-dela du TTL (SEC-PY-13 — une approbation non consommee perime
            # aussi). `find_request` re-verifie l'echeance de chaque candidat.
            #
            # Audit n°2, L2-31 : l'echeance est comparee a l'horloge du
            # CONTENEUR (`datetime.now()`), celle qui l'a ECRITE et celle
            # qu'emploie `est_expiree`. `NOW()` (horloge MySQL) decalait la
            # purge d'autant que l'ecart de fuseau entre les deux.
            cur.execute(
                "UPDATE approval_requests SET status='expired' "
                "WHERE status IN ('pending','approved') AND expires_at IS NOT NULL "
                "AND expires_at < %s", (datetime.now(),))

            # 1) Une approbation valide existe-t-elle ? -> consomme et autorise
            appr = find_request(cur, action_type, machine_id, target, requested_by, 'approved',
                                empreinte)
            if appr:
                # ══ UNE APPROBATION NE SERT QU'UNE FOIS — audit n°2, L2-04 ══
                #
                # La consommation etait `UPDATE ... WHERE id=%s`, sans condition
                # de statut ni lecture de `rowcount`. Deux appels concurrents de
                # la meme action lisaient tous deux la ligne `approved`, la
                # marquaient tous deux `executed`, et rendaient tous deux None :
                # UNE approbation autorisait DEUX reboots ou deux suppressions.
                #
                # La condition `AND status='approved'` fait de l'UPDATE un
                # verrou : la base n'en laisse passer qu'UN. Le perdant lit
                # `rowcount == 0` et n'est PAS autorise : sa tentative retombe
                # dans le cas ordinaire (demande en attente, ou nouvelle
                # demande) — le second geste exige une seconde approbation.
                cur.execute("UPDATE approval_requests SET status='executed' "
                            "WHERE id=%s AND status='approved'", (appr['id'],))
                consommee = getattr(cur, 'rowcount', 0) == 1
                conn.commit()
                if consommee:
                    _log.info("Approbation 4-eyes consommee (req #%s, action=%s)",
                              appr['id'], action_type)
                    return None
                _log.warning("Approbation 4-eyes #%s deja consommee par un appel "
                             "concurrent (action=%s) : geste NON autorise",
                             appr['id'], action_type)

            # 2) Une demande est-elle deja en attente ? -> on ne duplique pas
            pend = find_request(cur, action_type, machine_id, target, requested_by, 'pending',
                                empreinte)
            if pend:
                return {'status': 'pending', 'id': pend['id']}

            # 3) Sinon : creation d'une nouvelle demande
            # E-205 : refuser en NOMMANT la cause, plutot que de creer une
            # demande que personne ne pourra approuver. Sur les deux actions de
            # `ACTIONS_SANS_REPLI` seulement : ailleurs, une demande en attente
            # reste utile — un approbateur cree plus tard pourra la valider,
            # et changer ca serait un durcissement non demande.
            if action_type in ACTIONS_SANS_REPLI:
                if _compte_approbateurs_eligibles(cur, requested_by) == 0:
                    raise AucunApprobateur(
                        "Aucun approbateur eligible autre que vous. Cette action exige "
                        "l'aval d'un SECOND administrateur : creez un compte de role 2 "
                        "porteur de la permission `can_admin_portal`."
                    )

            ttl_hours = int(getattr(Config, 'APPROVAL_TTL_HOURS', 24))
            expires = datetime.now() + timedelta(hours=ttl_hours)
            cur.execute(
                "INSERT INTO approval_requests (action_type, machine_id, target, payload, "
                "status, requested_by, expires_at) VALUES (%s,%s,%s,%s,'pending',%s,%s)",
                (action_type, machine_id, target,
                 json.dumps(payload or {}), requested_by, expires))
            conn.commit()
            req_id = cur.lastrowid
        finally:
            conn.close()
    except AucunApprobateur:
        # Ce n'est PAS une erreur de base : c'est un refus motive. Il traverse
        # tel quel, sans etre requalifie en « erreur interne ».
        raise
    except Exception as e:
        # Une porte qui echoue REFUSE, pour TOUTES les actions (FRT-11).
        # L'appelant doit traiter cette exception comme un refus, jamais la
        # journaliser et continuer.
        _log.error("approvals.gate BDD error (FAIL-CLOSED) action=%s : %s",
                   action_type, e)
        raise

    # Notification best-effort aux admins (hors connexion principale)
    try:
        from notify import notify_subscribed
        notify_subscribed(
            event_type='approval_request',
            title=f"Approbation requise : {action_type}",
            message=f"Une action '{action_type}' sur la cible '{target}' attend l'aval d'un 2e admin.",
            link='/approvals/',
            machine_id=machine_id,
        )
    except Exception:
        pass

    return {'status': 'created', 'id': req_id}
