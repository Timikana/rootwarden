#!/usr/bin/env python3
"""
scheduler.py - Planificateur de scans CVE periodiques pour RootWarden.

Demarre un thread daemon qui verifie toutes les 60s si un scan planifie
doit etre lance (next_run <= now). Utilise croniter pour calculer le
prochain run a partir de l'expression cron configuree.

Tables BDD utilisees :
    - cve_scan_schedules : configuration des planifications
    - cve_scans / cve_findings : resultats des scans (via cve_scanner)

Demarrage :
    Appeler start_scheduler() au demarrage de Flask (dans server.py).
"""

import json
import os
import time
import shlex
import logging
import threading
import mysql.connector
from datetime import datetime, timedelta

from config import Config
from ssh_utils import ssh_session

_log = logging.getLogger(__name__)

_CHECK_INTERVAL = 60  # secondes entre chaque verification
# Indirection pour que les tests n'attendent pas reellement.
_dors = time.sleep


def _entier_env(nom: str, defaut: int) -> int:
    """Entier lu dans l'environnement ; valeur mal formee -> defaut, et c'est DIT.

    Audit n°2, L3-03 : `int(os.environ['LOG_RETENTION_DAYS'])` hors de tout try
    tuait le thread du planificateur sur `''` ou `'30j'`, et le verrou leader
    restait tenu : plus aucun job planifie, sur aucun worker, sans alerte.
    """
    brut = os.environ.get(nom)
    if brut is None or not str(brut).strip():
        return defaut
    try:
        return int(str(brut).strip())
    except (TypeError, ValueError):
        _log.error("Variable %s mal formee (%r) : valeur par defaut %s retenue",
                   nom, brut, defaut)
        return defaut


def _get_db():
    return mysql.connector.connect(**Config.DB_CONFIG)


# ── Verrou de leader (multi-workers Hypercorn) ──────────────────────────────
# Hypercorn demarre `workers` processus (4 en prod, cf hypercorn_config.py) qui
# importent chacun server.py et lancent donc chacun ce scheduler. Sans garde-fou,
# chaque job planifie (scan CVE, audit SSH, backup, purges, notifications) est
# execute une fois PAR worker : next_run n'est mis a jour qu'APRES l'execution,
# la fenetre de course entre workers est donc de plusieurs minutes.
# (Probleme reel depuis v1.37.4 : avant le fix `file:` de l'entrypoint, la config
# etait ignoree et un seul worker tournait, ce qui masquait le defaut.)
#
# Solution : verrou nomme MySQL GET_LOCK porte par une connexion DEDIEE gardee
# ouverte. Un seul worker (le "leader") execute les jobs ; les autres candidatent
# a chaque iteration et reprennent la main si le leader meurt (cote MySQL, la
# fermeture/perte de la session libere automatiquement le verrou).
_LEADER_LOCK_NAME = 'rootwarden_scheduler'
_leader_conn = None


def _ensure_leader() -> bool:
    """Retourne True si CE processus detient le verrou de leader du scheduler."""
    global _leader_conn
    if _leader_conn is not None:
        try:
            # reconnect=False obligatoire : une reconnexion transparente creerait
            # une NOUVELLE session MySQL qui ne detient plus le verrou.
            _leader_conn.ping(reconnect=False, attempts=1, delay=0)
            return True
        except Exception:
            try:
                _leader_conn.close()
            except Exception:
                pass
            _leader_conn = None
            _log.warning("Scheduler: connexion du verrou leader perdue, "
                         "candidature a la reprise")
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute("SELECT GET_LOCK(%s, 0)", (_LEADER_LOCK_NAME,))
        row = cur.fetchone()
        cur.close()
        if row and row[0] == 1:
            _leader_conn = conn
            _log.info("Scheduler: verrou leader acquis, ce worker execute "
                      "les jobs planifies")
            return True
        conn.close()
    except Exception as e:
        _log.debug("Scheduler: acquisition du verrou leader impossible : %s", e)
    return False


def _compute_next_run(cron_expr: str, from_dt: datetime = None) -> datetime:
    """Calcule le prochain run a partir d'une expression cron."""
    from croniter import croniter
    base = from_dt or datetime.now()
    cron = croniter(cron_expr, base)
    return cron.get_next(datetime)


_SCHEDULE_TABLES = ('cve_scan_schedules', 'ssh_audit_schedules')


def _advance_schedule(cur, conn, sched: dict, now: datetime, table: str) -> bool:
    """Persiste last_run/next_run AVANT d'executer la planification.

    Fix v1.37.14 (boucle infinie constatee en prod) : next_run n'etait mis a
    jour qu'APRES l'execution. Un scan CVE de parc dure 30-45 min ; si le
    worker meurt pendant (OOM, redemarrage, perte MySQL) ou si un autre worker
    reprend le verrou leader entre-temps, next_run restait dans le passe -> le
    scan repartait immediatement, en boucle, et chaque tache interrompue
    restait 'En cours' pour toujours (10 000+ zombies au centre de taches).

    En persistant next_run d'abord — et en SAUTANT l'execution si cette mise a
    jour echoue — une planification ne peut plus se re-declencher en rafale :
    au pire un cycle est perdu, jamais duplique.

    Retourne True si la planification peut etre executee.
    """
    if table not in _SCHEDULE_TABLES:  # garde-fou : jamais d'entree dynamique
        raise ValueError(f"table de planification inconnue : {table!r}")
    try:
        next_run = _compute_next_run(sched['cron_expression'], now)
    except Exception as e:
        # Cron invalide : differer d'un jour plutot que re-boucler sans fin.
        _log.error("Scheduler: cron invalide pour '%s' (%r) : %s - reporte a +24h",
                   sched.get('name'), sched.get('cron_expression'), e)
        next_run = now + timedelta(days=1)
    try:
        cur.execute(
            f"UPDATE {table} SET last_run = %s, next_run = %s WHERE id = %s",
            (now, next_run, sched['id']))
        conn.commit()
        return True
    except Exception as e:
        _log.error("Scheduler: next_run non persiste pour '%s' : %s - "
                   "execution SAUTEE (anti-boucle)", sched.get('name'), e)
        return False


def _expire_stale_tasks():
    """Watchdog : marque en erreur les taches 'running' trop anciennes.

    Une tache dont le worker est mort en plein travail (OOM, redemarrage
    conteneur, deploiement) reste 'running' pour toujours : personne n'ecrira
    jamais son statut final, et purge_old_tasks ne supprime que les taches
    TERMINEES. Sans ce watchdog elles s'accumulent sans limite dans le centre
    de taches. Delai configurable via TASK_STALE_HOURS (defaut 12 h, 0 =
    desactive) - largement au-dessus du plus long job legitime.
    """
    try:
        stale_hours = int(os.environ.get('TASK_STALE_HOURS', '12'))
    except (TypeError, ValueError):
        stale_hours = 12
    if stale_hours <= 0:
        return 0
    try:
        conn = _get_db()
        cur = conn.cursor()
        cur.execute(
            "UPDATE tasks SET status = 'error', finished_at = NOW(), "
            "detail = CONCAT(COALESCE(detail, ''), ' [interrompue - watchdog >', %s, 'h]') "
            "WHERE status = 'running' AND started_at < DATE_SUB(NOW(), INTERVAL %s HOUR)",
            (stale_hours, stale_hours))
        n = cur.rowcount
        conn.commit()
        conn.close()
        if n:
            _log.info("Watchdog taches : %d tache(s) zombie(s) marquee(s) en erreur", n)
        return n
    except Exception as e:
        _log.debug("Watchdog taches : %s", e)
        return 0


def _ids_de_portee(valeur) -> list:
    """Les identifiants d'une portee « machines » enregistree ; [] si illisible.

    `3` seul est lu comme `[3]` : l'ecran d'audit SSH a enregistre cette forme, et
    ces lignes existent en base.
    """
    try:
        lu = json.loads(valeur)
    except (TypeError, ValueError):
        return []
    if not isinstance(lu, list):
        lu = [lu]
    return [int(x) for x in lu
            if not isinstance(x, bool) and (isinstance(x, int) or str(x).isdecimal())]


def _refuse_portee_vide(schedule: dict, machines: list, quoi: str) -> None:
    """Leve si la portee ne designe aucune machine : rien fait n'est pas reussi.

    Sans cela, une etiquette retiree, une portee illisible ou un parc archive
    laissaient une tache verte a chaque echeance (audit n°3, P4-16).
    """
    if machines:
        return
    genre, valeur = schedule.get('target_type'), schedule.get('target_value')
    portee = 'portee illisible'
    if genre == 'all':
        portee = 'tout le parc'
    elif valeur:
        portee = {'tag': f"etiquette « {valeur} »", 'environment': f"environnement « {valeur} »",
                  'machines': 'serveurs designes'}.get(genre, portee)
    raise RuntimeError(f"{quoi} '{schedule.get('name')}' : aucune machine active ne correspond "
                       f"a la portee ({portee}). Rien n'a ete fait : corrigez ou supprimez la "
                       "planification.")


def _run_scheduled_scan(schedule: dict):
    """Execute un scan CVE pour une planification donnee."""
    from ssh_utils import db_config, connect_ssh, ssh_session
    from cve_scanner import scan_server, enregistre_tentative_echouee
    from routes.cve import attend_verrou_scan
    from encryption import Encryption

    encryption = Encryption()
    sid = schedule['id']
    _log.info("Scheduler: demarrage scan planifie '%s' (id=%s)", schedule['name'], sid)

    conn = _get_db()
    try:
        cur = conn.cursor(dictionary=True)

        # Determine les machines cibles. Inclure service_account_deployed
        # pour supporter les machines en mode keypair (password peut etre
        # NULL apres avoir suivi l'onboarding "supprime les MDP de la BDD").
        # Et platform_key_deployed (audit 2026-11-24, BUG-PY-14) : une machine
        # qui n'a QUE la cle de plateforme etait ignoree par le scan planifie,
        # alors que le scan manuel (routes/cve.py) l'accepte.
        base_cols = ("id, name, ip, port, user, password, root_password, "
                     "platform_key_deployed, service_account_deployed")
        # ══ E-388 : LE CHEMIN CVE N'AVAIT AUCUNE DES QUATRE PROTECTIONS ═════
        #
        # Miroir de ce que E-280 a tranche sur le chemin SSH (meme fichier,
        # plus bas). Ce n'est pas une politique neuve : c'est la meme,
        # appliquee au second chemin qui l'ignorait encore.
        #
        # Ce que ce bloc rendait AVANT — quatre etats, un seul resultat :
        #   target_type = 'all'          -> tout le parc   (intention)
        #   target_type vide / inconnu   -> tout le parc   (illisible)
        #   'tag' sans valeur            -> tout le parc   (case blanche)
        #   'machines' liste vide        -> tout le parc   (rien de coche)
        # Les trois derniers sont des ACCIDENTS promus en scan recurrent de
        # tout le parc, `srv-prod` compris.
        #
        # Et aucune des requetes ne filtrait `lifecycle_status` : le chemin
        # SSH exclut les machines archivees depuis E-280, celui-ci les
        # scannait. Corrige ici aussi.
        NON_ARCHIVEE = "(lifecycle_status IS NULL OR lifecycle_status != 'archived')"
        NON_ARCHIVEE_M = "(m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived')"
        AUCUNE = f"SELECT {base_cols} FROM machines WHERE 1=0"

        if schedule['target_type'] == 'tag' and schedule.get('target_value'):
            cur.execute(
                f"SELECT m.{base_cols.replace(', ', ', m.')} "
                "FROM machines m "
                "INNER JOIN machine_tags mt ON m.id = mt.machine_id "
                f"WHERE mt.tag = %s AND {NON_ARCHIVEE_M}",
                (schedule['target_value'],)
            )
        elif schedule['target_type'] == 'machines' and schedule.get('target_value'):
            ids = _ids_de_portee(schedule['target_value'])
            if ids:
                fmt = ','.join(['%s'] * len(ids))
                cur.execute(
                    f"SELECT {base_cols} FROM machines WHERE id IN ({fmt}) "
                    f"AND {NON_ARCHIVEE}", ids
                )
            else:
                # Rien de coche ne veut pas dire tout : c'etait le 4e accident.
                _log.error("Planification CVE %s ignoree : portee 'machines' sans "
                           "identifiant lisible — AUCUNE machine scannee",
                           schedule.get('id'))
                cur.execute(AUCUNE)
        elif schedule['target_type'] == 'all':
            # « Tout le parc » reste un CHOIX executable : une ligne 'all' deja
            # en base continue de tourner. `cve.py` a cesse de l'OFFRIR a la
            # creation ; cesser d'offrir n'est pas cesser de savoir lire.
            # Les deux interpolations sont des LITTERAUX de cette fonction :
            # `base_cols` (une liste de colonnes) et `NON_ARCHIVEE` (un predicat).
            # Aucune des deux n'est jamais reaffectee, et surtout pas depuis une entree.
            # Ce sont des FRAGMENTS DE REQUETE, qu'un placeholder ne peut pas porter.
            # nosemgrep: rw-sql-fstring-execute
            cur.execute(f"SELECT {base_cols} FROM machines WHERE {NON_ARCHIVEE}")
        else:
            # Echec ferme : « je ne sais pas quoi scanner » ne doit jamais
            # vouloir dire « scanne tout ».
            _log.error(
                "Planification CVE %s ignoree : portee illisible "
                "(target_type=%r, target_value %s) — AUCUNE machine scannee",
                schedule.get('id'), schedule.get('target_type'),
                'vide' if not schedule.get('target_value') else 'presente')
            cur.execute(AUCUNE)

        machines = cur.fetchall()
    finally:
        conn.close()
    _refuse_portee_vide(schedule, machines, 'Scan planifie')

    # BUG-PY-13 : `float(... or 7.0)` changeait un seuil 0 (accepte par
    # routes/cve.py) en 7.0. Seule une valeur ABSENTE prend le defaut.
    seuil = schedule.get('min_cvss')
    try:
        min_cvss = 7.0 if seuil is None or seuil == '' else float(seuil)
    except (TypeError, ValueError):
        min_cvss = 7.0
    min_cvss = max(0.0, min(10.0, min_cvss))
    scan_source = (schedule.get('scan_source') or 'hybrid').lower()
    if scan_source not in ('fast', 'hybrid', 'precise'):
        scan_source = 'hybrid'
    scanned = 0
    total_findings = 0
    skipped = []
    # BUG-PY-15 : les echecs par machine etaient avales — la tache finissait
    # `success` meme a 0/N. Ils sont comptes, et la tache echoue s'il y en a.
    echecs = []
    incomplets = []

    # Meme verrou que le scan a la demande et celui de groupe : deux scans
    # simultanes doublent la charge sur le parc et sur la source CVE.
    libere = attend_verrou_scan()
    if libere is None:
        raise RuntimeError(f"Scan planifie '{schedule['name']}' : non lance, un autre scan CVE "
                           "tournait toujours. Il repartira a la prochaine echeance.")
    try:
        for m in machines:
            try:
                svc = bool(m.get('service_account_deployed'))
                has_keypair = svc or bool(m.get('platform_key_deployed'))
                ssh_pass = encryption.decrypt_password(m['password']) if m.get('password') else ''
                if not ssh_pass and not has_keypair:
                    skipped.append(m['name'])
                    enregistre_tentative_echouee(m['id'], min_cvss)
                    continue
                with ssh_session(m['ip'], m['port'], m['user'], ssh_pass or None,
                                 logger=_log, service_account=svc) as client:
                    termine = False
                    for event in scan_server(client, m['id'], m['name'], min_cvss,
                                             scan_source=scan_source, ip=m['ip'],
                                             nouvelles_seulement=True):
                        if event.get('type') == 'done':
                            termine = True
                            total_findings += event.get('total_findings', 0)
                            if event.get('incomplete'):
                                incomplets.append(m['name'])
                            else:
                                scanned += 1
                        elif event.get('type') == 'error':
                            echecs.append(f"{m['name']} ({str(event.get('message', ''))[:120]})")
                    if not termine and not any(e.startswith(f"{m['name']} (") for e in echecs):
                        echecs.append(f"{m['name']} (scan interrompu)")
            except Exception as e:
                _log.warning("Scheduler: erreur scan %s : %s", m['name'], e)
                enregistre_tentative_echouee(m['id'], min_cvss)
                echecs.append(f"{m['name']} ({str(e)[:120]})")
    finally:
        libere()

    if skipped:
        _log.warning(
            "Scheduler: scan '%s' - %d machine(s) ignoree(s) (ni password "
            "ni keypair deployee) : %s",
            schedule['name'], len(skipped), ', '.join(skipped))

    _log.info("Scheduler: scan '%s' termine - %d/%d serveur(s) complet(s), %d CVE",
              schedule['name'], scanned, len(machines), total_findings)

    # PAS de notification agregee ici (BUG-PY-15) : `scan_server` previent deja,
    # machine par machine (webhook, courriel, notifications), avec les bons
    # compteurs et sans les CVE en liste blanche.

    if echecs or incomplets or skipped:
        morceaux = []
        if skipped:
            morceaux.append(f"ignoree(s) faute d'acces SSH ({len(skipped)}) : " + ', '.join(skipped))
        if echecs:
            morceaux.append(f"echec sur {len(echecs)} : " + ', '.join(echecs))
        if incomplets:
            morceaux.append(f"incomplet sur {len(incomplets)} : " + ', '.join(incomplets))
        raise RuntimeError(
            f"Scan planifie '{schedule['name']}' : {scanned}/{len(machines)} machine(s) "
            f"scannee(s) completement ; " + ' ; '.join(morceaux))


def _run_scheduled_ssh_audit(schedule: dict):
    """Execute un scan SSH Audit planifie."""
    from encryption import Encryption
    from routes.ssh_audit import audite_machine

    encryption = Encryption()
    _log.info("Scheduler SSH Audit: demarrage '%s' (id=%s)", schedule['name'], schedule['id'])

    conn = _get_db()
    try:
        cur = conn.cursor(dictionary=True)

        if schedule['target_type'] == 'tag' and schedule.get('target_value'):
            cur.execute(
                "SELECT m.id, m.name, m.ip, m.port, m.user, m.password, m.root_password, "
                "m.service_account_deployed FROM machines m "
                "INNER JOIN machine_tags mt ON m.id = mt.machine_id "
                "WHERE mt.tag = %s AND (m.lifecycle_status IS NULL OR m.lifecycle_status != 'archived')",
                (schedule['target_value'],))
        elif schedule['target_type'] == 'environment' and schedule.get('target_value'):
            cur.execute(
                "SELECT id, name, ip, port, user, password, root_password, service_account_deployed "
                "FROM machines WHERE environment = %s AND (lifecycle_status IS NULL OR lifecycle_status != 'archived')",
                (schedule['target_value'],))
        elif schedule['target_type'] == 'machines' and schedule.get('target_value'):
            ids = _ids_de_portee(schedule['target_value'])
            if ids:
                fmt = ','.join(['%s'] * len(ids))
                cur.execute(
                    "SELECT id, name, ip, port, user, password, root_password, service_account_deployed "
                    f"FROM machines WHERE id IN ({fmt}) "
                    "AND (lifecycle_status IS NULL OR lifecycle_status != 'archived')",
                    ids)
            else:
                cur.execute("SELECT id, name, ip, port, user, password, root_password, service_account_deployed FROM machines WHERE 1=0")
        elif schedule['target_type'] == 'all':
            # ══ E-280 : « TOUT LE PARC » EST UN CHOIX, PLUS UN REPLI ═════════
            #
            # Cette branche etait le `else`. Elle recevait donc DEUX intentions
            # que rien ne distinguait ensuite :
            #   - « j'ai choisi tout le parc »        (target_type = 'all')
            #   - « ta portee restreinte n'a pas de valeur, je prends tout »
            #
            # Le second cas est atteignable par le chemin NORMAL de l'interface :
            # `ssh_audit.py` accepte `target_value` vide, et les trois branches
            # ci-dessus exigent toutes `and schedule.get('target_value')`. Une
            # planification « scanner les machines du tag X » dont le champ tag
            # est reste vide devenait donc un scan RECURRENT DE TOUT LE PARC —
            # `srv-prod` compris — par une case laissee blanche.
            #
            # Rendre `all` explicite ne ferme rien a soi seul : ce qui ferme,
            # c'est que le `else` ci-dessous REFUSE au lieu de tout prendre.
            cur.execute(
                "SELECT id, name, ip, port, user, password, root_password, service_account_deployed "
                "FROM machines WHERE lifecycle_status IS NULL OR lifecycle_status != 'archived'")
        else:
            # ══ ECHEC FERME, ET IL COUVRE LES QUATRE CAS ════════════════════
            #
            # On arrive ici quand une portee RESTREINTE n'a pas sa valeur, ou
            # quand le type est inconnu. Dans les deux cas on ne sait pas quoi
            # scanner — et « je ne sais pas quoi scanner » ne doit jamais
            # vouloir dire « scanne tout ».
            #
            # `WHERE 1=0` plutot qu'un `return` : la branche `machines` employait
            # deja cette forme, et la remonter garde une seule facon d'echouer
            # dans cette fonction. Une regle appliquee ailleurs se remonte de la.
            _log.error(
                "Planification %s ignoree : portee illisible (target_type=%r, "
                "target_value %s) — AUCUNE machine scannee",
                schedule.get('id'), schedule.get('target_type'),
                'vide' if not schedule.get('target_value') else 'presente')
            cur.execute("SELECT id, name, ip, port, user, password, root_password, "
                        "service_account_deployed FROM machines WHERE 1=0")

        machines = cur.fetchall()
        _refuse_portee_vide(schedule, machines, 'Audit SSH planifie')
        scanned = 0
        # Audit n°2, L3-17 : les echecs par machine etaient avales — la tache
        # finissait `success` meme a 0/N. Meme regle que le scan CVE (BUG-PY-15).
        echecs = []
        for m in machines:
            try:
                ssh_pass = encryption.decrypt_password(m.get('password') or '')
                root_pass = encryption.decrypt_password(m.get('root_password') or '')
                svc = m.get('service_account_deployed', False)
                with ssh_session(m['ip'], m['port'], m['user'], ssh_pass,
                                 logger=_log, service_account=svc) as client:
                    # Meme chemin que l'audit a la demande : une configuration
                    # illisible leve, elle n'est jamais notee.
                    rendu = audite_machine(client, root_pass, m['id'], 'scheduler')
                    if not rendu['persisted']:
                        raise RuntimeError(rendu['persistence_error'])
                    scanned += 1
            except Exception as e:
                _log.warning("Scheduler SSH Audit: %s echoue: %s", m['name'], e)
                echecs.append(f"{m['name']} ({str(e)[:120]})")

        _log.info("Scheduler SSH Audit: '%s' termine - %d/%d serveurs", schedule['name'], scanned, len(machines))
    finally:
        conn.close()
    if echecs:
        raise RuntimeError(
            f"Audit SSH planifie '{schedule['name']}' : {scanned}/{len(machines)} machine(s) "
            f"auditee(s) ; echec sur {len(echecs)} : " + ', '.join(echecs))


def _purge_old_logs():
    """Purge les journaux anciens et les etats expires.

    Audit n°2, L8-04 — trois choses distinctes, qui ne partagent plus un seul
    interrupteur :

    - `user_logs` (journal d'audit CHAINE) : `AUDIT_LOG_RETENTION_DAYS`, a
      defaut `LOG_RETENTION_DAYS` (comportement d'avant). La purge passe par
      `audit_chain.purge_ancree`, qui scelle une ancre : la chaine reste
      verifiable au lieu d'etre declaree rompue apres chaque purge.
      `AUDIT_LOG_RETENTION_DAYS=0` garde le journal d'audit tout en purgeant
      le reste.
    - `login_history`, `login_attempts` : `LOG_RETENTION_DAYS`.
    - sessions inactives depuis 7 jours et jetons de reinitialisation expires :
      purges A CHAQUE passage, quelle que soit la retention. Ce sont des etats
      perimes, pas des journaux : les garder ne sert personne.
    """
    def _jours_de_retention(nom: str) -> int:
        """Duree de retention en jours. Mal formee : 0 (rien n'est purge).

        `int('30j')` levait hors de tout `try` et tuait la boucle du
        planificateur (audit n°2, L3-03). Une retention illisible ne purge
        rien et le DIT.
        """
        brut = os.environ.get(nom, '0')
        try:
            return int(str(brut).strip() or '0')
        except (TypeError, ValueError):
            _log.error("Purge: %s=%r illisible, aucune purge sur cette retention", nom, brut)
            return 0

    retention_days = _jours_de_retention('LOG_RETENTION_DAYS')
    audit_brut = os.environ.get('AUDIT_LOG_RETENTION_DAYS', '')
    retention_audit = (_jours_de_retention('AUDIT_LOG_RETENTION_DAYS')
                       if str(audit_brut).strip() != '' else retention_days)

    try:
        conn = _get_db()
        cur = conn.cursor()
        minuit = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        total_deleted = 0

        if retention_audit > 0:
            try:
                from audit_chain import purge_ancree
                total_deleted += purge_ancree(cur, minuit - timedelta(days=retention_audit))
            except Exception as e:
                _log.error("Purge user_logs ignoree: %s", e)

        if retention_days > 0:
            cutoff = minuit - timedelta(days=retention_days)
            tables = [
                ("login_history", "created_at"),
                ("login_attempts", "attempted_at"),
            ]
            for table, col in tables:
                try:
                    cur.execute(f"DELETE FROM {table} WHERE {col} < %s", (cutoff,))
                    total_deleted += cur.rowcount
                except Exception as e:
                    _log.debug("Purge %s skipped: %s", table, e)

        # Purge des anciennes sessions inactives (> 7 jours)
        try:
            cur.execute("DELETE FROM active_sessions WHERE last_activity < DATE_SUB(NOW(), INTERVAL 7 DAY)")
            total_deleted += cur.rowcount
        except Exception:
            pass

        # Les permissions temporaires expirees ne sont PLUS purgees ici (audit
        # 2026-11-24, BUG-PY-16). Cette purge passait AVANT
        # `_purge_expired_temp_permissions`, dans le meme passage horaire : des
        # que LOG_RETENTION_DAYS > 0, la ligne etait supprimee avant d'avoir ete
        # LUE pour notifier l'utilisateur — la notification ne partait jamais.
        # `_purge_expired_temp_permissions` les supprime elle-meme, apres avoir
        # notifie, et quelle que soit la retention.

        # Purge des tokens de reinitialisation de mot de passe
        # Supprime : tokens expires OU tokens utilises depuis plus de 24h
        try:
            cur.execute(
                "DELETE FROM password_reset_tokens "
                "WHERE expires_at < NOW() "
                "OR (used_at IS NOT NULL AND used_at < DATE_SUB(NOW(), INTERVAL 24 HOUR))"
            )
            prt_deleted = cur.rowcount
            total_deleted += prt_deleted
            if prt_deleted > 0:
                _log.info("Purge: %d token(s) de reset password supprime(s)", prt_deleted)
        except Exception:
            pass

        # La retention des scans CVE n'est PLUS ici : elle dependait de
        # LOG_RETENTION_DAYS (0 par defaut) et ne tournait donc jamais. Voir
        # `retention_cve.py` et `_purge_cve_bornee`.

        conn.commit()
        conn.close()
        if total_deleted > 0:
            _log.info("Purge: %d enregistrements supprimes (retention %d jours, audit %d jours)",
                      total_deleted, retention_days, retention_audit)
    except Exception as e:
        _log.error("Purge error: %s", e)


# Compteur pour lancer la purge une fois par heure (pas a chaque iteration de 60s)
import os
_purge_counter = 0
_PURGE_INTERVAL = 60  # toutes les 60 iterations = 1h


# ── Retention des audits SSH ────────────────────────────────────────────────
#
# `ssh_audit_results` garde la configuration ENTIERE de chaque audit et n'avait
# aucune purge (audit n°3, P4-17). Les plus recents de chaque serveur restent
# toujours : la conformite et l'accueil lisent le dernier.
_AUDITS_SSH_GARDES = 10
_LOT_AUDITS_SSH = 500
_LOTS_AUDITS_SSH_MAX = 20


def _purge_audits_ssh():
    jours = _entier_env('SSH_AUDIT_RETENTION_DAYS', 365)
    if jours <= 0:
        return 0
    conn = _get_db()
    total = 0
    try:
        cur = conn.cursor()
        for _ in range(_LOTS_AUDITS_SSH_MAX):
            cur.execute(
                "SELECT id FROM (SELECT id, audited_at, ROW_NUMBER() OVER "
                "(PARTITION BY machine_id ORDER BY id DESC) AS rang FROM ssh_audit_results) r "
                "WHERE r.rang > %s AND r.audited_at < DATE_SUB(NOW(), INTERVAL %s DAY) "
                "ORDER BY id LIMIT %s", (_AUDITS_SSH_GARDES, jours, _LOT_AUDITS_SSH))
            ids = [r[0] for r in cur.fetchall()]
            if not ids:
                break
            marques = ','.join(['%s'] * len(ids))
            # `marques` ne porte que des `%s` : les valeurs passent en parametres.
            cur.execute(f"DELETE FROM ssh_audit_results WHERE id IN ({marques})", ids)
            conn.commit()
            total += len(ids)
    finally:
        conn.close()
    if total:
        _log.info("Retention des audits SSH : %d audit(s) de plus de %d jours supprime(s)", total, jours)
    return total


# Duree maximale de la retention CVE par passage horaire.
_BUDGET_RETENTION_CVE_S = 120


def _purge_cve_bornee():
    """Retention des scans CVE puis de leur detail, par lots, au plus `_BUDGET_RETENTION_CVE_S` par heure."""
    conn = None
    try:
        from retention_cve import purge, purge_detail
        conn = _get_db()
        debut = time.monotonic()
        purge(conn, budget_s=_BUDGET_RETENTION_CVE_S)
        # Le detail des vieux scans, dans ce qui reste du MEME budget : les deux
        # purges ensemble ne tiennent pas la base plus de 2 min par heure.
        reste = _BUDGET_RETENTION_CVE_S - (time.monotonic() - debut)
        if reste > 0:
            purge_detail(conn, budget_s=reste)
    except Exception as e:
        _log.error("Retention CVE echouee : %s", e)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _drift_scan_all():
    """Detection de derive de configuration sur toutes les machines non archivees.
    Calcul a partir des donnees deja en base (pas d'appel SSH) -> peu couteux.
    Notifie les superadmins si de nouvelles derives apparaissent."""
    from routes.drift import scan_machine
    from task_tracker import track
    with track('drift_scan', 'Scan de derive (toutes machines)'):
        _drift_scan_all_impl(scan_machine)


def _drift_scan_all_impl(scan_machine):
    conn = _get_db()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id FROM machines WHERE lifecycle_status IS NULL "
                    "OR lifecycle_status <> 'archived'")
        ids = [r['id'] for r in cur.fetchall()]
    finally:
        conn.close()
    total_drift = 0
    for mid in ids:
        try:
            _, dc = scan_machine(mid)
            total_drift += dc
        except Exception as e:
            _log.debug("Drift scan machine %s: %s", mid, e)
    if total_drift:
        _log.info("Drift scan: %d derive(s) detectee(s) sur %d machine(s)", total_drift, len(ids))


# ── Scan hebdomadaire des cles SSH : le dimanche a partir de 2 h ────────────
#
# Audit 2026-11-24, BUG-PY-17 : ce scan n'etait tente que dans le bloc
# « horaire », declenche toutes les 60 ITERATIONS de la boucle. Une iteration
# dure 60 s PLUS le travail qu'elle fait : le bloc derive, et l'heure 2 h — la
# seule ou le scan acceptait de tourner — pouvait etre sautee (01:58 puis
# 03:05). Desormais l'heure REELLE est consultee a chaque iteration, et le
# passage de la semaine est memorise EN BASE (la tache `weekly_user_scan` du
# centre de taches) : un redemarrage ne le rejoue pas, et un scan manque a 2 h
# est rattrape dans la journee du dimanche.
_TACHE_HEBDO = 'weekly_user_scan'
_dernier_creneau_hebdo = None


def _creneau_hebdo(maintenant: datetime) -> datetime:
    """Le dimanche 02:00 le plus recent (ou maintenant)."""
    debut = (maintenant - timedelta(days=(maintenant.weekday() - 6) % 7)).replace(
        hour=2, minute=0, second=0, microsecond=0)
    if debut > maintenant:
        debut -= timedelta(days=7)
    return debut


def _scan_hebdo_du(maintenant: datetime) -> bool:
    """Le scan hebdomadaire doit-il tourner maintenant ?

    Oui le dimanche a partir de 2 h, si aucune tache `weekly_user_scan` n'a
    commence depuis ce dimanche 2 h. Base illisible : non (on ne relance pas
    un scan SSH de parc a chaque minute sur une incertitude).
    """
    global _dernier_creneau_hebdo
    if maintenant.weekday() != 6 or maintenant.hour < 2:
        return False
    creneau = _creneau_hebdo(maintenant)
    if _dernier_creneau_hebdo == creneau:
        return False
    try:
        conn = _get_db()
        try:
            cur = conn.cursor()
            cur.execute("SELECT 1 FROM tasks WHERE task_type = %s AND started_at >= %s LIMIT 1",
                        (_TACHE_HEBDO, creneau))
            deja = cur.fetchone() is not None
        finally:
            conn.close()
    except Exception as e:
        _log.warning("Scan hebdomadaire : etat illisible, non lance : %s", e)
        return False
    if deja:
        _dernier_creneau_hebdo = creneau
        return False
    return True


def _lance_scan_hebdo_si_du(maintenant: datetime = None) -> bool:
    """Appelee a CHAQUE iteration de la boucle ; rend True si le scan a tourne."""
    global _dernier_creneau_hebdo
    maintenant = maintenant or datetime.now()
    if not _scan_hebdo_du(maintenant):
        return False
    _dernier_creneau_hebdo = _creneau_hebdo(maintenant)
    from task_tracker import track
    with track(_TACHE_HEBDO, 'Scan hebdomadaire des cles SSH du parc'):
        _weekly_user_scan()
    return True


# ── Derniere mise a jour de securite : relue sur les machines, une fois par jour ──
#
# La machine rappelait le backend a la fin de sa mise a jour, sur un port que le
# deploiement documente ne publie pas : la date restait vide (audit n°3, P4-09).
# Elle laisse desormais son resultat dans un fichier, relu ici par SSH, apres 6 h
# pour prendre les executions de la nuit. Meme garde que le scan hebdomadaire : le
# passage du jour est memorise en base, un redemarrage ne le rejoue pas.
_TACHE_RELEVE_MAJ = 'releve_maj_secu'
_HEURE_RELEVE_MAJ = 6


def _releve_maj_secu_si_du(maintenant: datetime = None) -> bool:
    maintenant = maintenant or datetime.now()
    if maintenant.hour < _HEURE_RELEVE_MAJ:
        return False
    conn = _get_db()
    try:
        cur = conn.cursor()
        cur.execute("SELECT 1 FROM tasks WHERE task_type = %s AND started_at >= %s LIMIT 1",
                    (_TACHE_RELEVE_MAJ, maintenant.replace(hour=0, minute=0, second=0, microsecond=0)))
        if cur.fetchone() is not None:
            return False
        cur.execute("SELECT id, name FROM machines WHERE maj_secu_date IS NOT NULL "
                    "AND (lifecycle_status IS NULL OR lifecycle_status != 'archived') ORDER BY id")
        machines = cur.fetchall()
    finally:
        conn.close()
    if not machines:
        return False
    from routes.updates import releve_maj_secu
    from task_tracker import track
    with track(_TACHE_RELEVE_MAJ, 'Derniere mise a jour de securite des serveurs planifies'):
        echecs = []
        for mid, nom in machines:
            try:
                etat = releve_maj_secu(mid)
                if etat and etat['code'] != 0:
                    echecs.append(f"{nom} (mise a jour en echec, code {etat['code']})")
                    # Un echec s'annonce UNE fois : celui de la derniere journee.
                    if maintenant.timestamp() - etat['epoque'] < 86400:
                        from notify import notify_subscribed
                        notify_subscribed(
                            event_type='update_status',
                            title=f"Mise a jour de securite en echec sur {nom}",
                            message=(f"Code {etat['code']}. Le detail est sur le serveur, dans "
                                     "/var/log/auto_security_update.log."),
                            link='/update/', machine_id=mid)
            except Exception as e:
                _log.warning("Releve des mises a jour de securite, %s : %s", nom, e)
                echecs.append(f"{nom} (non lue : {str(e)[:100]})")
        if echecs:
            raise RuntimeError(f"{len(machines) - len(echecs)}/{len(machines)} serveur(s) lu(s) sans echec ; "
                               + ', '.join(echecs))
    return True


def _weekly_user_scan():
    """Scan hebdomadaire des utilisateurs distants : compte les cles SSH
    autorisees des comptes (hors root) sur les machines a cle de plateforme.

    Le creneau (dimanche, 2 h) est decide par `_lance_scan_hebdo_si_du`.
    """
    try:
        conn = _get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password FROM machines WHERE platform_key_deployed = 1")
        machines = cur.fetchall()
        conn.close()

        if not machines:
            return

        from encryption import Encryption
        from ssh_key_manager import get_platform_public_key

        encryption = Encryption()
        platform_pubkey = get_platform_public_key() or ''
        platform_fragment = platform_pubkey.split()[1] if len(platform_pubkey.split()) > 1 else ''

        key_count = 0
        for m in machines:
            try:
                ssh_pass = encryption.decrypt_password(m['password']) if m['password'] else ''
                with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=_log) as client:
                    cmd = "awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)/ {print $1\":\"$6}' /etc/passwd"
                    stdin, stdout, stderr = client.exec_command(cmd, timeout=15)
                    for line in stdout.read().decode().strip().split('\n'):
                        if not line.strip():
                            continue
                        parts = line.split(':')
                        if len(parts) < 2:
                            continue
                        uname, home = parts[0], parts[1]
                        # Patch A03 : home vient du /etc/passwd distant -> shlex.quote
                        # pour eviter une injection si le champ contient ; $() etc.
                        # BUG-PY-17 : `wc -l` comptait aussi les commentaires et
                        # les lignes vides. On ne compte que les lignes de cle.
                        ak_cmd = (f"grep -cvE '^[[:space:]]*(#|$)' "
                                  f"{shlex.quote(home)}/.ssh/authorized_keys 2>/dev/null")
                        stdin2, stdout2, _ = client.exec_command(ak_cmd, timeout=5)
                        sortie = stdout2.read().decode().strip()
                        count = int(sortie) if sortie.isdigit() else 0
                        if count > 0 and uname not in ('root',):
                            key_count += count
            except Exception as e:
                _log.debug("Weekly scan skipped for %s: %s", m['name'], e)

        _log.info("Scan hebdomadaire : %d cle(s) SSH autorisee(s) hors root sur %d machine(s)",
                  key_count, len(machines))
        if key_count > 10:
            # BUG-PY-17 : l'appel etait `send_webhook('server_offline', {...})`
            # alors que la signature est (title, message, event, ...) : le titre
            # valait « server_offline », le message un dict, l'evenement ''.
            # Et le libelle parlait de cles ORPHELINES alors que le calcul compte
            # TOUTES les cles autorisees (hors root) : le libelle dit le calcul.
            try:
                from webhooks import send_webhook
                send_webhook(
                    'Scan hebdomadaire - cles SSH autorisees',
                    f"{key_count} cle(s) SSH autorisee(s) sur les comptes du parc "
                    f"(hors root, {len(machines)} machine(s)). Verifiez qu'elles sont "
                    f"toutes attendues.",
                    'weekly_key_scan', 'info')
            except Exception as wh_err:
                _log.warning("Scan hebdomadaire : webhook non envoye : %s", wh_err)

    except Exception as e:
        _log.warning("Weekly user scan error: %s", e)


def _envoie_mail_expiration(u: dict) -> bool:
    """Courriel d'expiration de mot de passe pour UN utilisateur (si MAIL_ENABLED)."""
    if os.environ.get('MAIL_ENABLED', '').lower() != 'true' or not u.get('email'):
        return False
    from mail_utils import send_email
    subject = f"[RootWarden] Votre mot de passe expire dans {u['days_left']} jour(s)"
    body = (
        f"Bonjour {u['name']},\n\n"
        f"Votre mot de passe RootWarden expire le {u['password_expires_at']}.\n"
        f"Il vous reste {u['days_left']} jour(s) pour le changer.\n\n"
        f"Connectez-vous sur la plateforme et rendez-vous dans votre Profil "
        f"pour mettre a jour votre mot de passe.\n\n"
        f"Cordialement,\nRootWarden"
    )
    envoye = send_email(u['email'], subject, body)
    if envoye:
        _log.info("Password expiry email sent to %s (%d days left)", u['name'], u['days_left'])
    else:
        _log.warning("Courriel d'expiration non envoye a %s", u['name'])
    return envoye


def _rend_leader():
    """Ferme la connexion du verrou leader : MySQL libere GET_LOCK avec la session."""
    global _leader_conn
    conn, _leader_conn = _leader_conn, None
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def _tache(nom, fonction, *args, **kwargs):
    """Execute UNE tache de la boucle ; son echec est journalise, jamais propage.

    Audit n°2, L3-03 : une exception d'une tache horaire sortait de la boucle et
    tuait le thread. Chaque tache est desormais isolee : une seule qui casse ne
    prive plus le parc des scans, des sauvegardes, de la retention et du watchdog.
    """
    try:
        return fonction(*args, **kwargs)
    except Exception as e:
        _log.error("Scheduler : tache '%s' en echec : %s", nom, e)
        return None


def _scans_planifies():
    """Scans CVE et audits SSH planifies dont l'heure est venue."""
    # Patch (bug) : la connexion est fermee dans un finally (avant, conn.close()
    # etait dans le try -> toute exception fuyait la connexion MySQL a chaque
    # iteration en erreur => epuisement du pool).
    conn = None
    try:
        conn = _get_db()
        cur = conn.cursor(dictionary=True)
        now = datetime.now()
        cur.execute(
            "SELECT * FROM cve_scan_schedules WHERE enabled = 1 AND (next_run IS NULL OR next_run <= %s)",
            (now,)
        )
        schedules = cur.fetchall()
        for sched in schedules:
            # next_run est persiste AVANT le scan (voir _advance_schedule) :
            # un crash en plein scan ne re-declenche plus la planification
            # en boucle, et un echec de persistance SAUTE l'execution.
            if not _advance_schedule(cur, conn, sched, now, 'cve_scan_schedules'):
                continue
            try:
                from task_tracker import track
                with track('cve_scan', f"Scan CVE planifie : {sched.get('name', '?')}"):
                    _run_scheduled_scan(sched)
            except Exception as e:
                _log.error("Scheduler: erreur execution %s : %s", sched['name'], e)

        # Audits SSH planifies
        # Patch (bug) : ce bloc vivait dans _scheduler_loop() qui n'etait
        # JAMAIS appelee (start_scheduler ne lance que cette boucle-ci) ->
        # les audits SSH planifies ne s'executaient jamais, silencieusement.
        try:
            cur.execute(
                "SELECT * FROM ssh_audit_schedules WHERE enabled = 1 AND (next_run IS NULL OR next_run <= %s)",
                (now,)
            )
            ssh_schedules = cur.fetchall()
            for sched in ssh_schedules:
                # Meme protection anti-boucle que les scans CVE.
                if not _advance_schedule(cur, conn, sched, now, 'ssh_audit_schedules'):
                    continue
                try:
                    from task_tracker import track
                    with track('ssh_audit', f"Audit SSH planifie : {sched.get('name', '?')}"):
                        _run_scheduled_ssh_audit(sched)
                except Exception as e:
                    _log.error("Scheduler SSH: erreur %s : %s", sched['name'], e)
        except Exception as e:
            # L3-17 : le message disait « table pas encore creee » pour TOUTE erreur.
            _log.error("Scheduler SSH Audit : lecture des planifications en echec : %s", e)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _purge_taches_terminees():
    from task_tracker import purge_old_tasks
    retention = _entier_env('LOG_RETENTION_DAYS', 0)
    if retention > 0:
        purge_old_tasks(retention)


def _sauvegarde_si_due():
    # Backup quotidien : suivi comme tache seulement quand il est DU
    # (BACKUP_ENABLED et aucune sauvegarde du jour) — sinon run_backup()
    # ne fait rien et creerait une tache vide chaque heure.
    from db_backup import etat_sauvegarde, run_backup, sauvegarde_due
    if sauvegarde_due():
        from task_tracker import track
        with track('db_backup', 'Backup BDD'):
            run_backup()
            # `run_backup` ne leve pas : il INSCRIT son echec. Sans cette lecture, la
            # tache d'une sauvegarde ratee finissait en succes.
            etat = etat_sauvegarde()
            if etat.get('niveau') == 'echec':
                cause = str((etat.get('derniere_tentative') or {}).get('cause') or 'cause inconnue')
                _previent_sauvegarde_en_echec(cause)
                raise RuntimeError(f"Sauvegarde en echec : {cause}")


def _previent_sauvegarde_en_echec(cause):
    from notify import notify_subscribed
    notify_subscribed(event_type='backup_status', title='Sauvegarde de la base en echec',
                      message=f"{cause} Verifiez l'espace disque et le journal du backend.",
                      link='/backups/')


def _controle_sauvegardes_au_demarrage():
    # Une sauvegarde tuee (memoire) n'a rien pu journaliser : c'est ICI
    # qu'elle est declaree en echec, et que ses .tmp sont retires.
    from db_backup import signale_sauvegarde_interrompue, nettoie_tmp_orphelins
    if signale_sauvegarde_interrompue():
        _previent_sauvegarde_en_echec('La sauvegarde automatique a ete interrompue '
                                      '(memoire insuffisante ou redemarrage).')
    nettoie_tmp_orphelins()


def _taches_horaires():
    """Purge periodique + backup (1x par heure). Chaque tache est isolee."""
    # Watchdog zombies : independant de LOG_RETENTION_DAYS (les taches
    # 'running' orphelines doivent expirer meme sans retention active).
    _tache('watchdog', _expire_stale_tasks)
    # Purge des cles plateforme ARCHIVEES : hors de la porte
    # `LOG_RETENTION_DAYS`. Un secret archive doit avoir une date de
    # destruction qui ne depende pas d'une variable de retention de JOURNAUX.
    def _archives_cle_plateforme():
        from ssh_key_manager import purge_platform_key_archives
        purge_platform_key_archives()
    _tache('archives de cle plateforme', _archives_cle_plateforme)
    _tache('purge des journaux', _purge_old_logs)
    # Purge des taches terminees anciennes (meme retention que les logs)
    _tache('purge des taches', _purge_taches_terminees)
    _tache('sauvegarde', _sauvegarde_si_due)
    # Retention des scans CVE : APRES la sauvegarde (ce qui est supprime
    # a d'abord ete sauvegarde), et independante de LOG_RETENTION_DAYS.
    _tache('retention CVE', _purge_cve_bornee)
    _tache('retention des audits SSH', _purge_audits_ssh)
    # Mots de passe expirant bientot : notification in-app ET courriel,
    # une fois par jour et par utilisateur (voir _check_password_expiry_in_app).
    _tache('expiration des mots de passe', _check_password_expiry_in_app)

    def _notifications():
        from notify import cleanup_old_notifications
        cleanup_old_notifications(days=90)
    _tache('purge des notifications', _notifications)
    _tache('permissions temporaires', _purge_expired_temp_permissions)
    _tache('releve des mises a jour de securite', _releve_maj_secu_si_du)
    # Detection de derive de configuration (toutes les machines)
    _tache('derive de configuration', _drift_scan_all)


def _scheduler_loop_with_purge():
    """Boucle principale : scans CVE et audits SSH planifies, puis taches horaires.

    Audit n°2, L3-03 : AUCUNE exception ne sort d'une iteration, et si le thread
    s'arrete malgre tout (SystemExit, arret de l'interpreteur), le verrou leader
    est RENDU : un autre worker reprend les jobs au lieu de les voir s'arreter.
    """
    global _purge_counter
    _log.info("Scheduler demarre (CVE + SSH Audit + purge, intervalle: %ds)", _CHECK_INTERVAL)
    stale_swept = False
    try:
        while True:
            # Un seul worker execute les jobs (verrou leader MySQL) ; les autres
            # restent en veille et candidatent a chaque iteration (reprise
            # automatique si le processus leader meurt).
            if not _tache('verrou leader', _ensure_leader):
                _dors(_CHECK_INTERVAL)
                continue

            # Sweep zombies DES la prise de leadership : si le processus redemarre
            # plus souvent que l'heure du bloc de purge (ex. crash-loop), les
            # taches orphelines ne seraient sinon jamais expirees.
            if not stale_swept:
                _tache('watchdog', _expire_stale_tasks)
                _tache('controle des sauvegardes', _controle_sauvegardes_au_demarrage)
                stale_swept = True

            _tache('scans planifies', _scans_planifies)

            # Scan hebdomadaire des users distants (dimanche a partir de 2 h) :
            # consulte l'heure REELLE a chaque iteration (BUG-PY-17).
            _tache('scan hebdomadaire', _lance_scan_hebdo_si_du)

            _purge_counter += 1
            if _purge_counter >= _PURGE_INTERVAL:
                _purge_counter = 0
                _tache('taches horaires', _taches_horaires)

            _dors(_CHECK_INTERVAL)
    finally:
        _log.error("Scheduler : boucle arretee, verrou leader rendu")
        _rend_leader()


def _check_password_expiry_in_app():
    """Notifie (in-app + courriel) les mots de passe expirant dans 7 jours.

    Audit 2026-11-24, BUG-PY-6 : le courriel vivait dans une fonction a part
    qui importait `mail_utils.send_email` — inexistante, ImportError avalee :
    aucun courriel ne partait. Et elle n'avait AUCUNE deduplication : reparee
    telle quelle, elle aurait ecrit a chaque passage horaire, 24 fois par jour.
    Le courriel part desormais ICI, au moment ou la notification in-app du
    jour est creee : la meme ligne `notifications` sert de garde « deja
    prevenu aujourd'hui » aux deux canaux.
    """
    try:
        conn = _get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute("""
            SELECT u.id, u.name, u.email, u.password_expires_at,
                   DATEDIFF(u.password_expires_at, NOW()) as days_left
            FROM users u
            WHERE u.active = 1
              AND u.password_expires_at IS NOT NULL
              AND u.password_expires_at BETWEEN CURDATE() AND DATE_ADD(CURDATE(), INTERVAL 7 DAY)
        """)
        users = cur.fetchall()
        conn.close()

        if not users:
            return

        from notify import notify
        for u in users:
            # Eviter de spammer : verifier qu'on n'a pas deja envoye aujourd'hui
            conn2 = _get_db()
            cur2 = conn2.cursor()
            cur2.execute(
                "SELECT 1 FROM notifications WHERE user_id = %s AND type = 'password_expiry' AND DATE(created_at) = CURDATE()",
                (u['id'],)
            )
            exists = cur2.fetchone()
            conn2.close()
            if not exists:
                notify(
                    user_id=u['id'], type='password_expiry',
                    title=f"Mot de passe expire dans {u['days_left']} jour(s)",
                    message=f"Changez votre mot de passe avant expiration.",
                    link='/profile.php',
                )
                try:
                    _envoie_mail_expiration(u)
                except Exception as mail_err:
                    _log.warning("Courriel d'expiration a %s : %s", u['name'], mail_err)
    except Exception as e:
        _log.warning("Password expiry check error: %s", e)


def _purge_expired_temp_permissions():
    """Supprime les permissions temporaires expirees et notifie les utilisateurs."""
    try:
        conn = _get_db()
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT tp.user_id, tp.permission, u.name FROM temporary_permissions tp "
            "JOIN users u ON tp.user_id = u.id WHERE tp.expires_at <= NOW()"
        )
        expired = cur.fetchall()
        if expired:
            cur.execute("DELETE FROM temporary_permissions WHERE expires_at <= NOW()")
            conn.commit()
            from notify import notify
            for p in expired:
                notify(
                    user_id=p['user_id'], type='perm_expired',
                    title="Permission temporaire expiree",
                    message=f"'{p['permission']}' a expire.",
                    link='/adm/admin_page.php#permissions',
                )
            _log.info("Purge temp permissions: %d expirees", len(expired))
        conn.close()
    except Exception as e:
        _log.debug("Temp perm purge error: %s", e)


def start_scheduler():
    """Demarre le thread daemon du scheduler (CVE + purge)."""
    t = threading.Thread(target=_scheduler_loop_with_purge, daemon=True, name="cve-scheduler")
    t.start()
    _log.info("Thread scheduler demarre (CVE planifies + purge logs)")
