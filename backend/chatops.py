"""
chatops.py - ChatOps bidirectionnel (Slack/Teams) : reception de commandes.

Les webhooks SORTANTS existent deja (webhooks.py). Ce module gere le sens
ENTRANT : une commande tapee dans le chat (slash command Slack, ou webhook
sortant Teams/generique) est verifiee, l'utilisateur est resolu via le mapping
chatops_users, puis une commande de la liste blanche est executee.

Authentification (au choix, selon la config) :
  - Slack : signature HMAC-SHA256 `v0=` sur `v0:{ts}:{body}` avec le signing
    secret, + anti-rejeu (timestamp < 5 min). Modele officiel Slack.
  - Generique/Teams : jeton partage constant-time (header X-ChatOps-Token).
    Le jeton authentifie l'INTEGRATION, pas la personne : l'auteur annonce
    (`user_id` du corps) n'y est pas prouve. Les commandes de DECISION
    (approve/reject) y sont donc refusees — voir `dispatch` (SEC-PY-6).

Securite (OWASP) :
  - A01/A07 : aucune commande sans authentification valide ; les actions
    mutantes (approve/reject) exigent un utilisateur MAPPE (pas d'anonyme) et
    respectent la regle 4-eyes (gere par les routes d'approbation).
  - A03 : commandes parsees depuis une liste blanche ; requetes parametrees.
"""
import hmac
import hashlib
import logging
import time

import mysql.connector
from config import Config

_log = logging.getLogger(__name__)

ROLE_SUPERADMIN = 3


def _conn():
    return mysql.connector.connect(**Config.DB_CONFIG)


def verify_slack_signature(timestamp, raw_body, signature):
    """Verifie la signature Slack v0 (HMAC-SHA256) + anti-rejeu (5 min)."""
    secret = getattr(Config, 'CHATOPS_SLACK_SIGNING_SECRET', '')
    if not secret or not timestamp or not signature:
        return False
    try:
        if abs(time.time() - int(timestamp)) > 300:
            return False
    except (ValueError, TypeError):
        return False
    base = f"v0:{timestamp}:{raw_body}".encode('utf-8')
    expected = 'v0=' + hmac.new(secret.encode('utf-8'), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def verify_token(provided):
    """Verifie un jeton partage (Teams/generique), constant-time."""
    token = getattr(Config, 'CHATOPS_TOKEN', '')
    if not token or not provided:
        return False
    return hmac.compare_digest(token, provided)


def resolve_user(chat_user_id, platform='slack'):
    """Retourne (user_id, role_id, name) pour un identifiant chat mappe, ou (None, None, None).

    Une association que son titulaire n'a pas posee ou confirmee lui-meme ne vaut
    rien : elle a pu etre posee par un autre pour agir en son nom."""
    if not chat_user_id:
        return None, None, None
    try:
        conn = _conn()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT c.user_id, u.role_id, u.name FROM chatops_users c "
                "JOIN users u ON u.id = c.user_id "
                "WHERE c.platform = %s AND c.chat_user_id = %s AND u.active = 1 "
                "AND c.confirmed_at IS NOT NULL",
                (platform, chat_user_id))
            row = cur.fetchone()
        finally:
            conn.close()
    except Exception as e:
        _log.warning("chatops.resolve_user error: %s", e)
        return None, None, None
    if not row:
        return None, None, None
    return row['user_id'], row['role_id'], row['name']


def _a_la_permission_d_approbation(user_id):
    """True si `user_id` porte `can_admin_portal`, permanente OU temporaire.

    Meme source que `get_current_user` (routes/helpers.py) : la table
    `permissions`, completee des octrois `temporary_permissions` non expires.
    Toute erreur de lecture REFUSE : une decision a quatre yeux ne se prend pas
    sur une permission qu'on n'a pas pu lire.
    """
    try:
        conn = _conn()
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT can_admin_portal FROM permissions WHERE user_id = %s",
                        (user_id,))
            ligne = cur.fetchone() or {}
            if ligne.get('can_admin_portal'):
                return True
            cur.execute(
                "SELECT 1 AS ok FROM temporary_permissions WHERE user_id = %s "
                "AND permission = 'can_admin_portal' AND expires_at > NOW() LIMIT 1",
                (user_id,))
            return cur.fetchone() is not None
        finally:
            conn.close()
    except Exception as e:
        _log.warning("chatops : permission d'approbation illisible pour user %s (%s) "
                     "-> refus", user_id, e)
        return False


def peut_decider(user_id, role_id):
    """La MEME regle que la route web `/approvals/<id>/approve|reject`.

    Audit 2026-11-24, SEC-PY-5. Le chat ne controlait que `role_id < 2`, alors
    que la route web porte `@require_role(2)` + `@require_permission(
    'can_admin_portal')` — et `require_permission` laisse passer le role 3 sans
    la permission. Un role 2 SANS `can_admin_portal`, refuse a l'ecran, pouvait
    donc debloquer depuis le chat une action destructive soumise au quatre-yeux.
    """
    role = int(role_id or 0)
    if role < 2:
        return False
    if role >= ROLE_SUPERADMIN:
        return True
    return _a_la_permission_d_approbation(user_id)


def _fleet_status():
    conn = _conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT COUNT(*) AS n FROM machines")
        total = int(cur.fetchone()['n'])
        cur.execute("SELECT COUNT(*) AS n FROM machines WHERE online_status = 'online'")
        online = int((cur.fetchone() or {}).get('n', 0))
        cur.execute("SELECT COUNT(*) AS n FROM approval_requests WHERE status='pending'")
        pending = int((cur.fetchone() or {}).get('n', 0))
        cur.execute("SELECT COALESCE(SUM(critical_count),0) AS c FROM ("
                    "SELECT critical_count FROM cve_scans s WHERE s.id IN ("
                    "SELECT MAX(id) FROM cve_scans WHERE status='completed' GROUP BY machine_id)) t")
        criticals = int((cur.fetchone() or {}).get('c', 0))
    finally:
        conn.close()
    return (f":satellite: *RootWarden* — {total} serveur(s), {online} en ligne · "
            f"{pending} approbation(s) en attente · {criticals} CVE critique(s) (dernier scan)")


def _list_pending():
    conn = _conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT a.id, a.action_type, a.target, u.name AS requester "
            "FROM approval_requests a LEFT JOIN users u ON a.requested_by = u.id "
            "WHERE a.status='pending' ORDER BY a.id DESC LIMIT 15")
        rows = cur.fetchall()
    finally:
        conn.close()
    if not rows:
        return "Aucune demande d'approbation en attente. :white_check_mark:"
    lines = [f"*{len(rows)}* demande(s) en attente :"]
    for r in rows:
        lines.append(f"  • #{r['id']} `{r['action_type']}` cible=`{r['target']}` (par {r['requester'] or '?'})")
    lines.append("Repondre : `approve <id>` ou `reject <id>`.")
    return '\n'.join(lines)


def _decide(req_id, decision, actor_id, actor_role):
    """Approuve/rejette une demande depuis le chat. Applique la regle 4-eyes."""
    try:
        req_id = int(req_id)
    except (ValueError, TypeError):
        return "Id invalide."
    conn = _conn()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT * FROM approval_requests WHERE id=%s", (req_id,))
        req = cur.fetchone()
        if not req:
            return f"Demande #{req_id} introuvable."
        if req['status'] != 'pending':
            return f"Demande #{req_id} deja traitee ({req['status']})."
        # SEC-PY-13 : meme regle que la route web — l'echeance passee, on ne
        # decide plus.
        from approvals import est_expiree
        if est_expiree(req):
            cur.execute("UPDATE approval_requests SET status='expired' "
                        "WHERE id=%s AND status='pending'", (req_id,))
            conn.commit()
            return f"Demande #{req_id} expiree : le demandeur doit relancer l'action."
        if decision == 'approved' and req.get('requested_by') == actor_id:
            return ":no_entry: Vous ne pouvez pas approuver votre propre demande (regle 4-eyes)."
        cur2 = conn.cursor()
        cur2.execute(
            "UPDATE approval_requests SET status=%s, approved_by=%s, decided_at=NOW(), "
            "decision_reason=%s WHERE id=%s AND status='pending'",
            (decision, actor_id, 'via ChatOps', req_id))
        conn.commit()
        ok = cur2.rowcount > 0
    finally:
        conn.close()
    if not ok:
        return f"Echec : demande #{req_id} non modifiee."
    verb = 'approuvee' if decision == 'approved' else 'rejetee'
    _log.info("ChatOps : demande #%s %s par user %s", req_id, verb, actor_id)
    return f":white_check_mark: Demande #{req_id} {verb}."


_HELP = ("*Commandes ChatOps RootWarden* :\n"
         "  • `status` — etat de la flotte\n"
         "  • `approvals` — demandes d'approbation en attente\n"
         "  • `approve <id> [motif]` — approuver une demande\n"
         "  • `reject <id> [motif]` — rejeter une demande\n"
         "  • `help` — cette aide")


def dispatch(text, chat_user_id, platform='slack', identite_prouvee=False):
    """
    Execute une commande chat et retourne le texte de reponse.

    Resout l'utilisateur via le mapping. `help` est libre ; `status` exige le
    role 2 et `approvals` la regle de la route web (role 2 + `can_admin_portal`,
    ou role 3) — audit n°2, L2-20 ; approve/reject exigent en plus une identite
    prouvee (l'identite RootWarden = l'auteur de la decision).

    `identite_prouvee` : True SEULEMENT quand l'auteur est garanti par la
    requete elle-meme — la signature Slack couvre le corps, donc son `user_id`.
    ══ SEC-PY-6 (audit 2026-11-24) ════════════════════════════════════════
    Avec le jeton partage, l'auteur est une simple declaration du corps JSON :
    qui detient le jeton se fait passer pour n'importe quel administrateur
    mappe, et approuve ainsi sa PROPRE demande sous le nom d'un autre — le
    quatre-yeux contourne. Une decision dont l'autorisation depend de l'auteur
    n'est donc pas prise sans preuve d'identite : elle est REFUSEE, avec la
    marche a suivre. Les lectures (pour les comptes qui y ont droit) restent
    permises avec le jeton : elles ne decident rien. Le defaut est False : un nouvel appelant
    qui oublie le parametre tombe du cote du refus.
    """
    parts = (text or '').strip().split()
    cmd = parts[0].lower() if parts else 'help'

    if cmd in ('help', ''):
        return _HELP

    user_id, role_id, name = resolve_user(chat_user_id, platform)
    if not user_id:
        return (":lock: Votre compte chat n'est pas associe a un utilisateur RootWarden, ou "
                "l'association n'est pas confirmee. Associez-le vous-meme depuis le portail "
                "(page ChatOps).")

    # ══ LES LECTURES SUIVENT L'ACL WEB — audit n°2, L2-20 ═══════════════════
    #
    # Elles etaient ouvertes a TOUT compte mappe, role 1 compris : la liste des
    # demandes en attente (cibles, demandeurs) et l'etat de tout le parc. Or la
    # route web `GET /approvals` exige role 2 + `can_admin_portal`, et un role 1
    # ne voit a l'ecran que SES machines. Le chat ne peut pas montrer plus que
    # l'ecran : `approvals` exige la regle de la decision (`peut_decider`, la
    # meme que la route web), `status` — un etat de PARC — exige le role 2.
    if cmd == 'status':
        if int(role_id or 0) < 2:
            return (":no_entry: L'etat du parc est reserve aux administrateurs "
                    "(droits insuffisants).")
        return _fleet_status()
    if cmd in ('approvals', 'pending'):
        if not peut_decider(user_id, role_id):
            return (":no_entry: La liste des demandes est reservee aux administrateurs "
                    "portant la permission d'administration du portail (droits insuffisants).")
        return _list_pending()
    if cmd in ('approve', 'reject'):
        # A01 : aligner l'ACL chat sur l'UI web (approve/reject = role >= 2 ET
        # `can_admin_portal`, ou role 3). Sans ce controle, un compte mappe sans
        # ces droits pouvait debloquer des actions destructives 4-eyes depuis
        # le chat (SEC-PY-5 : seul le role etait verifie).
        if not peut_decider(user_id, role_id):
            return (":no_entry: Action reservee aux administrateurs portant la "
                    "permission d'administration du portail (droits insuffisants).")
        if not identite_prouvee:
            _log.warning("ChatOps : %s refuse, auteur non prouve (jeton partage) "
                         "chat_user=%s platform=%s", cmd, chat_user_id, platform)
            return (":no_entry: Decision refusee : sur cette integration, l'auteur de "
                    "la commande n'est pas prouve. Approuvez ou rejetez depuis le "
                    "portail, ou depuis Slack (requete signee).")
        if len(parts) < 2:
            return f"Usage : `{cmd} <id> [motif]`"
        decision = 'approved' if cmd == 'approve' else 'rejected'
        return _decide(parts[1], decision, user_id, role_id)

    return f"Commande inconnue : `{cmd}`.\n{_HELP}"
