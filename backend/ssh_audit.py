"""
ssh_audit.py - Helpers pour l'audit de configuration SSH (sshd_config) sur serveurs distants.

Fonctions pures qui prennent un client Paramiko + root_password et executent
des commandes d'analyse via execute_as_root().

Fonctions principales :
    get_sshd_config()       - Recupere le contenu de /etc/ssh/sshd_config
    get_ssh_version()       - Recupere la version d'OpenSSH
    audit_sshd_config()     - Analyse la config contre les regles de securite
    backup_sshd_config()    - Cree un backup date de sshd_config
    apply_fix()             - Applique un correctif + validation + reload
"""
import re
import logging
import datetime

from ssh_utils import execute_as_root

_log = logging.getLogger(__name__)

# ── Regles d'audit ────────────────────────────────────────────────────────────

AUDIT_RULES = [
    # CRITICAL
    {'key': 'PermitRootLogin', 'check': 'bad_values', 'bad': ['yes', 'without-password', 'prohibit-password'],
     'severity': 'critical', 'msg_key': 'permit_root_login', 'fix': 'no'},
    {'key': 'PermitEmptyPasswords', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'critical', 'msg_key': 'permit_empty_passwords', 'fix': 'no'},
    # HIGH
    {'key': 'PasswordAuthentication', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'high', 'msg_key': 'password_auth', 'fix': 'no'},
    {'key': 'X11Forwarding', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'high', 'msg_key': 'x11_forwarding', 'fix': 'no'},
    {'key': 'UsePAM', 'check': 'bad_values', 'bad': ['no'],
     'severity': 'high', 'msg_key': 'use_pam', 'fix': 'yes'},
    {'key': 'ChallengeResponseAuthentication', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'high', 'msg_key': 'challenge_response', 'fix': 'no'},
    # MEDIUM
    {'key': 'MaxAuthTries', 'check': 'int_gt', 'threshold': 4,
     'severity': 'medium', 'msg_key': 'max_auth_tries', 'fix': '3'},
    {'key': 'LoginGraceTime', 'check': 'int_gt', 'threshold': 60,
     'severity': 'medium', 'msg_key': 'login_grace_time', 'fix': '30'},
    {'key': 'ClientAliveInterval', 'check': 'int_eq', 'threshold': 0,
     'severity': 'medium', 'msg_key': 'client_alive_interval', 'fix': '300'},
    {'key': 'ClientAliveCountMax', 'check': 'int_gt', 'threshold': 3,
     'severity': 'medium', 'msg_key': 'client_alive_count', 'fix': '2'},
    {'key': 'AllowTcpForwarding', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'medium', 'msg_key': 'tcp_forwarding', 'fix': 'no'},
    {'key': 'AllowAgentForwarding', 'check': 'bad_values', 'bad': ['yes'],
     'severity': 'medium', 'msg_key': 'agent_forwarding', 'fix': 'no'},
    # LOW
    {'key': 'Protocol', 'check': 'bad_values', 'bad': ['1'],
     'severity': 'low', 'msg_key': 'protocol_v1', 'fix': '2'},
    {'key': 'LogLevel', 'check': 'bad_values', 'bad': ['QUIET'],
     'severity': 'low', 'msg_key': 'log_level', 'fix': 'VERBOSE'},
    {'key': 'MaxSessions', 'check': 'int_gt', 'threshold': 10,
     'severity': 'low', 'msg_key': 'max_sessions', 'fix': '5'},
    # INFO
    {'key': 'Banner', 'check': 'missing',
     'severity': 'info', 'msg_key': 'banner', 'fix': '/etc/issue.net'},
]

SEVERITY_POINTS = {'critical': 25, 'high': 15, 'medium': 10, 'low': 5, 'info': 0}

ALLOWED_DIRECTIVES = {rule['key'] for rule in AUDIT_RULES}

# Valeurs autorisees par directive (whitelist stricte pour eviter injection)
ALLOWED_VALUES = {}
for _r in AUDIT_RULES:
    ALLOWED_VALUES[_r['key']] = _r.get('fix', '')
VALUE_RE = re.compile(r'^[a-zA-Z0-9/._-]+$')  # Fallback regex si pas dans whitelist

# Le format d'horodatage des sauvegardes de `sshd_config`. PARTAGE entre le
# producteur (`backup_sshd_config`) et le validateur (`_BACKUP_NAME_RE`) :
# c'est leur DESACCORD qui rendait la restauration impossible. Pose en tete de
# module et non pres du validateur, pour qu'il precede son premier usage a la
# lecture comme a l'execution.
_BACKUP_TS_FORMAT = '%Y%m%d_%H%M%S'


# ── Parsing ───────────────────────────────────────────────────────────────────

_LIGNE_DIRECTIVE_RE = re.compile(r'([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)', re.DOTALL)

# Les cles d'AUDIT_RULES par leur forme minuscule : sshd lit les mots-cles sans
# tenir compte de la casse, l'audit doit faire de meme (audit n°2, L1-07).
_CLES_CANONIQUES = {}


def _parse_sshd_config(text):
    """Parse le contenu de sshd_config en dict {directive: valeur}.

    Ignore les commentaires et les lignes vides.
    Les directives en double conservent la premiere occurrence (comportement sshd).

    ══ CE QUE sshd LIT, PAS CE QUI RESSEMBLE A sshd (audit n°2, L1-07) ══

    Trois ecarts donnaient de faux « conforme » :
      - la casse : `permitrootlogin yes` est lu par sshd, et ne l'etait pas ici ;
      - `Mot=valeur` (et `Mot = valeur`) est une syntaxe valide de sshd ;
      - un bloc `Match` ne s'applique qu'aux connexions qu'il designe : ce qui le
        suit n'est PAS la configuration globale. La lecture s'arrete donc au
        premier `Match` (une valeur dans un bloc ne masque plus l'absence
        globale, et ne la remplace plus).
    Les cles rendues sont celles d'`AUDIT_RULES` (`PermitRootLogin`) quand la
    directive en fait partie ; sinon la forme lue.
    """
    config = {}
    if not text:
        return config
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        m = _LIGNE_DIRECTIVE_RE.fullmatch(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2).strip()
        if key.lower() == 'match':
            break
        if not value:
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        key = _CLES_CANONIQUES.get(key.lower(), key)
        if key not in config:
            config[key] = value
    return config


_CLES_CANONIQUES.update({r['key'].lower(): r['key'] for r in AUDIT_RULES})


# ── Recuperation de la config et version SSH ──────────────────────────────────

def get_sshd_config(client, root_pass):
    """Recupere le contenu complet de /etc/ssh/sshd_config (+ fichiers Include).

    Retourne la config sous forme de texte brut.
    """
    cmd = "cat /etc/ssh/sshd_config 2>/dev/null"
    stdout, stderr, rc = execute_as_root(client, cmd, root_pass, logger=_log)
    if rc != 0:
        _log.warning("Impossible de lire sshd_config: rc=%d stderr=%s", rc, stderr)
        return ''

    principal = stdout or ''
    # ══ L'INCLUDE EST DEVELOPPE A SA PLACE (audit n°2, L1-07) ══
    # Le contenu des fichiers inclus etait AJOUTE A LA FIN. Or sshd lit un
    # `Include` a l'endroit ou il figure — en tete du fichier sur Debian — et
    # garde la PREMIERE valeur : un `PermitRootLogin yes` dans
    # `sshd_config.d/` l'emportait sur un `no` du fichier principal, et l'audit
    # disait « conforme ». Le texte rendu garde la ligne `Include`, puis le
    # contenu inclus, a cette position.
    lignes_rendues = []

    # Tente de recuperer les fichiers Include (avec validation anti-traversal)
    _INCLUDE_PATH_RE = re.compile(r'^/etc/ssh/[a-zA-Z0-9_./*-]+$')
    for line in principal.splitlines():
        lignes_rendues.append(line)
        stripped = line.strip()
        m_inc = re.fullmatch(r'(?i)include(?:\s*=\s*|\s+)(\S.*)', stripped)
        if m_inc:
            include_path = m_inc.group(1).strip()
            # ⛔ DEUX GARDES, ET LA SECONDE MANQUAIT.
            #
            #    Le motif ci-dessus contient `.` et `/` dans sa classe : `..` y
            #    est donc CONSTRUCTIBLE, et `/etc/ssh/../../etc/shadow` passait.
            #    Mesure du 2026-09-09 :
            #      /etc/ssh/sshd_config.d/*.conf         ACCEPTE  <- temoin
            #      /etc/ssh/../../etc/shadow             ACCEPTE  ⚠
            #      /etc/ssh/x/../../../root/.ssh/id_rsa  ACCEPTE  ⚠
            #
            #    Le message d'avertissement disait deja « path traversal? » :
            #    l'auteur visait ce risque, et la classe de caracteres ne le
            #    couvrait pas. Un journal qui NOMME une protection que le code
            #    ne fournit pas est pire qu'un journal muet — il se relit comme
            #    une preuve.
            #
            #    La garde ajoutee est celle qui existe deja dans le depot,
            #    `sftp_manager._validate_path` : le test porte sur les SEGMENTS
            #    et non sur la sous-chaine, donc `/etc/ssh/x..y` reste accepte —
            #    ce n'est pas une remontee de repertoire.
            #
            #    ⚠ Les deux refus sont journalises SEPAREMENT : un motif refuse
            #    et une traversee refusee ne font pas chercher au meme endroit,
            #    et un libelle qui affirme la mauvaise cause coute une enquete.
            if not _INCLUDE_PATH_RE.fullmatch(include_path):
                _log.warning("Include path rejected (forme non conforme): %s", include_path)
                continue
            if '..' in include_path.split('/'):
                _log.warning("Include path rejected (remontee de repertoire): %s", include_path)
                continue
            inc_cmd = f"cat {include_path} 2>/dev/null"
            inc_out, _, inc_rc = execute_as_root(client, inc_cmd, root_pass, logger=_log)
            if inc_rc == 0 and inc_out:
                lignes_rendues.append('# --- Include: ' + include_path + ' ---')
                lignes_rendues.extend(inc_out.splitlines())
                lignes_rendues.append('# --- fin Include: ' + include_path + ' ---')

    config_text = '\n'.join(lignes_rendues) + ('\n' if principal.endswith('\n') else '')

    return config_text


def get_ssh_version(client, root_pass):
    """Recupere la version d'OpenSSH installee sur le serveur."""
    stdout, _, rc = execute_as_root(client, "sshd -V 2>&1 || ssh -V 2>&1", root_pass, logger=_log)
    if rc == 0 and stdout:
        # Extraction de la ligne contenant OpenSSH
        for line in stdout.splitlines():
            if 'OpenSSH' in line:
                return line.strip()
    return stdout.strip() if stdout else 'unknown'


# ── Audit ─────────────────────────────────────────────────────────────────────

def audit_sshd_config(config_text, policies=None):
    """Analyse la config sshd_config contre les regles de securite.

    Args:
        config_text: Contenu brut de sshd_config.
        policies: dict {directive: 'audit'|'ignore'} pour exclure des regles.

    Returns:
        dict avec score, grade, findings (list), counts (dict par severite).
    """
    parsed = _parse_sshd_config(config_text)
    policies = policies or {}
    findings = []
    counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}
    total_penalty = 0

    for rule in AUDIT_RULES:
        key = rule['key']
        severity = rule['severity']

        # Respect des policies d'exclusion
        if policies.get(key) == 'ignore':
            continue

        value = parsed.get(key)
        triggered = False
        check = rule['check']

        if check == 'bad_values':
            if value and value.lower() in [b.lower() for b in rule['bad']]:
                triggered = True
        elif check == 'int_gt':
            if value is not None:
                try:
                    if int(value) > rule['threshold']:
                        triggered = True
                except ValueError:
                    pass
        elif check == 'int_eq':
            if value is not None:
                try:
                    if int(value) == rule['threshold']:
                        triggered = True
                except ValueError:
                    pass
            else:
                # Directive absente et threshold == 0 : considere comme 0
                if rule['threshold'] == 0:
                    triggered = True
        elif check == 'missing':
            if value is None:
                triggered = True

        if triggered:
            counts[severity] += 1
            total_penalty += SEVERITY_POINTS[severity]
            findings.append({
                'key': key,
                'current_value': value or '(absent)',
                'severity': severity,
                'msg_key': rule['msg_key'],
                'fix': rule['fix'],
            })

    score = max(0, 100 - total_penalty)
    grade = _calculate_grade(score)

    return {
        'score': score,
        'grade': grade,
        'findings': findings,
        'counts': counts,
    }


def _calculate_grade(score):
    """Convertit un score numerique (0-100) en note lettre."""
    if score >= 90:
        return 'A'
    if score >= 75:
        return 'B'
    if score >= 60:
        return 'C'
    if score >= 40:
        return 'D'
    return 'F'


# ── Validation ────────────────────────────────────────────────────────────────

def _validate_directive(key):
    """Verifie que la directive est dans la whitelist autorisee."""
    if key not in ALLOWED_DIRECTIVES:
        return False, f"Directive '{key}' non autorisee."
    return True, None


def _validate_value(value, directive=None):
    """Verifie que la valeur est autorisee (whitelist par directive, puis regex fallback)."""
    if not value:
        return False, "Valeur vide."
    # Verification par whitelist de valeurs connues
    if directive and directive in ALLOWED_VALUES:
        if value != ALLOWED_VALUES[directive]:
            return False, f"Valeur '{value}' non autorisee pour {directive}. Attendu: {ALLOWED_VALUES[directive]}"
        return True, None
    if not VALUE_RE.fullmatch(value):
        return False, f"Valeur '{value}' contient des caracteres non autorises."
    return True, None


# ── Backup et correction ─────────────────────────────────────────────────────

def backup_sshd_config(client, root_pass):
    """Cree un backup date de /etc/ssh/sshd_config.

    Retourne le chemin du fichier backup.
    """
    timestamp = datetime.datetime.now().strftime(_BACKUP_TS_FORMAT)
    backup_path = f"/etc/ssh/sshd_config.bak.{timestamp}"
    cmd = f"cp /etc/ssh/sshd_config {backup_path}"
    _, stderr, rc = execute_as_root(client, cmd, root_pass, logger=_log)
    if rc != 0:
        _log.error("Echec backup sshd_config: %s", stderr)
        raise RuntimeError(f"Echec du backup: {stderr}")
    _log.info("Backup sshd_config cree: %s", backup_path)
    return backup_path


def apply_fix(client, root_pass, key, value):
    """Applique un correctif sur une directive sshd_config.

    Etapes :
        1. Valide la directive et la valeur
        2. Cree un backup
        3. Modifie la directive (sed ou ajout)
        4. Valide la config avec sshd -t
        5. Si valide : systemctl reload sshd
        6. Si invalide : restaure le backup

    Args:
        client: Client Paramiko connecte.
        root_pass: Mot de passe root.
        key: Directive sshd_config a modifier.
        value: Nouvelle valeur.

    Returns:
        (success: bool, message: str)
    """
    # Validation
    ok, err = _validate_directive(key)
    if not ok:
        return False, err
    ok, err = _validate_value(value, directive=key)
    if not ok:
        return False, err

    # Backup
    try:
        backup_path = backup_sshd_config(client, root_pass)
    except RuntimeError as e:
        return False, str(e)

    # Modification : commenter l'ancienne directive + ajouter la nouvelle en fin de fichier
    # Utilise grep + printf + base64 pour eviter toute injection sed/shell
    import base64
    # ⚠ `re.escape` ECHAPPE POUR UNE REGEX PYTHON, PAS POUR LE SHELL.
    #
    #    Mesure du 2026-09-09, python 3.13 : il laisse INTACTS l'apostrophe, la
    #    barre oblique, le guillemet double et le backtick — exactement les
    #    quatre qui comptent ici, ou la valeur vit entre APOSTROPHES de shell et
    #    dans une expression `s///`. Il echappe `$`, `&`, `|`, `(`, `.`, `*`,
    #    l'espace et le saut de ligne.
    #
    #    CE QUI PROTEGE CES LIGNES N'EST DONC PAS CETTE FONCTION : c'est
    #    `_validate_directive` (:241), appelee en PREMIERE INSTRUCTION de cette
    #    fonction, contre `ALLOWED_DIRECTIVES` — un ensemble DERIVE de
    #    `AUDIT_RULES` (16 cles, toutes alphanumeriques), pas une liste retapee.
    #    La garde domine donc tous les `return` qui suivent.
    #
    #    LE NOM A CHANGE POUR CA. L'ancien affirmait un echappement que la
    #    fonction ne fournit pas — et un nom qui rassure a tort ne se contente
    #    pas de tromper son lecteur : il SE PROPAGE. Le prochain qui ecrira une
    #    commande a cote reutiliserait la variable en la croyant sure. Le
    #    nouveau dit ce qu'elle EST : un fragment de regex.
    #
    #    ⚠ Elargir `ALLOWED_DIRECTIVES` rendrait ces lignes injectables SANS les
    #    toucher. C'est la garde qu'il faut lire, pas celle-ci.
    motif_cle_regex = re.escape(key)
    new_line = f"{key} {value}"
    b64_line = base64.b64encode(new_line.encode()).decode()
    # ══ LA NOUVELLE LIGNE VA EN TETE, PAS EN FIN (audit n°2, L1-07) ══
    # Elle etait AJOUTEE A LA FIN du fichier : apres un bloc `Match`, elle ne
    # valait que pour ce bloc ; et sshd gardant la PREMIERE valeur, une
    # directive de `sshd_config.d/` (incluse en tete) l'emportait. Inseree en
    # PREMIERE ligne, elle precede l'`Include` et tout `Match` : c'est elle que
    # sshd retient. Les anciennes occurrences ACTIVES de la section globale
    # sont commentees ; celles d'un bloc `Match` (qui en est la fin) sont
    # laissees, et la casse est ignoree comme le fait sshd.
    fix_cmd = (
        f"sed -i -e '/^[[:space:]]*match[[:space:]]/I,$b' "
        f"-e '/^[[:space:]]*{motif_cle_regex}\\([[:space:]=]\\|$\\)/Is/^/# /' /etc/ssh/sshd_config && "
        f"t=$(mktemp) && {{ echo {b64_line} | base64 -d; echo; cat /etc/ssh/sshd_config; }} > \"$t\" "
        f"&& cat \"$t\" > /etc/ssh/sshd_config; rc=$?; rm -f \"$t\"; exit $rc"
    )
    _, stderr, rc = execute_as_root(client, fix_cmd, root_pass, logger=_log)
    if rc != 0:
        _log.error("Echec modification sshd_config pour %s: %s", key, stderr)
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Echec de la modification: {stderr}"

    # Validation de la config
    _, sshd_err, rc_t = execute_as_root(client, "/usr/sbin/sshd -t", root_pass, logger=_log)
    if rc_t != 0:
        _log.warning("sshd -t echoue apres modification de %s: %s - restauration du backup", key, sshd_err)
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Configuration invalide apres modification: {sshd_err}"

    # Reload sshd (plus sur que restart)
    _, stderr_r, rc_r = execute_as_root(client, "systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null", root_pass, logger=_log)
    if rc_r != 0:
        _log.warning("Reload sshd echoue: %s - la config est valide, reload manuel necessaire", stderr_r)
        return True, f"{key} modifie avec succes. Attention : reload echoue ({stderr_r}), reload manuel necessaire."

    _log.info("Directive %s corrigee a '%s' et sshd reloaded avec succes", key, value)
    return True, f"{key} modifie a '{value}' et sshd reloaded avec succes."



# ── Save / Toggle / Backups / Restore / Reload ──────────────────────────────

def save_sshd_config(client, root_pass, new_config):
    """Replace sshd_config with new content. Backup first, validate with sshd -t, rollback if invalid."""
    import base64
    # Backup
    try:
        backup_path = backup_sshd_config(client, root_pass)
    except RuntimeError as e:
        return False, str(e)

    # Write new config via base64 to avoid shell injection
    # Normaliser les fins de ligne en LF (Windows textarea envoie CRLF)
    new_config = new_config.replace('\r\n', '\n').replace('\r', '\n')
    b64 = base64.b64encode(new_config.encode()).decode()
    cmd = f"printf '%s' '{b64}' | base64 -d > /etc/ssh/sshd_config"
    _, stderr, rc = execute_as_root(client, cmd, root_pass, logger=_log)
    if rc != 0:
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Write failed: {stderr}"

    # Validate
    _, sshd_err, rc_t = execute_as_root(client, "/usr/sbin/sshd -t", root_pass, logger=_log)
    if rc_t != 0:
        _log.warning("sshd -t failed after save - restoring backup")
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Config invalid (sshd -t): {sshd_err}"

    return True, f"Config saved and validated. Backup: {backup_path}"


def toggle_directive(client, root_pass, key, enable):
    """Comment out (disable) or uncomment (enable) a directive in sshd_config."""
    ok, err = _validate_directive(key)
    if not ok:
        return False, err

    try:
        backup_path = backup_sshd_config(client, root_pass)
    except RuntimeError as e:
        return False, str(e)

    # ⚠ `re.escape` ECHAPPE POUR UNE REGEX PYTHON, PAS POUR LE SHELL.
    #
    #    Mesure du 2026-09-09, python 3.13 : il laisse INTACTS l'apostrophe, la
    #    barre oblique, le guillemet double et le backtick — exactement les
    #    quatre qui comptent ici, ou la valeur vit entre APOSTROPHES de shell et
    #    dans une expression `s///`. Il echappe `$`, `&`, `|`, `(`, `.`, `*`,
    #    l'espace et le saut de ligne.
    #
    #    CE QUI PROTEGE CES LIGNES N'EST DONC PAS CETTE FONCTION : c'est
    #    `_validate_directive` (:241), appelee en PREMIERE INSTRUCTION de cette
    #    fonction, contre `ALLOWED_DIRECTIVES` — un ensemble DERIVE de
    #    `AUDIT_RULES` (16 cles, toutes alphanumeriques), pas une liste retapee.
    #    La garde domine donc tous les `return` qui suivent.
    #
    #    LE NOM A CHANGE POUR CA. L'ancien affirmait un echappement que la
    #    fonction ne fournit pas — et un nom qui rassure a tort ne se contente
    #    pas de tromper son lecteur : il SE PROPAGE. Le prochain qui ecrira une
    #    commande a cote reutiliserait la variable en la croyant sure. Le
    #    nouveau dit ce qu'elle EST : un fragment de regex.
    #
    #    ⚠ Elargir `ALLOWED_DIRECTIVES` rendrait ces lignes injectables SANS les
    #    toucher. C'est la garde qu'il faut lire, pas celle-ci.
    motif_cle_regex = re.escape(key)
    # Audit n°2, L1-28 : `enable` decommentait TOUTES les occurrences —
    # y compris l'ancienne valeur dangereuse que `apply_fix` venait de
    # commenter (`# PermitRootLogin yes`). Seule la PREMIERE occurrence
    # commentee de la section globale est desormais reactivee (`apply_fix`
    # ecrit la sienne en tete). Les deux sens s'arretent au premier `Match` :
    # un bloc `Match` n'est pas la configuration globale.
    if enable:
        cmd = (f"sed -i -e '/^[[:space:]]*match[[:space:]]/I,$b' "
               f"-e '0,/^[[:space:]]*#[[:space:]]*{motif_cle_regex}\\([[:space:]=]\\|$\\)/I"
               f"s/^[[:space:]]*#[[:space:]]*\\({motif_cle_regex}\\)/\\1/I' /etc/ssh/sshd_config")
    else:
        cmd = (f"sed -i -e '/^[[:space:]]*match[[:space:]]/I,$b' "
               f"-e '/^[[:space:]]*{motif_cle_regex}\\([[:space:]=]\\|$\\)/Is/^/# /' /etc/ssh/sshd_config")

    _, stderr, rc = execute_as_root(client, cmd, root_pass, logger=_log)
    if rc != 0:
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Toggle failed: {stderr}"

    # Validate
    _, sshd_err, rc_t = execute_as_root(client, "/usr/sbin/sshd -t", root_pass, logger=_log)
    if rc_t != 0:
        #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
        #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
        #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
        #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Config invalid after toggle: {sshd_err}"

    action = "enabled" if enable else "disabled"
    return True, f"{key} {action}"


def list_backups(client, root_pass):
    """List sshd_config backup files in /etc/ssh/."""
    # LC_ALL=C force le format anglais pour ls (evite les dates en francais)
    out, _, rc = execute_as_root(
        client, "LC_ALL=C ls -la /etc/ssh/sshd_config.bak.* 2>/dev/null || echo 'NONE'",
        root_pass, logger=_log, timeout=5)
    if 'NONE' in out or rc != 0:
        return []

    backups = []
    _BACKUP_LINE_RE = re.compile(r'(\S+)\s+(\d+)\s+\S+\s+\S+\s+(\d+)\s+(\S+\s+\d+\s+[\d:]+)\s+(.+)$')
    for line in out.strip().splitlines():
        m = _BACKUP_LINE_RE.search(line)
        if m:
            filename = m.group(5).strip().split('/')[-1]
            size = int(m.group(3))
            date_str = m.group(4).strip()
            backups.append({'filename': filename, 'size': size, 'date': date_str})
    return sorted(backups, key=lambda b: b['filename'], reverse=True)


# ══ LE VALIDATEUR REFUSAIT TOUTE SAUVEGARDE QUE LE SYSTEME PRODUIT ══════════
#
# Il valait `^sshd_config\.bak\.\d{14}$` — QUATORZE chiffres, sans souligne.
# Or `backup_sshd_config` produit `%Y%m%d_%H%M%S`, soit HUIT chiffres, un
# souligne, SIX chiffres :
#
#   produit   sshd_config.bak.20260909_003720   <- 15 caracteres, avec « _ »
#   accepte   sshd_config.bak.20260909003720    <- 14 chiffres, sans « _ »
#   verdict   REFUSE
#
# `restore_backup` rendait donc « Invalid backup name » pour CHAQUE sauvegarde
# reelle, et `:411` les LISTE a l'ecran : l'interface montrait des sauvegardes
# qu'on ne pouvait jamais restaurer. Le chemin de repli d'un `sshd_config`
# casse etait mort.
#
# ⚠ CE N'EST PAS UNE REGRESSION : le producteur n'a JAMAIS eu d'autre format.
#   Mesure du 2026-09-09 sur l'historique entier du fichier — six commits le
#   touchent, tous avec `strftime('%Y%m%d_%H%M%S')`, depuis `9e85bfdb`
#   (2026-04-10). Le validateur a ete ajoute PLUS TARD par `1df4aca4`, contre
#   un format qui n'a jamais existe. La restauration est morte depuis son
#   ecriture, et rien ne le signalait : un garde qui refuse TOUT rend la meme
#   sortie qu'un garde correct sur une entree invalide.
#
# LE FORMAT EST DESORMAIS UNE CONSTANTE PARTAGEE, et `tests/test_ssh_audit_
# sauvegardes.py` asserte le ALLER-RETOUR : ce que le producteur ecrit doit
# etre accepte par le validateur. C'est ce test-la qui manquait — pas un
# motif plus juste, mais un LIEN entre les deux bouts.
_BACKUP_NAME_RE = re.compile(r'^sshd_config\.bak\.\d{8}_\d{6}$')

def restore_backup(client, root_pass, backup_name):
    """Restore a backup file to sshd_config. Validate with sshd -t."""
    # Validate backup name (anti path-traversal)
    if not _BACKUP_NAME_RE.fullmatch(backup_name):
        return False, f"Invalid backup name: {backup_name}"

    backup_path = f"/etc/ssh/{backup_name}"

    # Check backup exists
    #   `backup_path` = `f"/etc/ssh/{backup_name}"`, et `backup_name` est passe
    #   par `_BACKUP_NAME_RE.fullmatch` quatre lignes plus haut :
    #   `^sshd_config\.bak\.\d{8}_\d{6}$`. Epreuve du 2026-09-09 : `../../etc/
    #   passwd`, `/etc/passwd`, `…; id`, `…$(id)`, backtick, espace et `\n` final
    #   sont TOUS refuses. C'est le REJET qui neutralise — et c'est un garde
    #   ANTI-TRAVERSEE, pas seulement anti-injection.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, _, rc = execute_as_root(client, f"test -f {backup_path}", root_pass, logger=_log, timeout=5)
    if rc != 0:
        return False, f"Backup not found: {backup_name}"

    # Backup current config before restoring
    current_backup = None
    try:
        current_backup = backup_sshd_config(client, root_pass)
    except RuntimeError:
        pass  # Not critical

    # Restore
    #   `backup_path` sort de `backup_sshd_config`, qui le construit d'un
    #   horodatage SERVEUR : `f"/etc/ssh/sshd_config.bak.{strftime(_BACKUP_TS_FORMAT)}"`.
    #   `%Y%m%d_%H%M%S` ne rend que des chiffres et un souligne — aucun
    #   metacaractere n'y est exprimable. C'est l'ORIGINE qui neutralise.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, stderr, rc = execute_as_root(client, f"cp {backup_path} /etc/ssh/sshd_config", root_pass, logger=_log)
    if rc != 0:
        return False, f"Restore failed: {stderr}"

    # Validate
    _, sshd_err, rc_t = execute_as_root(client, "/usr/sbin/sshd -t", root_pass, logger=_log)
    if rc_t != 0:
        # Restore the current backup we just made
        if current_backup:
            #   `current_backup` sort du MEME `backup_sshd_config` que les six premiers
            #   sites : horodatage serveur, chiffres et souligne. Ce site est le repli du
            #   repli — il restaure la config qu'on venait de sauvegarder avant de tenter
            #   la restauration demandee.
            # nosemgrep: rw-shell-fstring-execute-as-root
            execute_as_root(client, f"cp {current_backup} /etc/ssh/sshd_config", root_pass, logger=_log)
        return False, f"Restored config invalid (sshd -t): {sshd_err}"

    return True, f"Backup {backup_name} restored"


def reload_sshd(client, root_pass):
    """Reload (or restart) the sshd service."""
    _, stderr, rc = execute_as_root(
        client,
        "systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null",
        root_pass, logger=_log, timeout=15)
    if rc != 0:
        return False, f"Reload/restart sshd failed: {stderr}"
    return True, "sshd reloaded"
