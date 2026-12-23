"""
routes/ssh.py - Routes SSH : deploiement, logs SSE, keypair plateforme, scan users.

Routes :
    POST /deploy                  - Lance le script de deploiement
    GET  /logs                    - Stream SSE du deployment.log
    POST /preflight_check         - Verifie connectivite SSH avant deploiement
    GET  /platform_key            - Retourne la cle publique plateforme
    POST /deploy_platform_key     - Deploie la pubkey plateforme sur les serveurs
    POST /deploy_service_account  - Deploie le compte rootwarden (NOPASSWD sudo)
    POST /test_platform_key       - Teste la connexion keypair sur un serveur
    POST /remove_ssh_password     - Supprime le password SSH d un serveur
    POST /reenter_ssh_password    - Re-saisit un password SSH
    POST /regenerate_platform_key - Regenere la keypair plateforme
    POST /scan_server_users       - Scanne les utilisateurs sur un serveur distant
"""

import os
import re
import json
import secrets
import shlex
import socket
import base64
import hashlib
import logging
import subprocess
import threading
import time
import traceback
from functools import wraps
import paramiko
from flask import Blueprint, jsonify, request, Response
from routes.helpers import require_api_key, require_role, require_permission, require_machine_access, check_machine_access, threaded_route, get_db_connection, server_decrypt_password, logger, encryption, get_current_user, erreur_interne
from configure_servers import (
    _motif_nom_invalide,
    _valid_username as _valid_username_decouvert,
    cles_pour_machine,
)
from ssh_utils import ssh_session, execute_as_root, ensure_sudo_installed, politique_cle_hote, _is_safe_ssh_host
import magasin_sudo
import rotation_cle
from identite_distante import en_tant_que, nom_sur_pour_retrait, nom_utilisable_dans_sudoers
from config import Config

bp = Blueprint('ssh', __name__)

# ─────────────────────────────────────────────────────────────────────────────
# Securite : validation des noms d'utilisateur (anti-injection OS command)
# ─────────────────────────────────────────────────────────────────────────────

# ── Helpers SSH keys parsing (v1.18.x) ──────────────────────────────────
_SSH_KEY_TYPE_RE = re.compile(r'^(ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[a-z0-9-]+|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$')


def _parse_ssh_key_line(line: str):
    """Parse une ligne authorized_keys -> dict ou None.

    Retourne {type, fingerprint_sha256, comment, data} ou None si invalide.
    Format attendu : ``<type> <base64_data> [comment]``. Les options
    (`from=`, `command=`, etc.) en prefixe sont ignorees. Lignes de
    commentaire (`#`) et vides ignorees.

    Le fingerprint SHA256 est calcule comme `ssh-keygen -lf` :
    base64(sha256(base64_decode(key_data))) sans padding.
    """
    line = (line or '').strip()
    if not line or line.startswith('#'):
        return None
    # Si options ssh (from=,command=,etc.) en prefixe, on saute jusqu'au type
    rest = line
    if not _SSH_KEY_TYPE_RE.fullmatch(rest.split(None, 1)[0]):
        # Cherche le prochain token qui ressemble a un type de cle
        tokens = rest.split()
        for i, tok in enumerate(tokens):
            if _SSH_KEY_TYPE_RE.fullmatch(tok):
                rest = ' '.join(tokens[i:])
                break
        else:
            return None
    parts = rest.split(None, 2)
    if len(parts) < 2:
        return None
    key_type = parts[0]
    key_data = parts[1]
    comment = parts[2].strip() if len(parts) > 2 else None
    if not _SSH_KEY_TYPE_RE.fullmatch(key_type):
        return None
    try:
        raw = base64.b64decode(key_data, validate=False)
    except Exception:
        return None
    if len(raw) < 8:
        return None
    digest = hashlib.sha256(raw).digest()
    fp = base64.b64encode(digest).decode('ascii').rstrip('=')
    return {
        'type': key_type[:32],
        'fingerprint': fp[:64],
        'comment': comment[:255] if comment else None,
        'data': key_data,
    }


def _jeton_dump() -> str:
    """Le jeton des marqueurs du dump d'authorized_keys, tire a chaque lecture."""
    return secrets.token_hex(8)


def _parse_authorized_keys_dump(dump: str, jeton: str = None):
    """Parse le dump multi-user produit par scan_server_users.

    Format attendu : sequences ``###USER_<jeton>:xxx###`` ... ``###ENDUSER_<jeton>###``
    (``###USER:xxx###`` ... ``###ENDUSER###`` si ``jeton`` est None).
    Retourne ``{username: [parsed_keys]}``.

    Audit n°2, L1-08 : les marqueurs etaient FIXES. Un compte qui ecrivait
    ``###ENDUSER###`` puis ``###USER:root###`` dans SON authorized_keys faisait
    attribuer ses cles a un autre compte dans l'inventaire. Le jeton est tire a
    chaque lecture : le contenu d'un fichier ne peut pas le predire.

    Tolere les cas degrades :
    - authorized_keys sans newline finale -> ###ENDUSER### colle a la
      derniere cle ("ssh-ed25519 AAAA...comment###ENDUSER###")
    - ###USER:xxx### colle a un suffixe (theoriquement impossible mais safe)
    """
    result = {}
    if not dump:
        return result
    debut = f'###USER_{jeton}:' if jeton else '###USER:'
    fin = f'###ENDUSER_{jeton}###' if jeton else '###ENDUSER###'
    current_user = None
    buf = []
    for raw_line in dump.splitlines():
        # Si la ligne CONTIENT le marqueur de fin (potentiellement colle a une cle)
        idx_end = raw_line.find(fin)
        if idx_end >= 0:
            # Capture le prefixe (potentielle derniere cle) avant le marqueur
            prefix = raw_line[:idx_end]
            if prefix.strip():
                buf.append(prefix)
            if current_user:
                parsed = [_parse_ssh_key_line(ln) for ln in buf]
                result[current_user] = [k for k in parsed if k]
            current_user = None
            buf = []
            # Le suffixe apres ###ENDUSER### pourrait theoriquement contenir
            # un nouveau ###USER:xxx### sur la meme ligne, on le retraite
            suffix = raw_line[idx_end + len(fin):]
            if debut in suffix:
                raw_line = suffix
            else:
                continue
        if raw_line.startswith(debut) and raw_line.rstrip().endswith('###'):
            current_user = raw_line[len(debut):raw_line.rstrip().rfind('###')].strip()
            buf = []
            continue
        if current_user is not None:
            buf.append(raw_line)
    return result


# Sans `|| true` : ce suffixe forcait le code de sortie a zero et rendait la
# branche de retour arriere de l'etape 4 litteralement INATTEIGNABLE (E-214).
_RELOAD_SSHD = "systemctl reload sshd 2>&1 || systemctl reload ssh 2>&1"


def _restaure_sshd(client, root_pass, bak_q, fp_q, logger, recharger=False):
    """Restaure `sshd_config` depuis sa sauvegarde et VERIFIE que la copie a eu lieu.

    ══ E-214 : LE RETOUR ARRIERE MENTAIT DEJA, SUR DEUX CHEMINS VIVANTS ═════

    Les trois branches de rollback faisaient `cp -a` — et parfois un rechargement
    — en **jetant les deux retours**, puis annoncaient « rollback effectue ». Si
    la copie echouait, **le fichier restait patche** et l'appelant l'ignorait.

    Les rollbacks des etapes 2 et 3 portent deja ce defaut et sont **vivants** :
    corriger le `|| true` de l'etape 4 sans corriger ceux-la aurait elargi un
    defaut existant au lieu de le fermer.

    Rend `(restaure: bool, message: str)`. Quand `restaure` vaut False, le
    message DIT que le fichier est reste modifie — c'est l'information que
    l'ancienne version supprimait.
    """
    # ── ECHAPPEMENT, et il PORTE ────────────────────────────────────────────
    # `fp_q` / `bak_q` sortent de `shlex.quote` (:213 :214), une affectation
    # chacune. Et l'echappement n'est PAS decoratif ici : `file_path` vient de
    # `first_line.split(':', 1)` (:205), c'est-a-dire de la sortie d'un grep
    # execute SUR LA MACHINE DISTANTE. L'origine n'est donc ni litterale ni
    # calculee ici — une machine cible hostile ou compromise la choisit.
    # EPREUVE du 2026-09-09, `shlex.quote` sur les formes d'attaque :
    #   `x; id` `$(id)` `` `id` `` `a b`  -> enfermes dans des apostrophes
    #   `x\nid`                          -> le saut de ligne reste DEDANS
    #   `'; id; '`                        -> re-echappe en `'"'"'`
    # Le cas du `\n` est celui qui avait perce dans `routes/updates.py` : ici il
    # ne perce pas, parce que la neutralisation est un ENFERMEMENT et non une
    # validation de forme.
    # ⚠ `_restaure_sshd` (:149) recoit ces valeurs en PARAMETRES : la propriete
    # est donc RELATIONNELLE, une question d'ARITE et non de seuil. Les quatre
    # appelants (:231 :237 :243 :276) vivent tous dans
    # `_ensure_sshd_allows_user` et passent tous les deux locales de :213-214 ;
    # aucun appelant hors de ce fichier (mesure sur tout le depot).
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err_c, code_c = execute_as_root(client, f"cp -a {bak_q} {fp_q}", root_pass, logger=logger)
    if code_c != 0:
        return False, (f"RETOUR ARRIERE ECHOUE ({(err_c or '').strip()[:120]}) - "
                       f"le fichier sshd_config est RESTE MODIFIE")
    if not recharger:
        return True, "retour arriere effectue (fichier restaure)"
    _, err_r, code_r = execute_as_root(client, _RELOAD_SSHD, root_pass, logger=logger)
    if code_r != 0:
        return False, (f"fichier restaure mais RECHARGEMENT ECHOUE "
                       f"({(err_r or '').strip()[:120]}) - sshd tourne sur l'ancienne "
                       f"configuration, ce qui est l'etat voulu, mais rien ne l'atteste")
    return True, "retour arriere effectue et recharge"


def _ensure_sshd_allows_user(client, root_pass, sa_name, logger):
    """Patche sshd_config pour ajouter sa_name a AllowUsers si necessaire.

    Sur serveurs hardenes (port custom, AllowUsers en place), creer un
    nouveau user `rootwarden` ne suffit pas : sshd refuse l'auth tant que
    l'user n'est pas explicitement liste. Ce helper :
      1. grep AllowUsers dans sshd_config + sshd_config.d/*.conf
      2. Si present et sa_name absent : backup + sed-append + sshd -t + reload
      3. Rollback si une etape echoue (restaure backup et reload)

    Returns (modified: bool, atteste: bool, message: str). modified=True si
    patch applique ; atteste=True si `sshd -T` en montre l'effet (E-214), ou
    s'il n'y avait rien a patcher. (La docstring annoncait deux valeurs ; la
    fonction en rend trois — audit n°2, L1-30.)
    Idempotent : si sa_name deja dans AllowUsers, retourne (False, True, msg).
    """
    # `-i` et `=` : sshd lit ses mots-cles sans casse, et accepte `mot=valeur`.
    # `allowusers a b` etait dit absent, et le geste annonce reussi.
    grep_cmd = (
        "grep -rEHi '^[[:space:]]*AllowUsers[[:space:]=]' "
        "/etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null || true"
    )
    out, err_g, code_g = execute_as_root(client, grep_cmd, root_pass, logger=logger)
    if code_g != 0:
        # `|| true` rend 0 meme sans correspondance : un autre code dit que la
        # lecture n'a pas eu lieu (elevation refusee), pas que la ligne manque.
        return False, False, (f"lecture de sshd_config impossible (code {code_g}) : "
                              f"{(err_g or '').strip()[:200]} - rien n'a ete modifie")
    if not out or not out.strip():
        return False, True, "AllowUsers absent - pas de patch necessaire"

    # Format : /path/to/file:AllowUsers user1 user2 ...
    first_line = out.strip().split('\n')[0]
    if ':' not in first_line:
        return False, False, "ligne AllowUsers illisible - rien n'a ete modifie"
    file_path, raw = first_line.split(':', 1)
    tokens = raw.strip().replace('=', ' ', 1).split()
    if not tokens or tokens[0].lower() != 'allowusers' or len(tokens) < 2:
        return False, False, "ligne AllowUsers illisible - rien n'a ete modifie"
    users_listed = tokens[1:]
    if sa_name in users_listed:
        return False, True, f"{sa_name} deja dans AllowUsers"

    fp_q = shlex.quote(file_path)
    bak_q = shlex.quote(file_path + '.bak.rw')
    sa_q = shlex.quote(sa_name)

    # 1. Backup
    # `fp_q` / `bak_q` — `shlex.quote` (:213 :214) ; origine = sortie de la machine distante, cf. :166.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err_b, code_b = execute_as_root(client, f"cp -a {fp_q} {bak_q}", root_pass, logger=logger)
    if code_b != 0:
        return False, False, f"Backup echoue : {(err_b or '')[:200]}"

    # 2. Patch via awk : ajoute sa_name a la fin de la 1re ligne AllowUsers
    #
    # Fichier intermediaire par `mktemp` (SEC-PY-10, audit 2026-11-24) :
    # `/tmp/sshd_rw_patch.tmp`, chemin FIXE dans un dossier ouvert a tous,
    # pouvait etre pre-cree par un compte local — qui le modifiait entre
    # l'ecriture et le `mv`, et devenait proprietaire de la configuration de
    # sshd. Le contenu est recopie DANS le fichier existant (`cat >`) : son
    # proprietaire et ses droits sont conserves.
    patch_cmd = (
        f"t=$(mktemp) && "
        f"awk -v u={sa_q} 'BEGIN{{f=0}} "
        f"tolower($0) ~ /^[[:space:]]*allowusers[[:space:]=]/ && !f {{print $0\" \"u; f=1; next}} "
        f"{{print}}' {fp_q} > \"$t\" && "
        f"cat \"$t\" > {fp_q}; rc=$?; rm -f \"$t\"; [ \"$rc\" -eq 0 ]"
    )
    _, err_p, code_p = execute_as_root(client, patch_cmd, root_pass, logger=logger)
    if code_p != 0:
        _, m_r = _restaure_sshd(client, root_pass, bak_q, fp_q, logger)
        return False, False, f"Patch awk echoue : {(err_p or '')[:200]} - {m_r}"

    # 3. Validation sshd -t
    _, err_t, code_t = execute_as_root(client, "sshd -t 2>&1", root_pass, logger=logger)
    if code_t != 0:
        _, m_r = _restaure_sshd(client, root_pass, bak_q, fp_q, logger)
        return False, False, f"sshd -t a refuse le patch : {(err_t or '')[:200]} - {m_r}"

    # 4. Rechargement — SANS `|| true`, qui rendait `code_r` toujours nul
    _, err_r, code_r = execute_as_root(client, _RELOAD_SSHD, root_pass, logger=logger)
    if code_r != 0:
        _, m_r = _restaure_sshd(client, root_pass, bak_q, fp_q, logger, recharger=True)
        return False, False, f"rechargement sshd echoue : {(err_r or '')[:200]} - {m_r}"

    # 5. ATTESTATION PAR L'EFFET, pas par le code de sortie du rechargement.
    #
    # `sshd -T` rend la configuration EFFECTIVE, tous les `Include` resolus, en
    # LECTURE. C'est le seul controle honnete — et il repond du meme coup a une
    # borne qui restait ouverte : ce helper ne patche que la PREMIERE ligne
    # `AllowUsers` trouvee, or sur Debian recente `Include sshd_config.d/*.conf`
    # est en tete du fichier. Si un `.conf` inclus porte un `AllowUsers`, c'est
    # LUI qui gagne, et patcher le fichier principal est inerte MEME apres un
    # rechargement reussi. `sshd -T` le voit ; le code de sortie du rechargement,
    # non.
    #
    # Le verdict est un CODE DE SORTIE et non un texte : rien a parser, donc rien
    # qu'un echo de terminal puisse falsifier.
    # (`mktemp` et non `/tmp/rw_sshd_t.out` : SEC-PY-10, un fichier pre-pose
    # par un compte local aurait dicte le verdict.)
    atteste_cmd = (
        f"t=$(mktemp) || exit 4; "
        f"sshd -T 2>/dev/null > \"$t\" || {{ rm -f \"$t\"; exit 4; }}; "
        f"if awk 'tolower($1)==\"allowusers\"' \"$t\" "
        f"| tr ' ' '\\n' | grep -Fxq -- {sa_q}; "
        f"then rm -f \"$t\"; exit 0; fi; "
        f"rm -f \"$t\"; exit 5"
    )
    _, err_a, code_a = execute_as_root(client, atteste_cmd, root_pass, logger=logger)
    if code_a == 0:
        logger.info("sshd AllowUsers patche ET ATTESTE : '%s' figure dans la configuration "
                    "effective (%s, sauvegarde %s.bak.rw)", sa_name, file_path, file_path)
        return True, True, f"AllowUsers patche et atteste : {sa_name} est dans la configuration effective"

    if code_a == 5:
        # Le fichier est patche, sshd a recharge, et le compte n'apparait
        # TOUJOURS pas : une autre directive prime. Annoncer une reussite ici
        # serait le defaut meme qu'E-214 corrige.
        _, m_r = _restaure_sshd(client, root_pass, bak_q, fp_q, logger, recharger=True)
        return True, False, (f"{sa_name} n'apparait PAS dans `sshd -T` apres rechargement - "
                             f"une autre directive AllowUsers prime (probablement un "
                             f"sshd_config.d/*.conf). Le patch de {file_path} est sans effet. "
                             f"{m_r}")

    # code 4 : `sshd -T` n'a pas pu s'executer. Le patch est ecrit et valide par
    # `sshd -t`, mais rien ne l'atteste. On ne revient PAS en arriere sur une
    # modification valide — on refuse simplement de la declarer effective.
    logger.warning("sshd AllowUsers patche mais NON ATTESTE sur %s : `sshd -T` a echoue (%s)",
                   file_path, (err_a or '').strip()[:120])
    return True, False, (f"AllowUsers patche dans {file_path} et valide par `sshd -t`, "
                         f"mais `sshd -T` n'a pas pu confirmer l'effet - etat NON ATTESTE")


def _validate_username(username: str) -> bool:
    """Valide qu'un nom d'utilisateur ne contient que des caracteres surs.

    ══ E-204 : C'ETAIT LA QUATRIEME IMPLEMENTATION, ET LA MEME FAUTE ════════

    Ce fichier portait sa PROPRE expression, `^[a-zA-Z0-9._-]{1,32}$` — soit
    exactement celle de `configure_servers` AVANT E-197. Elle acceptait donc
    `.` et `..`, qui ne sont pas des noms de compte mais des COMPOSANTS DE
    CHEMIN, sur quatre routes qui composent des chemins root
    (`/home/<nom>/.ssh/authorized_keys`) et appellent `userdel`.

    C'est ce trou qui a laisse passer la sonde fautive du 2026-08-27 : le nom
    `..` qu'elle croyait refuse a traverse tous les gardes et atteint une
    session SSH. Le defaut etait corrige a un endroit et pas ici.

    ══ ELLE DERIVE, ELLE NE RECOPIE PLUS ═══════════════════════════════════

    Le DOMAINE de ces quatre routes est celui des noms DECOUVERTS — ils
    viennent de `server_user_inventory`, donc du `/etc/passwd` d'une machine
    reelle, ou les majuscules existent (`Debian-exim`, `Timikana`). C'est le
    domaine de `configure_servers._valid_username`, et c'est de la qu'elle
    vient desormais.

    LA RESERVE D'E-198 NE S'APPLIQUE PAS ICI, et c'est mesure : elle portait sur
    le POINT, parce que `sudo` ignore les fichiers de `/etc/sudoers.d` dont le
    nom en contient un. **Aucune de ces quatre routes ne compose de nom de
    fichier `sudoers.d`** — elles font `userdel` et manipulent
    `authorized_keys`. Un point au milieu d'un nom (`john.doe`) y est donc
    legitime, et seuls `.` et `..` doivent tomber. C'est exactement ce que rend
    la source.
    """
    return _valid_username_decouvert(username)

# ─────────────────────────────────────────────────────────────────────────────
# Constantes
# ─────────────────────────────────────────────────────────────────────────────
log_dir = os.getenv('LOG_DIR', '/app/logs')
deployment_log_file = os.path.join(log_dir, "deployment.log")
def rotate_logs_deployment():
    """Archive le journal du deploiement PRECEDENT, puis laisse la place au suivant.

    ══ E-196 : DEUX MECANISMES POUR UNE MEME NOTION, DONT UN INATTEIGNABLE ═══

    Ce fichier etait traite par deux regles qui ne se connaissaient pas :

      - cette rotation, PAR TAILLE — `si > 5 Mo, renommer en .1` ;
      - `open(deployment_log_file, "w")` dans `/deploy`, qui TRONQUE sans
        aucune condition, a chaque deploiement.

    La seconde rendait la premiere INATTEIGNABLE. Le fichier ne portant jamais
    qu'un seul deploiement, il n'atteignait pas 5 Mo, donc la rotation ne
    pouvait pas se declencher. Mesure du 2026-08-27 dans le conteneur :
    `deployment.log` = **0 octet**, et **aucun `deployment.log.1` n'a jamais
    existe**. Le seuil n'etait pas mal choisi : il etait hors d'atteinte.

    Consequence, et c'est ce qui compte : un deploiement qui meurt ne laissait
    AUCUNE trace apres le suivant — le verdict d'E-193 compris, alors qu'il est
    ecrit precisement pour dire ce qui a echoue.

    ══ UNE SEULE REGLE, ET ELLE NE DEPEND PLUS D'UNE TAILLE ══════════════════

    Le journal du deploiement precedent devient `.1`, et le suivant repart d'un
    fichier neuf. Deux generations au plus : l'espace reste borne sans qu'aucun
    seuil n'ait a etre choisi, et le seuil etait justement la piece qui ne
    servait a rien.

    Le `"w"` de `/deploy` cesse d'etre une SECONDE troncature : le fichier
    n'existe plus quand il s'execute, il ne fait plus que le creer.

    Et le flux SSE garde son sens : il envoie « d'abord le contenu existant »,
    et ce contenu reste celui du deploiement COURANT — pas un historique cumule
    qu'un exploitant relirait en croyant regarder son deploiement.
    """
    try:
        if os.path.exists(deployment_log_file) and os.path.getsize(deployment_log_file) > 0:
            precedent = deployment_log_file + ".1"
            if os.path.exists(precedent):
                os.remove(precedent)
            os.rename(deployment_log_file, precedent)
    except Exception as e:
        # Un archivage rate ne doit pas empecher le deploiement : au pire le
        # journal precedent est perdu, ce qui est l'etat d'avant ce correctif.
        logging.warning("Archivage du journal de deploiement echoue : %s", e)


# ─────────────────────────────────────────────────────────────────────────────
# Deploy + Logs SSE
# ─────────────────────────────────────────────────────────────────────────────

def _journalise_verdict_deploiement(texte: str) -> None:
    """Ajoute une ligne de verdict au journal de deploiement, sans le tronquer.

    Ouverture en `a` : le sous-processus vient d'ecrire dans ce fichier ouvert
    en `w`, et l'ecraser ici effacerait le journal qu'on cherche a conclure.
    """
    try:
        with open(deployment_log_file, "a") as f:
            f.write(f"\n[RootWarden] {texte}\n")
    except Exception as e:
        logging.error("[deploy] verdict non journalise : %s", e)


def _verdict_deploiement(code, bilan) -> str:
    """Le verdict ecrit a la fin du journal, lu par l'ecran (`cles-ssh.js`).

    Une ligne par fait, chacune prefixee par `_journalise_verdict_deploiement` :
    les machines d'abord, le verdict EN DERNIER. `bilan` est ce que
    `configure_servers.py --bilan` a ecrit, ou None s'il est illisible.
    """
    def nom(n):
        return ' '.join(str(n).split())

    lignes = []
    if isinstance(bilan, dict):
        echecs = bilan.get('echecs') or []
        incompletes = bilan.get('incompletes') or {}
        if echecs:
            lignes.append("Machines en echec : " + ', '.join(nom(n) for n in echecs))
        if incompletes:
            lignes.append("Machines incompletes : " + ', '.join(
                f"{nom(n)} ({', '.join(nom(c) for c in comptes)})"
                for n, comptes in incompletes.items()))
    suite = "Les gestes deja emis n'ont PAS ete annules."
    if code == 0:
        lignes.append("Deploiement termine (code 0).")
    elif code == 3:
        lignes.append(f"PARTIEL : une partie du deploiement a echoue (code 3). {suite}")
    elif code == 4:
        lignes.append(f"ECHEC : aucune machine n'a ete configuree (code 4). {suite}")
    else:
        lignes.append(f"ECHEC : le deploiement s'est termine avec le code {code}. {suite}")
    return "\n[RootWarden] ".join(lignes)


def _lit_bilan(chemin):
    """Le bilan ecrit par le sous-processus, ou None."""
    try:
        with open(chemin, encoding='utf-8') as f:
            bilan = json.load(f)
        return bilan if isinstance(bilan, dict) else None
    except Exception:
        return None


def _texte(valeur, defaut: str = '') -> str:
    """Une valeur JSON lue comme texte : tout ce qui n'est pas une chaine vaut `defaut`.

    Audit n°2, L1-30 : `(data.get('x') or '').strip()` levait sur un nombre ou
    une liste (`AttributeError`, donc un 500) au lieu de refuser la requete.
    """
    return valeur if isinstance(valeur, str) else defaut


def _raison_publique(e) -> str:
    """Ce que le CLIENT apprend d'une exception (audit n°2, L1-30).

    `str(e)` partait dans la reponse : chemins, messages de paramiko, details
    internes. Le detail complet reste dans le journal du backend ; la reponse
    dit la CLASSE d'echec, qui suffit a l'operateur pour savoir ou regarder.
    """
    if isinstance(e, paramiko.AuthenticationException):
        return "authentification SSH refusee"
    if type(e).__name__ == 'CleHoteChangee':
        return "cle d'hote SSH changee (voir la memoire des cles d'hote)"
    if type(e).__name__ == 'MachineInjoignable' or isinstance(e, (socket.timeout, TimeoutError,
                                                                   ConnectionError)):
        return "machine injoignable"
    if isinstance(e, paramiko.SSHException):
        return "erreur du protocole SSH"
    return "erreur interne (detail dans le journal du backend)"


# Borne du preflight (audit n°2, L1-21) : une connexion SSH par machine.
PREFLIGHT_MAX_MACHINES = 200

# Un seul deploiement a la fois (audit n°2, L1-22) : deux deploiements
# simultanes tronquaient le meme `deployment.log` et lancaient
# `configure_servers` en parallele sur les memes machines.
#
# Le backend tourne en QUATRE processus (`hypercorn_config.py`) : un verrou de
# processus seul laissait passer un second deploiement servi par un autre. La
# base arbitre, comme pour le scan CVE (`routes/cve.py`) : un `GET_LOCK` tenu
# par une connexion dediee pendant tout le deploiement. Le verrou du processus
# est pris D'ABORD et toujours : il reste la garde quand la base ne repond pas.
_VERROU_DEPLOIEMENT = threading.Lock()
_VERROU_DEPLOIEMENT_BASE = 'rootwarden_deploiement'


# Les gestes qui posent la cle de plateforme, ou qui comptent dessus. Une pose
# lancee pendant une rotation remettrait l'ancienne cle sur une machine deja
# verifiee ; un effacement de mots de passe lui retirerait son dernier recours.
_VERROU_CLE = threading.Lock()
_VERROU_CLE_BASE = 'rootwarden_cle_plateforme'
_MSG_CLE_OCCUPEE = ("Une autre operation sur la cle de plateforme est en cours : rien n'a ete fait. "
                    "Attendez sa fin, puis recommencez.")


def _prend_verrou_deploiement():
    """Rend une fonction qui libere le verrou, ou None si un deploiement tourne deja."""
    return _prend_verrou(_VERROU_DEPLOIEMENT, _VERROU_DEPLOIEMENT_BASE)


def _un_seul_geste_sur_la_cle(route):
    """Refuse (409) si un autre geste sur la cle de plateforme est en cours, dans tout processus."""
    @wraps(route)
    def enveloppe(*args, **kwargs):
        libere = _prend_verrou(_VERROU_CLE, _VERROU_CLE_BASE)
        if libere is None:
            return jsonify({'success': False, 'message': _MSG_CLE_OCCUPEE}), 409
        try:
            return route(*args, **kwargs)
        finally:
            libere()
    return enveloppe


def _prend_verrou(verrou, nom):
    """Verrou du processus, puis `GET_LOCK(nom)`. Rend sa liberation, ou None s'il est tenu."""
    if not verrou.acquire(blocking=False):
        return None
    conn = None
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT GET_LOCK(%s, 0) AS verrou", (nom,))
        ligne = cur.fetchone()
        etat = ligne.get('verrou') if isinstance(ligne, dict) else None
        if etat == 1:
            def libere():
                try:
                    cur.execute("SELECT RELEASE_LOCK(%s) AS rendu", (nom,))
                    cur.fetchone()
                except Exception as e:
                    logger.warning("Verrou %s : RELEASE_LOCK en echec (%s), "
                                   "rendu a la fermeture de la connexion", nom, e)
                finally:
                    try:
                        conn.close()
                    except Exception as e:
                        logger.warning("Verrou %s : fermeture en echec (%s)", nom, e)
                    verrou.release()
            return libere
        conn.close()
        if etat == 0:
            verrou.release()
            return None
        logger.warning("Verrou %s : GET_LOCK sans reponse exploitable (%r), "
                       "seul le verrou du processus garde", nom, etat)
    except Exception as e:
        logger.warning("Verrou %s en base indisponible (%s) : seul le verrou "
                       "du processus garde", nom, e)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return verrou.release


def _identifiants_de_machines(valeurs):
    """Rend la liste des identifiants en entiers positifs, ou `None` si UNE seule
    valeur n'en est pas un (audit 2026-11-24, FRT-2).

    Acceptes : un `int` positif, ou une chaine de chiffres ASCII. Refuses : tout
    le reste — liste vide, booleen (`True` est un `int` en Python), flottant,
    chaine signee ou portant autre chose que des chiffres (`"--log"`, `"5 "`,
    `"0x5"`). Fail-closed : on ne trie pas les bonnes des mauvaises.
    """
    if not isinstance(valeurs, list) or not valeurs:
        return None
    ids = []
    for v in valeurs:
        if isinstance(v, bool):
            return None
        if isinstance(v, int):
            n = v
        elif isinstance(v, str) and re.fullmatch(r'[0-9]+', v):
            n = int(v)
        else:
            return None
        if n <= 0:
            return None
        ids.append(n)
    return ids


@bp.route('/deploy', methods=['POST'])
@require_api_key
@require_role(2)             # E-191
@require_permission('can_deploy_keys')   # Audit 2026-11-24, FRT-2
@require_machine_access      # E-191
@threaded_route
def deploy():
    """Lance le script de deploiement (configure_servers.py) en arriere-plan.

    ══ E-191 : CETTE ROUTE N'AVAIT QUE `@require_api_key` ════════════════════

    Elle ECRIT des cles SSH en root sur toutes les machines transmises, et elle
    en REVOQUE. Elle etait la moins gardee des trois gestes comparables :

        POST /deploy               flotte transmise, ecrit ET revoque   api_key SEUL
        POST /deploy_platform_key  UNE machine                          api_key + role(2) + machine_access
        POST /reboot_server        redemarre                            api_key + role(2) + machine_access

    `deploy_platform_key` est dans CE fichier, 270 lignes plus bas, avec un
    commentaire de patch explicite. Quelqu'un a durci le deploiement d'une cle
    sur une machine et laisse ouvert celui du parc entier : « le cas visible
    traite, le cas subtil pris a l'envers », a son maximum — le geste durci est
    le MOINS dangereux des deux.

    L'ancien commentaire disait : « La route n'est pas decoree car elle utilise
    deja un thread dedie pour le deploiement. » Executer dans un thread n'a
    AUCUN rapport avec l'autorisation. Un commentaire qui justifie une absence
    par une raison sans rapport est plus couteux qu'un silence : il decourage la
    question. Il est retire.

    ══ `role(2)` ET `@require_permission('can_deploy_keys')` — FRT-2 ════════

    La permission est le miroir exact de la page (`role:2` + `can_deploy_keys`
    sur `POST /cles-ssh/deployer`). Le `role(2)` seul laissait un compte role 2
    DEPOURVU de la permission deployer par une requete directe (audit
    2026-11-24, FRT-2) : la page le refusait, la route l'acceptait. Les deux
    gardes sont donc posees. Le paragraphe ci-dessous explique pourquoi la
    permission n'avait pas ete posee ; son objection est tombee.

    ⚠ CE PARAGRAPHE PORTAIT UNE OBJECTION QUI N'EST PLUS VRAIE, ET DONT LE
    MECANISME ETAIT DEJA FAUX QUAND ELLE A ETE ECRITE.

    Il disait : « la page accepte les permissions TEMPORAIRES, tandis que le
    backend lit `X-User-Permissions` — les PERMANENTES seules. Un compte dont la
    permission est temporaire passerait la page et serait refuse ici. »

    Deux corrections :

    1. le backend ne lisait DEJA plus les en-tetes au moment ou c'etait ecrit —
       le durcissement A01-01 les avait abandonnes parce qu'ils permettaient de
       FORGER un droit. Il lisait la table `permissions`. La conclusion tenait
       quand meme, par un autre chemin : cette table ne porte que le permanent ;
    2. l'ecart LUI-MEME est ferme depuis le 2026-08-28 :
       `helpers.get_current_user` charge desormais les octrois temporaires non
       expires, comme les deux portails. **L'objection est sans objet.**

    La permission ne cassait donc aucun chemin legitime : elle est posee.

    *Une trouvaille juste peut etre expliquee faux, et l'explication est ce qu'on
    reutilise* : celle-ci a servi d'argument pendant une journee entiere.

    ══ CE QUE CELA RETIRE : RIEN, ET C'EST MESURE ═══════════════════════════

    Mesure du 2026-08-27 : **aucun compte actif de role 1 ne porte
    `can_deploy_keys`**, ni en permanent ni en temporaire (0 octroi non expire).
    `opsuser` — le compte que l'audit nommait comme tombant dans l'ecart — a
    `can_deploy_keys = 0` : la page le refusait deja, seul le chemin de requete
    l'acceptait. C'est exactement ce que ce correctif ferme.

    POSER LA GARDE N'EST PAS DECLENCHER LE GESTE. Le deploiement de cles reste
    interdit par l'exploitant (K4) — et c'est precisement pour cela que poser la
    garde ne coute rien.

    `@require_machine_access` est inerte au role 2 ; le controle qui travaille
    reste `check_machine_access(mid)` dans le corps, machine par machine. Il est
    pose pour aligner cette route sur sa voisine et pour qu'un abaissement futur
    du role ne soit pas silencieusement une ouverture.
    """
    try:
        data = request.json
        logging.debug(f"Donnees recues pour /deploy : {data}")
        if not data or 'machines' not in data:
            return jsonify({"success": False, "message": "Aucune machine selectionnee."}), 400

        # ══ AUDIT 2026-11-24, FRT-2 : UN IDENTIFIANT EST UN ENTIER, RIEN D'AUTRE ══
        #
        # `[str(m) for m in data['machines']]` partait tel quel dans l'argv de
        # `configure_servers.py`, qui declare `--log` et `--workers`. Au role 2,
        # `check_machine_access` rend vrai SANS lire la valeur : `["5", "--log",
        # "/app/x"]` redirigeait le journal du deploiement ou en changeait le
        # parallelisme. Chaque valeur est donc convertie STRICTEMENT en entier
        # positif — une seule valeur douteuse refuse tout, sans rien lancer — et
        # `--` ferme les options avant les identifiants : meme une valeur qui
        # passerait ce filtre ne pourrait plus etre lue comme une option.
        machine_ids = _identifiants_de_machines(data['machines'])
        if machine_ids is None:
            return jsonify({"success": False,
                            "message": "Identifiants de machines invalides."}), 400

        # Verifier l'acces a chaque machine pour les users role < 2
        for mid in machine_ids:
            if not check_machine_access(mid):
                return jsonify({"success": False, "message": f"Acces refuse a la machine {mid}"}), 403

        logging.debug(f"Machines selectionnees pour le deploiement : {machine_ids}")
        # Audit n°2, L1-22 : refuser plutot que d'empiler. Le verrou est pris
        # AVANT la rotation du journal (qui tronquerait celui en cours) et
        # rendu par le fil a la fin du sous-processus, quelle qu'elle soit.
        libere = _prend_verrou_deploiement()
        if libere is None:
            return jsonify({"success": False,
                            "message": "Un deploiement est deja en cours."}), 409
        try:
            # Rotation eventuelle des logs avant le lancement du deploiement
            rotate_logs_deployment()
        except Exception:
            libere()
            raise

        def run_deployment():
            # ══ LE CODE DE SORTIE DU SOUS-PROCESSUS EST LU, ET IL EST DIT ════
            #
            # E-193. `process.wait()` etait appele et son code JETE. La reponse
            # HTTP de cette route est un accuse de reception — un
            # `threading.Thread` dans le corps, pas un `@threaded_route` — donc
            # elle ne peut pas porter le verdict, et c'est normal. Mais il
            # n'etait porte NULLE PART : un deploiement qui meurt ne laissait
            # aucun signal, et le seul endroit ou l'exploitant regarde est le
            # flux SSE de `/logs`, qui ne lit que ce fichier.
            #
            # Le verdict est donc ECRIT DANS LE FLUX, la ou il est regarde.
            # `stream_logs` suit le fichier pendant 30 s d'inactivite : une
            # ligne ajoutee juste apres la fin du processus y parvient.
            #
            # Le terminateur `[Fin du flux de logs]` n'est PAS emis ici : c'est
            # un JETON DE PROTOCOLE que le client compare litteralement, et
            # l'ecrire dans le fichier ferait croire au client que le flux est
            # fini alors que le serveur continue de le tenir.
            try:
                _execute_deploiement()
            finally:
                libere()

        def _execute_deploiement():
            code = None
            # Un deploiement a la fois : le chemin est fixe, et l'ancien bilan
            # est retire pour ne pas etre lu a la place du nouveau.
            chemin_bilan = deployment_log_file + '.bilan'
            try:
                if os.path.exists(chemin_bilan):
                    os.remove(chemin_bilan)
                with open(deployment_log_file, "w") as log_file:
                    # Une LISTE d'arguments, sans shell ; `machine_ids` sort de
                    # `_identifiants_de_machines` : des entiers positifs, apres `--`.
                    process = subprocess.Popen(
                        # nosemgrep: python.lang.security.audit.dangerous-subprocess-use-tainted-env-args.dangerous-subprocess-use-tainted-env-args
                        ["python3", "/app/configure_servers.py", "--bilan", chemin_bilan, "--"]
                        + [str(mid) for mid in machine_ids],
                        stdout=log_file,
                        stderr=subprocess.STDOUT
                    )
                    code = process.wait()
            except Exception as e:
                logging.error(f"Erreur lors de l'execution de configure_servers.py : {e}")
                _journalise_verdict_deploiement(
                    f"ECHEC : le deploiement n'a pas pu etre execute ({e}).")
                return

            if code == 0:
                logging.info("[deploy] configure_servers.py termine (code 0).")
            else:
                logging.error("[deploy] configure_servers.py termine avec le code %s.", code)
            _journalise_verdict_deploiement(_verdict_deploiement(code, _lit_bilan(chemin_bilan)))
        thread = threading.Thread(target=run_deployment)
        try:
            thread.start()
        except Exception:
            libere()
            raise
        return jsonify({"success": True, "message": "Deploiement lance avec succes."})
    except Exception as e:
        logging.error(f"[deploy] Erreur interne : {traceback.format_exc()}")
        return jsonify({"success": False, "message": "Erreur interne du serveur."}), 500


@bp.route('/logs')
@require_api_key
@require_role(2)  # Patch A01-NEW-04 : SSE logs reservees admin (info disclosure)
@require_permission('can_deploy_keys')  # Audit 2026-11-24, FRT-1
@threaded_route
def stream_logs():
    """
    Stream en temps reel du fichier de log deployment.log via Server-Sent Events (SSE).
    """
    def generate_logs():
        try:
            with open(deployment_log_file, "r") as f:
                # Envoie d'abord le contenu existant (le deploiement a peut-etre deja commence)
                existing = f.read()
                if existing:
                    for line in existing.strip().splitlines():
                        yield f"data: {line}\n\n"
                # Puis attend les nouvelles lignes en temps reel
                idle = 0
                while idle < 60:  # Arrete apres 30s sans nouvelle ligne
                    line = f.readline()
                    if line:
                        yield f"data: {line.strip()}\n\n"
                        idle = 0
                    else:
                        time.sleep(0.5)
                        idle += 1
                yield "data: [Fin du flux de logs]\n\n"
        except Exception as e:
            logging.error(f"Erreur lors du streaming des logs : {e}")
            yield f"data: [Erreur] {e}\n\n"
    return Response(generate_logs(), content_type='text/event-stream', headers={"Cache-Control": "no-cache"})


# ─────────────────────────────────────────────────────────────────────────────
# Preflight Check
# ─────────────────────────────────────────────────────────────────────────────

def _blocage_avant_deploiement(m):
    """La raison de ne PAS deployer sur ``m``, avant toute connexion ; None sinon.

    Deux blocages, dans cet ordre : le serveur n'a jamais ete scanne, ou des
    comptes y attendent d'etre classes. Dans les deux cas l'audit d'impact ne
    saurait pas dire ce que le deploiement revoquerait.
    """
    # Bloquer si le serveur n'a jamais ete scanne
    if not m.get('users_scanned_at'):
        return ("Scan utilisateurs requis avant le premier deploiement. "
                "Allez dans Utilisateurs distants pour scanner ce serveur.")

    # Bloquer si des users sont en pending_review
    conn_pending = get_db_connection()
    try:
        cur_p = conn_pending.cursor(dictionary=True)
        cur_p.execute(
            "SELECT COUNT(*) as cnt FROM server_user_inventory "
            "WHERE machine_id = %s AND status = 'pending_review'",
            (m['id'],)
        )
        pending = cur_p.fetchone()['cnt']
    finally:
        conn_pending.close()
    if pending > 0:
        return (f"{pending} utilisateur(s) en attente de classification. "
                "Classifiez-les dans Utilisateurs distants avant de deployer.")
    return None


def _audit_impact(machine_id):
    """Ce qu'un deploiement changerait sur la machine, lu dans l'inventaire.

    Rend ``comptes_sans_cle``, ``user_impact``, ``users_to_create``,
    ``noms_refuses``, ``politiques_conservees`` et ``users_revoked``. Leve si la base ne repond pas : l'appelant (le preflight)
    le DIT a l'ecran (E-194) au lieu de rendre des listes vides.
    """
    impact = {}
    conn_inv = get_db_connection()
    try:
        cur_inv = conn_inv.cursor(dictionary=True)
        cur_inv.execute(
            "SELECT username, status, managed_by FROM server_user_inventory "
            "WHERE machine_id = %s", (machine_id,)
        )
        inventory = cur_inv.fetchall()

        cur_inv.execute(
            "SELECT u.name FROM users u "
            "JOIN user_machine_access uma ON u.id = uma.user_id "
            "WHERE uma.machine_id = %s AND u.active = 1",
            (machine_id,)
        )
        authorized = {r['name'] for r in cur_inv.fetchall()}

        # Migration 067 : qui a au moins UNE cle visant cette
        # machine. Un compte autorise sans aucune cle pour elle y
        # perd son `authorized_keys` (`deploy_user_config`) : on
        # l'annonce AVANT, comme une revocation.
        cur_inv.execute(
            "SELECT u.name AS name, k.cle AS cle FROM users u "
            "JOIN user_machine_access uma ON uma.user_id = u.id AND uma.machine_id = %s "
            "JOIN user_ssh_keys k ON k.user_id = u.id "
            "LEFT JOIN user_ssh_key_machines km ON km.key_id = k.id AND km.machine_id = %s "
            "WHERE u.active = 1 AND (k.toutes_machines = 1 OR km.machine_id IS NOT NULL)",
            (machine_id, machine_id)
        )
        # Le predicat du DEPLOIEMENT, pas « une ligne existe » : une cle RSA trop
        # courte ou une ligne illisible n'est pas posee. Une cle DSA deja sur la
        # machine y reste, et seule la machine le sait : elle compte ici.
        avec_cle = {r['name'] for r in cur_inv.fetchall()
                    if cles_pour_machine({'ssh_keys': [{'cle': r['cle'], 'toutes': True}]}, machine_id,
                                         dsa_deja_posee=lambda _c: True)}
        politiques = magasin_sudo.politiques_de_l_ecran(conn_inv, machine_id)
    finally:
        conn_inv.close()
    impact['comptes_sans_cle'] = sorted(authorized - avec_cle)
    # Leur sudo ne suivra pas Permissions : l'ecran Politiques l'emporte.
    impact['politiques_conservees'] = sorted(authorized & set(politiques))

    user_impact = []
    for row in inventory:
        user_impact.append({
            'name': row['username'],
            'status': row['status'],
            'managed_by': row['managed_by'],
        })

    impact['user_impact'] = user_impact

    # Users RootWarden absents du serveur (seront crees)
    inv_names = {r['username'] for r in inventory}
    # Un nom refuse ne recoit rien au deploiement : l'annoncer « cree » mentirait.
    refuses = {n for n in authorized if not _validate_username(n)}
    impact['noms_refuses'] = sorted(refuses)
    impact['users_to_create'] = sorted(authorized - inv_names - refuses)

    # Users managed qui perdent l'acces (cle retiree, compte conserve)
    managed_names = {r['username'] for r in inventory if r['status'] == 'managed' and r['managed_by'] == 'rootwarden'}
    impact['users_revoked'] = sorted(managed_names - authorized)

    return impact


@bp.route('/preflight_check', methods=['POST'])
@require_api_key
@require_permission('can_deploy_keys')  # Audit 2026-11-24, FRT-4
@threaded_route
def preflight_check():
    """
    Verifie la connectivite SSH et les prerequis avant un deploiement.
    Body JSON : {machines: [id, ...]}
    Retourne un rapport par machine : connectivite, version OS, espace disque.
    """
    data = request.get_json(silent=True) or {}
    if not data.get('machines'):
        return jsonify({'success': False, 'message': 'Aucune machine specifiee'}), 400
    # Audit n°2, L1-21 : `machines` n'etait valide ni comme liste ni en taille.
    # Meme regle que `/deploy` (entiers positifs, refus de tout au premier
    # douteux), et une borne : chaque machine coute une connexion.
    machine_ids = _identifiants_de_machines(data.get('machines'))
    if machine_ids is None:
        return jsonify({'success': False, 'message': 'Identifiants de machines invalides'}), 400
    if len(machine_ids) > PREFLIGHT_MAX_MACHINES:
        return jsonify({'success': False,
                        'message': f'Au plus {PREFLIGHT_MAX_MACHINES} machines par verification'}), 400

    # Verifier l'acces a chaque machine
    from routes.helpers import check_machine_access
    for mid in machine_ids:
        if not check_machine_access(mid):
            return jsonify({'success': False, 'message': f'Acces refuse a la machine {mid}'}), 403

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        fmt = ','.join(['%s'] * len(machine_ids))
        cur.execute(
            f"SELECT id, name, ip, port, user, password, platform_key_deployed, service_account_deployed, users_scanned_at, cleanup_users FROM machines WHERE id IN ({fmt})",
            machine_ids
        )
        machines = cur.fetchall()
    finally:
        conn.close()

    # Verifier aussi qu'il y a des users avec des cles SSH
    conn2 = get_db_connection()
    try:
        cur2 = conn2.cursor(dictionary=True)
        # Migration 067 : les cles vivent dans `user_ssh_keys` (plusieurs par compte).
        cur2.execute("SELECT COUNT(DISTINCT k.user_id) as cnt FROM user_ssh_keys k "
                     "JOIN users u ON u.id = k.user_id WHERE u.active = 1")
        users_with_keys = cur2.fetchone()['cnt']
    finally:
        conn2.close()

    results = []
    for m in machines:
        result = {
            'machine_id': m['id'],
            'name': m['name'],
            'ip': m['ip'],
            'ssh_ok': False,
            'os_version': None,
            'disk_free': None,
            # E-194 : TOUJOURS present, et faux par defaut. L'audit d'impact
            # ci-dessous vit dans un `try` imbrique : quand il levait, il
            # journalisait sans rien ajouter a `errors`, et les trois champs
            # qu'il produit restaient ABSENTS. L'ecran composait alors
            # « badge OK · aucune erreur · aucun acces a revoquer · aucun
            # prerequis manquant » — pour une machine dont l'inventaire n'avait
            # pas pu etre lu. Un champ absent se rend comme une liste vide, et
            # une liste vide se lit « rien a revoquer ».
            #
            # Ce drapeau porte la difference entre « etabli et vide » et
            # « pas etabli ». Il vaut faux tant que l'audit n'a pas abouti —
            # y compris quand la connexion SSH echoue avant de l'atteindre.
            'audit_inventaire': False,
            'errors': [],
        }

        blocage = _blocage_avant_deploiement(m)
        if blocage:
            result['errors'].append(blocage)
            result['scan_required'] = True
            results.append(result)
            continue

        ssh_pass = server_decrypt_password(m.get('password', '')) or ''
        has_keypair = m.get('service_account_deployed') or m.get('platform_key_deployed', False)
        if not ssh_pass and not has_keypair:
            result['errors'].append('Ni mot de passe ni keypair disponible')
            results.append(result)
            continue

        # Audit n°2, L1-21 : la sonde de port partait SANS `_is_safe_ssh_host` —
        # le backend sondait ses propres services locaux pour une machine
        # enregistree sur la boucle locale. `create_connection` lit aussi IPv6.
        if not _is_safe_ssh_host(str(m.get('ip') or '')):
            result['errors'].append(f"Adresse refusee pour {m['name']} (boucle locale ou lien local)")
            results.append(result)
            continue
        try:
            sock = socket.create_connection((m['ip'], m['port']), timeout=5)
            sock.close()
        except Exception:
            result['errors'].append(f"Port {m['port']} injoignable sur {m['ip']}")
            results.append(result)
            continue

        try:
            with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger, service_account=m.get('service_account_deployed', False)) as client:
                result['ssh_ok'] = True
                result['auth_method'] = getattr(client, '_rootwarden_auth_method', 'unknown')

                # Version OS
                try:
                    stdin, stdout, stderr = client.exec_command("cat /etc/os-release | head -1", timeout=10)
                    result['os_version'] = (stdout.read().decode() or '').strip()[:100]
                except Exception:
                    pass

                # Espace disque
                try:
                    stdin, stdout, stderr = client.exec_command("df -h / | tail -1 | awk '{print $4}'", timeout=10)
                    result['disk_free'] = (stdout.read().decode() or '').strip()
                except Exception:
                    pass

                # ── Audit d'impact depuis l'inventaire ────────────────────
                try:
                    result.update(_audit_impact(m['id']))

                    # L'audit a ABOUTI : les trois champs ci-dessus sont des
                    # constats, pas des absences.
                    result['audit_inventaire'] = True

                except Exception as ex:
                    logger.warning("Preflight inventory audit (%s): %s", m['name'], ex)
                    # E-194 : DIRE que l'audit a echoue, au lieu de laisser un
                    # champ absent. Sans cette ligne, la seule trace etait un
                    # `logger.warning` cote serveur — invisible a l'ecran qui
                    # prepare le deploiement.
                    result['errors'].append(
                        "Audit d'inventaire indisponible : la liste des acces qui "
                        "seront REVOQUES n'a pas pu etre etablie. Ne pas deployer "
                        "sans l'avoir relue."
                    )

        except Exception as e:
            logger.warning("[preflight] %s : %s", m['name'], e)
            result['errors'].append(f"Connexion SSH echouee : {_raison_publique(e)}")

        results.append(result)

    return jsonify({
        'success': True,
        'results': results,
        'users_with_keys': users_with_keys,
    })


# ─────────────────────────────────────────────────────────────────────────────
# Platform Key Management
# ─────────────────────────────────────────────────────────────────────────────

@bp.route('/platform_key', methods=['GET'])
@require_api_key
@threaded_route
def get_platform_key():
    """Retourne la cle publique de la plateforme."""
    from ssh_key_manager import get_platform_public_key
    pubkey = get_platform_public_key()
    if not pubkey:
        return jsonify({'success': False, 'message': 'Keypair non generee'}), 404
    return jsonify({'success': True, 'public_key': pubkey})


# ══ L'INSTALLATION DU COMPTE DE SERVICE : UN SEUL CHEMIN (audit n°2, L1-19) ══
#
# `deploy_platform_key` et `deploy_service_account` portaient chacun les MEMES
# neuf commandes root (le commentaire de l'un le disait : « un correctif sur
# l'un des deux chemins laisse l'autre arme »). Et le `sudoers` etait ecrit
# DIRECTEMENT dans `/etc/sudoers.d/<nom>` (`echo ... >`) AVANT `visudo -cf` :
# un fichier invalide restait en place apres l'echec de la validation, et un
# sudoers.d invalide casse `sudo` pour TOUS les comptes de la machine.
#
# Desormais un seul chemin, et le fichier est pose comme `add_to_sudoers` le
# fait : ecrit dans un temporaire de `/etc/sudoers.d/` dont le nom porte un
# POINT (sudo l'ignore donc, meme un instant), valide par `visudo -cf`, puis
# renomme. Chaque etape lit son code ; la premiere en echec arrete tout.
def _installer_compte_de_service(client, root_pass, pubkey, logger):
    """Cree le compte de service, pose la cle plateforme, installe son sudoers.

    Rend ``(ok, message)``. Ne leve pas pour un echec distant (code non nul) ;
    une exception de transport remonte a l'appelant.
    """
    sa_name = Config.NOM_COMPTE_SERVICE
    # Le nom compose un fichier `sudoers.d` et une ligne sudoers : la regle
    # est celle des noms utilisables dans sudoers (L1-02 / L1-29).
    if not nom_utilisable_dans_sudoers(sa_name):
        return False, f"Nom de compte de service invalide : {sa_name!r}"
    key_b64 = base64.b64encode((pubkey.strip() + '\n').encode()).decode()

    _o, err, code = execute_as_root(
        client,
        f"id -u -- {shlex.quote(sa_name)} >/dev/null 2>&1 || "
        f"/usr/sbin/useradd -r -m -s /bin/bash -- {shlex.quote(sa_name)}",
        root_pass, logger=logger)
    if code != 0:
        return False, f"Creation du compte {sa_name} echouee : {(err or '').strip()[:200]}"

    _o, err, code = execute_as_root(
        client,
        f"h=$(getent passwd {shlex.quote(sa_name)} | cut -d: -f6) && [ -n \"$h\" ] && "
        f"mkdir -p \"$h/.ssh\" && chown {shlex.quote(sa_name)}: \"$h\" && chmod 700 \"$h/.ssh\" && "
        f"printf %s {key_b64} | base64 -d > \"$h/.ssh/authorized_keys\" && "
        f"chmod 600 \"$h/.ssh/authorized_keys\" && chown -R {shlex.quote(sa_name)}: \"$h/.ssh\"",
        root_pass, logger=logger)
    if code != 0:
        return False, f"Pose de la cle du compte {sa_name} echouee : {(err or '').strip()[:200]}"

    _o, err, code = execute_as_root(
        client,
        f"t=$(mktemp /etc/sudoers.d/.rootwarden.XXXXXX) || exit 1; "
        f"printf '%s\\n' {shlex.quote(sa_name + ' ALL=(ALL:ALL) NOPASSWD: ALL')} > \"$t\" && "
        f"chmod 440 \"$t\" && /usr/sbin/visudo -cf \"$t\" >/dev/null && "
        f"mv -f \"$t\" /etc/sudoers.d/{shlex.quote(sa_name)}; rc=$?; rm -f \"$t\"; exit $rc",
        root_pass, logger=logger)
    if code != 0:
        return False, f"Validation sudoers echouee : {(err or '').strip()[:200]}"
    return True, f"Compte {sa_name} installe"


def _sonde_ferme(client):
    """Ferme un client paramiko de TEST, quoi qu'il arrive (audit n°2, L1-20)."""
    try:
        client.close()
    except Exception:
        pass


@bp.route('/deploy_platform_key', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : deploiement de cle plateforme reserve admin
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
@_un_seul_geste_sur_la_cle
def deploy_platform_key():
    """
    Deploie la pubkey plateforme sur les serveurs selectionnes.
    Body JSON : {machine_ids: [int]}
    """
    from ssh_key_manager import get_platform_public_key
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    pubkey = get_platform_public_key()
    if not pubkey:
        return jsonify({'success': False, 'message': 'Keypair plateforme non generee'}), 500

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        fmt = ','.join(['%s'] * len(machine_ids))
        cur.execute(f"SELECT id, name, ip, port, user, password, root_password FROM machines WHERE id IN ({fmt})", machine_ids)
        machines = cur.fetchall()
    finally:
        conn.close()

    # Audit n°2, L1-14 : aucune machine trouvee rendait `success: true` avec
    # `results: []` (`all([])` vaut vrai). Rien n'a ete fait : c'est un 404.
    if not machines:
        return jsonify({'success': False, 'message': 'Aucune machine trouvee', 'results': []}), 404

    results = []
    for m in machines:
        r = {'machine_id': m['id'], 'name': m['name'], 'success': False, 'message': ''}
        ssh_pass = server_decrypt_password(m['password'])
        root_pass = server_decrypt_password(m['root_password'])

        if not ssh_pass:
            r['message'] = (
                "Le mot de passe SSH enregistre est illisible : ressaisissez-le depuis la page Serveurs."
                if m['password'] else
                "Aucun mot de passe SSH enregistre : ajoutez-le (et celui de root) depuis la page "
                "Serveurs, puis redeployez la cle.")
            results.append(r)
            continue

        try:
            # Connexion en password (force) pour deployer la cle
            with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger, force_password=True) as client:
                ssh_user = m['user']
                # Deployer pour l'utilisateur SSH (base64 safe - evite injection via pubkey)
                deploy_cmd = f"sh -c {shlex.quote(rotation_cle.script_ajout_cle(pubkey))}"
                stdin, stdout, stderr = client.exec_command(deploy_cmd, timeout=15)
                stdout.read()
                # L'effet est juge plus bas : la connexion par cle seule.

                # ══ LA CLE SUR /root : SEULEMENT SI ON LE DEMANDE (audit n°2, L1-10 / E-219) ══
                #
                # La cle plateforme etait ajoutee a `/root/.ssh/authorized_keys`
                # sur chaque machine : une connexion root DIRECTE devenait
                # possible avec elle, en plus du compte nominal et du compte de
                # service — et `revoke_service_account` ne la retirait pas. Le
                # resultat n'etait journalise qu'en DEBUG.
                #
                # Aucune connexion du produit n'emploie cette copie : le compte
                # nominal (ci-dessus) et le compte de service portent les leurs.
                # Elle n'est donc plus posee, sauf si `PLATFORM_KEY_SUR_ROOT=1`
                # (comportement historique, pour un parc qui en dependrait).
                # Le compte de connexion `root` la recoit deja par la commande
                # ci-dessus. Le resultat est journalise dans les deux cas.
                if os.getenv('PLATFORM_KEY_SUR_ROOT', '0').strip() == '1' and ssh_user != 'root':
                    root_cmd = rotation_cle.script_ajout_cle(pubkey, '/root/.ssh')
                    try:
                        _o, _e, _c = execute_as_root(client, root_cmd, root_pass, logger=logger)
                        if _c == 0:
                            logger.warning("Cle plateforme posee sur /root de %s (PLATFORM_KEY_SUR_ROOT=1)",
                                           m['name'])
                        else:
                            logger.warning("Cle plateforme NON posee sur /root de %s (code %s)",
                                           m['name'], _c)
                    except Exception as root_err:
                        logger.warning("Cle plateforme NON posee sur /root de %s : %s", m['name'], root_err)
                else:
                    logger.info("Cle plateforme non posee sur /root de %s (PLATFORM_KEY_SUR_ROOT absent)",
                                m['name'])

                # Tester la connexion en keypair
                try:
                    # Audit n°2, L1-20 : ni delai ni `_is_safe_ssh_host`, et le
                    # client n'etait pas ferme sur exception.
                    if not _is_safe_ssh_host(str(m.get('ip') or '')):
                        raise ValueError("adresse refusee (boucle locale ou lien local)")
                    test_client = paramiko.SSHClient()
                    try:
                        test_client.set_missing_host_key_policy(politique_cle_hote())
                        from ssh_key_manager import get_platform_private_key
                        pkey = get_platform_private_key()
                        test_client.connect(hostname=m['ip'], port=m['port'], username=ssh_user, pkey=pkey,
                                            look_for_keys=False, allow_agent=False, timeout=10)
                    finally:
                        _sonde_ferme(test_client)
                    r['success'] = True
                    r['message'] = 'Cle deployee et testee OK'
                    r['auth_method'] = 'keypair'

                    # Marquer keypair en BDD
                    conn2 = get_db_connection()
                    try:
                        cur2 = conn2.cursor()
                        cur2.execute("UPDATE machines SET platform_key_deployed = TRUE, platform_key_deployed_at = NOW() WHERE id = %s", (m['id'],))
                        conn2.commit()
                    finally:
                        conn2.close()

                    # Deployer le service account rootwarden dans la foulee
                    sa_ok = False
                    try:
                        sa_name = Config.NOM_COMPTE_SERVICE
                        # Installer sudo si absent (utilise su - avec root_password)
                        try:
                            ensure_sudo_installed(client, root_pass, logger=logger)
                        except Exception as sudo_err:
                            logger.warning("Installation sudo echouee pour %s: %s", m['name'], sudo_err)

                        # Un seul chemin d'installation (L1-19), chaque etape lue.
                        installe, msg_install = _installer_compte_de_service(
                            client, root_pass, pubkey, logger)
                        if not installe:
                            logger.warning("Compte de service non installe sur %s : %s",
                                           m['name'], msg_install)
                        code_sudo = 0 if installe else 1
                        if code_sudo == 0:
                            # Test connexion SA + sudo (avec retry automatique
                            # si sshd_config a AllowUsers qui bloque rootwarden,
                            # cas observe en prod sur serveurs hardenes).
                            def _try_sa_login():
                                sa_test = paramiko.SSHClient()
                                try:
                                    sa_test.set_missing_host_key_policy(politique_cle_hote())
                                    sa_test.connect(
                                        hostname=m['ip'], port=m['port'], username=sa_name,
                                        pkey=pkey, look_for_keys=False, allow_agent=False, timeout=10
                                    )
                                    stdin_t, stdout_t, _ = sa_test.exec_command("sudo whoami", timeout=10)
                                    return stdout_t.read().decode().strip()
                                finally:
                                    _sonde_ferme(sa_test)

                            whoami = ''
                            try:
                                whoami = _try_sa_login()
                            except paramiko.AuthenticationException:
                                # Auto-fix : sshd refuse peut-etre rootwarden via
                                # AllowUsers. On tente de patcher + retry.
                                modified, atteste, patch_msg = _ensure_sshd_allows_user(
                                    client, root_pass, sa_name, logger)
                                logger.info("Service account auth fail, patch sshd : %s", patch_msg)
                                # E-214 : on retente sur l'ATTESTATION, pas sur la
                                # modification. Un fichier patche dont `sshd -T` ne
                                # montre pas l'effet ne changera rien a l'essai suivant.
                                if modified and atteste:
                                    try:
                                        whoami = _try_sa_login()
                                    except paramiko.AuthenticationException:
                                        logger.warning("Service account auth toujours refusee apres patch sshd")
                            if whoami == 'root':
                                sa_ok = True
                                conn3 = get_db_connection()
                                try:
                                    cur3 = conn3.cursor()
                                    cur3.execute(
                                        "UPDATE machines SET service_account_deployed = TRUE, "
                                        "service_account_deployed_at = NOW() WHERE id = %s",
                                        (m['id'],)
                                    )
                                    conn3.commit()
                                finally:
                                    conn3.close()
                    except Exception as sa_err:
                        logger.warning("Service account deploy failed for %s: %s", m['name'], sa_err)

                    if sa_ok:
                        r['message'] = 'Keypair + service account deployes OK'
                    else:
                        r['message'] = 'Keypair deployee OK (service account echoue - deployer manuellement)'

                    # Webhook notification
                    try:
                        from webhooks import send_webhook
                        send_webhook(f"Keypair deployee sur {m['name']}",
                                     f"Le serveur {m['name']} ({m['ip']}) utilise maintenant l'auth keypair Ed25519."
                                     + (" Service account rootwarden actif." if sa_ok else ""),
                                     'deploy_complete')
                    except Exception:
                        pass
                except Exception as test_err:
                    r['success'] = False
                    logger.warning("[deploy_platform_key] test %s : %s", m['name'], test_err)
                    r['message'] = f'Cle deployee mais test echoue : {_raison_publique(test_err)}'

        except Exception as e:
            logger.warning("[%s] %s : %s", request.path, m.get('name'), e)
            r['message'] = _raison_publique(e)

        results.append(r)

    all_ok = all(r['success'] for r in results)
    return jsonify({'success': all_ok, 'results': results})


@bp.route('/revoke_service_account', methods=['POST'])
@require_api_key
@require_role(3)  # superadmin only - kill-switch
@threaded_route
def revoke_service_account():
    """Retire le compte de service `rootwarden` des machines designees.

    Body JSON : {machine_ids: [int], reason: str}. Superadmin uniquement.

    Ce qu'elle fait, machine par machine :
    - supprime l'utilisateur Linux distant (`userdel -r -f`)
    - retire `/etc/sudoers.d/rootwarden`
    - passe `service_account_deployed` a 0
    - ecrit une entree d'audit

    ══ E-219 : CE N'EST PAS UN KILL-SWITCH, ET L'ETIQUETTE A ETE RETIREE ════

    Cette docstring portait le mot « kill-switch » et trois cas d'usage :
    « compromission suspectee de la cle Ed25519 plateforme, rotation forcee,
    audit sortant ». **Le geste n'en remplit AUCUN**, et le nom faisait croire
    l'inverse a qui le lisait avant de decider.

    CE QU'IL LAISSE, ET C'EST LA MOITIE QUI MANQUAIT. La cle de plateforme
    reste deployee sur `root` (`ssh.py` : `>> /root/.ssh/authorized_keys`) ET
    sur le compte nominal (`>> ~/.ssh/authorized_keys`). Retirer le compte de
    service ne retire donc **aucune** des deux autres copies : une cle
    compromise reste acceptee par la machine, par deux chemins.

    ══ LA CHAINE REELLE, POUR UNE CLE COMPROMISE ═══════════════════════════

        1. `regenerate_platform_key`  remplace la cle EMPLOYEE — elle ne retire
                                      RIEN des machines (E-226)
        2. `server_user_remove_key`   retire l'ancienne, COMPTE PAR COMPTE et
                                      MACHINE PAR MACHINE

    **Aucun geste unique n'y repond.** Le dire ici est le seul endroit ou
    quelqu'un le lira au moment ou il en a besoin.

    ⚠ `server_user_remove_key`, PAS `remove_user_keys` — la confusion a ete
    faite TROIS fois, y compris dans `PARITE.md`. C'est la route soigneuse :
    sauvegarde, empreintes recalculees, refus par defaut sur la cle de
    plateforme, code de retour lu. *Deux fonctions voisines qui font le meme
    geste sous des noms symetriques sont un piege de lecture avant d'etre un
    defaut de code.*

    ══ ET LE GESTE NE GRANDIT PAS ══════════════════════════════════════════

    Etendre cette revocation aux trois copies a ete REFUSE : elle rendrait
    RootWarden injoignable autrement que par mot de passe, c'est-a-dire qu'elle
    detruirait l'acces au lieu de le restreindre. **Une route qui ne fait qu'une
    partie du travail et qui le DIT vaut mieux qu'une route qui fait tout et
    verrouille le parc.**
    """
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    reason = (_texte(data.get('reason')) or 'panic_revoke').strip()[:200]
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    from approvals import gate, AucunApprobateur
    # ══ E-201 : LA PORTE A QUATRE YEUX EST ENFIN INTERROGEE ═════════════════
    #
    # `Config.APPROVAL_ACTIONS` nommait cette action depuis toujours, et
    # `gate()` n'etait JAMAIS appele : l'approbation existait en configuration
    # seulement. Une garde declaree et jamais interrogee.
    #
    # LE SEUL `except` ATTRAPE LE REFUS MOTIVE, ET IL LE REND. Il n'avale
    # rien d'autre : sur les deux actions de `ACTIONS_SANS_REPLI`, `gate()`
    # LEVE aussi quand la base est indisponible, et cette levee-la traverse —
    # la porte qui echoue REFUSE. Attraper tout et continuer rendrait les deux
    # levees inutiles ; c'est le defaut des deux appels preexistants, dont le
    # `logger.debug` n'est meme pas journalise en exploitation.
    _uid, _role = get_current_user()
    try:
        _ap = gate('revoke_service_account', int(machine_ids[0]), 'compte de service',
                   {'machine_ids': machine_ids, 'reason': reason}, _uid, role=_role)
    except AucunApprobateur as _e:
        # Le blocage est LISIBLE : il dit sa cause et la marche a suivre. Une
        # fonctionnalite briquee en silence est pire qu'une fonctionnalite
        # bloquee qui s'explique.
        return jsonify({'success': False, 'approbateur_manquant': True,
                        'message': str(_e)}), 409
    if _ap is not None:
        return jsonify({
            'success': False, 'pending_approval': True, 'request_id': _ap['id'],
            'message': ("Demande d'approbation creee : un 2e administrateur doit valider "
                        "avant execution." if _ap['status'] == 'created'
                        else "Action deja en attente d'approbation par un 2e administrateur."),
        }), 202

    user_id, _ = get_current_user()
    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        fmt = ','.join(['%s'] * len(machine_ids))
        cur.execute(
            f"SELECT id, name, ip, port, user, password, root_password, "
            f"service_account_deployed "
            f"FROM machines WHERE id IN ({fmt})", machine_ids
        )
        machines = cur.fetchall()
    finally:
        conn.close()

    # Audit n°2, L1-14 : aucune machine trouvee n'est pas une reussite.
    if not machines:
        return jsonify({'success': False, 'message': 'Aucune machine trouvee',
                        'count': 0, 'results': []}), 404

    import shlex as _shlex
    results = []
    for m in machines:
        # `sudoers_orphelin` est TOUJOURS present, meme a False : un champ
        # absent se lit « rien a dire », et ici il y a quelque chose a dire.
        r = {'machine_id': m['id'], 'name': m['name'], 'success': False,
             'message': '', 'sudoers_orphelin': False}
        try:
            ssh_pass = server_decrypt_password(m['password'])
            root_pass = server_decrypt_password(m['root_password'])
            with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                             service_account=m.get('service_account_deployed', False)) as client:
                # Suppression user + sudoers (idempotent : si deja supprime, OK)
                # ══ L'ORDRE COMPTE, ET C'EST LE CORRECTIF CI-DESSUS QUI LE REND
                #    NECESSAIRE (E-218) ═══════════════════════════════════════
                #
                # Cette route se connecte desormais PAR le compte de service
                # quand il est deploye. Or `execute_as_root` en ce mode eleve
                # via `sudo sh -c`, donc en s'appuyant sur le fichier sudoers
                # que la premiere commande supprimait.
                #
                # L'elevation vaut pour toute l'invocation : la chaine se
                # terminait malgre tout. Mais un ARRET EN COURS DE ROUTE — le
                # delai de 30 s expire sur un `userdel -r` d'un gros repertoire,
                # une coupure reseau — laissait la machine dans un etat dont on
                # ne pouvait PLUS SORTIR : sudoers supprime, compte encore la,
                # `service_account_deployed` toujours a 1, et la tentative
                # suivante se reconnectant par un compte de service qui ne peut
                # plus eleverer. Sur une machine migree, `root_password` vaut
                # '' : aucun repli.
                #
                # Le retrait du sudoers passe donc EN DERNIER. Un echec partiel
                # laisse au pire un fichier orphelin — inerte, puisqu'aucun
                # compte ne porte plus ce nom — et la revocation reste rejouable.
                #
                # ══ ET LE VERDICT VERIFIE LES DEUX EFFETS ═══════════════════
                #
                # L'ancien ne controlait que l'absence du COMPTE. Il aurait donc
                # annonce une reussite en laissant le fichier sudoers en place :
                # un `rootwarden` recree a la main y aurait retrouve un
                # NOPASSWD: ALL que personne n'a accorde. Les `if` ne declenchent
                # pas `set -e`, contrairement a un `test … && exit`.
                cmd = (
                    "set -e; "
                    "userdel -r -f rootwarden 2>/dev/null || true; "
                    "rm -rf /home/rootwarden /var/spool/mail/rootwarden 2>/dev/null || true; "
                    "rm -f /etc/sudoers.d/rootwarden; "
                    "if id rootwarden 2>/dev/null; then exit 1; fi; "
                    "if [ -e /etc/sudoers.d/rootwarden ]; then exit 2; fi; "
                    "exit 0"
                )
                from ssh_utils import execute_as_root
                _, err_out, code = execute_as_root(client, cmd, root_pass, logger=logger, timeout=30)
                if code == 0:
                    # Update BDD
                    with get_db_connection() as conn2:
                        cur2 = conn2.cursor()
                        cur2.execute(
                            "UPDATE machines SET service_account_deployed = 0 WHERE id = %s",
                            (m['id'],)
                        )
                        conn2.commit()
                    r['success'] = True
                    r['message'] = 'Service account revoque'
                elif code == 2:
                    # ══ E-220 : LE DRAPEAU PASSE A 0, ET MA VERSION PRECEDENTE
                    #    DISAIT L'INVERSE ═════════════════════════════════════
                    #
                    # Elle le laissait a 1 « pour qu'un rejeu termine ». C'ETAIT
                    # FAUX, et le code juste au-dessus le prouve : on n'atteint
                    # `code == 2` qu'apres avoir passe `if id rootwarden`, donc
                    # LE COMPTE N'EXISTE PLUS. Avec le drapeau a 1, le rejeu
                    # ouvrirait sa session EN TANT QUE `rootwarden` — un compte
                    # supprime. Il ne s'authentifierait meme pas. Le chemin de
                    # rattrapage que ce commentaire promettait etait ferme.
                    #
                    # Et le drapeau a 1 AMPLIFIAIT le defaut ailleurs :
                    # `remove_ssh_password` (:1275) n'exige que ce drapeau. Elle
                    # aurait donc ACCEPTE de vider les deux mots de passe d'une
                    # machine dont le compte de service n'existe plus.
                    #
                    # A 0, les lecteurs redeviennent justes :
                    # `remove_ssh_password` REFUSE, et `has_keypair` cesse de
                    # compter un compte absent.
                    #
                    # ⚠ UNE TROISIEME RAISON FIGURAIT ICI ET ELLE ETAIT FAUSSE.
                    # Elle disait : « le rejeu passe par le compte NOMINAL, le
                    # seul qui puisse encore retirer le fichier ». Le rejeu part
                    # bien du compte nominal — mais il ne peut pas TERMINER.
                    # Releve par la session 5, verifie ici :
                    #
                    #   - meme avec le drapeau a 1, la connexion ABOUTIT :
                    #     `connect_ssh` attrape `AuthenticationException` sur sa
                    #     tentative 0 et se replie sur la cle de plateforme du
                    #     compte nominal (`ssh_utils.py:250`) ;
                    #   - ce qui echoue n'est donc pas l'authentification mais
                    #     l'ELEVATION : `_rootwarden_auth_method` vaut alors
                    #     'keypair', le court-circuit NOPASSWD ne s'applique pas,
                    #     et `root_password` est envoye — VIDE sur une machine
                    #     dont la migration est achevee.
                    #
                    # Le rejeu est donc ferme a 0 COMME a 1. Le drapeau reste a 0
                    # pour les deux premieres raisons, qui suffisent.
                    #
                    # ══ CE QUI EN DECOULE, ET QUI EST PIRE QUE « INCOMPLET » ══
                    #
                    # Sur une machine migree, AUCUN chemin du produit ne retire
                    # ce fichier. La raison a d'abord ete mal ecrite ici, et la
                    # vraie est plus simple et plus large :
                    #
                    #   AUCUNE routine du produit ne balaie `/etc/sudoers.d/` a
                    #   la recherche de fichiers sans compte correspondant.
                    #
                    # L'explication precedente accusait l'exception
                    # `if username == _RESERVED_SA_USER` de
                    # `_purge_legacy_sudoers`. Mesure : cette fonction n'est
                    # appelee que depuis `add_to_sudoers` et
                    # `remove_from_sudoers`, TOUJOURS avec le nom d'un
                    # utilisateur GERE par le portail. Elle ne regarde donc
                    # jamais `/etc/sudoers.d/rootwarden`, et son exception est un
                    # garde-fou de COLLISION DE NOMS — le cas ou un utilisateur
                    # du portail s'appellerait `rootwarden`. Elle ne protege pas
                    # l'orphelin : elle ne le croise pas.
                    #
                    # Le fichier survit parce que PERSONNE NE LE CHERCHE, pas
                    # parce qu'une regle le protege. Les deux autres maillons
                    # tiennent : le rejeu ne peut pas elever, et le seul geste
                    # qui l'ecrase — `deploy_service_account` — le REMPLACE en
                    # recreant le compte, il ne le retire pas.
                    # L'etat n'est ni transitoire ni auto-reparant : IL EST
                    # PERMANENT. Sur une machine NON migree (`root_password`
                    # present) le rejeu aboutit — le blocage est propre a l'etat
                    # vers lequel toute la page pousse.
                    #
                    # ══ UN CHANGEMENT DE COMPORTEMENT SUR K4, NOMME ══════════
                    #
                    # `configure_servers.py:758` : `if not use_sa:
                    # ensure_sudo_installed(...)`. Le drapeau a 0 fait donc
                    # EXECUTER cette etape au deploiement suivant. Installer
                    # `sudo` la ou il est deja present est sans effet, et si
                    # l'elevation manque l'echec est precoce — mais c'est un
                    # comportement qui change, et il vaut mieux l'ecrire que le
                    # decouvrir.
                    #
                    # ══ CE QUI RESTE, ET QUI N'A PAS DE PORTEUR EN BASE ══════
                    #
                    # Un `/etc/sudoers.d/rootwarden` orphelin : `NOPASSWD: ALL`
                    # pour un compte qui n'existe plus. Inerte tant que rien ne
                    # recree ce nom — et le seul purgeur du produit
                    # (`configure_servers._purge_legacy_sudoers`) l'EXCLUT
                    # explicitement, exception ecrite pour proteger un compte
                    # vivant et qui survit a sa disparition parce qu'elle ne la
                    # teste pas.
                    #
                    # Le nommer ici est donc le seul signalement qui existe. Une
                    # colonne serait le vrai porteur, mais c'est une migration
                    # sur `machines`, table de PRODUCTION : arbitrage exploitant,
                    # pas effet de bord d'un correctif.
                    with get_db_connection() as conn2:
                        cur2 = conn2.cursor()
                        cur2.execute(
                            "UPDATE machines SET service_account_deployed = 0 WHERE id = %s",
                            (m['id'],)
                        )
                        conn2.commit()
                    r['sudoers_orphelin'] = True
                    r['message'] = (
                        "Compte de service supprime, mais /etc/sudoers.d/rootwarden SUBSISTE : "
                        "NOPASSWD: ALL orphelin. Aucun geste du produit ne le retirera "
                        "(exception de purge). A retirer a la main sur la machine.")
                    logger.warning(
                        "revoke_service_account : sudoers ORPHELIN sur %s (machine_id=%s) — "
                        "NOPASSWD: ALL sans compte porteur, retrait manuel requis",
                        m['name'], m['id'])
                else:
                    r['message'] = (err_out or '')[-300:].strip() or f'exit={code}'
        except Exception as e:
            logger.exception("revoke_service_account %s : %s", m['name'], e)
            logger.warning("[%s] %s : %s", request.path, m.get('name'), e)
            r['message'] = _raison_publique(e)

        # ⚠ Le commentaire precedent disait « Audit log immutable (HMAC chain cote
        # PHP, ici juste user_logs INSERT) » : il nommait la propriete ET disait
        # dans la meme phrase qu'il ne la posait pas. Une ligne sans `prev_hash`
        # n'est pas immuable, elle est hors chaine. Chainee depuis le 2026-09-05.
        from audit_chain import journalise
        journalise(user_id, f"[panic] revoke_service_account machine={_shlex.quote(m['name'])} "
                            f"reason={_shlex.quote(reason)} ok={r['success']}"
                            f"{' SUDOERS_ORPHELIN' if r['sudoers_orphelin'] else ''}")

        results.append(r)

    return jsonify({
        'success': all(r['success'] for r in results),
        'count': len(results),
        'results': results,
    })


@bp.route('/deploy_service_account', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : deploiement compte service NOPASSWD:ALL reserve admin
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
@_un_seul_geste_sur_la_cle
def deploy_service_account():
    """
    Deploie le compte de service 'rootwarden' sur les serveurs selectionnes.
    Cree l'utilisateur Linux, deploie la keypair, configure sudoers NOPASSWD:ALL.
    Body JSON : {machine_ids: [int]}
    """
    from ssh_key_manager import get_platform_public_key, get_platform_private_key
    data = request.get_json(silent=True) or {}
    machine_ids = data.get('machine_ids', [])
    if not machine_ids:
        return jsonify({'success': False, 'message': 'machine_ids requis'}), 400

    pubkey = get_platform_public_key()
    if not pubkey:
        return jsonify({'success': False, 'message': 'Keypair plateforme non generee'}), 500

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        fmt = ','.join(['%s'] * len(machine_ids))
        cur.execute(
            f"SELECT id, name, ip, port, user, password, root_password, "
            f"service_account_deployed "
            f"FROM machines WHERE id IN ({fmt})", machine_ids
        )
        machines = cur.fetchall()
    finally:
        conn.close()

    # Audit n°2, L1-14 : aucune machine trouvee n'est pas une reussite.
    if not machines:
        return jsonify({'success': False, 'message': 'Aucune machine trouvee', 'results': []}), 404

    results = []
    for m in machines:
        r = {'machine_id': m['id'], 'name': m['name'], 'success': False, 'message': ''}
        ssh_pass = server_decrypt_password(m['password'])
        root_pass = server_decrypt_password(m['root_password'])
        sa_name = Config.NOM_COMPTE_SERVICE

        try:
            # Connexion via keypair ou password existant
            with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                             service_account=m.get('service_account_deployed', False)) as client:
                # 0. Installer sudo si absent
                try:
                    ensure_sudo_installed(client, root_pass, logger=logger)
                except Exception as sudo_err:
                    logger.warning("Installation sudo echouee pour %s: %s", m['name'], sudo_err)

                # 1-4. Compte, cle, sudoers valide AVANT d'etre en place : le
                # meme chemin que `deploy_platform_key` (audit n°2, L1-19).
                installe, msg_install = _installer_compte_de_service(client, root_pass, pubkey, logger)
                if not installe:
                    r['message'] = msg_install
                    results.append(r)
                    continue

            # 5. Test : connexion en tant que rootwarden via keypair + sudo whoami
            try:
                pkey = get_platform_private_key()
                test_client = paramiko.SSHClient()
                try:
                    test_client.set_missing_host_key_policy(politique_cle_hote())
                    test_client.connect(
                        hostname=m['ip'], port=m['port'], username=sa_name,
                        pkey=pkey, look_for_keys=False, allow_agent=False, timeout=10
                    )
                    stdin_t, stdout_t, stderr_t = test_client.exec_command("sudo whoami", timeout=10)
                    whoami = stdout_t.read().decode().strip()
                finally:
                    _sonde_ferme(test_client)

                if whoami != 'root':
                    r['message'] = f"Test sudo echoue: whoami={whoami}"
                    results.append(r)
                    continue
            except Exception as test_err:
                logger.warning("[deploy_service_account] test %s : %s", m['name'], test_err)
                r['message'] = f"Test connexion service account echoue : {_raison_publique(test_err)}"
                results.append(r)
                continue

            # 6. Marquer en BDD
            conn2 = get_db_connection()
            try:
                cur2 = conn2.cursor()
                cur2.execute(
                    "UPDATE machines SET service_account_deployed = TRUE, "
                    "service_account_deployed_at = NOW() WHERE id = %s",
                    (m['id'],)
                )
                conn2.commit()
            finally:
                conn2.close()

            r['success'] = True
            r['message'] = f'Compte {sa_name} deploye et teste OK (sudo root)'

            # Webhook notification
            try:
                from webhooks import send_webhook
                send_webhook(f"Service account deploye sur {m['name']}",
                             f"Le serveur {m['name']} ({m['ip']}) dispose maintenant du compte rootwarden (NOPASSWD sudo).",
                             'deploy_complete')
            except Exception:
                pass

        except Exception as e:
            logger.warning("[%s] %s : %s", request.path, m.get('name'), e)
            r['message'] = _raison_publique(e)

        results.append(r)

    all_ok = all(r['success'] for r in results)
    return jsonify({'success': all_ok, 'results': results})


@bp.route('/test_platform_key', methods=['POST'])
@require_api_key
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def test_platform_key():
    """Teste la connexion keypair sur un serveur (sans password)."""
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT ip, port, user, name, platform_key_deployed FROM machines WHERE id = %s",
            (int(machine_id),)
        )
        m = cur.fetchone()
    finally:
        conn.close()

    if not m:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    # Label defensif : certaines machines ont name=NULL ou vide en BDD (import
    # historique ou edit ulterieur). Sans ce fallback, le toast affiche
    # "Connexion keypair OK sur " (nom vide) - bug remonte v1.18.0.
    label = (m.get('name') or '').strip() or f"{m['ip']}:{m['port']}"

    # Si la keypair n'a jamais ete deployee, message clair plutot qu'erreur
    # paramiko illisible. Le bouton "Tester" est visible meme avant deploiement.
    if not m.get('platform_key_deployed'):
        return jsonify({
            'success': False,
            'auth_method': 'none',
            'message': f"Cle non deployee sur {label} - clique 'Deployer' d'abord."
        })

    # Meme garde que `connect_ssh` (A10-SSRF-N4) : cette route est la seule a
    # ouvrir une connexion paramiko sans passer par lui. Sans elle, une machine
    # enregistree sur 127.0.0.1 ou 169.254.x.x faisait sonder par le backend
    # ses propres services locaux (audit 2026-11-24).
    if not _is_safe_ssh_host(str(m.get('ip') or '')):
        return jsonify({'success': False, 'auth_method': 'none',
                        'message': f"Adresse refusee pour {label} (boucle locale ou lien local)"}), 400

    try:
        from ssh_key_manager import get_platform_private_key
        pkey = get_platform_private_key()
        if not pkey:
            return jsonify({'success': False, 'auth_method': 'none', 'message': 'Keypair non generee'})

        client = paramiko.SSHClient()
        try:
            client.set_missing_host_key_policy(politique_cle_hote())
            client.connect(hostname=m['ip'], port=m['port'], username=m['user'], pkey=pkey,
                           look_for_keys=False, allow_agent=False, timeout=10)
        finally:
            _sonde_ferme(client)   # audit n°2, L1-20 : ferme aussi sur refus
        return jsonify({'success': True, 'auth_method': 'keypair', 'message': f"Connexion keypair OK sur {label}"})
    except paramiko.AuthenticationException:
        return jsonify({
            'success': False,
            'auth_method': 'password',
            'message': f"Authentification keypair refusee sur {label} - re-deploie la cle."
        })
    except Exception as e:
        logger.warning("[test_platform_key] %s : %s", label, e)
        return jsonify({'success': False, 'auth_method': 'password',
                        'message': f"Keypair echouee sur {label} : {_raison_publique(e)}"})


_MSG_EFFACEMENT_REFUSE = {
    rotation_cle.CLE_REFUSEE: ("Mots de passe gardes : la machine refuse la cle actuelle pour le compte "
                               "d'administration. Rechargez la page, reprenez ce compte (ou redeployez la "
                               "cle), puis recommencez."),
    rotation_cle.SANS_ROOT: ("Mots de passe gardes : le compte d'administration se connecte, mais n'obtient "
                             "pas root. Verifiez ses droits sudo sur la machine."),
    rotation_cle.CLE_HOTE: ("Mots de passe gardes : la cle d'hote de la machine a change. Verifiez cette "
                            "machine depuis la page Serveurs."),
    rotation_cle.INJOIGNABLE: ("Mots de passe gardes : machine injoignable, la cle n'a pas pu y etre "
                               "verifiee. Recommencez quand elle repond."),
}


@bp.route('/remove_ssh_password', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : effacement des credentials SSH reserve admin
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
@_un_seul_geste_sur_la_cle
def remove_ssh_password():
    """Supprime les passwords SSH et root d'un serveur (necessite service account deploye)."""
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, service_account_deployed FROM machines WHERE id = %s", (int(machine_id),))
        m = cur.fetchone()
        if not m:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404
        if not m.get('service_account_deployed'):
            return jsonify({'success': False, 'message': 'Service account non deploye - impossible de supprimer les passwords'}), 400

        # Le drapeau dit ce qui a ete deploye un jour, pas ce qui marche : apres
        # une rotation, ou un changement d'adresse, effacer sur sa seule foi
        # supprimait le dernier moyen de passer root (audit n°3, P2-06). On
        # exige donc la preuve, avec la cle COURANTE, au moment d'effacer.
        from ssh_key_manager import get_platform_private_key
        cle = get_platform_private_key()
        motif = rotation_cle.verifie_acces(m, Config.NOM_COMPTE_SERVICE, cle) if cle else rotation_cle.CLE_REFUSEE
        if motif:
            if motif == rotation_cle.CLE_REFUSEE:
                cur.execute("UPDATE machines SET service_account_deployed = FALSE, "
                            "service_account_deployed_at = NULL WHERE id = %s", (int(machine_id),))
                conn.commit()
            return jsonify({'success': False, 'message': _MSG_EFFACEMENT_REFUSE[motif]}), 409

        cur.execute(
            "UPDATE machines SET password = '', root_password = '', ssh_password_required = FALSE WHERE id = %s",
            (int(machine_id),)
        )
        conn.commit()
        logger.info("Passwords SSH + root supprimes pour %s (id=%s)", m['name'], machine_id)
        return jsonify({'success': True, 'message': f"Passwords SSH + root supprimes pour {m['name']}"})
    finally:
        conn.close()


@bp.route('/reenter_ssh_password', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : reecriture des credentials SSH reserve admin
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def reenter_ssh_password():
    """Re-saisit un password SSH (rollback apres suppression)."""
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    password = data.get('password', '')
    if not machine_id or not password:
        return jsonify({'success': False, 'message': 'machine_id et password requis'}), 400

    encrypted = encryption.encrypt_password(password)
    conn = get_db_connection()
    try:
        cur = conn.cursor()
        cur.execute("UPDATE machines SET password = %s, ssh_password_required = TRUE WHERE id = %s", (encrypted, int(machine_id)))
        conn.commit()
        logger.info("Password SSH re-saisi pour machine %s", machine_id)
        return jsonify({'success': True, 'message': 'Password SSH restaure'})
    finally:
        conn.close()


@bp.route('/regenerate_platform_key', methods=['POST'])
@require_api_key
@require_role(3)
@threaded_route
@_un_seul_geste_sur_la_cle
def regenerate_platform_key_route():
    """Remplace la cle de plateforme, sans perdre de machine (voir `rotation_cle`).

    200 : la nouvelle cle est en service ; `a_redeployer` nomme les machines a
    mot de passe qui ne l'ont pas recue. 409 `rotation_refusee` : rien n'a
    change, `machines` nomme celles qui auraient perdu leur acces.
    """
    from approvals import gate, AucunApprobateur
    # ══ E-201 : LA PORTE A QUATRE YEUX EST ENFIN INTERROGEE ═════════════════
    #
    # `Config.APPROVAL_ACTIONS` nommait cette action depuis toujours, et
    # `gate()` n'etait JAMAIS appele : l'approbation existait en configuration
    # seulement. Une garde declaree et jamais interrogee.
    #
    # LE SEUL `except` ATTRAPE LE REFUS MOTIVE, ET IL LE REND. Il n'avale
    # rien d'autre : sur les deux actions de `ACTIONS_SANS_REPLI`, `gate()`
    # LEVE aussi quand la base est indisponible, et cette levee-la traverse —
    # la porte qui echoue REFUSE. Attraper tout et continuer rendrait les deux
    # levees inutiles ; c'est le defaut des deux appels preexistants, dont le
    # `logger.debug` n'est meme pas journalise en exploitation.
    _uid, _role = get_current_user()
    try:
        _ap = gate('regenerate_platform_key', 0, 'flotte',
                   {'portee': 'flotte entiere'}, _uid, role=_role)
    except AucunApprobateur as _e:
        # Le blocage est LISIBLE : il dit sa cause et la marche a suivre. Une
        # fonctionnalite briquee en silence est pire qu'une fonctionnalite
        # bloquee qui s'explique.
        return jsonify({'success': False, 'approbateur_manquant': True,
                        'message': str(_e)}), 409
    if _ap is not None:
        return jsonify({
            'success': False, 'pending_approval': True, 'request_id': _ap['id'],
            'message': ("Demande d'approbation creee : un 2e administrateur doit valider "
                        "avant execution." if _ap['status'] == 'created'
                        else "Action deja en attente d'approbation par un 2e administrateur."),
        }), 202

    # ══ AUDIT N°2, L8-05 : LA ROTATION EST INSCRITE DANS LA CHAINE ══════════
    #
    # Le geste le plus large du backend (il invalide l'acces de la plateforme
    # a TOUT le parc) ne laissait aucune ligne dans `user_logs`. On inscrit
    # qui, quand, et les EMPREINTES des deux cles publiques — jamais la cle
    # privee ni la cle publique entiere. L'echec est inscrit aussi : une
    # rotation tentee et avortee est un fait a retrouver.
    from audit_chain import journalise
    from ssh_key_manager import get_platform_public_key
    try:
        ancienne = _empreinte_publique(get_platform_public_key())
    except Exception:
        ancienne = 'illisible'
    try:
        bilan = _fait_la_rotation()
    except Exception as e:
        journalise(_uid, f"[ssh] regenerate_platform_key ECHOUEE ({type(e).__name__}) : "
                         f"cle plateforme {ancienne} inchangee ou archivee")
        raise
    if bilan['bloquantes']:
        noms = [m['name'] for m in bilan['bloquantes']]
        journalise(_uid, f"[ssh] regenerate_platform_key REFUSEE : cle plateforme {ancienne} inchangee, "
                         f"{len(noms)} machine(s) perdraient leur acces")
        return jsonify({
            'success': False, 'rotation_refusee': True, 'machines': bilan['bloquantes'],
            'message': f"Rotation non faite, la cle actuelle reste en service : {len(noms)} machine(s) "
                       f"perdraient leur acces ({', '.join(noms[:20])}).",
        }), 409

    publique = get_platform_public_key()
    journalise(_uid, f"[ssh] regenerate_platform_key : cle plateforme remplacee "
                     f"(ancienne {ancienne}, nouvelle {_empreinte_publique(publique)}) ; "
                     f"{bilan['pretes']} machine(s) l'ont recue, "
                     f"{len(bilan['a_redeployer'])} machine(s) a redeployer")
    return jsonify({
        'success': True, 'public_key': publique, 'machines_pretes': bilan['pretes'],
        'a_redeployer': bilan['a_redeployer'], 'ancienne_cle_restante': bilan['ancienne_restante'],
        'message': f"Nouvelle cle en service sur {bilan['pretes']} machine(s), "
                   f"{len(bilan['a_redeployer'])} a redeployer",
    })


def _machines_portant_la_cle(archivees=False):
    """Les machines (archivees, ou non) ou la cle, ou le compte de service, est deployee."""
    with get_db_connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, ip, port, user, password, root_password, "
            "platform_key_deployed, service_account_deployed FROM machines "
            "WHERE (COALESCE(lifecycle_status, '') = 'archived') = %s "
            "AND (platform_key_deployed = 1 OR service_account_deployed = 1) ORDER BY name",
            (1 if archivees else 0,))
        return cur.fetchall()


def _reprise_par_mot_de_passe(m) -> bool:
    """La plateforme detient-elle de quoi se reconnecter ET passer root sans la cle ?"""
    if not server_decrypt_password(m.get('password') or ''):
        return False
    return m.get('user') == 'root' or bool(server_decrypt_password(m.get('root_password') or ''))


def _machines_qui_bloquent(machines, etats):
    return [{'id': m['id'], 'name': m['name'], 'motif': rotation_cle.motif_de(m, etats.get(m['id'], {}))}
            for m in machines
            if not rotation_cle.acces_garde(m, etats.get(m['id'], {})) and not _reprise_par_mot_de_passe(m)]


def _fait_la_rotation():
    """Pose la cle suivante, la verifie, et ne la met en service que si aucune machine n'est perdue.

    Rend `{'bloquantes', 'pretes', 'a_redeployer', 'ancienne_restante'}`. Avec
    `bloquantes`, RIEN n'a change : la cle courante sert toujours, et la cle
    suivante deja posee servira a la tentative suivante.
    """
    import ssh_key_manager as skm
    machines = _machines_portant_la_cle()
    suivante, publique, reprise = skm.prepare_next_key()
    courante = skm.get_platform_private_key()
    etats = (rotation_cle.prepare_parc(machines, courante, suivante, publique, reprise)
             if courante is not None else {})
    # Relues : une pose de plusieurs dizaines de secondes laisse le temps
    # d'enroler une machine ou de lui retirer un mot de passe.
    machines = _machines_portant_la_cle()
    bloquantes = _machines_qui_bloquent(machines, etats)
    if bloquantes:
        return {'bloquantes': bloquantes}

    archivees = _machines_portant_la_cle(archivees=True)
    nominaux = [m['id'] for m in machines if etats.get(m['id'], {}).get('nominal') is True]
    services = [m['id'] for m in machines if etats.get(m['id'], {}).get('service') is True]
    # Les drapeaux AVANT la bascule : si elle echoue, une machine a 0 se
    # redeploie ; une machine a 1 qui n'a pas la cle se ferait effacer ses mots
    # de passe. On ne remet jamais un drapeau a 1 ici : ceux des machines
    # verifiees y sont deja.
    with get_db_connection() as conn:
        cur = conn.cursor()
        for colonne, ids in (('platform_key_deployed', nominaux), ('service_account_deployed', services)):
            sauf = f" WHERE id NOT IN ({','.join(['%s'] * len(ids))})" if ids else ''
            cur.execute(f"UPDATE machines SET {colonne} = FALSE, {colonne}_at = NULL{sauf}", tuple(ids))
            if ids:
                cur.execute(f"UPDATE machines SET {colonne}_at = NOW() "
                            f"WHERE id IN ({','.join(['%s'] * len(ids))})", tuple(ids))
        conn.commit()
    skm.regenerate_platform_key(publique)

    a_redeployer = [{'id': m['id'], 'name': m['name'], 'motif': rotation_cle.motif_de(m, etats.get(m['id'], {}))}
                    for m in machines
                    if (m['id'] not in nominaux and m.get('platform_key_deployed'))
                    or (m['id'] not in services and m.get('service_account_deployed'))]
    # Une machine archivee ne bloque pas, et n'est pas jointe : si on la remet en
    # service, il faudra lui redeployer la cle. On la nomme.
    a_redeployer += [{'id': m['id'], 'name': m['name'], 'motif': 'archivee'} for m in archivees]
    return {'bloquantes': [], 'pretes': len(machines) + len(archivees) - len(a_redeployer), 'a_redeployer': a_redeployer,
            'ancienne_restante': rotation_cle.retire_ancienne(
                [m for m in machines if m['id'] in services], etats, suivante, publique)}


def _empreinte_publique(ligne) -> str:
    """`SHA256:...` d'une ligne de cle publique OpenSSH (format de `ssh-keygen -l`), ou 'illisible'."""
    import base64 as _b64
    import hashlib
    try:
        blob = _b64.b64decode(str(ligne).split()[1], validate=True)
    except Exception:
        return 'illisible'
    return 'SHA256:' + _b64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')


@bp.route('/server_users_inventory', methods=['GET'])
@require_api_key
@require_role(2)  # aligne sur la page portee, qui exige role:2 (voir ComptesDistantsController)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def server_users_inventory():
    """Rend l'inventaire des comptes distants d'une machine, AVEC ses drapeaux.

    ══ POURQUOI UNE ROUTE, ET PAS UNE COLONNE ═══════════════════════════════

    E-200. `nom_valide` et `motif_invalide` sont CALCULES (E-199), pas stockes :
    `server_user_inventory` porte quinze colonnes et aucune ne les nomme. Ils
    n'existaient donc qu'au RETOUR d'un scan — et la page rend son inventaire
    depuis la base, au chargement.

    Consequence : un compte nomme `..` restait invisible tant que personne
    n'avait relance un scan, c'est-a-dire precisement dans l'etat ou l'on en a
    le plus besoin.

    Persister le verdict aurait demande une migration, et surtout l'aurait rendu
    PERIMABLE : la colonne aurait garde le verdict du scan qui l'a posee, pendant
    que la regle, elle, peut changer. C'est la classe qu'E-195, E-196 et E-197
    ont coutee ce jour — une regle recopiee finit par diverger de celle qui
    decide. Ici la regle est appliquee A LA LECTURE, donc elle ne peut pas
    diverger d'elle-meme.

    ══ CETTE ROUTE NE JOINT AUCUNE MACHINE ══════════════════════════════════

    Elle lit la base et applique `_motif_nom_invalide`. Rien d'autre. C'est ce
    qui la distingue de `/scan_server_users`, qui ouvre une session SSH et reste
    un GESTE. Une page qui joint le parc en s'ouvrant a deja coute assez cher au
    chantier (`health_check.php`).

    ══ LE TOTAL VIENT DU SERVEUR, PAS DE LA LONGUEUR DE LA LISTE ════════════

    `total` est un `COUNT(*)`, jamais `len(comptes)`. La regle d'ecran est que
    le TOTAL gagne quand il contredit la liste : il compte tout, la liste ne
    porte que ce qui a voyage. Rendre `len()` ferait afficher un nombre PLUS
    PETIT que la realite le jour ou une borne apparaitrait — la direction
    dangereuse. Aucune borne n'existe aujourd'hui ; l'invariant tient d'avance.

    ══ `@require_machine_access` EST INERTE ICI, ET C'EST DIT ═══════════════

    `check_machine_access` rend `True` sans condition des le role 2
    (`helpers.py:299`), donc ce decorateur ne contraint rien sur une route
    gardee `@require_role(2)`. Il est conserve DELIBEREMENT, et pour une seule
    raison : le jour ou quelqu'un abaisserait le role pour ouvrir cette lecture
    plus largement, il deviendrait porteur — et cette route enumere des noms de
    comptes. Il n'est pas la pour proteger aujourd'hui ; il est la pour que
    l'abaissement du role ne soit pas silencieusement une divulgation.
    """
    machine_id = request.args.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400
    # Le cast vit HORS du `try` : une faute de la requete se refuse en 400,
    # elle ne casse pas en 500 (E-164).
    try:
        machine_id = int(machine_id)
    except (TypeError, ValueError):
        return jsonify({'success': False, 'message': 'machine_id doit etre un nombre'}), 400

    try:
        with get_db_connection() as conn:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT COUNT(*) AS n FROM server_user_inventory WHERE machine_id = %s",
                        (machine_id,))
            total = int((cur.fetchone() or {}).get('n', 0))

            cur.execute("""
                SELECT id, username, uid, home_dir, shell, status, managed_by,
                       keys_count, has_platform_key, first_seen_at, last_seen_at,
                       reviewed_by, reviewed_at, notes
                FROM server_user_inventory
                WHERE machine_id = %s
                ORDER BY username
            """, (machine_id,))
            comptes = cur.fetchall()

        for c in comptes:
            for k in ('first_seen_at', 'last_seen_at', 'reviewed_at'):
                if c.get(k) and hasattr(c[k], 'isoformat'):
                    c[k] = c[k].isoformat()
            # E-199 : le drapeau est RENSEIGNE, jamais omis — un champ absent se
            # rend comme une liste vide et ne se distingue pas de « rien a dire ».
            motif = _motif_nom_invalide(c.get('username'))
            c['nom_valide'] = motif is None
            c['motif_invalide'] = motif
            # Un nom reserve (`DEV`) n'interdit que de poser un droit.
            c['retrait_possible'] = nom_sur_pour_retrait(c.get('username'))

        # E-199, condition 3 : `en_attente` appelle un TRAVAIL, donc une ligne
        # qui ne peut recevoir aucun geste n'y entre pas. `invalides_count` est
        # rendu a cote plutot que soustrait — les deux nombres ne demandent pas
        # le meme geste.
        return jsonify({
            'success': True,
            'machine_id': machine_id,
            'total': total,
            'comptes': comptes,
            'en_attente': sum(1 for c in comptes
                              if c['status'] == 'pending_review' and c['retrait_possible']),
            # Toujours present, meme a zero.
            'invalides_count': sum(1 for c in comptes if not c['retrait_possible']),
        })
    except Exception as e:
        logger.error("server_users_inventory(%s): %s", machine_id, e)
        return erreur_interne(e)


def _lire_cles_autorisees(client, root_pass, mid):
    """Les authorized_keys de la machine : en root d'abord, en simple user ensuite.

    Rend ``(keys_by_user, dump_root_ok, dump_user_ok, cles_lues)``. Extrait tel
    quel de `scan_server_users` (2026-11-16) : les drapeaux E-187 restent un par
    lecture, et `cles_lues` garde le meme sens.
    """
    # 2. Dump des authorized_keys.
    # Strategie en 2 etages :
    #   a) Tente execute_as_root -> dump TOUS les users (root + home prot).
    #   b) En parallele : `cat ~/.ssh/authorized_keys` en simple user
    #      pour AU MOINS recuperer les cles du user connecte (ex: ses
    #      cles a lui dans ~/ qu'il peut lire sans sudo). Ainsi si
    #      root_password absent ou sudo refuse, on a quand meme le user.
    # Resultat : on merge les 2 dumps -- root prioritaire si il a vu.
    # IMPORTANT : `printf '\\n'` apres `cat` car les authorized_keys
    # ecrits par RootWarden via `printf '%s'` n'ont PAS de newline
    # finale -> le marqueur ###ENDUSER### colle sur la derniere cle,
    # le parser ne le voit pas -> les cles de l'user ne sont jamais
    # enregistrees. Bug observe sur 4 comptes (rootwarden et trois
    # comptes d'administrateurs) v1.19.0.
    #
    # ══ AUDIT n°2, L1-08 : LE FICHIER APPARTIENT AU COMPTE, PAS A ROOT ══
    #
    # `cat "$ak"` tournait EN ROOT sur un chemin que le compte controle :
    #   - un lien vers `/dev/zero` donnait une lecture SANS FIN (le delai ne
    #     porte que sur l'inactivite) : la memoire du backend s'epuisait ;
    #   - une FIFO bloquait la lecture ;
    #   - un lien vers `/root/.ssh/authorized_keys` faisait lire a root les
    #     cles d'un autre compte, et l'inventaire les attribuait au compte ;
    #   - des lignes `###ENDUSER###` / `###USER:autre###` dans son propre
    #     fichier attribuaient ses cles a un autre compte.
    # Desormais :
    #   - le fichier est lu AVEC LES DROITS DU COMPTE (`setpriv`, sans PAM ni
    #     journal de session), comme sshd le lit ; sans `setpriv`, root ne lit
    #     que si ni le fichier ni `.ssh` ne sont des liens ;
    #   - seul un fichier ORDINAIRE est lu (`-f` : ni FIFO ni peripherique),
    #     borne a 256 Kio (`head -c`) et a 5 s (`timeout`) ;
    #   - les marqueurs portent un jeton tire a chaque lecture.
    jeton = _jeton_dump()
    dump_script = (
        "if command -v setpriv >/dev/null 2>&1 && "
        "setpriv --reuid=0 --regid=0 --init-groups true >/dev/null 2>&1; "
        "then mode=compte; else mode=root; fi; "
        "awk -F: '{print $6\":\"$1}' /etc/passwd | "
        "while IFS=: read -r home user; do "
        "  ak=\"$home/.ssh/authorized_keys\"; "
        "  [ -f \"$ak\" ] || continue; "
        "  if [ \"$mode\" = root ]; then "
        "    { [ -L \"$home/.ssh\" ] || [ -L \"$ak\" ]; } && continue; "
        "  fi; "
        "  printf '###USER_%s:%s###\\n' \"$j\" \"$user\"; "
        "  if [ \"$mode\" = compte ]; then "
        "    timeout 5 setpriv --reuid=\"$user\" --regid=\"$(id -g -- \"$user\")\" --init-groups "
        "      head -c 262144 -- \"$ak\" </dev/null 2>/dev/null; "
        "  else "
        "    timeout 5 head -c 262144 -- \"$ak\" </dev/null 2>/dev/null; "
        "  fi; "
        "  printf '\\n'; "
        "  echo \"###ENDUSER_${j}###\"; "
        "done"
    )
    ak_dump_root = ''
    # E-187 : UN DRAPEAU PAR LECTURE, PAS UN PAR FONCTION.
    # `scan_concluant` (E-183) mesure la lecture de `/etc/passwd`. Il ne
    # dit RIEN de ces deux dumps-ci, qui sont des lectures entierement
    # differentes — et ce sont elles qui alimentent la purge des cles et
    # la colonne `keys_count`.
    dump_root_ok = False
    try:
        # Le jeton (hexadecimal) entre par `j=`, cite : le script reste un litteral.
        ak_dump_root, _err, _code = execute_as_root(client, f"j={shlex.quote(jeton)}; {dump_script}",
                                                    root_pass, logger=logger, timeout=30)
        # `_code` etait capture et JAMAIS lu. C'etait la seule occurrence
        # de ce nom dans la fonction : la valeur qui ferme le trou etait
        # deja la, a portee d'un `if`.
        dump_root_ok = (_code == 0)
        if not dump_root_ok:
            logger.warning("scan_server_users(%s): dump root authorized_keys en ECHEC (code=%s) -- fallback simple-user", mid, _code)
        elif not ak_dump_root.strip():
            logger.info("scan_server_users(%s): dump root vide (probable absence de fichiers ou silent fail). Fallback simple-user.", mid)
    except Exception as _e:
        logger.warning("scan_server_users(%s): dump root authorized_keys echoue (%s) -- fallback simple-user", mid, _e)

    # Fallback simple-user : recupere AU MOINS authorized_keys du user
    # connecte (et tout home world-readable, rare). Pas de filtre awk
    # de tous les users car cat /home/X/.ssh/* en simple user echoue
    # pour les autres -> on cible le user de connexion uniquement.
    ak_dump_user = ''
    dump_user_ok = False
    try:
        user_script = (
            "ak=\"$HOME/.ssh/authorized_keys\"; "
            "if [ -f \"$ak\" ] && [ -r \"$ak\" ]; then "
            f"  printf '###USER_%s:%s###\\n' {jeton} \"$(whoami)\"; "
            "  timeout 5 head -c 262144 -- \"$ak\" </dev/null; "
            "  printf '\\n'; "
            f"  echo \"###ENDUSER_{jeton}###\"; "
            "fi"
        )
        _stdin, _stdout, _stderr = client.exec_command(user_script, timeout=10)
        ak_dump_user = _stdout.read().decode('utf-8', errors='replace')
        # E-187 : ce code de sortie n'etait meme pas OBTENU.
        dump_user_ok = (_stdout.channel.recv_exit_status() == 0)
    except Exception as _e:
        logger.warning("scan_server_users(%s): dump simple-user echoue (%s)", mid, _e)

    # E-187 : AUCUNE des deux lectures de cles n'a abouti ?
    # Alors on n'a AUCUNE donnee de cles, et tout ce qui en decoule est
    # une invention : `keys_count = 0` sur chaque compte, et l'ensemble
    # `seen_keys` vide, dont la difference vaut TOUTES les cles connues.
    #
    # Ce drapeau ne porte que sur le cas NON AMBIGU — un code de sortie
    # non nul, ou une exception. Le cas « code nul mais dump vide » est
    # DELIBEREMENT laisse de cote : la boucle du script sort en 0 meme
    # sans rien emettre, donc un dump vide est aussi ce que rend une
    # machine qui n'a reellement aucune cle. Les distinguer demande une
    # mesure sur une machine a zero cle (Test-Server-Debian), attribuee
    # a la session 6. Trancher sans elle reproduirait E-183 dans l'autre
    # sens : purger a tort une machine qui n'a legitimement rien.
    cles_lues = dump_root_ok or dump_user_ok
    if not cles_lues:
        logger.warning(
            "scan_server_users(%s): AUCUNE lecture de cles n'a abouti "
            "(root=%s, simple-user=%s) — `keys_count` et la purge des cles "
            "sont ABANDONNEES, l'inventaire des cles est conserve tel quel",
            mid, dump_root_ok, dump_user_ok)

    # Parse les 2 dumps. Root gagne en cas de doublon (dump_root est
    # autoritatif). Le simple-user comble les trous.
    keys_root = _parse_authorized_keys_dump(ak_dump_root, jeton)
    keys_user = _parse_authorized_keys_dump(ak_dump_user, jeton)
    keys_by_user = dict(keys_user)  # base = user
    keys_by_user.update(keys_root)  # root ecrase si present
    logger.info("scan_server_users(%s): %d user(s) avec cles (root=%d, fallback=%d)",
                mid, len(keys_by_user), len(keys_root), len(keys_user))

    return keys_by_user, dump_root_ok, dump_user_ok, cles_lues


def _comptes_scannes(passwd_output, keys_by_user, platform_fragment):
    """Les comptes lus dans `/etc/passwd`, avec leurs cles. Sans effet de bord."""
    scanned_users = []
    for line in passwd_output.strip().split('\n'):
        if not line.strip():
            continue
        parts = line.strip().split(':')
        if len(parts) < 4:
            continue
        uname, uid_str, home, shell = parts[0], parts[1], parts[2], parts[3]
        uid = int(uid_str) if uid_str.isdigit() else 0

        if not re.fullmatch(r'^/[a-zA-Z0-9/_.-]+$', home):
            continue

        user_keys = keys_by_user.get(uname, [])
        # Marque has_platform_key si le fragment de cle plateforme y est
        for k in user_keys:
            k['is_platform'] = bool(platform_fragment and platform_fragment in k.get('data', ''))
        has_platform = any(k['is_platform'] for k in user_keys)

        scanned_users.append({
            'name': uname,
            'uid': uid,
            'home': home,
            'shell': shell,
            'keys_count': len(user_keys),
            'has_platform_key': has_platform,
            'keys': user_keys,
        })

    return scanned_users


def _classement_automatique(u, sys_users, rw_authorized):
    """Le statut d'un compte vu pour la premiere fois. Sans effet de bord.

    Rend ``(status, managed_by, notes)``.
    """
    uname = u['name']
    shell_basename = (u.get('shell') or '').rsplit('/', 1)[-1].lower()
    is_nologin_shell = shell_basename in ('nologin', 'false', 'sync', 'halt', 'shutdown')
    if uname in sys_users or uname.lower() in sys_users:
        auto_status = 'excluded'
        auto_managed = 'manual'
        auto_notes = 'Compte systeme (auto-classifie)'
    elif is_nologin_shell:
        auto_status = 'excluded'
        auto_managed = 'manual'
        auto_notes = f'Compte sans login (shell={u["shell"]}) - auto-classifie'
    elif uname in rw_authorized:
        auto_status = 'managed'
        auto_managed = 'rootwarden'
        auto_notes = 'Utilisateur RootWarden (auto-classifie)'
    else:
        auto_status = 'pending_review'
        auto_managed = None
        auto_notes = None

    return auto_status, auto_managed, auto_notes


def _synchronise_cles_ssh(conn_inv, cur, mid, scanned_users, purge_autorisee):
    """Ecrit les cles vues et, si ``purge_autorisee``, retire celles qui ont disparu.

    ``purge_autorisee`` vaut ``scan_concluant and cles_lues`` : le commentaire
    E-183 / E-187 ci-dessous explique pourquoi il faut les deux lectures.
    """
    # Inventaire detaille des cles SSH (table server_user_ssh_keys
    # depuis migration 044). On upsert chaque cle vue ; les cles
    # disparues entre 2 scans sont supprimees -> drift detection
    # gratuite via ALTER de last_seen_at.
    try:
        seen_keys = set()  # {(username, fingerprint)}
        for u in scanned_users:
            for k in u.get('keys', []):
                seen_keys.add((u['name'], k['fingerprint']))
                cur.execute("""
                    INSERT INTO server_user_ssh_keys
                        (machine_id, username, key_type, fingerprint_sha256,
                         comment, is_platform_key)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        key_type = VALUES(key_type),
                        comment = VALUES(comment),
                        is_platform_key = VALUES(is_platform_key),
                        last_seen_at = CURRENT_TIMESTAMP
                """, (mid, u['name'], k['type'], k['fingerprint'],
                      k.get('comment'), 1 if k.get('is_platform') else 0))

        # Supprimer les cles qui n'ont pas ete revues sur ce scan
        cur.execute(
            "SELECT username, fingerprint_sha256 FROM server_user_ssh_keys "
            "WHERE machine_id = %s", (mid,))
        existing_keys = {(r['username'], r['fingerprint_sha256'])
                         for r in cur.fetchall()}
        # E-183 puis E-187 : `seen_keys` depend de DEUX lectures —
        # celle de `/etc/passwd` (qui donne les comptes) et celle des
        # `authorized_keys` (qui donne les cles). Il faut les DEUX, et
        # c'est le defaut qu'E-183 avait laisse ouvert : `scan_concluant`
        # seul laissait une purge complete partir quand le dump des cles
        # avait echoue.
        stale = ((existing_keys - seen_keys)
                 if purge_autorisee else set())
        if stale:
            for uname, fp in stale:
                cur.execute(
                    "DELETE FROM server_user_ssh_keys "
                    "WHERE machine_id = %s AND username = %s "
                    "AND fingerprint_sha256 = %s",
                    (mid, uname, fp))
            logger.info("scan_server_users(%s): %d cle(s) SSH retiree(s)",
                        mid, len(stale))
        conn_inv.commit()
    except Exception as _e:
        logger.warning("scan_server_users: maj server_user_ssh_keys echoue (%s)", _e)
        conn_inv.rollback()


@bp.route('/scan_server_users', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : enumeration des comptes distants reservee admin
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def scan_server_users():
    """Scanne les utilisateurs presents sur un serveur distant."""
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    if not machine_id:
        return jsonify({'success': False, 'message': 'machine_id requis'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s", (int(machine_id),))
        m = cur.fetchone()
    finally:
        conn.close()

    if not m:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    mid = int(machine_id)
    ssh_pass = server_decrypt_password(m['password'])

    root_pass = server_decrypt_password(m.get('root_password') or '')

    try:
        with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger, service_account=m.get('service_account_deployed', False)) as client:
            # 1. Lister TOUS les users de /etc/passwd (no privilege requis).
            cmd = "awk -F: '{print $1\":\"$3\":\"$6\":\"$7}' /etc/passwd"
            stdin, stdout, stderr = client.exec_command(cmd, timeout=15)
            passwd_output = stdout.read().decode('utf-8', errors='replace')
            # E-183. Le code de sortie de CETTE lecture decide de la purge des
            # « fantomes », plus bas. Il n'etait jamais lu — et `recv_exit_status`
            # n'apparaissait pas une seule fois dans ce fichier.
            passwd_rc = stdout.channel.recv_exit_status()

            # 2. Dump des authorized_keys (root, puis simple user) : voir
            # `_lire_cles_autorisees`, qui porte E-187 (un drapeau par lecture).
            keys_by_user, dump_root_ok, dump_user_ok, cles_lues = _lire_cles_autorisees(
                client, root_pass, mid)

            from ssh_key_manager import get_platform_public_key
            platform_pubkey = get_platform_public_key() or ''
            platform_fragment = platform_pubkey.split()[1] if len(platform_pubkey.split()) > 1 else ''

            scanned_users = _comptes_scannes(passwd_output, keys_by_user, platform_fragment)

        # Peupler server_user_inventory
        conn_inv = get_db_connection()
        try:
            cur = conn_inv.cursor(dictionary=True)

            # Charger l'inventaire existant
            cur.execute("SELECT username, status FROM server_user_inventory WHERE machine_id = %s", (mid,))
            existing = {r['username']: r['status'] for r in cur.fetchall()}

            # Users RootWarden autorises
            cur.execute(
                "SELECT u.name FROM users u JOIN user_machine_access uma ON u.id = uma.user_id "
                "WHERE uma.machine_id = %s AND u.active = 1", (mid,)
            )
            rw_authorized = {r['name'] for r in cur.fetchall()}

            # Comptes systeme proteges
            sys_users = {'root', 'daemon', 'bin', 'sys', 'sync', 'nobody',
                         'www-data', 'sshd', 'rootwarden', m['user']}

            for u in scanned_users:
                uname = u['name']
                if uname in existing:
                    # Mettre a jour les infos (last_seen, keys)
                    #
                    # E-187 : les colonnes de CLES ne s'ecrivent que si une des
                    # deux lectures de cles a abouti. Sinon `keys_count` vaudrait
                    # 0 sur chaque compte — l'inventaire affirmerait qu'aucun
                    # compte de la machine ne porte de cle, ce qui est la donnee
                    # meme sur laquelle K4 raisonne. Les colonnes d'identite
                    # (uid, home, shell) viennent de `/etc/passwd`, deja garde
                    # par `scan_concluant` : elles restent ecrites.
                    if cles_lues:
                        cur.execute("""
                            UPDATE server_user_inventory
                            SET uid = %s, home_dir = %s, shell = %s, keys_count = %s,
                                has_platform_key = %s, last_seen_at = NOW()
                            WHERE machine_id = %s AND username = %s
                        """, (u['uid'], u['home'], u['shell'], u['keys_count'],
                              u['has_platform_key'], mid, uname))
                    else:
                        cur.execute("""
                            UPDATE server_user_inventory
                            SET uid = %s, home_dir = %s, shell = %s, last_seen_at = NOW()
                            WHERE machine_id = %s AND username = %s
                        """, (u['uid'], u['home'], u['shell'], mid, uname))
                else:
                    # Nouveau user - classifier automatiquement
                    auto_status, auto_managed, auto_notes = _classement_automatique(
                        u, sys_users, rw_authorized)

                    cur.execute("""
                        INSERT INTO server_user_inventory
                            (machine_id, username, uid, home_dir, shell, keys_count,
                             has_platform_key, status, managed_by, notes)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, (mid, uname, u['uid'], u['home'], u['shell'], u['keys_count'],
                          u['has_platform_key'], auto_status, auto_managed, auto_notes))

            # Nettoyage des "fantomes" : users qui existaient en inventaire
            # mais qui ne sont plus sur le serveur (userdel manuel depuis une
            # autre console, compte systeme supprime, etc.). Sans ca, un
            # compte comme `ancien-compte` reste visible a vie dans l'UI.
            # On identifie les fantomes = rows en DB non-touchees par ce scan.
            #
            # ══ E-183 : LE SENS DU REPLI CHANGE, ET C'EST DELIBERE ═══════════
            #
            # AVANT : « je n'ai rien vu » signifiait « il n'y a plus rien ».
            # APRES : « je n'ai rien vu » signifie « je ne sais pas ».
            #
            # Le code de sortie de la lecture de `/etc/passwd` n'etait jamais
            # lu. Une lecture qui echoue ou qui rend une sortie vide donnait
            # donc `scanned_users == []`, donc TOUTES les lignes d'inventaire
            # de la machine devenaient des « fantomes », donc etaient
            # SUPPRIMEES — avec `server_user_ssh_keys` dans la foulee. Un
            # incident SSH passager effacait 72 lignes d'inventaire et 20 cles,
            # et le journal l'annoncait comme un nettoyage reussi.
            #
            # C'est la forme DESTRUCTRICE de la classe « l'etat persiste ne suit
            # pas le verdict » (E-90, E-165) : pas « ecrire un etat faux » mais
            # « effacer un etat vrai ».
            #
            # L'asymetrie tranche : au pire, ce garde laisse un compte mort
            # visible a l'ecran — le defaut meme que le commentaire ci-dessus
            # voulait eviter, et qui se corrige au scan suivant. Sans lui, la
            # donnee est perdue. Et c'est cet inventaire qui fonde l'arbitrage
            # de K4 : un deploiement de cles raisonne dessus.
            #
            # Le repli est NOMME dans le journal, pas silencieux : remplacer un
            # faux succes par une absence ne serait qu'un autre mensonge.
            scanned_usernames = {u['name'] for u in scanned_users}
            scan_concluant = (passwd_rc == 0 and bool(scanned_users))
            if not scan_concluant:
                logger.warning(
                    "scan_server_users(%s): scan NON CONCLUANT (code=%s, %d compte(s) lu(s)) — "
                    "purge des fantomes ABANDONNEE, l'inventaire (%d ligne(s)) est conserve tel quel",
                    mid, passwd_rc, len(scanned_users), len(existing))
            ghost_usernames = ([u for u in existing.keys() if u not in scanned_usernames]
                               if scan_concluant else [])
            if ghost_usernames:
                placeholders = ','.join(['%s'] * len(ghost_usernames))
                cur.execute(
                    f"DELETE FROM server_user_inventory "
                    f"WHERE machine_id = %s AND username IN ({placeholders})",
                    (mid, *ghost_usernames))
                logger.info("scan_server_users(%s): %d fantome(s) purge(s) : %s",
                            mid, len(ghost_usernames), ','.join(ghost_usernames))

            conn_inv.commit()

            # Inventaire detaille des cles SSH : voir `_synchronise_cles_ssh`.
            # La purge exige les DEUX lectures (E-183, E-187).
            _synchronise_cles_ssh(conn_inv, cur, mid, scanned_users,
                                  purge_autorisee=scan_concluant and cles_lues)

            # Marquer scanne — SEULEMENT si le scan a abouti.
            #
            # E-183, la face qui touche K4. `users_scanned_at` n'est pas un
            # horodatage d'affichage : c'est la PRECONDITION du preflight de
            # deploiement (`ssh.py:381`, « Bloquer si le serveur n'a jamais ete
            # scanne »). L'ecrire apres un scan qui n'a rien lu leve un garde de
            # surete sur le module le plus dangereux du chantier, en s'appuyant
            # sur un scan qui n'a pas eu lieu.
            if scan_concluant:
                cur.execute("UPDATE machines SET users_scanned_at = NOW() WHERE id = %s", (mid,))
                conn_inv.commit()
            else:
                logger.warning(
                    "scan_server_users(%s): `users_scanned_at` NON mis a jour — "
                    "le preflight de deploiement continue d'exiger un scan concluant", mid)

            # Recharger l'inventaire complet pour la reponse
            cur.execute("""
                SELECT username, uid, home_dir, shell, keys_count, has_platform_key,
                       status, managed_by, notes, reviewed_by, reviewed_at,
                       first_seen_at, last_seen_at
                FROM server_user_inventory WHERE machine_id = %s
                ORDER BY FIELD(status, 'pending_review', 'managed', 'excluded', 'unmanaged'), username
            """, (mid,))
            inventory = cur.fetchall()
            for row in inventory:
                for k in ('reviewed_at', 'first_seen_at', 'last_seen_at'):
                    if row.get(k) and hasattr(row[k], 'isoformat'):
                        row[k] = row[k].isoformat()

                # ══ E-199 : LA LIGNE EST INSEREE **ET** MARQUEE ══════════════
                #
                # Un compte nomme `..` dans un `/etc/passwd` est un INDICE de
                # manipulation de la machine. Le refuser a l'insertion rendrait
                # l'inventaire propre pendant que la machine porte l'anomalie —
                # un ecran propre sur une machine anormale est pire qu'un ecran
                # qui derange. On insere donc, et on DIT.
                #
                # LE DRAPEAU EST TOUJOURS RENSEIGNE, JAMAIS OMIS. C'est la
                # lecon d'E-183 puis d'E-190 : une information portee par
                # l'ABSENCE d'un champ ne se distingue pas de « rien a dire »,
                # et un champ absent se rend comme une liste vide ou un faux.
                # Meme forme que l'`audit_inventaire` d'E-194.
                #
                # Le motif est un CODE, pas une phrase : l'ecran l'affiche et
                # doit pouvoir SEPARER les causes. « pas de bouton parce que le
                # nom est invalide » et « pas de bouton parce que je n'ai pas la
                # permission » sont deux causes pour un meme vide.
                motif = _motif_nom_invalide(row.get('username'))
                row['nom_valide'] = motif is None
                row['motif_invalide'] = motif
                # Un nom reserve (`DEV`) n'interdit que de poser un droit.
                row['retrait_possible'] = nom_sur_pour_retrait(row.get('username'))

            # ══ UNE LIGNE QUI NE PEUT RECEVOIR AUCUN GESTE NE GONFLE PAS ═════
            #    UN NOMBRE SUR LEQUEL ON DECIDE
            #
            # `pending_count` alimente « N comptes a examiner ». Une ligne au
            # nom invalide ne peut recevoir aucun geste distant — E-192 refuse
            # la revocation, `configure_user` et `deploy_user_config` refusent
            # aussi. La compter la ferait promettre un travail impossible.
            #
            # Les deux nombres sont rendus SEPAREMENT plutot qu'un seul
            # corrige : « 3 a examiner » et « 3 a examiner dont 1 illisible »
            # ne demandent pas le meme geste.
            pending_count = sum(1 for r in inventory
                                if r['status'] == 'pending_review' and r['retrait_possible'])
            invalides_count = sum(1 for r in inventory if not r['retrait_possible'])

        finally:
            conn_inv.close()

        # ══ E-187 : LE VERDICT, LA MOITIE QU'E-183 AVAIT LAISSEE ═════════════
        #
        # E-183 a corrige l'ETAT PERSISTE — plus rien n'est efface sur une
        # lecture ratee. Il n'a PAS corrige le verdict : cette route rendait
        # encore `success: True` inconditionnellement, avec un inventaire ancien
        # et aucun champ disant que rien n'avait ete lu. L'appelant recevait donc
        # une liste de comptes correcte, et croyait qu'elle venait de la machine.
        #
        # C'est l'INVERSE exact d'E-90, ou le verdict avait ete corrige et pas
        # l'etat persiste. La classe a deux moities ; les deux comptent.
        #
        # `lectures` nomme chaque source separement plutot que de rendre un seul
        # booleen : « je n'ai pas lu les comptes » et « j'ai lu les comptes mais
        # pas les cles » ne se corrigent pas de la meme facon, et une interface
        # qui ne recoit qu'un `false` ne peut pas le dire a l'exploitant.
        lectures = {
            'comptes': bool(scan_concluant),
            'cles_root': bool(dump_root_ok),
            'cles_utilisateur': bool(dump_user_ok),
        }
        concluant = scan_concluant and cles_lues
        reponse = {
            'success': bool(concluant),
            'concluant': bool(concluant),
            'lectures': lectures,
            'machine_id': m['id'],
            'machine_name': m['name'],
            'users': inventory,
            'pending_count': pending_count,
            # Toujours present, meme a zero : un ecran ne peut pas distinguer
            # « aucune ligne illisible » d'un champ absent.
            'invalides_count': invalides_count,
        }
        if not concluant:
            manquantes = [nom for nom, ok in lectures.items() if not ok]
            reponse['message'] = (
                "Scan non concluant : " + ", ".join(manquantes) +
                " n'a pas pu etre lu. L'inventaire affiche est celui du dernier "
                "scan abouti, il n'a pas ete modifie."
            )
        return jsonify(reponse)
    except Exception as e:
        logger.error("scan_server_users(%s): %s", machine_id, e)
        return erreur_interne(e)


@bp.route('/sshd_allow_user', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def sshd_allow_user():
    """Patche sshd_config pour ajouter un username a AllowUsers.

    Endpoint manuel utilise depuis /adm/server_users.php quand un user a
    une cle SSH deposee mais ne peut pas se connecter (sshd refuse car
    AllowUsers ne le liste pas).

    Body JSON :
        machine_id (int)  : id du serveur
        username   (str)  : user a ajouter dans AllowUsers

    Garde-fous (helper _ensure_sshd_allows_user) :
    - Idempotent : skip si username deja dans AllowUsers
    - Skip si AllowUsers absent du sshd_config (rien a patcher)
    - Backup .bak.rw avant modification
    - Validation `sshd -t` apres patch
    - Rollback complet (restore backup + reload) si une etape rate

    Audit log entry par appel.
    """
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    username = (_texte(data.get('username'))).strip()
    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    if not _validate_username(username):
        return jsonify({'success': False, 'message': 'username invalide'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, ip, port, user, password, root_password, "
            "service_account_deployed FROM machines WHERE id = %s",
            (int(machine_id),))
        m = cur.fetchone()
    finally:
        conn.close()

    if not m:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    ssh_pass = server_decrypt_password(m['password'])
    root_pass = server_decrypt_password(m.get('root_password') or '')
    user_id, _ = get_current_user()

    try:
        with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                         service_account=m.get('service_account_deployed', False)) as client:
            modified, atteste, msg = _ensure_sshd_allows_user(client, root_pass, username, logger)

        from audit_chain import journalise
        journalise(user_id, f"[ssh] sshd_allow_user '{username}' sur {m['name']} : {msg[:200]}")

        # E-214 : le verdict suit l'EFFET, pas le geste. L'ancienne version
        # rendait `success: True` quoi qu'ait dit le helper — y compris apres un
        # retour arriere. Les deux champs sont TOUJOURS presents : `modified` dit
        # si le fichier a change, `atteste` si `sshd -T` le confirme, et ils
        # peuvent diverger.
        return jsonify({
            'success': atteste,
            'modified': modified,
            'atteste': atteste,
            'message': f"{m['name']}: {msg}",
        })
    except Exception as e:
        logger.error("sshd_allow_user(%s, %s): %s", machine_id, username, e)
        return jsonify({'success': False, 'message': f'Erreur SSH : {_raison_publique(e)}'}), 500


@bp.route('/server_user_keys', methods=['GET'])
@require_api_key
@require_role(2)  # Audit 2026-11-24, FRT-4
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-4
@require_machine_access
@threaded_route
def server_user_keys():
    """Liste les cles SSH inventoriees pour un user d'un serveur.

    Query params :
        machine_id (int)  : id du serveur (required)
        username   (str)  : username dont on veut les cles (required)

    Response :
        {success, keys: [{type, fingerprint, comment, is_platform,
                          owner_name, owner_id, first_seen_at, last_seen_at}]}

    Le cross-reference cherche dans `user_ssh_keys` (les cles publiques de
    chaque compte RootWarden, plusieurs par compte depuis la migration 067) un
    fingerprint match -> identifie « qui a depose cette cle », et LAQUELLE de
    ses cles (`owner_key_label`).
    """
    machine_id = request.args.get('machine_id', type=int)
    username = (request.args.get('username') or '').strip()
    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    # Une lecture : la forme sure du nom suffit, comme pour les retraits.
    if not nom_sur_pour_retrait(username):
        return jsonify({'success': False, 'message': 'username invalide'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)

        # 1. Cles inventoriees pour cette machine + user
        cur.execute("""
            SELECT key_type, fingerprint_sha256, comment, is_platform_key,
                   first_seen_at, last_seen_at
            FROM server_user_ssh_keys
            WHERE machine_id = %s AND username = %s
            ORDER BY is_platform_key DESC, first_seen_at ASC
        """, (machine_id, username))
        rows = cur.fetchall()

        # 2. Cross-reference avec les cles des comptes RootWarden pour ownership
        # (toutes leurs cles : un compte peut en avoir plusieurs).
        cur.execute("SELECT u.id, u.name, k.libelle, k.cle FROM user_ssh_keys k "
                    "JOIN users u ON u.id = k.user_id WHERE u.active = 1")
        rw_fp_map = {}  # {fingerprint: (id, name, libelle)}
        for u in cur.fetchall():
            parsed = _parse_ssh_key_line(u['cle'])
            if parsed:
                rw_fp_map[parsed['fingerprint']] = (u['id'], u['name'], u['libelle'])

        keys = []
        for r in rows:
            fp = r['fingerprint_sha256']
            owner_id, owner_name, owner_label = (None, None, None)
            if fp in rw_fp_map:
                owner_id, owner_name, owner_label = rw_fp_map[fp]
            keys.append({
                'type': r['key_type'],
                'fingerprint': f"SHA256:{fp}",
                'comment': r['comment'],
                'is_platform': bool(r['is_platform_key']),
                'owner_id': owner_id,
                'owner_name': owner_name,
                'owner_key_label': owner_label,
                'first_seen_at': str(r['first_seen_at']) if r['first_seen_at'] else None,
                'last_seen_at': str(r['last_seen_at']) if r['last_seen_at'] else None,
            })

        return jsonify({'success': True, 'keys': keys, 'count': len(keys)})
    except Exception as e:
        logger.error("server_user_keys(%s, %s): %s", machine_id, username, e)
        return erreur_interne(e)
    finally:
        conn.close()


# Ce que chaque code des deux scripts ci-dessous veut dire pour l'operateur.
_MOTIFS_RETRAIT_CLES = {
    1: "Aucun fichier authorized_keys pour ce compte - rien n'a ete retire",
    2: "Aucune des cles visees n'a ete trouvee - le fichier est INTACT",
    3: "Le fichier n'est pas vide apres le vidage - rien ne garantit le retrait",
    4: "Ecriture impossible dans le dossier .ssh du compte - le fichier est INTACT",
    5: "Le controle apres ecriture a echoue - le fichier d'origine a ete remis, "
       "aucune cle n'a ete retiree",
    6: "Le controle apres ecriture a echoue et le fichier d'origine n'a pas pu etre remis - "
       "verifiez authorized_keys sur la machine, l'original est garde a cote "
       "(.ssh/.authorized_keys.*)",
}


def _motif_retrait_cles(code, sortie, erreur) -> str:
    """La phrase d'un retrait de cles en echec.

    1 est aussi le code d'une elevation refusee (`_su_exec`) : sans le texte du
    script, on ne dit pas « aucun fichier », on rend ce que la machine a dit.
    """
    brut = (erreur or sortie or f'code {code}').strip()[:200]
    if code == 1 and 'no authorized_keys for' not in brut:
        return f"Suppression echouee : {brut}"
    return _MOTIFS_RETRAIT_CLES.get(code) or f"Suppression echouee : {brut}"


def _script_retrait_par_empreintes(username, empreintes):
    """Commande root qui retire d'`authorized_keys` les lignes dont l'empreinte figure dans `empreintes`.

    ══ SOUS L'IDENTITE DU COMPTE (audit 2026-11-24, SEC-PY-1) ════════════════

    Le script s'execute avec les droits de `username`, pas ceux de root. En
    root, un `~/.ssh` lie a `/root/.ssh` faisait reecrire les cles de ROOT
    (`mv "$tmp" "$ak"`) puis les donnait au compte (`chown`) : le compte
    devenait root. Avec ses droits, un lien ne mene qu'ou il pouvait deja
    ecrire — aucune verification prealable, donc aucune course.

    ══ POURQUOI CE HELPER EXISTE (E-215) ════════════════════════════════════

    Ce script etait le corps de `server_user_remove_key`. Sa voisine
    `remove_user_keys` faisait le MEME geste par `sed -i '/rootwarden/d'` : une
    selection par SOUS-CHAINE, sur un fichier qui accorde des acces.

    On REMONTE l'implementation prudente au lieu d'en ecrire une seconde. Une
    regle appliquee ailleurs se remonte de la ; elle ne se recalcule pas.

    ══ CE QU'IL GARANTIT ════════════════════════════════════════════════════

    - la selection se fait sur l'EMPREINTE SHA256 recalculee ligne par ligne
      (`ssh-keygen -lf`), jamais sur le texte du commentaire ;
    - une sauvegarde est posee AVANT toute reecriture, et RETIREE une fois la
      reecriture CONTROLEE ;
    - les lignes conservees sont recopiees A L'OCTET : `printf '%s\\n'`, jamais
      `echo`. Celui de dash interprete `\\c` et `\\n` : un commentaire
      `corp\\charles` coupait la ligne, la suivante s'y collait, et la cle de
      plateforme pouvait disparaitre sous un « retiree » ;
    - le resultat est RELU apres ecriture : les cles restantes sont exactement
      celles d'avant moins les visees, donc celle de la plateforme aussi.
      Sinon le fichier d'origine est remis ;
    - les commentaires du fichier sont preserves ;
    - le code de sortie DISTINGUE les etats (`_MOTIFS_RETRAIT_CLES`) :
        0  au moins une cle retiree, resultat controle
        1  pas de fichier `authorized_keys`
        2  aucune des empreintes visees n'a ete trouvee (fichier INTACT)
        4  ecriture impossible (fichier INTACT)
        5  controle en echec, fichier d'origine remis
        6  controle en echec, fichier d'origine NON remis (sauvegarde gardee)

    `empreintes` est une liste : un seul appelant en passe une, l'autre en passe
    plusieurs. La comparaison reste une EGALITE EXACTE, jamais une inclusion.
    """
    user_q = shlex.quote(username)
    liste = ' '.join(shlex.quote(e) for e in empreintes)
    script = f"""
set -e
home=$(getent passwd {user_q} | cut -d: -f6)
ak="$home/.ssh/authorized_keys"
if [ ! -f "$ak" ]; then
    echo "no authorized_keys for" {user_q} >&2
    exit 1
fi
# Une empreinte par cle lisible du fichier, dans l'ordre.
empreintes() {{
    while IFS= read -r l || [ -n "$l" ]; do
        case "$l" in ''|\\#*) continue;; esac
        f=$(printf '%s\\n' "$l" | ssh-keygen -lf - 2>/dev/null | awk '{{print $2}}' | sed 's/^SHA256://')
        [ -z "$f" ] || printf '%s\\n' "$f"
    done < "$1"
}}
visee() {{
    for c in {liste}; do
        [ "$1" != "$c" ] || return 0
    done
    return 1
}}
lignes() {{ LC_ALL=C grep -c . "$1" || :; }}
ecriture_impossible() {{ echo "ecriture impossible dans $home/.ssh" >&2; exit 4; }}
# Dans `.ssh`, pas dans /tmp : le remplacement est un renommage, donc atomique.
tmp=''; sauve=''
trap 'rm -f "$tmp" "$sauve"' EXIT
tmp=$(mktemp "$home/.ssh/.authorized_keys.XXXXXX") || ecriture_impossible
sauve=$(mktemp "$home/.ssh/.authorized_keys.XXXXXX") || ecriture_impossible
cat "$ak" > "$sauve" || ecriture_impossible
attendu=$(empreintes "$sauve" | while IFS= read -r f; do visee "$f" || printf '%s\\n' "$f"; done)
removed=0
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    fp=''
    case "$line" in
        \\#*) ;;
        *) fp=$(printf '%s\\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{{print $2}}' | sed 's/^SHA256://') ;;
    esac
    if [ -n "$fp" ] && visee "$fp"; then
        removed=$((removed + 1))
    else
        printf '%s\\n' "$line" >> "$tmp" || ecriture_impossible
    fi
done < "$sauve"
if [ "$removed" -eq 0 ]; then
    echo "fingerprint not found" >&2
    exit 2
fi
restantes=$(( $(lignes "$sauve") - removed ))
mv -f "$tmp" "$ak" || ecriture_impossible
if [ "$(empreintes "$ak")" != "$attendu" ] || [ "$(lignes "$ak")" -ne "$restantes" ]; then
    if mv -f "$sauve" "$ak"; then
        echo "controle apres ecriture en echec, fichier d'origine remis" >&2
        exit 5
    fi
    trap - EXIT
    echo "controle apres ecriture en echec, fichier d'origine garde dans $sauve" >&2
    exit 6
fi
echo "removed=$removed"
"""
    return en_tant_que(username, script)


def _script_vidage_complet(username):
    """Commande root qui VIDE `authorized_keys`, avec la meme prudence que le retrait cible.

    Sous l'identite du compte, pour la meme raison que
    `_script_retrait_par_empreintes` (SEC-PY-1) : en root, `printf '' > "$ak"`
    a travers `~/.ssh -> /root/.ssh` vidait les cles de root.

    Meme exigences que `_script_retrait_par_empreintes` : sauvegarde avant, code
    de sortie qui distingue, et une VERIFICATION que le fichier est bien vide
    apres coup. `printf '' >` seul ne prouvait rien — son retour n'etait meme pas
    lu.

        0  fichier vide, verifie
        1  pas de fichier `authorized_keys`
        3  le fichier n'est PAS vide apres l'operation
        4  ecriture impossible (fichier INTACT)
    """
    user_q = shlex.quote(username)
    script = f"""
set -e
home=$(getent passwd {user_q} | cut -d: -f6)
ak="$home/.ssh/authorized_keys"
if [ ! -f "$ak" ]; then
    echo "no authorized_keys for" {user_q} >&2
    exit 1
fi
avant=$(grep -c . "$ak" 2>/dev/null || echo 0)
cp -a "$ak" "$ak.bak.rw" || {{ echo "sauvegarde impossible" >&2; exit 4; }}
printf '' > "$ak" || {{ echo "ecriture impossible" >&2; exit 4; }}
if [ -s "$ak" ]; then
    echo "authorized_keys non vide apres vidage" >&2
    exit 3
fi
echo "removed=$avant"
"""
    return en_tant_que(username, script)


@bp.route('/server_user_remove_key', methods=['POST'])
@require_api_key
@require_role(2)
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def server_user_remove_key():
    """Supprime UNE cle SSH precise du authorized_keys d'un user distant.

    Body JSON :
        machine_id (int)              : id du serveur (required)
        username   (str)              : compte distant (required)
        fingerprint_sha256 (str)      : fingerprint de la cle a virer (required)
        force (bool)                  : si true, autorise la suppression de la
                                        cle plateforme (par defaut bloquee)

    Side effects :
        - SSH (en root) -> reecrit ~/.ssh/authorized_keys sans la ligne ciblee
        - DELETE de la row dans server_user_ssh_keys
        - Audit log via user_logs
    """
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    username = (_texte(data.get('username'))).strip()
    fingerprint = (_texte(data.get('fingerprint_sha256'))).strip()
    # Strip eventuel prefixe "SHA256:" envoye par le frontend
    if fingerprint.startswith('SHA256:'):
        fingerprint = fingerprint[len('SHA256:'):]
    # Audit n°2 (classe de L1-16) : `bool("false")` vaut vrai. Seul le
    # booleen JSON `true` leve la protection de la cle plateforme.
    force = data.get('force') is True

    if not machine_id or not username or not fingerprint:
        return jsonify({'success': False, 'message': 'machine_id, username et fingerprint_sha256 requis'}), 400
    if not nom_sur_pour_retrait(username):
        return jsonify({'success': False, 'message': 'username invalide'}), 400
    if not re.fullmatch(r'^[A-Za-z0-9+/]{40,64}$', fingerprint):
        return jsonify({'success': False, 'message': 'fingerprint invalide'}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            "SELECT id, name, ip, port, user, password, root_password, "
            "service_account_deployed FROM machines WHERE id = %s",
            (int(machine_id),))
        m = cur.fetchone()
        if not m:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        # Verifie que la cle existe en BDD pour ce user/machine
        cur.execute(
            "SELECT key_type, comment, is_platform_key FROM server_user_ssh_keys "
            "WHERE machine_id = %s AND username = %s AND fingerprint_sha256 = %s",
            (int(machine_id), username, fingerprint))
        key_row = cur.fetchone()
        if not key_row:
            return jsonify({
                'success': False,
                'message': 'Cle non trouvee en inventaire - relance un scan'
            }), 404

        # Garde-fou : ne pas se locker hors du serveur en supprimant la cle
        # plateforme RootWarden, sauf si force=True explicite.
        if key_row.get('is_platform_key') and not force:
            return jsonify({
                'success': False,
                'message': "Suppression bloquee : c'est la cle plateforme RootWarden. "
                           "Utilise --force si tu veux vraiment te locker hors du serveur."
            }), 400
    finally:
        conn.close()

    ssh_pass = server_decrypt_password(m['password'])
    root_pass = server_decrypt_password(m.get('root_password') or '')
    # E-215 : le script vit desormais dans `_script_retrait_par_empreintes`,
    # partage avec `remove_user_keys`. Comportement inchange ici : une seule
    # empreinte visee, comparaison par egalite exacte, memes codes de sortie.
    remove_script = _script_retrait_par_empreintes(username, [fingerprint])

    user_id, _ = get_current_user()
    try:
        with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                         service_account=m.get('service_account_deployed', False)) as client:
            out, err_out, code = execute_as_root(client, remove_script, root_pass,
                                                  logger=logger, timeout=30)
            if code != 0:
                logger.warning("server_user_remove_key(%s,%s): exit=%s err=%s",
                               machine_id, username, code, (err_out or '')[:300])
                return jsonify({
                    'success': False,
                    'code': code,
                    'message': _motif_retrait_cles(code, out, err_out),
                }), 500

        # Cleanup BDD. La cle n'est DEJA plus sur la machine : un echec ici n'est
        # pas un echec SSH, et le dire ferait recommencer un geste deja fait.
        try:
            conn = get_db_connection()
            try:
                cur = conn.cursor()
                cur.execute(
                    "DELETE FROM server_user_ssh_keys WHERE machine_id = %s "
                    "AND username = %s AND fingerprint_sha256 = %s",
                    (int(machine_id), username, fingerprint))
                # Audit log RGPD-friendly (action utilisateur tracee), CHAINE.
                # La connexion est PASSEE : la ligne d'audit et le DELETE ci-dessus
                # valident ensemble. Sans ca, une panne entre les deux laisserait une
                # cle retiree sans trace, ou une trace sans retrait.
                from audit_chain import journalise
                journalise(user_id,
                           f"[ssh-keys] retire fingerprint {fingerprint[:16]}... "
                           f"de {username}@{m['name']} (type={key_row['key_type']})",
                           conn=conn)
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            logger.error("server_user_remove_key(%s, %s, %s): cle retiree, trace impossible : %s",
                         machine_id, username, fingerprint, e)
            return jsonify({
                'success': False, 'retiree': True,
                'message': f"La cle a bien ete retiree de {username}@{m['name']}, mais ce retrait n'a pas "
                           "pu etre inscrit au journal d'audit ni a l'inventaire. Relancez un scan de "
                           "ce serveur, et signalez l'absence de trace.",
            }), 500

        return jsonify({
            'success': True,
            'message': f"Cle SSH supprimee de {username}@{m['name']}",
            'fingerprint': fingerprint,
        })
    except Exception as e:
        logger.error("server_user_remove_key(%s, %s, %s): %s", machine_id, username, fingerprint, e)
        return jsonify({'success': False, 'message': f'Erreur SSH : {_raison_publique(e)}'}), 500


@bp.route('/remove_user_keys', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : suppression de toutes les cles d'un user reservee admin
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def remove_user_keys():
    """Retire les cles SSH d'un utilisateur distant. Corps : {machine_id, username, mode, force}.

    ══ E-215 : CETTE ROUTE FAISAIT SANS GARDE CE QUE SA VOISINE BLOQUE ══════

    `server_user_remove_key`, 150 lignes plus haut, REFUSE de retirer la cle de
    plateforme sans `force` — son message dit « te locker hors du serveur ».
    Celle-ci le faisait sans garde, sans confirmation, et **sans lire son code de
    sortie** : les deux branches jetaient le retour d'`execute_as_root` et
    rendaient `success: True`. Le `; echo OK` du second mode forcait meme le code
    a zero, si bien qu'un lecteur futur n'aurait rien pu en tirer.

    C'etait E-192 revenu sur une REVOCATION D'ACCES : une fausse attestation, et
    personne ne rouvre un dossier de conformite clos.

    ══ TROIS CHANGEMENTS, ET LE PREMIER EST LE PLUS IMPORTANT ══════════════

    1. **la selection se fait par EMPREINTE, plus par sous-chaine.** Le mode
       cible faisait `sed -i '/rootwarden/d'` — plus large que sa propre
       docstring, qui annoncait `@rootwarden` ou `rootwarden-platform`. Mesure
       sur trois cles reelles : le `sed` en retirait DEUX, dont une cle
       PERSONNELLE commentee `backup-from-rootwarden-host` ; le retrait par
       empreinte en retire UNE, la bonne ;
    2. **la cle de plateforme est protegee comme chez la voisine** : refus sans
       `force`, meme motif et meme formulation. Cela vaut pour les deux modes —
       le mode cible ne vise QUE cette cle, donc il l'exige toujours ;
    3. **le code de sortie est lu**, et il distingue : rien a retirer n'est pas
       une reussite, et un fichier non vide apres vidage non plus.

    ══ LA VERIFICATION SEULE AURAIT ARME LE PIEGE ══════════════════════════

    Aujourd'hui la route peut echouer en silence, et cette non-fiabilite est —
    par accident — ce qui limite les degats. Lui faire lire son code de retour
    rend le geste EFFECTIF A CHAQUE FOIS, y compris quand il retire la cle de
    plateforme. **La garde et la verification sont donc dans le meme commit** :
    un correctif qui rend un chemin possible doit regarder ce qu'il rend
    irreversible sur ce meme chemin.
    """
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    username = (_texte(data.get('username'))).strip()
    mode = data.get('mode', 'all')  # 'all' ou 'rootwarden_only'
    # Audit n°2 (classe de L1-16) : `bool("false")` vaut vrai. Seul le
    # booleen JSON `true` leve la protection de la cle plateforme.
    force = data.get('force') is True

    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    if not nom_sur_pour_retrait(username):
        return jsonify({'success': False, 'message': 'Nom utilisateur invalide (caracteres interdits)'}), 400
    if mode not in ('all', 'rootwarden_only'):
        return jsonify({'success': False, 'message': "mode doit valoir 'all' ou 'rootwarden_only'"}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password, root_password, "
                    "service_account_deployed FROM machines WHERE id = %s", (int(machine_id),))
        m = cur.fetchone()
        if not m:
            return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

        # Les empreintes de plateforme connues pour ce couple machine/compte.
        # Meme source que `server_user_remove_key` : l'inventaire, alimente par
        # le scan. On ne DEVINE pas une cle de plateforme depuis un commentaire.
        cur.execute("SELECT fingerprint_sha256 FROM server_user_ssh_keys "
                    "WHERE machine_id = %s AND username = %s AND is_platform_key = 1",
                    (int(machine_id), username))
        empreintes_plateforme = [r['fingerprint_sha256'] for r in cur.fetchall()]
    finally:
        conn.close()

    # ── La garde de la cle de plateforme, reprise TELLE QUELLE de la voisine ──
    if empreintes_plateforme and not force:
        return jsonify({
            'success': False,
            'platform_key_protegee': True,
            'message': "Suppression bloquee : la cle plateforme RootWarden est parmi les cles "
                       "visees. Utilise --force si tu veux vraiment te locker hors du serveur."
        }), 400

    if mode == 'rootwarden_only' and not empreintes_plateforme:
        # Ni sous-chaine, ni supposition : sans inventaire on ne sait pas QUOI
        # retirer, et le dire vaut mieux que balayer au motif.
        return jsonify({
            'success': False,
            'message': "Aucune cle plateforme en inventaire pour ce compte - relance un scan"
        }), 404

    ssh_pass = server_decrypt_password(m['password'])
    root_pass = server_decrypt_password(m.get('root_password') or '')
    if mode == 'all':
        script = _script_vidage_complet(username)
    else:
        script = _script_retrait_par_empreintes(username, empreintes_plateforme)

    user_id, _ = get_current_user()
    try:
        with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger,
                         service_account=m.get('service_account_deployed', False)) as client:
            out, err_out, code = execute_as_root(client, script, root_pass,
                                                 logger=logger, timeout=60)
    except Exception as e:
        logger.error("[remove_user_keys] %s : %s", m['name'], e)
        return jsonify({'success': False, 'message': f'Erreur SSH : {_raison_publique(e)}'}), 500

    # ── LE CODE DE SORTIE EST LU, ET IL DISTINGUE ────────────────────────────
    if code != 0:
        logger.warning("remove_user_keys(%s,%s) mode=%s : exit=%s err=%s",
                       machine_id, username, mode, code, (err_out or '')[:200])
        return jsonify({
            'success': False,
            'code': code,
            'message': _motif_retrait_cles(code, out, err_out),
        }), 500

    retirees = None
    for ligne in (out or '').splitlines():
        if ligne.startswith('removed='):
            try:
                retirees = int(ligne.split('=', 1)[1].strip())
            except ValueError:
                pass

    from audit_chain import journalise
    journalise(user_id, f"[ssh-keys] remove_user_keys mode={mode} force={force} "
                        f"sur {username}@{m['name']} : {retirees} cle(s) retiree(s)")

    return jsonify({
        'success': True,
        'mode': mode,
        # Toujours present : `null` dit « le compte n'a pas ete rendu », pas zero.
        'cles_retirees': retirees,
        'message': f"{retirees} cle(s) retiree(s) pour '{username}' sur {m['name']}",
    })


@bp.route('/delete_remote_user', methods=['POST'])
@require_api_key
@require_role(2)  # Patch A01 : userdel distant irreversible reserve admin
@require_permission('can_manage_remote_users')  # Audit 2026-11-24, FRT-1
@require_machine_access
@threaded_route
def delete_remote_user():
    """
    Supprime un utilisateur Linux sur un serveur distant (userdel).
    ATTENTION : action irreversible.
    Body JSON : {machine_id, username, remove_home: bool}
    """
    data = request.get_json(silent=True) or {}
    machine_id = data.get('machine_id')
    username = (_texte(data.get('username'))).strip()
    remove_home = data.get('remove_home', False)

    if not machine_id or not username:
        return jsonify({'success': False, 'message': 'machine_id et username requis'}), 400
    if not nom_sur_pour_retrait(username):
        return jsonify({'success': False, 'message': 'Nom utilisateur invalide (caracteres interdits)'}), 400

    # Protection : ne jamais supprimer root ou l'utilisateur SSH de connexion
    protected = {'root', 'nobody', 'daemon', 'bin', 'sys', 'www-data'}
    if username in protected:
        return jsonify({'success': False, 'message': f"'{username}' est un utilisateur systeme protege"}), 400

    conn = get_db_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, ip, port, user, password, root_password, service_account_deployed FROM machines WHERE id = %s", (int(machine_id),))
        m = cur.fetchone()
    finally:
        conn.close()

    if not m:
        return jsonify({'success': False, 'message': 'Machine introuvable'}), 404

    # Protection : ne pas supprimer l'utilisateur SSH de connexion
    if username == m['user']:
        return jsonify({'success': False, 'message': f"'{username}' est l'utilisateur SSH de connexion - suppression interdite"}), 400

    # La garde ci-dessus protege `machines.user`. Elle ne suffit pas : sur une
    # machine deployee par compte de service, ce n'est PAS ce compte-la qui
    # ouvre la session.
    #
    # Mesure du 2026-08-27 sur le parc : `srv-prod` porte
    # `user = 'user'`, `service_account_deployed = 1`, et AUCUN mot de passe
    # stocke. Sa seule voie d'acces reelle est donc le compte de service — que
    # rien n'empechait de supprimer. Un `userdel` dessus verrouille la machine
    # DEFINITIVEMENT : plus de mot de passe, plus de cle, plus de compte.
    #
    # Le refus est POSE AVANT TOUTE SESSION SSH : rien n'est joint, rien n'est
    # tente. Et il ne depend d'aucune approbation — `gate()` contourne pour
    # `role >= 3`, donc un frein qui en dependrait serait inerte precisement
    # pour les comptes qui peuvent appeler cette route.
    #
    # Le nom vient de `Config.NOM_COMPTE_SERVICE`, partage avec l'authentification. Le
    # recopier ici ferait deux valeurs qui divergeraient — c'est le motif qui a
    # coute E-195, E-196 et E-197 le meme jour.
    # ══ COMMENT EPROUVER CETTE ROUTE — ET COMMENT JE M'Y SUIS PRIS DE TRAVERS
    #
    # Le 2026-08-27, une sonde de verification a appele cette route sur des
    # chemins qu'elle CROYAIT etre des refus. Son commentaire disait « aucun nom
    # valide n'a ete essaye ». C'etait une CROYANCE sur le comportement du
    # garde, pas une mesure. Resultat :
    #   - `userdel -f rootwarden` execute en root sur Test-Server-Debian
    #     (le compte n'existait pas : code 6, aucun degat — par chance) ;
    #   - un `client.connect()` emis vers `srv-prod`, LA PRODUCTION, que la
    #     regle du chantier interdit de joindre. L'authentification n'a pas
    #     abouti — par chance encore, pas par precaution.
    #
    # LA CAUSE : `_validate_username` de CE fichier (`:215`) accepte `..`, donc
    # le nom que la sonde croyait refuse traversait tous les gardes.
    #
    # LE MOTIF SUR EST DE RETIRER LA CIBLE, PAS DE RENFORCER LE GARDE :
    # eprouver cette route se fait avec un `machine_id` VALIDE MAIS INEXISTANT,
    # qui ne peut produire qu'un 404 — jamais avec une machine reelle, meme sur
    # un chemin qu'on croit refuse. Un garde-fou de sonde doit etre une
    # propriete MESUREE, pas une croyance sur ce qu'on sonde.
    #
    # ══ P5 : NE PAS SUPPRIMER LA SEULE VOIE D'ACCES QUI RESTE ════════════════
    if m.get('service_account_deployed') and username == Config.NOM_COMPTE_SERVICE:
        return jsonify({
            'success': False,
            'message': (f"'{username}' est le compte de service par lequel RootWarden "
                        f"accede a {m['name']} — le supprimer verrouillerait la machine. "
                        f"Suppression interdite."),
        }), 400

    # Approbation 4-eyes : suppression d'utilisateur distant = action destructive.
    # Si activee, exige l'aval d'un 2e admin avant execution (store-and-replay).
    #
    # ECHEC FERME (audit 2026-11-24, FRT-11) : la porte s'ouvrait sur toute
    # exception et le `userdel` partait sans second regard. Elle refuse
    # desormais. Sans base, l'authentification refuse deja : rien n'est perdu.
    from approvals import gate
    try:
        _uid, _role = get_current_user()
        _ap = gate('delete_remote_user', int(machine_id), username,
                   {'username': username, 'remove_home': bool(remove_home)}, _uid, role=_role)
    except Exception as _e:
        logger.error("approval gate (delete_remote_user) en echec : suppression REFUSEE : %s", _e)
        return jsonify({'success': False,
                        'message': ("Suppression refusee : la verification d'approbation a "
                                    "echoue.")}), 503
    if _ap is not None:
        msg = ("Demande d'approbation creee : un 2e administrateur doit valider avant suppression."
               if _ap['status'] == 'created'
               else "Action deja en attente d'approbation par un 2e administrateur.")
        return jsonify({'success': False, 'pending_approval': True,
                        'request_id': _ap['id'], 'message': msg}), 202

    ssh_pass = server_decrypt_password(m['password'])
    root_pass = server_decrypt_password(m['root_password'])

    try:
        with ssh_session(m['ip'], m['port'], m['user'], ssh_pass, logger=logger, service_account=m.get('service_account_deployed', False)) as client:
            # Flags :
            #   -r : supprime le home directory + mail spool
            #   -f : force meme si l'user est connecte, meme si le group primaire
            #        porte le meme nom. On l'active par defaut : sans lui,
            #        un processus actif fait echouer userdel alors que dans
            #        99% des cas l'admin veut vraiment degager l'user.
            flags = ['-f']
            if remove_home:
                flags.append('-r')
            flag_str = ' '.join(flags)
            # Chemin absolu : su -c n'a pas /usr/sbin dans le PATH.
            # `--` (audit n°2, L1-15) : un nom ne peut plus etre lu comme une option.
            cmd = f"/usr/sbin/userdel {flag_str} -- {shlex.quote(username)} 2>&1"
            output, _, exit_code = execute_as_root(client, cmd, root_pass, logger=logger)
            output_str = output if isinstance(output, str) else str(output)

            # ══ LE VERDICT EXIGE UNE REPONSE, PAS UN ECHEC (audit n°2, L1-05) ══
            #
            # Le verdict etait « `id <user>` sort != 0 » — lance EN ROOT. Si
            # l'elevation echouait (mot de passe root change, sudo retire),
            # `id` ne tournait pas, sortait != 0, et la route repondait
            # `success: true` et nettoyait l'inventaire alors que le compte
            # existait toujours.
            #
            # La verification rend desormais l'un de DEUX marqueurs, et seul
            # `__RW_ABSENT__` (avec un code 0) vaut suppression. Un code non
            # nul, ou aucun marqueur, c'est « on ne sait pas » : un echec, sans
            # toucher a l'inventaire. `id -u` est juge par son CODE, jamais par
            # son message (qui depend de la langue : bug v1.19.x).
            check, _check_err, check_exit = execute_as_root(
                client,
                f"if id -u -- {shlex.quote(username)} >/dev/null 2>&1; "
                f"then echo __RW_PRESENT__; else echo __RW_ABSENT__; fi",
                root_pass, timeout=5)
            lignes_check = [ligne.strip() for ligne in (check or '').splitlines()]
            verifie = check_exit == 0 and (
                '__RW_ABSENT__' in lignes_check) != ('__RW_PRESENT__' in lignes_check)
            user_gone = verifie and '__RW_ABSENT__' in lignes_check
            deja_absent = user_gone and (
                'no such user' in output_str.lower() or str(exit_code) == '6')

            # Journal des commandes (trail bastion)
            try:
                from command_logger import log_command
                _luid, _ = get_current_user()
                log_command(machine_id, _luid, cmd, context='delete_user',
                            success=bool(user_gone),
                            detail=f"remove_home={remove_home}")
            except Exception:
                pass

            if not verifie:
                logger.error("userdel '%s' sur %s : verification impossible (code=%s) - "
                             "inventaire NON modifie", username, m['name'], check_exit)
                return jsonify({
                    'success': False,
                    'message': (f"Suppression de '{username}' NON confirmee : la verification "
                                f"en root n'a pas abouti (elevation refusee ?). Inventaire inchange."),
                })

            if deja_absent:
                _cleanup_user_inventory(machine_id, username)
                return jsonify({'success': True, 'message': f"'{username}' n'existait deja plus - inventaire nettoye"})

            if user_gone:
                if exit_code and int(exit_code) != 0:
                    # Warnings non-fatals : on logue mais on considere la suppression OK.
                    logger.info(
                        "userdel '%s' sur %s : exit=%s warnings mais user absent, OK. output=%s",
                        username, m['name'], exit_code, output_str.strip()[:200])
                _cleanup_user_inventory(machine_id, username)
                logger.info("User '%s' supprime sur %s (remove_home=%s)", username, m['name'], remove_home)
                return jsonify({
                    'success': True,
                    'message': f"Utilisateur '{username}' supprime de {m['name']}",
                    'warnings': output_str.strip() if exit_code else None,
                })

            # user_gone == False : userdel n'a vraiment pas fonctionne.
            logger.warning("userdel '%s' sur %s: user toujours present. exit=%s output=%s",
                           username, m['name'], exit_code, output_str)
            return jsonify({
                'success': False,
                'message': f"'{username}' toujours present apres userdel. Verifie : processus actif (`ps -u {username}`), quotas, NIS/LDAP. Sortie : {output_str.strip()[:300]}"
            })

    except Exception as e:
        logger.error("[delete_remote_user] %s", e)
        return erreur_interne(e)


def _cleanup_user_inventory(machine_id, username):
    """Nettoie server_user_inventory apres suppression confirmee d'un user."""
    try:
        conn = get_db_connection()
        try:
            cur = conn.cursor()
            cur.execute(
                "DELETE FROM server_user_inventory WHERE machine_id = %s AND username = %s",
                (int(machine_id), username))
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        logger.warning("cleanup server_user_inventory (%s/%s) failed: %s",
                       machine_id, username, e)


@bp.route('/machines/credential-status', methods=['GET'])
@require_api_key
@require_permission('can_manage_platform_key')  # Audit 2026-11-24, FRT-4
@threaded_route
def machines_credential_status():
    """Dit, par machine, si le secret stocke DECHIFFRE EN VIDE — sans jamais le rendre.

    ══ POURQUOI CETTE ROUTE EXISTE ═══════════════════════════════════════════

    `(password <> '')` en SQL est FAUX comme predicat de « cette machine a un mot
    de passe ». Les deux portails ne chiffrent pas la chaine vide de la meme
    facon :

        Python  encrypt_password('')          -> ''          (chaine vide)
        PHP     encryptPassword('', false)    -> 'sodium:…'  (56 octets)

    Le formulaire legacy passe `$validate = false` : un mot de passe REELLEMENT
    VIDE saisi la-bas est donc stocke comme un cryptogramme NON VIDE, et
    `(password <> '')` rend VRAI pour une machine qui n'a pas de mot de passe.

    ══ L'ASYMETRIE VAUT POUR LES DEUX COLONNES CHIFFREES ════════════════════

    Elle ne tient a rien de propre a `password` : c'est le chiffrement de la
    chaine vide qui differe. **`root_password` est donc dans le meme cas**, et
    cette route rend les memes trois etats pour elle (`root_*`).

    C'est meme la colonne la plus consequente des deux : c'est celle dont depend
    l'ELEVATION, donc E-218 et E-219, et **c'est la seule que la page de cle de
    plateforme ne peut pas reecrire**. Un seul calcul les sert toutes les deux
    (`_trois_etats`) : deux copies divergeraient, et c'est le motif referme le
    meme jour sur les cinq `_resolve_ssh_creds`.

    Corollaire pour `indetermines` : ses entrees nomment **la colonne** et pas
    seulement la machine — « je n'ai pas su lire un secret » sans dire lequel
    n'apprend rien a un ecran qui en affiche deux.

    Le portage a REFUSE de reimplementer le dechiffrement pour trancher — et il
    a eu raison : *ne jamais recopier une regle de crypto.* Il n'existait
    qu'une issue honnete : que le backend, seul detenteur de la cle, expose le
    predicat DEJA CALCULE. Meme precedent qu'E-168 et INF-003.

    ══ CE QU'ELLE NE REND PAS ═══════════════════════════════════════════════

    Ni le secret, ni sa longueur, ni son cryptogramme, ni le nombre de
    caracteres. Rien qui aide a le deviner : des booleens, et le nom de la
    machine que l'appelant voit deja.

    ══ TROIS ETATS, PAS DEUX — ET C'EST LE COEUR ════════════════════════════

    `server_decrypt_password` rend `""` dans DEUX cas que rien ne distingue :
    le clair est vide, ou le dechiffrement a ECHOUE (fail-closed). Rendre un
    simple booleen « le mot de passe est vide » recopierait cette confusion dans
    l'interface, et un ecran afficherait « pas de mot de passe » pour une
    machine dont la cle a change.

        mot_de_passe_vide = true   le clair est vide, mesure
        mot_de_passe_vide = false  le clair n'est pas vide
        mot_de_passe_vide = null   INDETERMINE : le dechiffrement a echoue

    C'est la lecon d'E-183 puis d'E-194, deja appliquee a
    `/settings/announceable` : une interface doit pouvoir distinguer « c'est
    faux » de « je n'ai pas pu lire ». Les machines indeterminees sont AUSSI
    listees dans `indetermines`, toujours present meme vide.

    ══ ET LE BACKEND, LUI, CONFOND LES DEUX ═════════════════════════════════

    `joignable_selon_le_backend` reproduit EXACTEMENT ce que
    `helpers.resolve_ssh_creds` decidera — echec de dechiffrement compris, donc
    traite comme « pas de mot de passe ». Ce champ n'est pas une redite du
    precedent : quand il vaut `true` alors que `mot_de_passe_vide` vaut `null`,
    l'ecran sait que la decision du backend repose sur le keypair et non sur un
    secret qu'il aurait su lire. **Decrire le comportement, et pas seulement le
    fait, est ce qui evite de reimplementer le comportement.**

    ══ LA GARDE ════════════════════════════════════════════════════════════

    `@require_api_key` seule au niveau du decorateur, et le bornage est FAIT
    DANS LE CORPS, machine par machine, par `check_machine_access`. C'est
    delibere et c'est l'invariant qu'E-211 vient d'etablir : cette route ne
    prend AUCUN `machine_id`, donc `@require_machine_access` n'aurait rien
    trouve a refuser — un garde sans objet. Le perimetre du compte est la vraie
    borne, et elle est ici.
    """
    try:
        conn = get_db_connection()
        cur = conn.cursor(dictionary=True)
        cur.execute("SELECT id, name, password, root_password, "
                    "service_account_deployed, platform_key_deployed "
                    "FROM machines ORDER BY name")
        lignes = cur.fetchall()
        conn.close()
    except Exception as e:
        logger.error("machines/credential-status : lecture BDD : %s", e)
        return jsonify({'success': False, 'message': 'Erreur BDD'}), 500

    machines, indetermines = [], []

    def _trois_etats(secret, machine_id, colonne):
        """Les trois etats d'UNE colonne chiffree. Rend (vide, dechiffrable).

        Un seul calcul pour `password` et `root_password` : la meme asymetrie
        Python/PHP vaut pour les deux, et deux copies divergeraient — c'est le
        motif qu'on vient de refermer sur les cinq `_resolve_ssh_creds`.
        """
        if not secret:
            return True, True
        try:
            return (encryption.decrypt_password(secret) == ''), True
        except Exception:
            # On ne journalise NI le secret NI l'exception telle quelle : un
            # message d'erreur de crypto peut porter des octets du cryptogramme.
            # Seuls l'identifiant de la machine et le nom de colonne sont traces.
            logger.warning("machines/credential-status : dechiffrement impossible "
                           "pour machine_id=%s colonne=%s", machine_id, colonne)
            indetermines.append({'machine_id': machine_id, 'colonne': colonne})
            return None, False

    for row in lignes:
        if not check_machine_access(row['id']):
            continue
        secret = row.get('password') or ''
        root_secret = row.get('root_password') or ''
        vide, dechiffrable = _trois_etats(secret, row['id'], 'password')
        root_vide, root_dechiffrable = _trois_etats(root_secret, row['id'], 'root_password')

        keypair = bool(row.get('service_account_deployed')
                       or row.get('platform_key_deployed'))
        # Reproduit `resolve_ssh_creds` A L'IDENTIQUE : un echec de
        # dechiffrement y devient une chaine vide, donc « pas de mot de passe ».
        mdp_effectif = '' if (vide or not dechiffrable) else 'x'
        machines.append({
            'machine_id': row['id'],
            'nom': row['name'],
            'secret_stocke': bool(secret),
            'mot_de_passe_vide': vide,
            'dechiffrable': dechiffrable,
            # `root_password` : meme prédicat, colonne distincte. C'est celle
            # dont depend l'ELEVATION, donc E-218 et E-219.
            'root_secret_stocke': bool(root_secret),
            'root_password_vide': root_vide,
            'root_dechiffrable': root_dechiffrable,
            'keypair_deploye': keypair,
            'joignable_selon_le_backend': bool(mdp_effectif) or keypair,
        })

    return jsonify({
        'success': True,
        'machines': machines,
        # Toujours present, meme vide — un champ absent se lit « rien a dire ».
        'indetermines': indetermines,
    })

