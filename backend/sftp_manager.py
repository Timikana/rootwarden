"""
sftp_manager.py - Gestion des politiques SFTP/SSH par utilisateur distant.

Genere des fichiers /etc/ssh/sshd_config.d/rootwarden-<user>.conf contenant un
bloc `Match User <user>` qui surcharge la conf sshd globale pour cet utilisateur.

Pattern identique a sudo_manager.py mais avec sshd -t (au lieu de visudo -cf)
comme validation et systemctl reload sshd au lieu d'un mv atomique.

Sequence de deploiement :
    1. Generer le bloc Match User depuis les parametres
    2. Ecrire dans /tmp/rootwarden-sftp-<rand>.tmp
    3. Tester avec sshd -t -f <tmpfile_global> apres avoir cree un sshd_config
       temporaire qui include le fichier (sshd -t ne valide pas un fichier seul,
       il faut le rendre lu via Include - ou plus simple : ecrire dans le repo
       sshd_config.d/ ET tester sshd -t global, en restaurant si KO)
    4. Si OK, systemctl reload sshd. Si reload KO, restaurer et alerter.
    5. Le rollback restaure l'ancien contenu et reload sshd.

Securite :
- Username sanitize via _validate_username() (regle commune `identite_distante`)
- Path traversal bloque par regex sur chroot_dir / working_dir
- sshd -t global avant reload : eviter de bricker SSH du serveur cible
- Chmod 0644 + chown root:root sur sshd_config.d/ (standard sshd)
"""
import re
import secrets
import logging

from ssh_utils import execute_as_root

_log = logging.getLogger(__name__)

# E-198 : les majuscules sont admises (noms DECOUVERTS : `Timikana`,
# `Debian-exim`). Audit n°2, L1-29 : la regle est desormais celle de
# `identite_distante`, dans le meme domaine que `sudo_manager` (ni point, ni
# chiffre en tete, ni `ALL`, ni nom d'alias en majuscules — L1-02).
from identite_distante import nom_sur_pour_retrait, nom_utilisable_dans_sudoers  # noqa: E402
_PATH_RE = re.compile(r'^/[A-Za-z0-9._/-]{1,510}$')

SSHD_CONFIG_D_DIR = '/etc/ssh/sshd_config.d'
FILE_PREFIX = 'rootwarden-'
FILE_SUFFIX = '.conf'


def _validate_username(username: str) -> str:
    username = (username or '').strip()
    if not nom_utilisable_dans_sudoers(username):
        reste = (" - rien ne peut lui etre pose, une politique en place peut etre retiree"
                 if nom_sur_pour_retrait(username) else '')
        raise ValueError(f"Nom d'utilisateur invalide : {username!r}{reste}")
    return username


def _valide_nom_pour_retrait(username: str) -> str:
    """Lire ou RETIRER une politique : la forme sure suffit, meme pour un nom reserve (`DEV`)."""
    username = (username or '').strip()
    if not nom_sur_pour_retrait(username):
        raise ValueError(f"Nom d'utilisateur invalide : {username!r}")
    return username


def _validate_path(path: str, field: str = 'path') -> str:
    """Valide un chemin absolu Unix sans traversal."""
    path = (path or '').strip()
    if not _PATH_RE.fullmatch(path):
        raise ValueError(f"Chemin {field} invalide : {path!r} (doit etre absolu, sans traversal)")
    if '..' in path.split('/'):
        raise ValueError(f"Chemin {field} contient '..' : {path!r}")
    return path


def _target_path(username: str) -> str:
    safe = _valide_nom_pour_retrait(username)
    return f"{SSHD_CONFIG_D_DIR}/{FILE_PREFIX}{safe}{FILE_SUFFIX}"


# ── Rendering du bloc Match User ────────────────────────────────────────────

def render_policy(policy: dict) -> str:
    """Genere le contenu du bloc Match User pour cet utilisateur.

    Format attendu :
        {
            'username': 'sftpuser',
            'sftp_only': True,
            'chroot_dir': '/srv/sftp/sftpuser' (ou None),
            'working_dir': '/upload' (ou None - cd au login pour SFTP),
            'allow_password_auth': False,
            'allow_tcp_forwarding': False,
            'allow_agent_forwarding': False,
            'x11_forwarding': False,
        }

    Retourne le contenu complet du fichier sshd_config.d/.
    """
    username = _validate_username(policy['username'])
    # ══ E-147 : QUATRE REPLIS CONTREDISAIENT LA DOCSTRING DU MEME BLOC ═══
    #
    # La docstring ci-dessus documente la forme attendue : `sftp_only: True`,
    # `allow_password_auth: False`, `allow_tcp_forwarding: False`,
    # `allow_agent_forwarding: False`. Les valeurs par defaut du code etaient
    # l'INVERSE des quatre, toutes vers le permissif.
    #
    # `sftp_only` est la plus grave : a `False`, le bloc ne pose ni
    # `ForceCommand internal-sftp`, ni `PermitTunnel no`, ni `PermitTTY no` —
    # **une cle omise transforme un compte SFTP restreint en compte SHELL**.
    #
    # Les quatre sont donc EXIGEES. `x11_forwarding` garde son repli a `False` :
    # il est deja restrictif et conforme a ce que la docstring annonce.
    #
    # Reserve levee avant d'ecrire : `render_policy` n'a qu'UN appelant
    # (`deploy_policy`), qui n'en a lui-meme qu'UN (`routes/policies.py:411`),
    # et cette route compose ses sept cles a chaque appel. Aucun chemin vivant
    # ne passe de dict partiel.
    _obligatoires = ('sftp_only', 'allow_password_auth',
                     'allow_tcp_forwarding', 'allow_agent_forwarding')
    _absentes = [k for k in _obligatoires if k not in policy]
    if _absentes:
        raise ValueError(
            "cles requises absentes de la politique SFTP : " + ', '.join(_absentes)
            + " — aucune valeur permissive n'est supposee")

    sftp_only = bool(policy.get('sftp_only', False))
    chroot_dir = policy.get('chroot_dir')
    # ⛔ LA GARDE DE `working_dir` EST ICI PARCE QU'ELLE DOIT DOMINER LES DEUX
    #    BRANCHES, ET ELLE N'EN GOUVERNAIT QU'UNE.
    #
    #    `_validate_path` etait appele dans la branche `elif working_dir:`, qui
    #    n'ecrit qu'un COMMENTAIRE (« informatif - non applique »). La branche
    #    `if sftp_only:` interpole la MEME valeur dans une DIRECTIVE VIVANTE :
    #
    #        "    ForceCommand internal-sftp" + f" -d {working_dir}"
    #
    #    et elle n'avait aucune garde. La valeur arrive brute de la requete
    #    (`routes/policies.py`, `data.get('working_dir') or None`), part dans
    #    `/etc/ssh/sshd_config.d/rootwarden-<user>.conf` (chown root) et est
    #    chargee par sshd.
    #
    #    > La garde existait, elle mordait, et elle etait au MAUVAIS ENDROIT.
    #    > Ce n'est pas une garde faible : c'est un APPEL ABSENT — et c'est
    #    > pourquoi les deux durcissements successifs de `_validate_path` (le
    #    > `fullmatch` qui ferme le saut de ligne final, puis la garde de
    #    > segments sur `'..'`) n'atteignaient NI L'UN NI L'AUTRE ce chemin.
    #
    #    Et `sshd -t` ne rattrape pas : une directive injectee est
    #    syntaxiquement valide. La valeur est en outre PERSISTEE.
    #
    #    Mesure du 2026-09-09 par `gestion-ssh-key-0b`, sur la fonction REELLE
    #    avec un double de `ssh_utils` qui LEVE s'il est touche (donc zero appel
    #    root) :
    #      '/upload'                     -> rendu normal, 11 lignes
    #      '/upload' + saut + directive  -> RENDU SANS ERREUR, 12 lignes, la
    #                                       directive seule sur sa ligne DANS le
    #                                       bloc `Match User`
    #      la MEME valeur, branche elif  -> REFUSEE par `_validate_path`
    #    Le troisieme temoin est le coeur de la demonstration.
    #
    #    ⚠ La portee n'est PAS un gain de privilege : l'acteur est role 3 avec
    #    acces machine, et il dispose deja de gestes root sur la cible. Ce que le
    #    defaut ajoute est la PERSISTANCE — une commande passe, un `sshd_config`
    #    reste.
    working_dir = policy.get('working_dir')
    if working_dir:
        working_dir = _validate_path(working_dir, 'working_dir')
    # Les `.get(..., True)` qui suivent sont desormais INATTEIGNABLES : la
    # garde ci-dessus exige les quatre cles. Ils restent pour que la ligne
    # se lise seule, mais ils ne decident plus de rien.
    allow_pw = bool(policy.get('allow_password_auth', True))
    allow_tcp = bool(policy.get('allow_tcp_forwarding', True))
    allow_agent = bool(policy.get('allow_agent_forwarding', True))
    x11 = bool(policy.get('x11_forwarding', False))

    lines = [
        "# Genere par RootWarden - NE PAS EDITER MANUELLEMENT",
        "# Toute modification sera ecrasee au prochain deploy.",
        f"# user={username} sftp_only={sftp_only}",
        f"Match User {username}",
        f"    PasswordAuthentication {'yes' if allow_pw else 'no'}",
        f"    AllowTcpForwarding {'yes' if allow_tcp else 'no'}",
        f"    AllowAgentForwarding {'yes' if allow_agent else 'no'}",
        f"    X11Forwarding {'yes' if x11 else 'no'}",
    ]

    if chroot_dir:
        chroot_dir = _validate_path(chroot_dir, 'chroot_dir')
        lines.append(f"    ChrootDirectory {chroot_dir}")

    if sftp_only:
        lines.extend([
            "    ForceCommand internal-sftp" + (f" -d {working_dir}" if working_dir else ""),
            "    PermitTunnel no",
            "    PermitTTY no",
        ])
    elif working_dir:
        # ⚠ Plus de `_validate_path` ici : la garde a ete REMONTEE au-dessus des
        #    deux branches, ou elle les domine. La laisser en double donnerait a
        #    croire que c'est CETTE ligne qui protege, alors que la branche
        #    voisine n'en avait pas.
        # Pour shell normal : injecter un cd <dir> via ForceCommand n'est pas
        # une bonne idee (casse les .profile/.bashrc). On documente l'intention
        # mais on n'applique pas - le admin doit setter HOME ou utiliser .profile.
        lines.append(f"    # working_dir={working_dir} (informatif - non applique automatiquement en shell mode)")

    return '\n'.join(lines) + '\n'


def politique_depuis_contenu(contenu: str):
    """Ce qu'un bloc `Match User` impose, lu dans son contenu ; None s'il est vide.

    L'inverse de `render_policy`. Une directive absente vaut le defaut de sshd.
    """
    if not (contenu or '').strip():
        return None
    directives = {}
    working_dir = None
    for ligne in contenu.splitlines():
        ligne = ligne.strip()
        m = re.match(r'# working_dir=(\S+) \(informatif', ligne)
        if m:
            working_dir = m.group(1)
        elif ligne and not ligne.startswith('#'):
            cle, _, valeur = ligne.partition(' ')
            directives.setdefault(cle.lower(), valeur.strip())
    commande = directives.get('forcecommand', '').split()
    sftp_only = commande[:1] == ['internal-sftp']
    if sftp_only and '-d' in commande[:-1]:
        working_dir = commande[commande.index('-d') + 1]

    def oui(cle, defaut):
        return directives.get(cle, defaut).lower() == 'yes'
    return {
        'sftp_only': sftp_only,
        'chroot_dir': directives.get('chrootdirectory') or None,
        'working_dir': working_dir,
        'allow_password_auth': oui('passwordauthentication', 'yes'),
        'allow_tcp_forwarding': oui('allowtcpforwarding', 'yes'),
        'allow_agent_forwarding': oui('allowagentforwarding', 'yes'),
        'x11_forwarding': oui('x11forwarding', 'no'),
    }


# ── Operations SSH : audit / deploy / rollback / remove ─────────────────────

def audit_policy(client, root_password: str, username: str) -> tuple[bool, str]:
    """Lit le fichier sshd_config.d/rootwarden-<user>.conf distant.

    Audit n°2, L1-27 : marqueur juge sur une LIGNE ENTIERE, et une lecture qui
    n'aboutit pas (code non nul, elevation refusee) LEVE au lieu de rendre
    « le fichier existe, il est vide »."""
    path = _target_path(username)
    cmd = f"if test -f {path}; then cat {path}; else echo __NOT_FOUND__; fi"
    out, err, code = execute_as_root(client, cmd, root_password, timeout=15)
    if code != 0:
        raise RuntimeError(f"lecture de {path} impossible (code {code}) : {(err or '').strip()[:200]}")
    if (out or '').strip() == '__NOT_FOUND__':
        return False, ''
    return True, (out or '').strip()


def _make_tmpfile(client, root_password: str) -> str:
    """Cree le fichier temporaire ; leve `RuntimeError` si la creation echoue (L1-06)."""
    rand = secrets.token_hex(8)
    tmpfile = f"/tmp/rootwarden-sftp-{rand}.tmp"
    #   `tmpfile` sort de `_make_tmpfile` (:179) :
    #   `/tmp/rootwarden-sftp-{secrets.token_hex(8)}.tmp`. `token_hex` ne rend que
    #   des chiffres hexadecimaux : aucun metacaractere n'y est EXPRIMABLE.
    #   C'est l'ALPHABET qui neutralise.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err, code = execute_as_root(client, f"install -m 0644 -o root -g root /dev/null {tmpfile}",
                                   root_password, timeout=10)
    if code != 0:
        raise RuntimeError(f"creation du fichier temporaire impossible (code {code}) : "
                           f"{(err or '').strip()[:200]}")
    return tmpfile


def _write_to_remote(client, root_password: str, content: str, target: str) -> None:
    """Ecrit `content` dans `target` ; leve `RuntimeError` si l'ecriture echoue (L1-06)."""
    marker = f"RW_HEREDOC_{secrets.token_hex(6)}"
    cmd = f"cat > {target} <<'{marker}'\n{content}\n{marker}\n"
    _, err, code = execute_as_root(client, cmd, root_password, timeout=15)
    if code != 0:
        raise RuntimeError(f"ecriture de {target} impossible (code {code}) : {(err or '').strip()[:200]}")


def validate_sshd_config(client, root_password: str) -> tuple[bool, str]:
    """Lance sshd -t pour valider la conf sshd globale (incluant tous les
    fichiers dans sshd_config.d/). Retourne (ok, output)."""
    out, err, code = execute_as_root(
        client, "sshd -t 2>&1 || echo __SSHD_KO__",
        root_password, timeout=15)
    if '__SSHD_KO__' in out or code != 0:
        return False, out
    return True, (out + err).strip() or 'OK'


# Le rechargement de sshd : son code est LU (audit n°2, L1-06). Sans `2>/dev/null`
# ni `|| true` : un echec doit pouvoir s'exprimer. Ecrit en LITTERAL a chaque
# site, pour que le recensement des commandes root le classe.


def _restaure(client, root_password, existed, target, backup_in_place) -> bool:
    """Remet l'etat d'avant le geste : la sauvegarde si le fichier existait, l'absence sinon.

    Rend True si la remise en etat a rendu le code 0."""
    if existed:
        #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
        #   `target` = `_target_path(username)` : prefixe et suffixe litteraux, nom
        #   passe par `_validate_username` (regle commune, ancree). C'est le REJET
        #   qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        _, _, code = execute_as_root(client, f"mv -f {backup_in_place} {target}",
                                     root_password, timeout=10)
    else:
        #   `target` — meme provenance qu'au site precedent.
        # nosemgrep: rw-shell-fstring-execute-as-root
        _, _, code = execute_as_root(client, f"rm -f {target}", root_password, timeout=10)
    return code == 0


def deploy_policy(client, root_password: str, policy: dict) -> dict:
    """Deploye une politique SFTP/SSH sur le serveur distant.

    Strategie defense en profondeur : on ecrit le fichier final, on teste sshd -t
    globalement, et SI KO on restaure l'ancien contenu (ou supprime) avant
    de rendre l'echec. Tres important : un sshd_config casse peut couper l'acces
    SSH au reboot.

    ══ CONTRAT DE RETOUR (audit n°2, L1-06) — le meme que `sudo_manager` ══
    Toujours un dict ; `success` est un booleen qui ne vaut True que si chaque
    geste distant (sauvegarde, installation, `sshd -t`, rechargement) a rendu
    le code 0. Sur echec : `error` (texte), et `restaure` (booleen) dit si
    l'etat d'avant a ete remis. Leve `ValueError` (parametres refuses, aucun
    geste) et `RuntimeError` si l'etat precedent n'a pas pu etre LU.
    """
    username = _validate_username(policy['username'])
    target = _target_path(username)
    new_content = render_policy(policy)

    existed, previous_content = audit_policy(client, root_password, username)
    base = {
        'target_path': target,
        'previous_content': previous_content if existed else None,
        'new_content': new_content,
    }

    # 1. Ecrire dans tmpfile pour pouvoir restaurer si sshd -t echoue
    try:
        tmpfile = _make_tmpfile(client, root_password)
    except RuntimeError as e:
        return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
    backup_in_place = f"{target}.rwbak"

    try:
        try:
            _write_to_remote(client, root_password, new_content, tmpfile)
        except RuntimeError as e:
            return {**base, 'success': False, 'validation_output': '', 'error': str(e)}

        # 2. Backup l'ancien fichier si existe, puis mv le tmpfile en place
        if existed:
            #   `backup_in_place` = `f"{target}.rwbak"` : il DERIVE de `target` et herite
            #   donc de son rejet, plus un suffixe litteral. Il n'y a pas de seconde
            #   entree a valider — c'est la MEME valeur, allongee.
            #   `target` = `_target_path(username)` :
            #   `/etc/ssh/sshd_config.d/` + `rootwarden-` + un nom valide + `.conf`. Les
            #   trois constantes sont litterales, une affectation chacune.
            #   `_validate_username` fait `.strip()` PUIS la regle commune ancree
            #   (`identite_distante`). C'est le REJET qui neutralise.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err, code = execute_as_root(client, f"cp -a {target} {backup_in_place}",
                                           root_password, timeout=10)
            if code != 0:
                # Sans sauvegarde, aucun retour arriere possible : on ne touche a rien.
                return {**base, 'success': False, 'validation_output': '',
                        'error': f"sauvegarde de {target} impossible (code {code}) : "
                                 f"{(err or '').strip()[:200]} - rien n'a ete modifie"}
        #   `target` — meme provenance qu'au premier site annote ; ce qui est propre a
        #   CE site est que l'appel porte bien la valeur validee et non un nom brut.
        #   `tmpfile` — alphabet hexadecimal seul, cf. `_make_tmpfile`.
        # nosemgrep: rw-shell-fstring-execute-as-root
        _, err, code = execute_as_root(
            client,
            f"mv {tmpfile} {target} && chown root:root {target} && chmod 0644 {target}",
            root_password, timeout=15
        )
        if code != 0:
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {**base, 'success': False, 'validation_output': '', 'restaure': restaure,
                    'error': f"installation de {target} echouee (code {code}) : {(err or '').strip()[:200]}"}

        # 3. sshd -t global
        ok, validation_output = validate_sshd_config(client, root_password)
        if not ok:
            # Rollback : restaurer le backup ou supprimer si rien n'existait
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {**base, 'success': False, 'validation_output': validation_output,
                    'restaure': restaure,
                    'error': 'sshd -t : politique invalide, deploy annule et restaure'
                             if restaure else
                             'sshd -t : politique invalide, deploy annule - RESTAURATION ECHOUEE'}

        # 4. Reload sshd. Si reload echoue, restaurer.
        out, _, code = execute_as_root(client, "systemctl reload ssh 2>&1 || systemctl reload sshd 2>&1",
                                  root_password, timeout=20)
        if code != 0:
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {**base, 'success': False, 'validation_output': validation_output,
                    'restaure': restaure,
                    'error': f"systemctl reload ssh echoue : {out}"}

        # 5. Tout est OK, supprimer le backup
        #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {backup_in_place}",
                        root_password, timeout=5)

        return {**base, 'success': True, 'validation_output': validation_output}
    finally:
        #   `tmpfile` — alphabet hexadecimal seul, cf. `_make_tmpfile`.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {tmpfile}", root_password, timeout=5)


def remove_policy(client, root_password: str, username: str) -> dict:
    """Supprime le bloc Match User et reload sshd. Idempotent.

    Audit n°2, L1-06 : la sauvegarde `cp -a` et le `rm` etaient enchaines par
    `&&` dans une commande dont le code n'etait pas lu — un `cp` en echec
    laissait le fichier EN PLACE, et la route repondait « retire ». Le
    rechargement de sshd etait ignore lui aussi. Meme contrat que
    `deploy_policy`.
    """
    username = _valide_nom_pour_retrait(username)
    target = _target_path(username)
    existed, previous_content = audit_policy(client, root_password, username)

    if not existed:
        return {
            'success': True,
            'target_path': target,
            'previous_content': None,
            'new_content': '',
        }

    base = {'target_path': target, 'previous_content': previous_content, 'new_content': ''}
    backup_in_place = f"{target}.rwbak"
    #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
    #   `target` — meme provenance qu'au premier site annote ; ce qui est propre a
    #   CE site est que l'appel porte bien la valeur validee et non un nom brut.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err, code = execute_as_root(client, f"cp -a {target} {backup_in_place} && rm -f {target}",
                                   root_password, timeout=10)
    if code != 0:
        restaure = _restaure(client, root_password, True, target, backup_in_place)
        return {**base, 'success': False, 'restaure': restaure,
                'error': f"retrait de {target} impossible (code {code}) : {(err or '').strip()[:200]}"}

    ok, validation_output = validate_sshd_config(client, root_password)
    if not ok:
        restaure = _restaure(client, root_password, True, target, backup_in_place)
        return {**base, 'success': False, 'restaure': restaure,
                'validation_output': validation_output,
                'error': 'sshd -t : suppression refusee, fichier restaure'}

    out, _, code = execute_as_root(client, "systemctl reload ssh 2>&1 || systemctl reload sshd 2>&1",
                                  root_password, timeout=20)
    if code != 0:
        # Le fichier est retire mais sshd tourne encore avec l'ancienne regle :
        # on remet le fichier, pour que le disque dise ce que sshd applique.
        restaure = _restaure(client, root_password, True, target, backup_in_place)
        return {**base, 'success': False, 'restaure': restaure,
                'validation_output': validation_output,
                'error': f"systemctl reload ssh echoue : {out} - politique toujours active"}
    #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
    # nosemgrep: rw-shell-fstring-execute-as-root
    execute_as_root(client, f"rm -f {backup_in_place}", root_password, timeout=5)

    return {**base, 'success': True, 'validation_output': validation_output}


def rollback_policy(client, root_password: str, username: str,
                     previous_content: str) -> dict:
    """Restaure le contenu precedent. Si previous_content est vide -> remove.

    Meme contrat que `deploy_policy`, `previous_content` et `new_content`
    compris (voir `sudo_manager.rollback_policy`)."""
    if not previous_content or not previous_content.strip():
        return remove_policy(client, root_password, username)

    # Remettre un bloc ECRIT une politique : regle de nom complete.
    username = _validate_username(username)

    # Construire un dict policy depuis le contenu serait fragile. On ecrit
    # directement le contenu brut, en s'assurant que sshd -t passe.
    target = _target_path(username)
    existed, courant = audit_policy(client, root_password, username)
    base = {'target_path': target, 'previous_content': courant if existed else None,
            'new_content': previous_content}
    try:
        tmpfile = _make_tmpfile(client, root_password)
    except RuntimeError as e:
        return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
    backup_in_place = f"{target}.rwbak"

    try:
        try:
            _write_to_remote(client, root_password, previous_content, tmpfile)
        except RuntimeError as e:
            return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
        if existed:
            #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
            #   `target` — meme provenance qu'au premier site annote.
            # nosemgrep: rw-shell-fstring-execute-as-root
            _, err, code = execute_as_root(client, f"cp -a {target} {backup_in_place}",
                                           root_password, timeout=10)
            if code != 0:
                return {**base, 'success': False, 'validation_output': '',
                        'error': f"sauvegarde de {target} impossible (code {code}) - rien n'a ete modifie"}
        #   `target` — meme provenance qu'au premier site annote.
        #   `tmpfile` — alphabet hexadecimal seul, cf. `_make_tmpfile`.
        # nosemgrep: rw-shell-fstring-execute-as-root
        _, err, code = execute_as_root(
            client,
            f"mv {tmpfile} {target} && chown root:root {target} && chmod 0644 {target}",
            root_password, timeout=15
        )
        if code != 0:
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {**base, 'success': False, 'validation_output': '',
                    'restaure': restaure,
                    'error': f"installation de {target} echouee (code {code}) : {(err or '').strip()[:200]}"}

        ok, validation_output = validate_sshd_config(client, root_password)
        if not ok:
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {
                **base,
                'success': False,
                'validation_output': validation_output,
                'restaure': restaure,
                'error': 'sshd -t : contenu precedent invalide, rollback annule',
            }

        out, _, code = execute_as_root(client, "systemctl reload ssh 2>&1 || systemctl reload sshd 2>&1",
                                  root_password, timeout=20)
        if code != 0:
            restaure = _restaure(client, root_password, existed, target, backup_in_place)
            return {**base, 'success': False, 'validation_output': validation_output,
                    'restaure': restaure, 'error': f"systemctl reload ssh echoue : {out}"}
        #   `backup_in_place` — derive de `target`, suffixe `.rwbak` litteral.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {backup_in_place}", root_password, timeout=5)

        return {
            **base,
            'success': True,
            'restored_content': previous_content,
            'validation_output': validation_output,
        }
    finally:
        #   `tmpfile` — alphabet hexadecimal seul, cf. `_make_tmpfile`.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {tmpfile}", root_password, timeout=5)
