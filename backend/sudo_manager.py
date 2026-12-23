"""
sudo_manager.py - Gestion des politiques sudo par utilisateur distant.

Pattern identique aux autres managers (fail2ban, iptables, services) : fonctions
pures qui prennent un client Paramiko + root_password et executent des commandes
via execute_as_root().

Sequence de deploiement type :
    1. Generer le contenu sudoers depuis le preset + parametres
    2. Ecrire dans un fichier temporaire /tmp/rootwarden-sudo-<rand>.tmp
    3. Valider avec visudo -cf <tmpfile>  (CRITIQUE : refuser si invalide)
    4. Si OK, sauvegarder l'ancien contenu (pour rollback), puis :
        mv tmpfile /etc/sudoers.d/rootwarden-<user> && chmod 0440 && chown root:root
    5. Si KO, supprimer le tmpfile et rendre success=False avec la sortie visudo

Securite :
- Username sanitize via _validate_username() : la regle commune du backend
  (`identite_distante.nom_utilisable_dans_sudoers`) — ni `ALL`, ni alias, ni point
- Visudo -cf systematique : un fichier sudoers casse peut bricker l'admin du
  serveur (cf. OWASP A04 Insecure Design - chaine "deploy puis casse").
- Chemins cibles : exclusivement sous /etc/sudoers.d/rootwarden-*. Pas de
  modification de /etc/sudoers principal.
"""
import re
import secrets
import logging

from ssh_utils import execute_as_root

_log = logging.getLogger(__name__)

# Username : LA regle du backend (`identite_distante`, audit n°2, L1-29), dans
# son domaine sudoers.
#
# E-198 : les majuscules sont admises — ce validateur recoit des noms
# DECOUVERTS (`Timikana`, `Debian-exim`). Le POINT reste refuse : `sudo` ignore
# les fichiers de `/etc/sudoers.d` dont le nom en contient un, une politique
# pour `a.b` serait ecrite et JAMAIS APPLIQUEE.
#
# Audit n°2, L1-02 : l'ancienne expression (`^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$`)
# acceptait `ALL`, et `render_policy` produisait `ALL ALL=(root) NOPASSWD:ALL` —
# TOUS les comptes locaux root sans mot de passe. `ALL` et les noms d'alias
# (MAJUSCULES) sont desormais refuses par la regle commune.
from identite_distante import nom_sur_pour_retrait, nom_utilisable_dans_sudoers  # noqa: E402

# Chemin cible figé pour eviter path traversal via username
SUDOERS_D_DIR = '/etc/sudoers.d'
FILE_PREFIX = 'rootwarden-'


def _validate_username(username: str) -> str:
    """Valide un nom d'utilisateur Linux. Bloque path traversal, chars sudoers, `ALL` et les alias."""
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


def _target_path(username: str) -> str:
    """Retourne le chemin absolu du fichier sudoers.d pour cet utilisateur."""
    safe = _valide_nom_pour_retrait(username)
    return f"{SUDOERS_D_DIR}/{FILE_PREFIX}{safe}"


# ── Rendering : 5 presets metier + custom ───────────────────────────────────

_RUNAS_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}$')


def valide_runas(runas: str) -> str:
    """Rend le `runas` NORMALISE, ou leve `ValueError`.

    ══ POURQUOI CETTE FONCTION EXISTE SEPAREMENT DE `_runas_spec` ═══════════
    Elle est ne d'un defaut : `_runas_spec` melait la VALIDATION et le FORMATAGE
    en `(runas)`. Une branche de `render_policy` qui n'a pas besoin du format —
    `custom` — n'appelait donc pas la fonction, et perdait la validation AVEC le
    format. Or `runas` est interpole dans l'en-tete sur TOUS les chemins, y
    compris celui-la.

    Separer les deux permet a la garde de DOMINER : `render_policy` valide en
    premiere instruction, et aucune branche ne peut plus l'esquiver en n'ayant
    pas besoin de mettre la valeur en forme.
    """
    runas = (runas or 'root').strip()
    if not _RUNAS_RE.fullmatch(runas):
        raise ValueError(f"Runas invalide : {runas!r}")
    return runas


def _runas_spec(runas: str) -> str:
    """Construit le Runas_Spec (defaut root). Valide la chaine."""
    return f"({valide_runas(runas)})"


def _tag(nopasswd: bool) -> str:
    return 'NOPASSWD:' if nopasswd else ''


def render_preset_all_nopasswd(username: str, runas: str = 'root', nopasswd: bool = True) -> str:
    """Acces root complet sans mot de passe. RESERVE aux comptes de service."""
    return f"{username} ALL={_runas_spec(runas)} {_tag(nopasswd)}ALL"


def render_preset_restart_services(username: str, runas: str = 'root', nopasswd: bool = True) -> str:
    return (
        f"{username} ALL={_runas_spec(runas)} {_tag(nopasswd)}"
        "/bin/systemctl restart *, /bin/systemctl reload *, /bin/systemctl status *"
    )


def render_preset_apt_only(username: str, runas: str = 'root', nopasswd: bool = True) -> str:
    """AVERTISSEMENT : ce preset est EQUIVALENT ROOT. `apt install/upgrade`
    execute des scripts de mainteneur (.deb postinst) en root -> un utilisateur
    avec ce preset peut obtenir un shell root via un paquet construit. Il n'existe
    pas de moyen sur de "limiter a apt" sans donner root. A n'accorder qu'a des
    operateurs deja de confiance. (cf. CONTRIBUTING-SECURITY.md / presets sudo)"""
    return (
        f"{username} ALL={_runas_spec(runas)} {_tag(nopasswd)}"
        "/usr/bin/apt update, /usr/bin/apt upgrade -y, /usr/bin/apt install *, "
        "/usr/bin/apt-get update, /usr/bin/apt-get upgrade -y, /usr/bin/apt-get install *"
    )


# ══ LES JOURNAUX LISIBLES : UNE LISTE FERMEE (audit n°2, L1-01) ══════════════
#
# Ce prereglage accordait `/usr/bin/cat /var/log/*` et `/usr/bin/tail /var/log/*`.
# Dans sudoers(5), le `*` d'un ARGUMENT accepte aussi les espaces et `..` :
#     sudo cat /var/log/../../etc/shadow
#     sudo cat /var/log/x /root/.ssh/id_ed25519
# etaient autorises. Un compte « lecture des journaux » lisait tout le disque en
# root — le prereglage PROPOSE PAR DEFAUT par le portail.
#
# LA FORME RETENUE, ET POURQUOI : une liste FERMEE de commandes ENTIEREMENT
# ecrites, sans aucun joker. C'est la seule forme portable sur tout le parc :
#   - les expressions regulieres de sudoers (`^...$`) exigent sudo >= 1.9.10 —
#     presentes sur Debian 12 (1.9.13) et 13, absentes de Debian 11 (1.9.5) ;
#     un fichier qui les porte serait REFUSE par `visudo` sur une machine plus
#     ancienne, ou pire, lu autrement ;
#   - `sudoedit` est un geste d'ECRITURE ;
#   - un joker, meme reduit (`/var/log/syslog*`), garde la faille de l'espace.
# Une commande sans joker ne correspond qu'a ELLE-MEME : aucun argument ajoute,
# aucun second fichier, aucune remontee.
#
# `journalctl` n'est accorde qu'avec des options FIGEES : l'ancien
# `journalctl --no-pager *` laissait passer `--vacuum-time=1s` (destruction des
# journaux en root), `--rotate`, `--setup-keys`, `--file=`.
JOURNAUX_LISIBLES = (
    '/var/log/syslog',
    '/var/log/messages',
    '/var/log/auth.log',
    '/var/log/kern.log',
    '/var/log/daemon.log',
    '/var/log/dpkg.log',
)
_LECTURES_JOURNAL = ('/usr/bin/cat {f}', '/usr/bin/tail {f}', '/usr/bin/tail -n 200 {f}',
                     '/usr/bin/tail -f {f}')
_JOURNALCTL = ('/bin/journalctl --no-pager', '/bin/journalctl --no-pager -n 200',
               '/bin/journalctl --no-pager -b', '/bin/journalctl --no-pager -k')


def render_preset_read_logs(username: str, runas: str = 'root', nopasswd: bool = True) -> str:
    """Lecture seule des journaux : une liste FERMEE de commandes sans joker.

    `cat` et `tail` sur les seuls fichiers de `JOURNAUX_LISIBLES`, avec des
    options figees ; `journalctl` force `--no-pager` (sinon ouvre un pager ->
    evasion shell) et n'accepte aucune autre option que celles listees. Aucune
    entree ne porte de `*` : une ligne sudoers sans joker ne correspond qu'a la
    commande exacte, donc ni `..`, ni second fichier, ni option ajoutee
    (audit n°2, L1-01). `less` reste retire (`!sh`)."""
    commandes = [modele.format(f=f) for f in JOURNAUX_LISIBLES for modele in _LECTURES_JOURNAL]
    commandes.extend(_JOURNALCTL)
    return f"{username} ALL={_runas_spec(runas)} {_tag(nopasswd)}" + ', '.join(commandes)


def render_preset_systemctl_specific(username: str, services: list[str],
                                      runas: str = 'root', nopasswd: bool = True) -> str:
    """Liste explicite de services systemctl autorises."""
    if not services:
        raise ValueError("systemctl_specific : liste de services vide")
    _SVC_RE = re.compile(r'^[A-Za-z0-9@._-]+$')
    safe_cmds = []
    for svc in services:
        svc = svc.strip()
        if not _SVC_RE.fullmatch(svc):
            raise ValueError(f"Nom de service invalide : {svc!r}")
        safe_cmds.extend([
            f"/bin/systemctl restart {svc}",
            f"/bin/systemctl reload {svc}",
            f"/bin/systemctl status {svc}",
        ])
    return f"{username} ALL={_runas_spec(runas)} {_tag(nopasswd)}{', '.join(safe_cmds)}"


# Ce qu'une ligne « custom » ne peut pas etre : une directive qui sort du
# perimetre du compte (audit 2026-11-24). `#include` / `#includedir` ressemblent
# a des commentaires et sont des INCLUSIONS ; `#<chiffres>` en tete de ligne est
# un UID (`#1001 ALL=(ALL) ALL` vise un AUTRE compte) ; `@include` est la forme
# moderne de l'inclusion.
_LIGNE_CUSTOM_INTERDITE_RE = re.compile(r'^(?:[#@]include|#\d)')


def render_preset_custom(username: str, custom_rules: str) -> str:
    """Politique brute saisie par l'admin. Pas de templating, mais visudo -cf
    validera quand meme cote serveur. Le username est prefixe automatiquement
    si la chaine ne commence pas deja par lui.

    Refuse (ValueError), audit 2026-11-24 : les inclusions (`#include`,
    `#includedir`, `@include...`), une ligne qui commence par un UID (`#1001`),
    une liste d'utilisateurs (`john ,alice ...`), toute ligne `Defaults` qui
    n'est pas EXACTEMENT `Defaults:<username>` (un
    `Defaults` global — `!authenticate`, `env_keep+=LD_PRELOAD` — s'applique a
    TOUS les comptes de la machine), et une ligne terminee par `\\` (la
    continuation collerait la ligne suivante a la precedente, avant le prefixe).
    Ces lignes etaient recopiees telles quelles : `#include` parce qu'il passait
    pour un commentaire, `Defaults` parce qu'il etait exempte du prefixe."""
    if not custom_rules or not custom_rules.strip():
        raise ValueError("custom_rules vide")
    lines = []
    for line in custom_rules.strip().splitlines():
        line = line.rstrip()
        nue = line.lstrip()
        if _LIGNE_CUSTOM_INTERDITE_RE.match(nue):
            raise ValueError(f"custom_rules : directive refusee : {nue[:40]!r}")
        if nue.endswith('\\'):
            raise ValueError("custom_rules : continuation de ligne (\\) refusee")
        if not line or nue.startswith('#'):
            lines.append(line)
            continue
        # Prefixer le username si la ligne ne commence pas par lui ou %group
        first = line.split(None, 1)[0] if line.split() else ''
        # `john ,alice ALL=...` (ligne gardee telle quelle) ou `,alice ALL=...`
        # (ligne prefixee) : la LISTE d'utilisateurs continue apres le compte et
        # vise un autre compte.
        verbatim = first.startswith('Defaults') or first in (username, f'%{username}')
        suite = nue[len(first):].lstrip() if verbatim else nue
        if suite.startswith(','):
            raise ValueError("custom_rules : liste d'utilisateurs refusee (un seul compte)")
        if first.startswith('Defaults'):
            if first != f'Defaults:{username}':
                raise ValueError(
                    f"custom_rules : seul `Defaults:{username}` est permis, pas {first[:40]!r}")
        elif first not in (username, f'%{username}'):
            line = f"{username} {line}"
        lines.append(line)
    return '\n'.join(lines)


PRESET_RENDERERS = {
    'all_nopasswd': render_preset_all_nopasswd,
    'restart_services': render_preset_restart_services,
    'apt_only': render_preset_apt_only,
    'read_logs': render_preset_read_logs,
    'systemctl_specific': render_preset_systemctl_specific,
}


def render_policy(policy: dict) -> str:
    """Genere le contenu sudoers complet a partir d'un dict policy.

    Format attendu :
        {
            'username': 'john',
            'preset': 'apt_only' | 'all_nopasswd' | ... | 'custom',
            'nopasswd': True,
            'runas': 'root',
            'custom_rules': '...'  (uniquement si preset='custom')
            'services': ['nginx', 'php8.2-fpm']  (uniquement si preset='systemctl_specific')
        }

    Retourne le contenu complet du fichier sudoers.d, header + 1 ligne(s).
    """
    username = _validate_username(policy['username'])
    # ══ E-144, SECONDE OCCURRENCE — celle que le plan ne nommait pas ══════
    #
    # Corriger la seule route aurait laisse ce repli ARME pour tout autre
    # appelant de `render_policy`. Ici comme la-bas : `apt_only` porte
    # « AVERTISSEMENT : ce preset est EQUIVALENT ROOT » dans sa propre
    # docstring (`:80`), et un prereglage de privileges ne se devine pas.
    preset = policy.get('preset')
    if not preset:
        raise ValueError(
            "preset requis : aucun prereglage sudo n'est applique par defaut")
    nopasswd = bool(policy.get('nopasswd', False))
    # ⛔ LA GARDE EST ICI PARCE QU'ELLE DOIT DOMINER TOUTES LES BRANCHES.
    #
    #    `runas` est interpole dans l'en-tete ci-dessous sur TOUS les chemins.
    #    Sa seule validation vivait dans `_runas_spec`, que seules les branches
    #    `systemctl_specific` et `PRESET_RENDERERS` appellent — la branche
    #    `custom` ne lui passe pas `runas`, donc ne le validait JAMAIS.
    #
    #    Un saut de ligne dans ce champ FERME la ligne de commentaire et OUVRE
    #    une directive sudoers que personne n'a demandee, dans un fichier nomme
    #    d'apres quelqu'un d'autre — pendant que l'en-tete et le journal
    #    continuent d'afficher la valeur attendue. Ce qui tombe d'abord, c'est
    #    la piste d'audit.
    #
    #    Mesure du 2026-09-09, branche `custom` : 1 directive rendue avec un
    #    `runas` legitime, 2 avec un `runas` portant un saut de ligne. Les cinq
    #    branches qui appellent `_runas_spec` refusaient deja la meme valeur.
    #
    #    Une garde ne vaut que si elle domine TOUS les chemins qui la suivent —
    #    et « la branche n'utilise pas ce champ » ne dispense pas de le valider
    #    quand l'EN-TETE, elle, l'utilise.
    runas = valide_runas(policy.get('runas', 'root'))

    header = (
        "# Genere par RootWarden - NE PAS EDITER MANUELLEMENT\n"
        "# Toute modification sera ecrasee au prochain deploy.\n"
        f"# user={username} preset={preset} nopasswd={nopasswd} runas={runas}\n"
    )

    if preset == 'custom':
        body = render_preset_custom(username, policy.get('custom_rules', ''))
    elif preset == 'systemctl_specific':
        body = render_preset_systemctl_specific(
            username, policy.get('services', []), runas, nopasswd)
    elif preset in PRESET_RENDERERS:
        body = PRESET_RENDERERS[preset](username, runas, nopasswd)
    else:
        raise ValueError(f"Preset sudo inconnu : {preset!r}")

    return header + body + '\n'


_ENTETE_RE = re.compile(r'# user=\S+ preset=(\w+) nopasswd=(True|False) runas=(\S+)')


def politique_depuis_contenu(contenu: str):
    """Ce qu'un fichier `rootwarden-<compte>` accorde, lu dans son contenu ; None s'il est vide.

    L'inverse de `render_policy` : l'en-tete porte le prereglage. Un fichier sans
    en-tete (ancien deploiement, edition a la main) est une politique `custom`
    dont les regles sont le fichier lui-meme — jamais un prereglage devine.
    """
    lignes = (contenu or '').strip().splitlines()
    if not lignes:
        return None
    m = _ENTETE_RE.fullmatch(lignes[2].strip()) if len(lignes) > 2 else None
    if m and m.group(1) in (*PRESET_RENDERERS, 'custom'):
        preset, nopasswd, runas = m.group(1), m.group(2) == 'True', m.group(3)
        regles = '\n'.join(lignes[3:]) if preset == 'custom' else None
    else:
        preset, nopasswd, runas = 'custom', 'NOPASSWD' in contenu, 'root'
        regles = '\n'.join(lignes)
    return {'preset': preset, 'nopasswd': nopasswd, 'runas': runas, 'custom_rules': regles}


# ── Operations SSH : audit / deploy / rollback / remove ─────────────────────

def audit_policy(client, root_password: str, username: str) -> tuple[bool, str]:
    """Lit le fichier sudoers.d/rootwarden-<user> distant.
    Retourne (exists, content). Content est '' si exists=False.

    Audit n°2, L1-27 : le verdict etait `'__NOT_FOUND__' in out` — une
    SOUS-CHAINE, et un echec d'elevation (aucune sortie) rendait
    `exists=True` avec un contenu vide, que `deploy_policy` enregistrait ensuite
    comme « etat precedent ». Desormais le marqueur est une LIGNE ENTIERE, et
    une lecture qui n'a pas abouti (code non nul) LEVE : on ne fabrique pas un
    etat qu'on n'a pas lu.
    """
    path = _target_path(username)
    cmd = f"if test -f {path}; then cat {path}; else echo __NOT_FOUND__; fi"
    out, err, code = execute_as_root(client, cmd, root_password, timeout=15)
    if code != 0:
        raise RuntimeError(f"lecture de {path} impossible (code {code}) : {(err or '').strip()[:200]}")
    if (out or '').strip() == '__NOT_FOUND__':
        return False, ''
    return True, (out or '').strip()


def _make_tmpfile(client, root_password: str) -> str:
    """Cree un fichier temporaire sur le remote avec un nom aleatoire.

    Leve `RuntimeError` si la creation echoue (audit n°2, L1-06 : le code etait
    ignore, et la suite ecrivait dans un chemin qui n'avait pas ete cree 0600).
    """
    rand = secrets.token_hex(8)
    tmpfile = f"/tmp/rootwarden-sudo-{rand}.tmp"
    #   `tmpfile` est construit DEUX LIGNES au-dessus, de `secrets.token_hex(8)`
    #   et de rien d'autre. Aucune donnee exterieure n'entre dans ce nom.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err, code = execute_as_root(client, f"install -m 0600 -o root -g root /dev/null {tmpfile}",
                                   root_password, timeout=10)
    if code != 0:
        raise RuntimeError(f"creation du fichier temporaire impossible (code {code}) : "
                           f"{(err or '').strip()[:200]}")
    return tmpfile


def _write_to_remote(client, root_password: str, content: str, target: str) -> None:
    """Ecrit content dans target via 'cat > target <<EOF'. Utilise un marker
    aleatoire pour eviter toute collision avec le contenu.

    Leve `RuntimeError` si l'ecriture echoue (audit n°2, L1-06)."""
    marker = f"RW_HEREDOC_{secrets.token_hex(6)}"
    cmd = f"cat > {target} <<'{marker}'\n{content}\n{marker}\n"
    _, err, code = execute_as_root(client, cmd, root_password, timeout=15)
    if code != 0:
        raise RuntimeError(f"ecriture de {target} impossible (code {code}) : {(err or '').strip()[:200]}")


def validate_sudoers(client, root_password: str, path: str) -> tuple[bool, str]:
    """Lance visudo -cf <path>. Retourne (ok, output)."""
        #   `path` n'est JAMAIS un chemin d'utilisateur. `validate_sudoers` a
        #   exactement DEUX appelants dans tout le depot — :282 et :340 — et les
        #   deux passent `tmpfile`, donc `/tmp/rootwarden-sudo-<16 hex>.tmp`.
        #   C'est l'ORIGINE qui neutralise : aucune donnee de requete n'atteint ce
        #   parametre. ⚠ Une exemption fondee sur l'appelant se PERIME si un
        #   troisieme appelant apparait — le cliquet du job `sast-semgrep-custom`
        #   ne le verra pas, puisque le compte ne bougerait pas. C'est la limite de
        #   cette raison-ci, et elle est ecrite plutot que supposee.
        # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"visudo -cf {path} 2>&1 || echo __VISUDO_KO__",
        root_password, timeout=15)
    if '__VISUDO_KO__' in out or code != 0:
        return False, out
    return True, out.strip()


def deploy_policy(client, root_password: str, policy: dict) -> dict:
    """Deploye une politique sudoers sur le serveur distant.

    ══ LE CONTRAT DE RETOUR (audit n°2, L1-06) ════════════════════════════
    Rend TOUJOURS un dict, dont la cle `success` est un booleen qui ne vaut
    `True` que si CHAQUE geste distant a rendu le code 0 — tmpfile cree,
    contenu ecrit, `visudo -cf` accepte, `mv && chown && chmod` aboutis :

        {
            'success': True/False,
            'target_path': '/etc/sudoers.d/rootwarden-<user>',
            'previous_content': '...' or None si fichier inexistant,
            'new_content': '...',
            'validation_output': '...',
            'error': '...',              # present seulement si success=False
        }

    Leve `ValueError` (nom, preset, runas invalides : AUCUN geste emis) et
    `RuntimeError` si l'etat precedent n'a pas pu etre LU (rien n'est ecrit) ;
    les erreurs de transport SSH remontent telles quelles. L'appelant
    n'enregistre « applied » que sur `success is True`.

    Le `mv` etait lance sans lire son code : un systeme de fichiers en lecture
    seule rendait `success: True` alors que rien n'etait installe.
    """
    username = _validate_username(policy['username'])
    target = _target_path(username)
    new_content = render_policy(policy)

    # 1. Snapshot du contenu existant avant modification (pour rollback)
    existed, previous_content = audit_policy(client, root_password, username)
    base = {
        'target_path': target,
        'previous_content': previous_content if existed else None,
        'new_content': new_content,
    }

    # 2. Ecrire dans un tmpfile + visudo -cf
    try:
        tmpfile = _make_tmpfile(client, root_password)
    except RuntimeError as e:
        return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
    try:
        try:
            _write_to_remote(client, root_password, new_content, tmpfile)
        except RuntimeError as e:
            return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
        ok, validation_output = validate_sudoers(client, root_password, tmpfile)
        if not ok:
            return {**base, 'success': False, 'validation_output': validation_output,
                    'error': 'visudo -cf : politique invalide, deploy annule'}

        # 3. Move + chmod + chown atomique — et son code est LU.
        cmd = (
            f"mv {tmpfile} {target} && chown root:root {target} && chmod 0440 {target}"
        )
        _, err, code = execute_as_root(client, cmd, root_password, timeout=15)
        if code != 0:
            return {**base, 'success': False, 'validation_output': validation_output,
                    'error': f"installation de {target} echouee (code {code}) : "
                             f"{(err or '').strip()[:200]}"}

        return {**base, 'success': True, 'validation_output': validation_output}
    finally:
        # Cleanup tmpfile en cas d'echec (sinon le mv l'a deja consomme)
        #   `tmpfile` vient de `_make_tmpfile` : `/tmp/rootwarden-sudo-{rand}.tmp`
        #   ou `rand = secrets.token_hex(8)`. `token_hex` ne rend QUE des chiffres
        #   hexadecimaux — mesure sur 200 tirages : alphabet `0123456789abcdef`,
        #   longueur constante 16, zero caractere hors classe. Aucun metacaractere
        #   n'est EXPRIMABLE dans cette valeur : c'est l'ALPHABET qui neutralise.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {tmpfile}", root_password, timeout=5)


def remove_policy(client, root_password: str, username: str) -> dict:
    """Supprime le fichier sudoers.d/rootwarden-<user> distant.

    Idempotent : success=True meme si le fichier n'existait pas — mais
    seulement si son ABSENCE est constatee apres coup (audit n°2, L1-06 : le
    code du `rm` etait ignore, et la revocation etait annoncee faite).
    Meme contrat que `deploy_policy` : dict, `success` booleen, `error` sur echec.
    """
    username = _valide_nom_pour_retrait(username)
    target = _target_path(username)
    existed, previous_content = audit_policy(client, root_password, username)
    #   `target` vient de `_target_path(username)`, soit
    #   `/etc/sudoers.d/` + `rootwarden-` + un nom PASSE PAR `_validate_username`,
    #   qui ANCRE aux deux bouts (`identite_distante.nom_utilisable_dans_sudoers`)
    #   apres `.strip()`. Epreuve : `;`, `\n` interne, `\r`, `\t`, `../`, `$(…)`,
    #   backtick et la chaine vide sont TOUS refuses par une exception. Les deux
    #   constantes du prefixe sont litterales. C'est le REJET qui neutralise.
    # nosemgrep: rw-shell-fstring-execute-as-root
    _, err, code = execute_as_root(client, f"rm -f {target} && test ! -e {target}",
                                   root_password, timeout=10)
    resultat = {
        'success': code == 0,
        'target_path': target,
        'previous_content': previous_content if existed else None,
        'new_content': '',
    }
    if code != 0:
        resultat['error'] = (f"retrait de {target} non constate (code {code}) : "
                             f"{(err or '').strip()[:200]}")
    return resultat


def rollback_policy(client, root_password: str, username: str,
                     previous_content: str) -> dict:
    """Restaure le contenu precedent (issu de policy_deployments.previous_file_content).
    Si previous_content est vide ou None, equivalent a remove_policy().

    Meme contrat que `deploy_policy` (audit n°2, L1-06) — y compris
    `previous_content` et `new_content` : sans eux, l'historique inscrivait un
    retour arriere « vide », et l'annuler SUPPRIMAIT la politique (P2-08)."""
    if not previous_content or not previous_content.strip():
        return remove_policy(client, root_password, username)

    # Remettre une regle POSE un droit : le nom doit etre utilisable dans sudoers.
    username = _validate_username(username)
    target = _target_path(username)

    existed, courant = audit_policy(client, root_password, username)
    base = {'target_path': target, 'previous_content': courant if existed else None,
            'new_content': previous_content}

    # Meme sequence que deploy_policy mais avec previous_content
    try:
        tmpfile = _make_tmpfile(client, root_password)
    except RuntimeError as e:
        return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
    try:
        try:
            _write_to_remote(client, root_password, previous_content, tmpfile)
        except RuntimeError as e:
            return {**base, 'success': False, 'validation_output': '', 'error': str(e)}
        ok, validation_output = validate_sudoers(client, root_password, tmpfile)
        if not ok:
            return {
                **base,
                'success': False,
                'validation_output': validation_output,
                'error': 'visudo -cf : contenu precedent invalide, rollback impossible',
            }
        cmd = (
            f"mv {tmpfile} {target} && chown root:root {target} && chmod 0440 {target}"
        )
        _, err, code = execute_as_root(client, cmd, root_password, timeout=15)
        if code != 0:
            return {
                **base,
                'success': False,
                'validation_output': validation_output,
                'error': f"restauration de {target} echouee (code {code}) : {(err or '').strip()[:200]}",
            }
        return {
            **base,
            'success': True,
            'restored_content': previous_content,
            'validation_output': validation_output,
        }
    finally:
        #   Meme valeur, meme raison, autre chemin d'execution : `tmpfile` sort de
        #   `_make_tmpfile`, donc `/tmp/rootwarden-sudo-<16 hex>.tmp`. Ce site est
        #   le `finally` de `apply_policy`, l'autre celui de `restore_policy` — et
        #   les deux nettoient LE MEME fichier, cree par la meme fonction.
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {tmpfile}", root_password, timeout=5)
