"""
fail2ban_manager.py - Helpers SSH pour la gestion Fail2ban sur serveurs distants.

Fonctions pures qui prennent un client Paramiko + root_password et executent
des commandes fail2ban-client via execute_as_root().
"""
import base64
import hashlib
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
    message nomme l'ETAPE et son code. Le seul texte distant qu'il porte est le
    motif de `fail2ban-client -t`, borne : c'est lui qui dit quoi corriger.
    """


class Fail2banRefus(Fail2banEchec):
    """Le geste est refuse AVANT toute ecriture : la machine n'a pas change."""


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

def _noms_des_jails(sortie: str) -> list:
    """Les noms de la ligne « Jail list: » de `fail2ban-client status`."""
    for ligne in sortie.splitlines():
        if 'Jail list:' in ligne:
            return [j.strip() for j in ligne.split(':', 1)[1].split(',') if j.strip()]
    return []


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

    jails = _noms_des_jails(out)

    # Nombre de bans par jail ; None quand il n'a pas pu etre lu.
    jail_stats = []
    for jail in jails:
        try:
            info = get_jail_status(client, root_password, jail)
            jail_stats.append({
                'name': jail,
                'currently_banned': info.get('currently_banned', 0),
                'total_banned': info.get('total_banned', 0),
            })
        except Fail2banEchec as e:
            _log.warning("jail %s : %s", jail, e)
            jail_stats.append({'name': jail, 'currently_banned': None, 'total_banned': None})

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


def restart_fail2ban(client, root_password: str) -> None:
    """Redemarre fail2ban et constate qu'il repond ; leve `Fail2banEchec` sinon.

    La configuration est controlee AVANT : la relancer fautive arreterait une
    protection qui, elle, tourne encore.
    """
    _execute_controle(client, root_password, _SCRIPT_REDEMARRAGE)


# ── Configuration ───────────────────────────────────────────────────────────

def get_config_file(client, root_password: str) -> str:
    """Lit le contenu de /etc/fail2ban/jail.local."""
    return _etape(
        client, root_password,
        'if [ -e /etc/fail2ban/jail.local ]; then cat /etc/fail2ban/jail.local; '
        'else echo "[FICHIER ABSENT]"; fi',
        'lecture de jail.local')


# ── Fichiers jail.* : lecture et edition ──────────────────────────────────────
#
# jail.local est ecrit a la main par des humains : virgules, noms d'hote,
# valeurs sur plusieurs lignes, commentaires. On l'EDITE donc sur place, option
# par option, sans jamais le recomposer : ce qui n'est pas touche ne peut pas
# etre perdu. Le decoupage suit celui de `configparser`, que fail2ban emploie
# avec `;` comme commentaire de fin de ligne.

_DOSSIER = '/etc/fail2ban'
_ENTETE_RE = re.compile(r'\[(.+)\]')


class _Option:
    """Une option d'un fichier : sa section, son nom, et ou sa valeur est ecrite."""

    def __init__(self, section, nom, morceau):
        self.section, self.nom, self.morceaux = section, nom, [morceau]


def _fin_utile(ligne: str) -> int:
    """La colonne ou commence le commentaire (ou la fin de la ligne)."""
    if ligne.lstrip()[:1] in ('#', ';'):
        return 0
    m = re.search(r'(?:^|(?<=\s));', ligne)
    return m.start() if m else len(ligne)


def _retrait(ligne: str) -> int:
    return len(ligne) - len(ligne.lstrip())


def _analyse(lignes: list):
    """Rend (options, en-tetes) : les options dans l'ordre, et la derniere ligne
    d'en-tete de chaque section."""
    options, entetes = [], {}
    section = courante = None
    retrait = 0
    for n, ligne in enumerate(lignes):
        fin = _fin_utile(ligne)
        utile = ligne[:fin].strip()
        if not utile:
            continue
        if courante is not None and _retrait(ligne) > retrait:
            courante.morceaux.append((n, 0, fin))
            continue
        retrait = _retrait(ligne)
        courante = None
        entete = _ENTETE_RE.match(utile)
        if entete:
            section = entete.group(1)
            entetes[section] = n
            continue
        separateur = re.search(r'[=:]', ligne[:fin])
        if section is None or separateur is None:
            continue
        courante = _Option(section, ligne[:separateur.start()].strip().lower(),
                           (n, separateur.end(), fin))
        options.append(courante)
    return options, entetes


def _derniere(options: list, section: str, nom: str):
    """L'option qui s'applique : a doublon, fail2ban retient la derniere."""
    trouvees = [o for o in options if o.section == section and o.nom == nom]
    return trouvees[-1] if trouvees else None


def _mots(lignes: list, option) -> list:
    """Les mots d'une valeur, avec leur place : [(ligne, debut, fin, texte)].
    Meme separateurs que fail2ban : blancs, virgules, sauts de ligne."""
    return [(n, a + m.start(), a + m.end(), m.group())
            for n, a, b in option.morceaux
            for m in re.finditer(r'[^\s,]+', lignes[n][a:b])]


def _valeurs(texte: str) -> dict:
    """{(section, option): [mots]} — sert a prouver qu'une edition n'a rien touche d'autre."""
    lignes = texte.split('\n')
    options, _ = _analyse(lignes)
    return {(o.section, o.nom): [m[3] for m in _mots(lignes, o)] for o in options}


def _verifie_edition(avant: str, apres: str, attendues: dict):
    """Refuse d'ecrire un fichier dont une AUTRE valeur aurait change."""
    if _valeurs(apres) != {**_valeurs(avant), **attendues}:
        raise Fail2banRefus(
            "la forme de jail.local n'a pas été comprise : rien n'a été écrit. "
            "Modifiez ce fichier sur la machine.")


def _insere(lignes: list, entetes: dict, section: str, nouvelles: list):
    """Pose des options juste sous l'en-tete de la section, creee en fin de fichier
    si elle manque. Le retrait de la section est repris : une option moins en retrait
    que la suivante l'avalerait comme une suite de sa valeur."""
    if section not in entetes:
        while lignes and not lignes[-1].strip():
            lignes.pop()
        lignes += ([''] if lignes else []) + [f'[{section}]'] + nouvelles + ['']
        return
    n = entetes[section] + 1
    suivante = next((l for l in lignes[n:] if l[:_fin_utile(l)].strip()), '')
    marge = '' if _ENTETE_RE.match(suivante.strip()) else suivante[:_retrait(suivante)]
    lignes[n:n] = [marge + x for x in nouvelles]


def _regle_options(texte: str, section: str, valeurs: dict) -> str:
    """Pose `valeurs` dans une section ; toutes ses autres options restent."""
    lignes = texte.split('\n')
    options, entetes = _analyse(lignes)
    absentes, effacees = [], []
    for nom, valeur in valeurs.items():
        option = _derniere(options, section, nom)
        if option is None:
            absentes.append(f'{nom} = {valeur}')
            continue
        n, a, b = option.morceaux[0]
        ligne = lignes[n]
        reste = ligne[a:b][len(ligne[a:b].rstrip()):] + ligne[b:]
        lignes[n] = f'{ligne[:a]} {valeur}{reste}'
        effacees += [m[0] for m in option.morceaux[1:]]
    if absentes:
        _insere(lignes, entetes, section, absentes)
        # Les lignes a effacer sont apres l'en-tete ou avant : recalees.
        if section in entetes:
            effacees = [n + len(absentes) if n > entetes[section] else n for n in effacees]
    for n in sorted(effacees, reverse=True):
        del lignes[n]
    apres = '\n'.join(lignes)
    _verifie_edition(texte, apres, {(section, k): re.findall(r'[^\s,]+', str(v))
                                    for k, v in valeurs.items()})
    return apres


def _lit_config(client, root_password: str) -> list:
    """Les fichiers jail.* DANS L'ORDRE ou fail2ban les lit : [(chemin, texte)].

    jail.conf, jail.d/*.conf, jail.local, jail.d/*.local : le dernier l'emporte.
    En base64 : `execute_as_root` retire les blancs de bord, or le fichier doit
    revenir a l'octet pres.
    """
    d = shlex.quote(_DOSSIER)
    out = _etape(
        client, root_password,
        f"d={d}\n"
        'for f in "$d"/jail.conf "$d"/jail.d/*.conf "$d"/jail.local "$d"/jail.d/*.local; do\n'
        '  [ -e "$f" ] || continue\n'
        '  c=$(base64 < "$f") || exit 3\n'
        "  printf '@%s\\n%s\\n' \"${f#\"$d\"/}\" \"$c\"\n"
        'done\n'
        'echo @@FIN',
        'lecture de la configuration de fail2ban')
    if not out.rstrip().endswith('@@FIN'):
        raise Fail2banEchec('lecture de la configuration de fail2ban : réponse incomplète')
    fichiers = {}
    for bloc in re.split(r'^@', out, flags=re.M)[1:-1]:
        chemin, _, contenu = bloc.partition('\n')
        fichiers[chemin.strip()] = base64.b64decode(contenu).decode('utf-8', 'surrogateescape')

    def rang(chemin):
        return (chemin.endswith('.local'), chemin.startswith('jail.d/'), chemin)
    return [(c, fichiers[c]) for c in sorted(fichiers, key=rang)]


def _option_appliquee(fichiers: list, section: str, nom: str):
    """(chemin, mots) de l'option retenue par fail2ban, ou (None, None)."""
    for chemin, texte in reversed(fichiers):
        lignes = texte.split('\n')
        option = _derniere(_analyse(lignes)[0], section, nom)
        if option is not None:
            return chemin, [m[3] for m in _mots(lignes, option)]
    return None, None


def _apres_jail_local(chemin) -> bool:
    """Ce fichier est-il lu APRES jail.local, et donc prioritaire sur lui ?"""
    return bool(chemin) and chemin.startswith('jail.d/') and chemin.endswith('.local')


# ── Ecriture controlee et redemarrage ───────────────────────────────────────
#
# Un seul script distant : controle, redemarrage, et remise du fichier precedent
# en cas d'echec. Une coupure de la session ne peut donc pas laisser la machine
# entre deux etapes.
#
# `systemctl restart` ne suffit pas a conclure : l'unite de Debian est
# `Type=simple`, il sort en 0 meme si fail2ban meurt aussitot. Seule sa reponse
# (`fail2ban-client ping`) prouve qu'il tourne.

_SCRIPT_COMMUN = r"""trap '' HUP
remis=sans_objet
issue() {
  [ -z "$sauvegarde" ] || rm -f "$sauvegarde"
  printf 'RW_ISSUE=%s REMIS=%s
' "$1" "$remis"
  printf '%s
' "$2" | tail -n 6
  exit 0
}
controle() {
  # Une version sans `--test` n'est pas controlable : le redemarrage tranchera.
  fail2ban-client --help 2>&1 | grep -q -- '--test' || return 0
  motif=$(fail2ban-client -t 2>&1)
}
relance() {
  motif=$(systemctl restart fail2ban 2>&1) || return 1
  essai=0
  while [ "$essai" -lt 20 ]; do
    if fail2ban-client ping >/dev/null 2>&1; then return 0; fi
    case "$(systemctl is-active fail2ban 2>/dev/null)" in failed|inactive) return 1 ;; esac
    essai=$((essai + 1)); sleep 1
  done
  return 2
}
"""

_SCRIPT_REDEMARRAGE = _SCRIPT_COMMUN + r"""sauvegarde=
controle || issue controle "$motif"
relance
case $? in 0) issue ok ;; 1) issue arrete "$motif" ;; *) issue muet ;; esac
"""

_SCRIPT_ECRITURE = _SCRIPT_COMMUN + r"""f="$d/jail.local"
sauvegarde=; t=
empreinte() { if [ -e "$1" ]; then sha256sum < "$1" | cut -d' ' -f1; else echo absent; fi; }
remet() {
  if [ -n "$sauvegarde" ]; then mv -f "$sauvegarde" "$f"; else rm -f "$f"; fi
  if [ "$(empreinte "$f")" = "$avant" ]; then remis=oui; sauvegarde=; else remis=non; fi
}
[ "$(empreinte "$f")" = "$avant" ] || issue change
if [ -e "$f" ]; then
  sauvegarde=$(mktemp "$d/.jail.local.XXXXXX") && cp -p "$f" "$sauvegarde" || issue ecriture
fi
t=$(mktemp "$d/.jail.local.XXXXXX") || issue ecriture
if [ -n "$sauvegarde" ]; then cp -p "$f" "$t"; else chmod 644 "$t"; fi &&
  printf '%s' "$contenu" | base64 -d > "$t" && [ "$(empreinte "$t")" = "$apres" ] &&
  mv -f "$t" "$f" || { rm -f "$t"; issue ecriture; }
controle || { m=$motif; remet; issue controle "$m"; }
relance
case $? in
  0) issue ok ;;
  1) m=$motif; remet; if relance; then issue arrete "$m"; else issue tout_arrete "$m"; fi ;;
  *) issue muet ;;
esac
"""


def _motif_lisible(texte: str) -> str:
    """Le motif de fail2ban, sans son horodatage ni sa ligne de conclusion."""
    lignes = [re.sub(r'^\S+ \S+ fail2ban\S*\s+\[\d+\]:\s+\w+\s+', '', l).strip()
              for l in (texte or '').splitlines()]
    lignes = [l for l in lignes if l and 'test configuration failed' not in l]
    return re.sub(r'[^\x20-\x7e\u00a0-\uffff]', ' ', ' ; '.join(lignes[-3:]))[:300]


def _execute_controle(client, root_password: str, script: str):
    """Lance un des deux scripts ci-dessus ; leve en disant ce qui s'est passe."""
    out, _err, rc = execute_as_root(client, script, root_password, timeout=120)
    m = re.search(r'^RW_ISSUE=(\w+) REMIS=(\w+)$', out or '', re.M)
    if rc != 0 or m is None:
        raise Fail2banEchec(f"issue inconnue (code {rc}) : relevez l'état avant de recommencer")
    issue, remis = m.groups()
    if issue == 'ok':
        return
    motif = _motif_lisible(out[m.end():])
    motif = f' : {motif}' if motif else ''
    etat = {'oui': ' Le fichier jail.local précédent est remis.',
            'non': " ATTENTION : le fichier jail.local précédent n'a PAS pu être remis."}.get(remis, '')
    raise Fail2banEchec({
        'controle': f"fail2ban refuse cette configuration{motif}. Il n'a pas été redémarré.{etat}",
        'change': "jail.local a été modifié entre-temps : rien n'a été écrit, recommencez.",
        'ecriture': "jail.local n'a pas pu être écrit : il n'a pas changé.",
        'arrete': f"fail2ban n'a pas redémarré{motif}.{etat}"
                  + (' Il tourne de nouveau avec ce fichier.' if remis == 'oui' else ''),
        'tout_arrete': f"fail2ban n'a pas redémarré{motif}.{etat} IL EST ARRÊTÉ : aucune adresse "
                       "n'est plus bannie sur cette machine.",
        'muet': "fail2ban a été relancé mais n'a pas répondu en 20 secondes : relevez son état.",
    }.get(issue, f'issue inconnue ({issue})'))


def _ecrit_jail_local(client, root_password: str, fichiers: list, nouveau: str):
    """Pose jail.local, controle et redemarre ; remet le precedent en cas d'echec."""
    ancien = dict(fichiers).get('jail.local')
    octets = nouveau.encode('utf-8', 'surrogateescape')
    avant = ('absent' if ancien is None else
             hashlib.sha256(ancien.encode('utf-8', 'surrogateescape')).hexdigest())
    _execute_controle(client, root_password, (
        f"d={shlex.quote(_DOSSIER)}\n"
        f"avant={avant}\n"
        f"apres={hashlib.sha256(octets).hexdigest()}\n"
        f"contenu='{base64.b64encode(octets).decode()}'\n") + _SCRIPT_ECRITURE)


# ── Whitelist (ignoreip) ─────────────────────────────────────────────────────

_BLANCHE_PAR_DEFAUT = ['127.0.0.1/8', '::1']


def _est_l_adresse(mot: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(mot) == ipaddress.ip_address(ip)
    except ValueError:
        return False


def _ajoute_mot(lignes: list, option, mot: str):
    n, a, b = option.morceaux[-1]
    pos = a + len(lignes[n][a:b].rstrip())
    lignes[n] = f'{lignes[n][:pos]} {mot}{lignes[n][pos:]}'


def _retire_mots(lignes: list, option, ip: str):
    """Retire l'adresse et UN separateur ; les autres mots gardent leur ecriture."""
    videes = []
    for rang, (n, a, b) in enumerate(option.morceaux):
        fin_utile = b
        while True:
            mots = [(a + m.start(), a + m.end(), m.group())
                    for m in re.finditer(r'[^\s,]+', lignes[n][a:fin_utile])]
            i = next((i for i, m in enumerate(mots) if _est_l_adresse(m[2], ip)), None)
            if i is None:
                break
            deb, fin, _texte = mots[i]
            if i + 1 < len(mots):
                fin = mots[i + 1][0]
            else:
                deb = mots[i - 1][1] if i else a
            lignes[n] = lignes[n][:deb] + lignes[n][fin:]
            fin_utile -= fin - deb
            if rang and not lignes[n].strip():
                videes.append(n)
    for n in reversed(videes):
        del lignes[n]


def manage_whitelist(client, root_password: str, action: str, ip: str = '') -> dict:
    """
    Gere la whitelist ignoreip dans jail.local [DEFAULT].
    action: 'list' | 'add' | 'remove'

    Aucune entree n'est jamais retiree hors celle qui est demandee : un nom
    d'hote, `%(variable)s` ou une forme inconnue de RootWarden reste en place.
    """
    if action != 'list':
        ip = _validate_ip(ip)
    fichiers = _lit_config(client, root_password)

    # ══ DIRE SI LA LISTE EST LUE OU SUPPOSEE ═════════════════════════════
    # `lue` est faux quand aucun fichier ne porte d'`ignoreip` : l'ecran ne doit
    # pas montrer comme ecrite une liste qui n'existe nulle part (E-168).
    source, appliquees = _option_appliquee(fichiers, 'DEFAULT', 'ignoreip')
    lue = source is not None
    actuelles = appliquees if lue else list(_BLANCHE_PAR_DEFAUT)

    if action == 'list':
        return {'success': True, 'ips': actuelles, 'lue': lue, 'source': source or 'jail.local'}

    if _apres_jail_local(source):
        raise Fail2banRefus(
            f"la liste appliquée est celle de {_DOSSIER}/{source}, lu après jail.local : "
            "modifiez ce fichier sur la machine, rien n'a été écrit")

    presente = any(_est_l_adresse(x, ip) for x in actuelles)
    if action == 'add' and presente and lue:
        return {'success': True, 'ips': actuelles, 'lue': True, 'source': source,
                'modifiee': False,
                'message': f"{ip} est déjà dans la liste blanche : rien n'a été modifié"}
    if action == 'remove' and not presente:
        raise Fail2banRefus(f"{ip} n'est pas dans la liste blanche : rien n'a été modifié")

    if action == 'add':
        voulues = actuelles + ([] if presente else [ip])
    else:
        voulues = [x for x in actuelles if not _est_l_adresse(x, ip)]

    texte = dict(fichiers).get('jail.local') or ''
    lignes = texte.split('\n')
    options, entetes = _analyse(lignes)
    option = _derniere(options, 'DEFAULT', 'ignoreip')
    if option is None:
        # La liste vient d'un fichier lu AVANT (jail.conf, jail.d/*.conf), ou des
        # valeurs par defaut : jail.local la masquera, elle y est donc reprise entiere.
        ligne = 'ignoreip = ' + ' '.join(voulues)
        if 'DEFAULT' in entetes:
            _insere(lignes, entetes, 'DEFAULT', [ligne])
        else:
            lignes[0:0] = ['[DEFAULT]', ligne]
    elif action == 'add':
        _ajoute_mot(lignes, option, ip)
    else:
        _retire_mots(lignes, option, ip)
    nouveau = '\n'.join(lignes)
    _verifie_edition(texte, nouveau, {('DEFAULT', 'ignoreip'): voulues})

    _ecrit_jail_local(client, root_password, fichiers, nouveau)
    return {'success': True, 'ips': voulues, 'lue': True, 'source': 'jail.local',
            'modifiee': True,
            'message': (f'{ip} ajoutée à la liste blanche' if action == 'add'
                        else f'{ip} retirée de la liste blanche')}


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
    out, _, rc = execute_as_root(
        client, 'if [ -e /var/log/fail2ban.log ]; then '
                f'tail -n {lines} /var/log/fail2ban.log; else echo "[LOG ABSENT]"; fi',
        root_password, timeout=10)
    if rc != 0:
        raise Fail2banEchec(f'lecture du journal de fail2ban : echec (code {rc})')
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
    # (`|| true` : fail2ban arrete n'a aucune jail active, ce n'est pas un echec)
    active_jails = set(_noms_des_jails(_etape(
        client, root_password, 'fail2ban-client status 2>/dev/null || true',
        'lecture de la liste des jails')))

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
        if 'INSTALLED' not in out and 'MISSING' not in out:
            raise Fail2banEchec(f'detection du service {service} : etat indetermine')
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


def _port_ssh_vu(client):
    """Le port sur lequel la MACHINE recoit cette session, ou None."""
    try:
        _in, sortie, _err = client.exec_command('printf %s "$SSH_CONNECTION"', timeout=10)
        return int(sortie.read().decode('utf-8', 'replace').split()[3])
    except Exception as e:
        _log.warning("port SSH vu par la machine illisible (%s)", type(e).__name__)
        return None


def _regle_jail(client, root_password: str, jail: str, valeurs: dict) -> dict:
    """Pose des options dans la section [jail] de jail.local, sans toucher aux autres.

    Refuse si un fichier lu APRES jail.local fixe une de ces options a une autre
    valeur : le reglage serait ecrit, annonce, et sans effet.
    """
    fichiers = _lit_config(client, root_password)
    for nom, valeur in valeurs.items():
        source, mots = _option_appliquee(fichiers, jail, nom)
        if _apres_jail_local(source) and mots != [str(valeur)]:
            raise Fail2banRefus(
                f"« {nom} » est fixé par {_DOSSIER}/{source}, lu après jail.local : "
                "modifiez ce fichier sur la machine, rien n'a été écrit")
    if jail == 'sshd' and valeurs.get('enabled') == 'true':
        # La jail d'usine surveille le port 22. Ailleurs, elle bannirait sur un
        # port ou personne n'ecoute. Un port choisi par l'exploitant est respecte.
        source, _mots_port = _option_appliquee(fichiers, jail, 'port')
        port = _port_ssh_vu(client)
        if source in (None, 'jail.conf') and port not in (None, 22):
            valeurs = {**valeurs, 'port': f'ssh,{port}'}
    texte = dict(fichiers).get('jail.local') or ''
    _ecrit_jail_local(client, root_password, fichiers, _regle_options(texte, jail, valeurs))
    return valeurs


def enable_jail(client, root_password: str, jail: str,
                maxretry: int = 5, bantime: int = 3600, findtime: int = 600) -> str:
    """Active une jail dans jail.local, redemarre fail2ban et constate qu'elle tourne."""
    jail = _validate_jail(jail)
    maxretry = max(1, min(100, int(maxretry)))
    bantime = max(60, int(bantime))
    findtime = max(60, int(findtime))

    posees = _regle_jail(client, root_password, jail, {
        'enabled': 'true', 'maxretry': maxretry, 'bantime': bantime, 'findtime': findtime})

    # fail2ban repond avant d'avoir lance toutes ses jails : on l'attend.
    _o, _e, rc = execute_as_root(
        client, f'i=0; until fail2ban-client status {shlex.quote(jail)} >/dev/null 2>&1; do '
                'i=$((i+1)); [ "$i" -lt 10 ] || exit 1; sleep 1; done',
        root_password, timeout=60)
    if rc != 0:
        raise Fail2banEchec("le réglage est écrit et fail2ban tourne, mais cette jail "
                            "n'apparaît pas : consultez le journal de fail2ban")
    port = f", port={posees['port']}" if 'port' in posees else ''
    return (f"Jail {jail} active (maxretry={maxretry}, bantime={bantime}s, "
            f"findtime={findtime}s{port})")


def disable_jail(client, root_password: str, jail: str) -> str:
    """Pose enabled=false dans jail.local ; les autres reglages de la jail restent."""
    jail = _validate_jail(jail)
    _regle_jail(client, root_password, jail, {'enabled': 'false'})
    out = _etape(client, root_password, 'fail2ban-client status', 'relecture des jails')
    if jail in _noms_des_jails(out):
        raise Fail2banEchec('fail2ban a redémarré, mais cette jail tourne encore')
    return f"Jail {jail} desactivee"
