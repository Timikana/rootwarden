"""
iptables_manager.py - Gestion des règles iptables/ip6tables pour RootWarden.

Rôle :
    Lecture et application des règles iptables (IPv4 et IPv6) sur des serveurs
    distants via SSH. Toute écriture de règles passe par un encodage base64 afin
    d'éliminer le risque d'injection de commandes shell.

Dépendances clés :
    - ssh_utils.execute_as_root  : exécution de commandes en tant que root via SSH
    - encryption.Encryption      : déchiffrement des mots de passe stockés en BDD
    - config.Config              : paramètres globaux de l'application

Note de sécurité :
    L'écriture des règles dans les fichiers distants utilise exclusivement base64
    (fonction _write_rules_safe) pour éviter tout risque d'injection via les
    caractères spéciaux présents dans les règles iptables.
"""

import base64
import logging
import secrets
import re
import shlex

from config import Config
from encryption import Encryption
from ssh_utils import (
    connect_ssh,
    ssh_session,
    execute_as_root,
    clean_output,
)

_log = logging.getLogger(__name__)

# Instance partagée du moteur de chiffrement/déchiffrement
encryptor = Encryption()


def decrypt_password(encrypted_password: str) -> str:
    """
    Déchiffre un mot de passe chiffré via la classe Encryption.

    Args:
        encrypted_password: Mot de passe chiffré tel que stocké en base de données.

    Returns:
        Le mot de passe en clair, ou une chaîne vide en cas d'erreur ou de valeur nulle.
    """
    if not encrypted_password:
        return ""
    try:
        return encryptor.decrypt_password(encrypted_password)
    except Exception as e:
        _log.error("Erreur déchiffrement iptables_manager : %s", e)
        return ""


# ---------------------------------------------------------------------------
# Lecture des règles
# ---------------------------------------------------------------------------

class LecturePareFeu(RuntimeError):
    """Une lecture du pare-feu a échoué : l'état est INCONNU, pas vide."""

    def __init__(self, objet: str, famille: str, detail: str):
        self.famille = famille
        detail = " ".join((detail or "").split())[:200] or "aucune sortie"
        super().__init__(f"Lecture impossible : {objet} ({famille}). La machine a répondu : {detail}")


# Rendu à la place d'un jeu IPv6 quand il n'y en a pas (l'écran le reconnaît).
SANS_IPV6 = "No IPv6 rules"

DOSSIER_PERSISTANT = "/etc/iptables"

_FICHIER_ABSENT = 44


def _regles_actives(client, root_password: str, binaire: str, famille: str) -> str:
    """``ip[6]tables -L``. Même sans aucune règle, la commande écrit ses trois
    chaînes : une sortie vide est toujours un échec."""
    commande = f"{binaire} -L -v -n"
    if famille == "IPv6":
        # Pas d'ip6tables, ou IPv6 coupé dans le noyau : cas normal, pas un échec.
        commande = (f"if ! command -v {binaire} >/dev/null 2>&1 || [ ! -e /proc/net/if_inet6 ]; "
                    f"then echo '{SANS_IPV6}'; else {commande}; fi")
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"PATH=\"$PATH:/usr/sbin:/sbin\"; {commande}", root_password)
    if code != 0 or not (out or "").strip():
        raise LecturePareFeu("règles actives", famille, err or out)
    return out


def _regles_du_fichier(client, root_password: str, nom: str, famille: str, absent: str) -> str:
    """Contenu de /etc/iptables/<nom>, ou ``absent`` si le fichier n'existe pas."""
    chemin = f"{DOSSIER_PERSISTANT}/{nom}"
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"if [ -e {chemin} ]; then cat {chemin}; else exit {_FICHIER_ABSENT}; fi", root_password)
    if code == _FICHIER_ABSENT:
        return absent
    if code != 0:
        raise LecturePareFeu(f"fichier {chemin}", famille, err or out)
    return out


def get_iptables_rules(client, root_password: str, actives: bool = True) -> dict:
    """
    Récupère les règles actives (IPv4 + IPv6) et les fichiers rules.v4/v6.

    Args:
        client:        Client SSH Paramiko connecté au serveur cible.
        root_password: Mot de passe root en clair pour l'élévation de privilèges.
        actives:       False : seuls les deux fichiers sont lus (archivage).

    Returns:
        dict avec les clés :
            - current_rules_v4 (str) : règles IPv4 actives
            - current_rules_v6 (str) : règles IPv6 actives, ou ``No IPv6 rules``
            - file_rules_v4    (str) : contenu de /etc/iptables/rules.v4, '' si absent
            - file_rules_v6    (str) : contenu de /etc/iptables/rules.v6, ou ``No IPv6 rules``

    Raises:
        LecturePareFeu: une lecture a échoué. Rien n'est rendu : un échec
            affiché comme un pare-feu vide se lirait « tout est accepté ».
    """
    try:
        _log.info("Récupération des règles iptables.")
        regles = {}
        if actives:
            regles["current_rules_v4"] = _regles_actives(client, root_password, "iptables", "IPv4")
            regles["current_rules_v6"] = _regles_actives(client, root_password, "ip6tables", "IPv6")
        regles["file_rules_v4"] = _regles_du_fichier(client, root_password, "rules.v4", "IPv4", "")
        regles["file_rules_v6"] = _regles_du_fichier(client, root_password, "rules.v6", "IPv6", SANS_IPV6)
        return regles
    except Exception as e:
        _log.error("get_iptables_rules : %s", e)
        raise


def dossier_persistant_present(client, root_password: str) -> bool:
    """/etc/iptables existe-t-il ? Il vient du paquet iptables-persistent, qui
    recharge aussi les règles au démarrage."""
    out, err, code = execute_as_root(
        client, "if [ -d /etc/iptables ]; then echo RW_DOSSIER_OUI; else echo RW_DOSSIER_NON; fi",
        root_password, timeout=10)
    reponses = {ligne.strip() for ligne in (out or "").splitlines()} & {"RW_DOSSIER_OUI", "RW_DOSSIER_NON"}
    if code != 0 or len(reponses) != 1:
        raise LecturePareFeu(f"dossier {DOSSIER_PERSISTANT}", "IPv4", err or out)
    return reponses == {"RW_DOSSIER_OUI"}


# ---------------------------------------------------------------------------
# Application des règles
# ---------------------------------------------------------------------------

def _write_rules_safe(client, root_password: str, rules: str, dest_path: str) -> None:
    """
    Écrit des règles iptables dans un fichier distant via encodage base64.

    L'encodage base64 garantit qu'aucun caractère spécial contenu dans les règles
    ne peut être interprété comme une commande shell (anti-injection).
    La commande distante décode le base64 puis redirige vers le fichier cible.

    ⚠ CE QUE LE BASE64 PROTÈGE, ET CE QU'IL NE PROTÈGE PAS
    ------------------------------------------------------
    Il protège ``rules``. **Il n'a jamais protégé ``dest_path``**, qui était
    interpolé BRUT dans une commande exécutée en root — et le paragraphe
    ci-dessus se lit comme s'il couvrait toute la commande. *Un commentaire qui
    ratifie le défaut est pire qu'un défaut sans commentaire : il fait passer la
    relecture suivante à côté.*

    ``rules``     sûr par CONSTRUCTION  (base64, aucun caractère ne survit)
    ``dest_path`` sûr par CONVENTION    (les deux appelants passent un littéral)

    **Une sûreté par convention tient tant que personne n'ajoute d'appelant.**
    Or I5 — application et retour arrière — est précisément le sous-lot qui en
    ajoute, et toute fonctionnalité qui *dérive* une destination (sauvegarde
    nommée, fichier d'attente, chemin par machine) transformerait ce paramètre
    en **injection de commande root**.

    ``shlex.quote`` referme la classe AVANT que le premier appelant dérivé
    n'existe. Sur les deux chemins littéraux actuels il ne change rien : ils ne
    portent aucun caractère à échapper, et la commande produite est identique.

    Args:
        client:        Client SSH Paramiko connecté au serveur cible.
        root_password: Mot de passe root en clair pour l'élévation de privilèges.
        rules:         Contenu des règles iptables à écrire (texte brut).
        dest_path:     Chemin absolu du fichier de destination sur le serveur distant.
    """
    encoded = base64.b64encode(rules.encode('utf-8')).decode('ascii')
    execute_as_root(client,
        f"printf '%s' '{encoded}' | base64 -d > {shlex.quote(dest_path)}",
        root_password)


def _nouveau_temporaire(suffixe: str = 'tmp') -> str:
    """Un chemin de temporaire dans /etc/iptables/ (meme systeme de fichiers)."""
    return f"/etc/iptables/.rootwarden-ipt-{secrets.token_hex(8)}.{suffixe}"


def _prepare_temporaire(client, root_password: str, rules: str,
                        restore_cmd: str, tmp: str) -> None:
    """Pas 1 a 3 : creer, ecrire, verifier puis VALIDER `tmp`. Leve `RuntimeError`.

    Le principe : VALIDER d'abord, INSTALLER ensuite.

    ══ SEC-017 : L'ORDRE ETAIT ECRIRE PUIS CHARGER, ET L'ECHEC ETAIT MUET ══════

    L'ancienne sequence ecrasait `rules.v4` — le fichier de DEMARRAGE — puis
    lancait `iptables-restore` **en jetant son code de retour**, et journalisait
    « appliquees avec succes » de facon INCONDITIONNELLE. Un jeu illisible
    laissait donc :

        le noyau     ses anciennes regles       -> la machine a l'air saine
        le disque    le jeu qui ne charge pas   -> au prochain REDEMARRAGE elle
                                                   se releve SANS PARE-FEU
        l'appelant   un succes                  -> personne ne relie l'incident
                                                   au changement

    Le defaut ne se manifestait pas au moment du geste mais des SEMAINES plus
    tard, deconnecte de sa cause. *Specification : `3128e1d2`.*

    ══ CINQ CONTROLES, ET CHACUN INSPECTE SON CODE DE SORTIE ══════════════════

    Aucun appel de ce fichier ne regardait un code de retour — le mot `code` n'y
    figurait pas une seule fois. **Il n'y avait donc aucun motif correct a imiter
    ICI : le traitement juste est INTRODUIT, pas copie.** *Le dessin vient de
    `sudo_manager` — valider un temporaire, n'installer qu'apres — mais trois de
    ses pieces ne se recopient pas.*

    ══ LES TROIS PIEGES DU MODELE ═════════════════════════════════════════════

    1. `sudo_manager._write_to_remote` JETTE sa valeur de retour. Si l'ecriture
       echoue partiellement, la validation porte sur un temporaire tronque — et
       une validation de syntaxe sur un fichier VIDE REUSSIT. *Le modele est bon
       dans son ORDRE et incomplet dans son PREMIER PAS.* D'ou le controle 2 bis
       ci-dessous, qui n'existe pas dans le modele.
    2. Le mode est **0640**, pas 0440. *`rules.v4` est a 0640 aujourd'hui ;
       `sudo_manager` emploie 0440 parce que `sudoers` l'EXIGE. Copier le mode
       changerait les droits en croyant copier le dessin.*
    3. Le temporaire vit dans **`/etc/iptables/`**, pas dans `/tmp`. *`mv` n'est
       atomique que sur le MEME systeme de fichiers ; `/tmp` et `/etc` peuvent
       etre des montages distincts, et le `mv` degenererait en copie — donc en
       fenetre ou le fichier de demarrage est incomplet.*

    ⚠ **Le temoin qui prouve la propriete porte sur l'EMPREINTE, pas sur le code
    rendu** : `md5sum` de la cible avant, appliquer un jeu illisible, `md5sum`
    apres — il DOIT etre identique. *Un correctif qui rendrait un echec en ayant
    quand meme ecrit passerait un test qui ne lit que le code de retour.*

    ══ AUDIT N°2 (L3-24) : DECOUPE EN TROIS PAS ══════════════════════════════

    Cette fonction fait les pas 1 a 3 (creer, ecrire, verifier, valider) ;
    `_charge` fait le pas 4 et `_installe` le pas 5. `apply_iptables_rules` peut ainsi VALIDER les deux familles avant
    d'en charger une seule, et defaire IPv4 si IPv6 echoue au chargement.
    Le chemin `tmp` vient de l'appelant, qui le retire dans tous les cas.
    """
    # ------------------------------------------------------------------
    # POURQUOI LES `nosemgrep` DE CE FICHIER SONT LEGITIMES
    #
    # La regle `rw-shell-fstring-execute-as-root` porte sur la VALEUR
    # interpolee, pas sur le pas qui l'utilise. Les commentaires de chaque
    # etape decrivent la CONCEPTION (pourquoi cet ordre, pourquoi ce
    # controle) : ils ne justifient PAS l'exemption. La justification est
    # ici, une fois, et elle porte sur les valeurs.
    #
    # Seules QUATRE valeurs atteignent un shell dans ces fonctions :
    #   tmp / avant  prefixe litteral + `secrets.token_hex(8)` -> [0-9a-f]{16}
    #                inexprimable autrement : aucun caractere de shell possible
    #   dest_path    litteral a l'appelant ('/etc/iptables/rules.v4|v6')
    #   restore_cmd  litteral a l'appelant ('ip[6]tables-restore')
    #   save_cmd     litteral a l'appelant ('iptables-save')
    # `code`, `err` et `out` n'apparaissent que dans des `RuntimeError`.
    #
    # ⚠ CRITERE POUR UN APPEL SUPPLEMENTAIRE — ne pas recopier `nosemgrep`
    # parce qu'il est deja la. L'exemption ne vaut que si la valeur
    # interpolee est un litteral, un jeton hexadecimal, ou un entier borne
    # DERIVE de l'entree (jamais une chaine echappee). Sinon : passer par
    # `shlex.quote`, ou par une charge base64 -- et se souvenir que ce dernier
    # gage porte sur le shell, pas sur le PUITS (cf E-463, sink `cron.d`).
    # ------------------------------------------------------------------
    # 1. Mode et proprietaire poses A LA CREATION : aucune fenetre ou le
    #    fichier existe avec des droits plus larges.
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"install -m 0640 -o root -g root /dev/null {tmp}",
        root_password, timeout=10)
    if code != 0:
        # `err or out` : le transport `su` fusionne parfois stderr dans stdout,
        # et un refus qui nomme l'etape sans la CAUSE n'instruit pas.
        raise RuntimeError(
            f"creation du temporaire impossible (code {code}) : "
            f"{((err or out) or 'aucune sortie').strip()[:200]}")

    # 2. Ecrire dans le TEMPORAIRE, jamais dans la cible a ce stade.
    _write_rules_safe(client, root_password, rules, tmp)

    # 2 bis. VERIFIER que l'ecriture a abouti — le pas que le modele omet.
    #        Une validation de syntaxe sur un fichier vide ne dirait rien :
    #        un jeu vide est syntaxiquement valide.
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"wc -c < {tmp}", root_password, timeout=10)
    if code != 0 or not out.strip().isdigit() or int(out.strip()) == 0:
        raise RuntimeError("le temporaire est vide ou illisible apres ecriture")

    # 3. VALIDER. En cas d'echec la cible n'a PAS ete touchee.
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"{restore_cmd} --test < {tmp}", root_password, timeout=20)
    if code != 0:
        raise RuntimeError(
            f"jeu de regles refuse par {restore_cmd} --test : {(err or out)[:300]}")


def _charge(client, root_password: str, tmp: str, restore_cmd: str, dest_path: str) -> None:
    """4. CHARGER DEPUIS LE TEMPORAIRE — et c'est l'ordre qui compte.

    ⚠ CORRECTION DE LA SPECIFICATION, ETABLIE PAR LE TEMOIN SUR LA MACHINE 3.
    Elle listait : `--test`, puis `mv`, puis charger. Son TITRE disait
    « charger puis ecrire » et ses etapes faisaient l'inverse ; j'ai
    implemente les etapes, et le temoin a refuse.

    Mesure du 2026-09-08, jeu `-A INPUT -j CETTE_CIBLE_NEXISTE_PAS` :

        iptables-restore --test < tmp   ->  code 0   ACCEPTE
        iptables-restore     < tmp      ->  code 2   REFUSE

    **`--test` valide l'ANALYSE, pas l'existence des cibles.** Un jeu qui
    passe `--test` peut donc echouer au chargement reel — et si le `mv` a eu
    lieu entre les deux, le fichier de DEMARRAGE porte deja le jeu qui ne
    charge pas. Le seul gage suffisant est le chargement REEL : on charge
    depuis le temporaire, et on n'installe qu'apres.
    """
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"{restore_cmd} < {tmp}", root_password, timeout=30)
    if code != 0:
        raise RuntimeError(
            f"{restore_cmd} a refuse le jeu (code {code}) : "
            f"{((err or out) or 'aucune sortie').strip()[:300]} "
            f"— {dest_path} est INTACT")


def _installe(client, root_password: str, tmp: str, dest_path: str) -> None:
    """5. INSTALLER, une fois le chargement PROUVE.

    `mv` sur le meme systeme de fichiers : atomique. A ce stade le noyau porte
    deja ces regles, donc le fichier de demarrage ne peut plus diverger du
    comportement observe.
    """
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client,
        f"mv {tmp} {dest_path} && chown root:root {dest_path} "
        f"&& chmod 0640 {dest_path}",
        root_password, timeout=10)
    if code != 0:
        raise RuntimeError(
            f"regles CHARGEES mais installation de {dest_path} impossible "
            f"(code {code}) : {((err or out) or 'aucune sortie').strip()[:200]} "
            f"— le noyau et le fichier de demarrage DIVERGENT")
    _log.info("%s : valide, installe et charge.", dest_path)


def _instantane(client, root_password: str, save_cmd: str):
    """L'etat IPv4 du NOYAU avant tout chargement, pour pouvoir le remettre.

    Rend (chemin, pris) : `pris` est faux si l'instantane n'a pas pu etre pris
    ou s'il est vide (un noyau sans table chargee n'a rien a restaurer). Pas
    d'exception : l'instantane est une assurance, son absence est dite dans le
    message d'echec, pas un motif de refus. Le chemin est rendu dans les deux
    cas : l'appelant le retire toujours.

    Le fichier, cree en 0600, ne vit que le temps de l'application.
    """
    avant = _nouveau_temporaire('avant')
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(
        client, f"install -m 0600 -o root -g root /dev/null {avant} && {save_cmd} > {avant}",
        root_password, timeout=20)
    if code != 0:
        _log.warning("instantane %s impossible (code %s)", save_cmd, code)
        return avant, False
    # nosemgrep: rw-shell-fstring-execute-as-root
    out, err, code = execute_as_root(client, f"wc -c < {avant}", root_password, timeout=10)
    if code != 0 or not out.strip().isdigit() or int(out.strip()) == 0:
        _log.warning("instantane %s vide ou illisible", save_cmd)
        return avant, False
    return avant, True


def _supprime(client, root_password: str, chemin: str) -> None:
    """Retire un temporaire ou un instantane ; ne leve jamais."""
    try:
        # nosemgrep: rw-shell-fstring-execute-as-root
        execute_as_root(client, f"rm -f {chemin}", root_password, timeout=10)
    except Exception as e:  # le nettoyage ne masque pas l'erreur d'origine
        _log.warning("suppression de %s impossible : %s", chemin, e)


def apply_iptables_rules(client, root_password: str,
                         rules_v4: str, rules_v6: str = None) -> None:
    """
    Applique des regles iptables (et ip6tables) sur un serveur distant.

    Sequence (audit n°2, L3-24 — elle ne laisse plus IPv4 applique seul) :
      1. Pour CHAQUE famille fournie : temporaire 0640 dans /etc/iptables/,
         ecriture base64, controle de taille, `ip[6]tables-restore --test`.
         Un echec ici ne touche RIEN, ni noyau ni fichier.
      2. Si IPv6 suit : instantane du noyau IPv4 (`iptables-save`).
      3. Chargement IPv4 depuis son temporaire.
      4. Chargement IPv6 ; s'il echoue, l'instantane IPv4 est RECHARGE et
         l'exception le dit (ou dit qu'il n'a pas pu l'etre).
      5. Installation (`mv`) des fichiers de demarrage, une fois les deux
         chargements prouves. Les temporaires ne survivent jamais.

    Args:
        client:        Client SSH Paramiko connecte au serveur cible.
        root_password: Mot de passe root en clair pour l'elevation de privileges.
        rules_v4:      Regles IPv4 au format iptables-save (texte brut).
        rules_v6:      Regles IPv6 au format ip6tables-save (optionnel ; vide
                       ou None : IPv6 n'est pas touche).

    Raises:
        RuntimeError: sur tout echec, avec l'etat dans lequel la machine reste.
    """
    familles = [(rules_v4, "/etc/iptables/rules.v4", "iptables-restore")]
    if rules_v6:
        familles.append((rules_v6, "/etc/iptables/rules.v6", "ip6tables-restore"))
    a_retirer = []
    try:
        _log.info("Application des regles iptables (%d famille(s)).", len(familles))

        # 1. Tout VALIDER avant de rien charger.
        temporaires = []
        for rules, _dest, restore_cmd in familles:
            tmp = _nouveau_temporaire()
            a_retirer.append(tmp)
            temporaires.append(tmp)
            _prepare_temporaire(client, root_password, rules, restore_cmd, tmp)

        # 2. L'assurance : de quoi remettre IPv4 si IPv6 echoue.
        avant, instantane_ok = None, False
        if len(familles) == 2:
            avant, instantane_ok = _instantane(client, root_password, "iptables-save")
            a_retirer.append(avant)

        # 3. IPv4.
        _charge(client, root_password, temporaires[0], "iptables-restore", familles[0][1])

        # 4. IPv6, et le retour d'IPv4 s'il echoue.
        if len(familles) == 2:
            try:
                _charge(client, root_password, temporaires[1], "ip6tables-restore", familles[1][1])
            except RuntimeError as e:
                if not instantane_ok:
                    raise RuntimeError(
                        f"{e} — ATTENTION : le jeu IPv4 est CHARGE (et non installe) ; "
                        f"aucun instantane IPv4 n'a pu etre pris, il n'a pas ete defait") from e
                # nosemgrep: rw-shell-fstring-execute-as-root
                out, err, code = execute_as_root(
                    client, f"iptables-restore < {avant}", root_password, timeout=30)
                if code != 0:
                    raise RuntimeError(
                        f"{e} — ATTENTION : le retour d'IPv4 a echoue (code {code}) : "
                        f"le noyau porte le NOUVEAU jeu IPv4, le fichier l'ANCIEN") from e
                raise RuntimeError(f"{e} — IPv4 remis dans son etat precedent") from e

        # 5. Installer, une fois les chargements prouves.
        for (_rules, dest_path, _restore), tmp in zip(familles, temporaires):
            _installe(client, root_password, tmp, dest_path)

        _log.info("Regles iptables appliquees avec succes.")
    except Exception as e:
        _log.error("apply_iptables_rules : %s", e)
        raise
    finally:
        # Les temporaires ne survivent jamais, meme sur un chemin d'exception.
        # Apres un `mv` reussi ils n'existent plus : `rm -f` est sans effet.
        for chemin in a_retirer:
            _supprime(client, root_password, chemin)
