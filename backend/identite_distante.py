"""
identite_distante.py - Executer un geste SOUS L'IDENTITE d'un compte distant.

Audit 2026-11-24, SEC-PY-1.

Le backend ecrivait EN ROOT dans le HOME des comptes geres : `.bashrc`,
`.bashrc.local`, `.ssh/`, `authorized_keys`, et leurs sauvegardes. Or ce HOME
appartient au compte, qui y pose ce qu'il veut — y compris un lien symbolique.
Root suit le lien :

    ~/.bashrc  -> /etc/ld.so.preload   l'ecriture root vise le chargeur
    ~/.ssh     -> /root/.ssh           `chown alice` donne a alice les cles
                                       de root ; `rm -f` les efface

Verifier « ce n'est pas un lien » PUIS ecrire laisse une fenetre : entre les
deux, le compte remplace le fichier. Aucun controle prealable ne la ferme.

La correction est PAR CONSTRUCTION : le geste s'execute avec les droits du
compte. Un lien qu'il a pose ne mene alors qu'ou il pouvait deja ecrire — il
n'y a plus rien a verifier, donc plus de course.

`runuser -u` (util-linux : Debian, Ubuntu, RHEL et derives) ne passe PAS par le
shell de connexion du compte : il marche pour un compte en `nologin`, et pour
un compte verrouille (sa pile PAM n'a pas de module `account`). Sans `runuser`
(BusyBox), repli sur `su -s /bin/sh`, qui impose lui aussi le shell au lieu de
lire celui du compte.
"""
import re
import shlex

# ══ LA REGLE DE NOM DE COMPTE DU BACKEND — UNE SEULE (audit n°2, L1-02 / L1-15 / L1-29) ══
#
# Cinq regles differentes vivaient dans le backend (`configure_servers`,
# `sudo_manager`, `sftp_manager`, ce module, `routes/ssh.py`). Elles divergeaient
# sur trois points qui comptent :
#
#   - le TIRET en tete (`-D`, `-f`) passait `configure_servers` et
#     `routes/ssh.py`, puis atteignait `useradd`, `id -u`, `userdel -f` sans `--` :
#     lu comme une OPTION ;
#   - `ALL` passait toutes les regles qui admettent les majuscules, et
#     `render_policy` ecrivait `ALL ALL=(root) NOPASSWD:ALL` : dans sudoers(5),
#     `ALL` en position d'utilisateur designe TOUS les comptes de la machine ;
#   - un nom entierement en majuscules (`ADMINS`) est lu par sudoers comme un
#     ALIAS (`User_Alias`), pas comme un compte.
#
# Desormais tout le backend derive d'ICI. Le domaine general (noms DECOUVERTS
# dans `/etc/passwd`, majuscules et points compris : `Debian-exim`, `john.doe`)
# est `motif_nom_invalide` ; le domaine sudoers/sshd ajoute deux contraintes de
# FICHIER et de grammaire, et seulement elles : `nom_utilisable_dans_sudoers`.
_NOM_COMPTE_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$')

# sudoers(5) : `ALL` est un mot reserve, et un mot en MAJUSCULES (chiffres et
# souligne admis apres la premiere lettre) est un nom d'alias. Ni l'un ni
# l'autre ne designe un compte.
_ALIAS_SUDOERS_RE = re.compile(r'^[A-Z][A-Z0-9_]*$')

# Codes de refus : l'ecran les traduit (`comptes-distants.js`), une cause par code.
MOTIF_NOM_VIDE = 'vide'
MOTIF_NOM_TROP_LONG = 'trop_long'
MOTIF_NOM_COMPOSANT_DE_CHEMIN = 'composant_de_chemin'
MOTIF_NOM_CARACTERES_INTERDITS = 'caracteres_interdits'
MOTIF_NOM_RESERVE = 'nom_reserve'


def motif_nom_invalide(nom):
    """Rend le CODE du motif de refus d'un nom de compte, ou None s'il est valide.

    L'ordre des tests porte le sens : le motif le plus PRECIS gagne (un nom vide
    n'est pas « un composant de chemin »).
    """
    if not isinstance(nom, str) or not nom:
        return MOTIF_NOM_VIDE
    if len(nom) > 32:
        return MOTIF_NOM_TROP_LONG
    if nom.strip('.') == '':
        return MOTIF_NOM_COMPOSANT_DE_CHEMIN
    # Premier caractere ni `-` (option) ni `.` (fichier cache, composant de
    # chemin) ; aucun espace, aucun metacaractere, aucun saut de ligne.
    if not _NOM_COMPTE_RE.fullmatch(nom):
        return MOTIF_NOM_CARACTERES_INTERDITS
    if _ALIAS_SUDOERS_RE.fullmatch(nom):
        return MOTIF_NOM_RESERVE
    return None


def nom_de_compte_valide(nom) -> bool:
    """Vrai si `nom` est un nom de compte que le backend accepte d'interpoler."""
    return motif_nom_invalide(nom) is None


def nom_sur_pour_retrait(nom) -> bool:
    """Vrai si l'on peut RETIRER quelque chose a ce compte (cle, sudo, le compte lui-meme).

    La forme sure suffit : caracteres, longueur, ni `-` ni `.` en tete. Un nom
    RESERVE (`DEV`, `OPS`) n'interdit que de POSER un droit — le refuser aussi
    ici laissait a un compte deja deploye sa cle et son `NOPASSWD:ALL`, sans
    moyen de les lui reprendre (audit n°3, P2-03).
    """
    return motif_nom_invalide(nom) in (None, MOTIF_NOM_RESERVE)


def nom_utilisable_dans_sudoers(nom) -> bool:
    """Le domaine des fichiers `sudoers.d` et `sshd_config.d` : la regle generale, plus deux contraintes.

    - pas de POINT : sudo ignore en silence tout fichier de `/etc/sudoers.d`
      dont le nom en contient un (sudoers(5), `#includedir`) — une politique
      pour `a.b` serait ecrite et jamais appliquee ;
    - pas de CHIFFRE en tete : un mot numerique se lit comme un UID ailleurs
      dans la grammaire ; la regle precedente de ce domaine le refusait deja.
    """
    return (nom_de_compte_valide(nom)
            and '.' not in nom
            and not nom[0].isdigit())


def en_tant_que(utilisateur: str, script: str) -> str:
    """La commande (a lancer EN ROOT) qui execute `script` sous l'identite de `utilisateur`.

    Le code de sortie rendu est celui du script. La forme sure du nom suffit ici :
    c'est a l'appelant qui POSE un droit d'exiger `nom_de_compte_valide`.
    """
    if not nom_sur_pour_retrait(utilisateur):
        raise ValueError(f"nom de compte refuse : {utilisateur!r}")
    u = shlex.quote(utilisateur)
    s = shlex.quote(script)
    # Les espaces autour des `;` gardent le script en un seul mot pour
    # `shlex.split` : c'est ce qui permet de le relire dans les tests.
    return (f"if command -v runuser >/dev/null 2>&1 ; "
            f"then runuser -u {u} -- sh -c {s} ; "
            f"else su -s /bin/sh {u} -c {s} ; fi")
