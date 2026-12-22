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

# Pas de tiret en tete : un nom ne doit jamais pouvoir se lire comme une option.
_NOM_COMPTE_RE = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$')


def en_tant_que(utilisateur: str, script: str) -> str:
    """La commande (a lancer EN ROOT) qui execute `script` sous l'identite de `utilisateur`.

    Le code de sortie rendu est celui du script.
    """
    if not _NOM_COMPTE_RE.fullmatch(utilisateur or ''):
        raise ValueError(f"nom de compte refuse : {utilisateur!r}")
    u = shlex.quote(utilisateur)
    s = shlex.quote(script)
    # Les espaces autour des `;` gardent le script en un seul mot pour
    # `shlex.split` : c'est ce qui permet de le relire dans les tests.
    return (f"if command -v runuser >/dev/null 2>&1 ; "
            f"then runuser -u {u} -- sh -c {s} ; "
            f"else su -s /bin/sh {u} -c {s} ; fi")
