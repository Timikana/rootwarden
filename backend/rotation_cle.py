"""
rotation_cle.py - Poser la NOUVELLE cle de plateforme avant de retirer l'ancienne.

Audit n°3, P2-06. La rotation archivait la cle puis demandait un redeploiement
par mot de passe : une machine dont les mots de passe ont ete effaces — l'etat
vers lequel la page Cle de plateforme pousse — devenait injoignable.

La regle, desormais :
  1. la cle suivante est ajoutee a cote de l'ancienne, avec l'ancienne, sur
     chaque compte qui la porte (compte de service, compte SSH) ;
  2. une connexion avec la seule cle suivante le verifie ;
  3. si une machine n'a pas passe l'etape 2 et que la plateforme ne detient pas
     de quoi y revenir (mot de passe SSH, et root sauf si le compte SSH est
     root), la rotation est REFUSEE : la cle courante reste en service.

Pas de confirmation « passer outre » : une machine perdue l'est pour de bon. Pour
une machine eteinte, l'ecran dit les deux sorties, enregistrer ses mots de passe
ou l'archiver.

Chaque compte ecrit dans SON `authorized_keys`, avec ses propres droits : ni
`su`, ni mot de passe root. Aucune fonction d'ici ne lit la requete ni la base.
"""
import base64
import logging
import shlex
from concurrent.futures import ThreadPoolExecutor

import paramiko

from config import Config
from identite_distante import en_tant_que, nom_sur_pour_retrait
from ssh_utils import CleHoteChangee, _is_safe_ssh_host, politique_cle_hote

_log = logging.getLogger(__name__)

# Motifs d'echec : l'ecran les traduit (`cle-plateforme.js`).
INJOIGNABLE = 'injoignable'
CLE_REFUSEE = 'cle_refusee'
CLE_HOTE = 'cle_hote'
ECRITURE = 'ecriture'
SANS_ROOT = 'sans_root'

_DELAI = 10
_EN_PARALLELE = 10


def script_ajout_cle(publique: str, dossier: str = '~/.ssh') -> str:
    """Ajoute `publique` a `authorized_keys`, une seule fois, sans toucher aux autres lignes.

    Un fichier dont la derniere ligne n'est pas terminee collait la nouvelle cle
    a la precedente : les deux devenaient illisibles pour sshd.
    """
    ligne = base64.b64encode((publique.strip() + '\n').encode()).decode()
    blob = shlex.quote(publique.split()[1])
    f = f"{dossier}/authorized_keys"
    return (
        f"umask 077; mkdir -p {dossier} && chmod 700 {dossier} && touch {f} && "
        f"{{ grep -qF -- {blob} {f} || {{ "
        f"{{ [ ! -s {f} ] || [ -z \"$(tail -c 1 {f})\" ] || echo >> {f}; }} && "
        f"printf %s {ligne} | base64 -d >> {f}; }}; }} && chmod 600 {f} && grep -qF -- {blob} {f}"
    )


def _script_seule_cle(publique: str) -> str:
    """`authorized_keys` du compte de service, reduit a `publique`."""
    ligne = base64.b64encode((publique.strip() + '\n').encode()).decode()
    return (f"t=$(mktemp ~/.ssh/.authorized_keys.XXXXXX) && printf %s {ligne} | base64 -d > \"$t\" "
            f"&& chmod 600 \"$t\" && mv -f \"$t\" ~/.ssh/authorized_keys")


def _ouvre(m, compte, cle):
    """Un client connecte en `compte` avec CETTE cle et rien d'autre."""
    hote = str(m.get('ip') or '')
    if not _is_safe_ssh_host(hote):
        raise ValueError(f"adresse refusee : {hote}")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(politique_cle_hote())
    try:
        client.connect(hostname=hote, port=m['port'], username=compte, pkey=cle,
                       look_for_keys=False, allow_agent=False,
                       timeout=_DELAI, banner_timeout=_DELAI, auth_timeout=_DELAI)
    except BaseException:
        client.close()
        raise
    return client


def _lance(client, commande):
    """`(sortie, code)`. Leve sur un delai : un geste sans reponse n'est pas un geste fait."""
    _entree, sortie, _erreur = client.exec_command(commande, timeout=_DELAI + 5)
    texte = sortie.read().decode('utf-8', errors='replace')
    return texte, sortie.channel.recv_exit_status()


def _motif(e):
    if isinstance(e, CleHoteChangee):
        return CLE_HOTE
    if isinstance(e, paramiko.AuthenticationException):
        return CLE_REFUSEE
    return INJOIGNABLE


def verifie_acces(m, compte, cle):
    """None si `cle` ouvre `compte` (et, pour le compte de service, mene a root) ; le motif sinon."""
    client = None
    try:
        client = _ouvre(m, compte, cle)
        if compte == Config.NOM_COMPTE_SERVICE:
            texte, _code = _lance(client, 'sudo -n whoami')
            if (texte.split() or [''])[-1] != 'root':
                return SANS_ROOT
        return None
    except Exception as e:
        _log.warning("[cle plateforme] %s, compte %s : %s", m.get('name'), compte, e)
        return _motif(e)
    finally:
        if client is not None:
            client.close()


def _pose(m, compte, courante, suivante, publique, reprise):
    """Pose la cle suivante sur `compte` et la verifie. None, ou le motif."""
    if reprise and verifie_acces(m, compte, suivante) is None:
        return None
    client = None
    try:
        client = _ouvre(m, compte, courante)
        _texte, code = _lance(client, f"sh -c {shlex.quote(script_ajout_cle(publique))}")
        if code != 0:
            return ECRITURE
    except Exception as e:
        _log.warning("[rotation] %s, compte %s : %s", m.get('name'), compte, e)
        return _motif(e)
    finally:
        if client is not None:
            client.close()
    return verifie_acces(m, compte, suivante)


def _pose_par_le_compte_de_service(m, suivante, publique):
    """Le compte SSH ne prend plus l'ancienne cle : root la lui pose, avec les droits du compte."""
    compte = m['user']
    if not nom_sur_pour_retrait(compte):
        return CLE_REFUSEE
    client = None
    try:
        client = _ouvre(m, Config.NOM_COMPTE_SERVICE, suivante)
        script = ('d=$(getent passwd "$(id -un)" | cut -d: -f6) && [ -n "$d" ] && '
                  + script_ajout_cle(publique, '"$d"/.ssh'))
        _texte, code = _lance(client, 'sudo -n sh -c ' + shlex.quote(en_tant_que(compte, script)))
        if code != 0:
            return ECRITURE
    except Exception as e:
        _log.warning("[rotation] %s, compte %s par le compte de service : %s", m.get('name'), compte, e)
        return _motif(e)
    finally:
        if client is not None:
            client.close()
    return verifie_acces(m, compte, suivante)


def prepare_machine(m, courante, suivante, publique, reprise=False):
    """`{'service': ..., 'nominal': ...}` : True (verifie), un motif d'echec, ou None (sans objet)."""
    etat = {'service': None, 'nominal': None}
    if m.get('service_account_deployed'):
        etat['service'] = _pose(m, Config.NOM_COMPTE_SERVICE, courante, suivante, publique, reprise) or True
    if m.get('platform_key_deployed'):
        motif = _pose(m, m['user'], courante, suivante, publique, reprise)
        if motif == CLE_REFUSEE and etat['service'] is True:
            motif = _pose_par_le_compte_de_service(m, suivante, publique)
        etat['nominal'] = motif or True
    return etat


def prepare_parc(machines, courante, suivante, publique, reprise=False):
    """`{machine_id: etat}`, les machines en parallele : la passerelle coupe a 120 s."""
    def _une(m):
        try:
            return prepare_machine(m, courante, suivante, publique, reprise)
        except Exception as e:
            _log.error("[rotation] %s : %s", m.get('name'), e)
            return {'service': INJOIGNABLE, 'nominal': INJOIGNABLE}
    if not machines:
        return {}
    with ThreadPoolExecutor(max_workers=_EN_PARALLELE) as fils:
        return dict(zip([m['id'] for m in machines], fils.map(_une, machines)))


def acces_garde(m, etat):
    """Vrai si la plateforme garde son acces ROOT a `m` avec la cle suivante.

    Avec un compte de service deploye, lui seul mene a root sans mot de passe :
    une cle qui n'ouvre que le compte SSH ne suffit pas.
    """
    if m.get('service_account_deployed'):
        return etat.get('service') is True
    return etat.get('nominal') is True


def motif_de(m, etat):
    """Le motif a montrer pour une machine qui n'a pas (ou pas entierement) la cle suivante."""
    for compte in ('service', 'nominal'):
        if isinstance(etat.get(compte), str):
            return etat[compte]
    return None


def retire_ancienne(machines, etats, suivante, publique):
    """Reduit `authorized_keys` du compte de service a la nouvelle cle, une fois en service.

    Rend les noms des machines ou ce retrait n'est pas constate. Le compte SSH
    garde l'ancienne ligne : son fichier porte aussi des cles qui ne sont pas a
    la plateforme, et c'est elle qui permet de revenir a la cle archivee.
    """
    def _une(m):
        if etats[m['id']].get('service') is not True:
            return None
        client = None
        try:
            client = _ouvre(m, Config.NOM_COMPTE_SERVICE, suivante)
            _texte, code = _lance(client, f"sh -c {shlex.quote(_script_seule_cle(publique))}")
            return None if code == 0 else m['name']
        except Exception as e:
            _log.warning("[rotation] ancienne cle non retiree sur %s : %s", m.get('name'), e)
            return m['name']
        finally:
            if client is not None:
                client.close()
    if not machines:
        return []
    with ThreadPoolExecutor(max_workers=_EN_PARALLELE) as fils:
        return [n for n in fils.map(_une, machines) if n]
