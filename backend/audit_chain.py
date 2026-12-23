"""Ecriture CHAINEE dans `user_logs`.

POURQUOI CE MODULE EXISTE
-------------------------
`user_logs` porte une chaine de hachage (`prev_hash` / `self_hash`) dont la
propriete est celle-ci : on ne peut pas retirer ni modifier une ligne sans que
toutes les suivantes cessent de se verifier.

Mesure du 2026-09-05 : sur 6271 lignes, **1484 n'ont NI `prev_hash` NI
`self_hash`**. Elles ne sont pas « en attente de scellement » : elles sont hors
de la chaine, et elles y sont **par construction**, parce que la tete se calcule
ainsi, ici comme dans le portail PHP :

    SELECT self_hash FROM user_logs
     WHERE self_hash IS NOT NULL          <-- elle SAUTE les lignes nues
     ORDER BY id DESC LIMIT 1

La chaine des 4787 lignes scellees est **intacte** (4787 `prev_hash` distincts,
chacun egal au `self_hash` de la scellee precedente). Les lignes nues ont ete
sautees a l'insertion, et **aucun scellement retroactif ne peut les y remettre**
sans reecrire le `prev_hash` des 4787 autres — c'est-a-dire sans detruire la
seule propriete que la chaine apporte.

> **Une ligne non chainee ne se rattrape pas apres coup. Elle se chaine a
> l'ecriture, ou jamais.**

CE QUE CE MODULE CORRIGE, ET CE QU'IL NE CORRIGE PAS
----------------------------------------------------
Il empeche la production de NOUVELLES lignes nues cote backend. **Il ne repare
pas les 1484 existantes** — elles sont irrattrapables, et le dire est plus
honnete que de leur donner un faux chainage.

⚠ Et il ne suffit pas a lui seul : les ecrivains nus mesures le 2026-09-05
etaient **12, dont 8 dans `backend/routes/`**. Les quatre autres sont dans le
legacy et disparaitront avec lui ; ceux du backend, non — **ils survivent a
l'extinction**, et c'est ce qui rend ce module necessaire plutot que transitoire.

L'EMPREINTE DOIT CONCORDER AVEC PHP, AU CARACTERE PRES
------------------------------------------------------
Le portail Laravel verifie ce que ce module ecrit. `JournalAudit::empreinte`
(`laravel/app/Services/JournalAudit.php`) calcule :

    hash_hmac('sha256', implode('|', [prev, userId, action, ts]), cle)

Trois pieges, chacun rendrait la chaine invalide sans lever d'erreur :

1. **`action` est tronquee a 255** par les ecrivains PHP. On hache la valeur
   TRONQUEE, c'est-a-dire celle qui sera relue.
2. **`ts` doit etre exactement `UNIX_TIMESTAMP(created_at)`**. On n'ecrit donc
   pas `NOW()` en esperant qu'il coincide : on pose `created_at` DEPUIS le `ts`
   qu'on vient de hacher, ce qui rend la coincidence structurelle.
3. **La cle suit la meme cascade que PHP** : `AUDIT_HMAC_KEY`, puis `SECRET_KEY`.

SANS CLE, ON TRACE SANS SCELLER (audit n°2, L3-15)
--------------------------------------------------
Les deux cotes retombaient sur la constante PUBLIQUE `rootwarden-audit-default`
quand aucune cle n'etait configuree : une signature que n'importe qui
recalcule. La ligne est desormais ecrite HORS CHAINE (empreintes nulles) et
l'absence de cle est journalisee en ERREUR. La trace du geste n'est pas perdue,
et la chaine ne pretend pas a une integrite qu'elle n'a pas.

LA PURGE ANCRE LA CHAINE (audit n°2, L8-04)
-------------------------------------------
`purge_ancree()` supprime les lignes anciennes APRES avoir ecrit une ancre
signee dans `user_logs_anchors` (migration 072) : la tete de chaine a
l'endroit de la coupe. `JournalAudit::parcourt()` repart de la derniere ancre
au lieu de declarer la chaine rompue apres chaque purge.
"""

import hashlib
import hmac
import logging
import os
import random
import time

logger = logging.getLogger(__name__)

#: Valeur de `prev_hash` quand aucune ligne scellee ne precede.
#: Doit rester identique a `JournalAudit::GENESE` et a `AUDIT_LOG_GENESIS`.
GENESE = 'GENESIS'

#: Longueur de `user_logs.action`. Les ecrivains PHP tronquent a cette valeur
#: AVANT de hacher ; on fait pareil, sans quoi l'empreinte porterait sur un
#: texte que personne ne relira jamais.
ACTION_MAX = 255

_cle_cache = None
_alerte_cle_emise = False


def _cle():
    """Cle HMAC, meme cascade que `JournalAudit::cle()` cote PHP.

    Rend `None` quand ni `AUDIT_HMAC_KEY` ni `SECRET_KEY` n'est posee. Il n'y a
    plus de defaut litteral : il etait PUBLIC, donc ne prouvait rien (L3-15).
    """
    global _cle_cache
    if _cle_cache is None:
        brute = os.getenv('AUDIT_HMAC_KEY') or os.getenv('SECRET_KEY') or ''
        _cle_cache = brute.encode('utf-8')
    return _cle_cache or None


def _signale_absence_de_cle():
    """Alerte BRUYANTE, une fois par processus en ERROR, puis en WARNING."""
    global _alerte_cle_emise
    niveau = logging.WARNING if _alerte_cle_emise else logging.ERROR
    _alerte_cle_emise = True
    logger.log(niveau, "audit_chain: aucune cle HMAC (AUDIT_HMAC_KEY, SECRET_KEY) : "
                       "ligne ecrite SANS scellement")


def empreinte(precedent: str, utilisateur: int, action: str, ts: int) -> str:
    """Reproduit `JournalAudit::empreinte` exactement.

    Toute divergence ici produit une chaine que le portail declare rompue, donc
    un faux positif d'alteration — c'est-a-dire le contraire de ce qu'on veut.

    :raises RuntimeError: sans cle configuree — on ne signe plus avec une
        constante publique.
    """
    cle = _cle()
    if cle is None:
        raise RuntimeError("audit_chain: aucune cle HMAC configuree")
    message = '|'.join([precedent, str(utilisateur), action, str(ts)])
    return hmac.new(cle, message.encode('utf-8'), hashlib.sha256).hexdigest()


def signature_ancre(jusqua: int, tete: str) -> str:
    """Signature d'une ancre de purge : HMAC de `PURGE|jusqua|tete`.

    Trois champs, la ou une ligne en a quatre : une signature de ligne ne peut
    pas servir d'ancre. Meme formule que `JournalAudit::signatureAncre`.
    """
    cle = _cle()
    if cle is None:
        raise RuntimeError("audit_chain: aucune cle HMAC configuree")
    message = '|'.join(['PURGE', str(int(jusqua)), tete])
    return hmac.new(cle, message.encode('utf-8'), hashlib.sha256).hexdigest()


#: Ligne d'`audit_chain_settings` (migration 071) verrouillee AVANT de lire la
#: tete. Meme ligne que `JournalAudit::VERROU` : c'est le verrou commun aux deux
#: langages.
#:
#: Un verrou de LIGNE plutot qu'un `GET_LOCK` : il vit exactement aussi longtemps
#: que la transaction. Un verrou nomme relache avant le COMMIT de l'appelant
#: laisserait l'ecrivain suivant attendre la tete en le tenant, et un verrou nomme
#: garde jusqu'a la fermeture bloquerait tout le monde pendant une notification ;
#: et InnoDB ne voit pas un interblocage qui passe par un verrou nomme.
VERROU = 'sha256_legacy_max_id'

#: Tentatives en transaction propre, sur interblocage ou attente depassee.
TENTATIVES = 5

_TABLE_ABSENTE = 1146
_ERREURS_DE_CONCURRENCE = (1205, 1213)


def _lit_si_table(cur, sql, params=()):
    """Premiere colonne de la premiere ligne, ou None. Une table ABSENTE (migration
    pas encore jouee) vaut None ; toute autre erreur remonte : avalee, elle ferait
    ecrire la ligne sur une mauvaise tete."""
    try:
        cur.execute(sql, params)
        ligne = cur.fetchone()
    except Exception as e:
        if getattr(e, 'errno', None) == _TABLE_ABSENTE:
            return None
        raise
    return ligne[0] if ligne and ligne[0] else None


def _verrouille(cur):
    """Serialise les ecrivains du journal jusqu'a la fin de la transaction."""
    _lit_si_table(cur, "SELECT value FROM audit_chain_settings WHERE name = %s FOR UPDATE", (VERROU,))


def _tete(cur) -> str:
    """`prev_hash` de la prochaine ligne, lu sous `_verrouille()`.

    Les lignes nues sont sautees. Aucune ligne scellee : la derniere purge a tout
    emporte, et la chaine reprend a la tete que son ancre a gardee.

    `FOR UPDATE` partout : dans une transaction deja commencee, une lecture simple
    rendrait la photo prise a son debut, donc une tete perimee.
    """
    return (_lit_si_table(cur, "SELECT self_hash FROM user_logs "
                               "WHERE self_hash IS NOT NULL ORDER BY id DESC LIMIT 1 FOR UPDATE")
            or _lit_si_table(cur, "SELECT head_hash FROM user_logs_anchors "
                                  "ORDER BY purged_through_id DESC, id DESC LIMIT 1 FOR UPDATE")
            or GENESE)


def _insere(conn, user_id: int, action: str):
    """Pose la ligne dans la transaction courante de `conn`."""
    ts = int(time.time())
    cur = conn.cursor()
    if _cle() is None:
        # Pas de cle : la ligne est ecrite HORS CHAINE plutot que signee
        # par une constante publique. La trace n'est pas perdue.
        _signale_absence_de_cle()
        cur.execute(
            "INSERT INTO user_logs (user_id, action, created_at) "
            "VALUES (%s, %s, FROM_UNIXTIME(%s))",
            (user_id, action, ts)
        )
        return

    # Le compte D'ABORD : la cle etrangere le verrouillera de toute facon a
    # l'insertion. Pris apres le verrou du journal, il croiserait une transaction
    # qui modifie ce compte puis trace son geste : interblocage a chaque fois.
    cur.execute("SELECT id FROM users WHERE id = %s FOR SHARE", (user_id,))
    cur.fetchone()
    _verrouille(cur)
    precedent = _tete(cur)
    # `created_at` est pose DEPUIS `ts` : l'egalite avec
    # `UNIX_TIMESTAMP(created_at)` devient structurelle au lieu d'etre une
    # coincidence entre deux horloges (celle de Python et celle de MySQL).
    cur.execute(
        "INSERT INTO user_logs (user_id, action, created_at, prev_hash, self_hash) "
        "VALUES (%s, %s, FROM_UNIXTIME(%s), %s, %s)",
        (user_id, action, ts, precedent, empreinte(precedent, user_id, action, ts))
    )


def journalise(user_id: int, action: str, conn=None) -> bool:
    """Ecrit une ligne CHAINEE dans `user_logs`. Rend True si la ligne est posee.

    :param conn: connexion a reutiliser (autocommit desactive). La ligne est alors
        dans la transaction de l'appelant, qui la valide : un echec d'ecriture
        LEVE, pour que le geste ne soit pas valide sans sa trace. Une nouvelle
        tentative n'aurait pas de sens ici, un interblocage ayant deja annule
        toute la transaction. Sans `conn`, une connexion est ouverte, validee et
        refermee ici ; une erreur de concurrence est rejouee, et un echec final
        est journalise en ERROR et rend False.

    ⚠ L'appelant qui passe `conn` doit valider sans tarder : les autres ecrivains
    du journal attendent la fin de sa transaction.
    """
    action = (action or '')[:ACTION_MAX]

    if conn is not None:
        try:
            _insere(conn, int(user_id), action)
        except Exception as e:
            logger.error("audit_chain: ligne NON journalisee, geste a annuler "
                         "(user_id=%s action=%.60r) : %s", user_id, action, e)
            raise
        return True

    for essai in range(1, TENTATIVES + 1):
        propre = None
        try:
            from routes.helpers import get_db_connection
            propre = get_db_connection()
            _insere(propre, int(user_id), action)
            propre.commit()
            return True
        except Exception as e:
            if getattr(e, 'errno', None) in _ERREURS_DE_CONCURRENCE and essai < TENTATIVES:
                # Fermer avant d'attendre : les verrous tombent avec la connexion.
                _ferme(propre)
                propre = None
                time.sleep(random.uniform(0.01, 0.05) * essai)
                continue
            logger.error("audit_chain: ligne NON journalisee (user_id=%s action=%.60r) : %s",
                         user_id, action, e)
            return False
        finally:
            _ferme(propre)
    return False


def _ferme(conn):
    if conn is not None:
        try:
            conn.close()
        except Exception as e:
            logger.debug("audit_chain: fermeture de connexion : %s", e)


def purge_ancree(cur, avant) -> int:
    """Purge les lignes de `user_logs` anterieures a `avant`, en ANCRANT la chaine.

    Rend le nombre de lignes supprimees. Ne valide pas : l'appelant tient la
    transaction (l'ancre et la suppression partent ensemble ou pas du tout).

    1. `jusqua` = le plus grand identifiant a purger (`created_at < avant`).
       La suppression porte ensuite sur `id <= jusqua` : une coupe nette dans
       l'ordre de la chaine, sans trou au milieu.
    2. `tete` = le `self_hash` de la derniere ligne SCELLEE supprimee — c'est le
       `prev_hash` attendu du premier maillon restant. S'il n'y en a pas, la
       tete de l'ancre precedente, ou `GENESE`.
    3. L'ancre est signee AVANT la suppression : sans cle, on ne purge pas
       (une coupe non ancree romprait la chaine pour toujours).

    `_verrouille()` serialise avec `journalise()`, comme tout ecrivain.
    """
    if _cle() is None:
        logger.error("audit_chain: purge de user_logs REFUSEE, aucune cle HMAC pour ancrer la chaine")
        return 0

    _verrouille(cur)
    cur.execute("SELECT MAX(id) FROM user_logs WHERE created_at < %s", (avant,))
    ligne = cur.fetchone()
    jusqua = ligne[0] if ligne else None
    if not jusqua:
        return 0
    jusqua = int(jusqua)

    cur.execute(
        "SELECT self_hash FROM user_logs WHERE self_hash IS NOT NULL AND id <= %s "
        "ORDER BY id DESC LIMIT 1",
        (jusqua,)
    )
    ligne = cur.fetchone()
    tete = ligne[0] if ligne and ligne[0] else None
    if tete is None:
        cur.execute(
            "SELECT head_hash FROM user_logs_anchors ORDER BY purged_through_id DESC, id DESC LIMIT 1"
        )
        ligne = cur.fetchone()
        tete = ligne[0] if ligne and ligne[0] else GENESE

    cur.execute("SELECT COUNT(*) FROM user_logs WHERE id <= %s", (jusqua,))
    ligne = cur.fetchone()
    nombre = int(ligne[0]) if ligne and ligne[0] else 0

    cur.execute(
        "INSERT INTO user_logs_anchors (purged_through_id, head_hash, purged_rows, anchor_hash) "
        "VALUES (%s, %s, %s, %s)",
        (jusqua, tete, nombre, signature_ancre(jusqua, tete))
    )
    cur.execute("DELETE FROM user_logs WHERE id <= %s", (jusqua,))
    return int(cur.rowcount or 0)
