#!/usr/bin/env python3
"""
rechiffrer_secrets.py - Rechiffre sous SECRET_KEY les secrets lus avec OLD_SECRET_KEY.

Audit n°2, L3-01 : la rotation documentee (SECRET_KEY = nouvelle cle,
OLD_SECRET_KEY = ancienne) ne laissait aucun moyen, cote Python, de reecrire les
secrets sous la nouvelle cle : l'ancienne devait rester configuree pour toujours.
Cet outil termine la rotation. Il reecrit aussi les formats HERITES sans MAC
(`aes:` et valeur sans prefixe) en format authentifie.

Usage (dans le conteneur du backend) :
    python rechiffrer_secrets.py              # SIMULATION : compte, n'ecrit rien
    python rechiffrer_secrets.py --appliquer  # reecrit, une transaction par ligne

Ordre d'une rotation :
    1. SECRET_KEY=<nouvelle> et OLD_SECRET_KEY=<ancienne>, redemarrage ;
    2. python rechiffrer_secrets.py, puis --appliquer ;
    3. une seconde simulation doit annoncer 0 a rechiffrer et 0 illisible ;
    4. OLD_SECRET_KEY vide, redemarrage.
Les secrets TOTP du portail ont leur propre etiquette de derivation, donc leur
propre outil : `php artisan rootwarden:rechiffrer-totp`. Les secrets
d'exploitation que le portail ECRIT (mots de passe des machines, PSK de
supervision) sont lus par le backend : ils sont traites ici.

Une valeur illisible n'est JAMAIS modifiee : elle est comptee et nommee
(table, colonne, id), et le code de sortie vaut 2.
"""
import argparse
import logging
import sys

_log = logging.getLogger('rechiffrer_secrets')

# Liste FERMEE : (table, cle primaire, colonnes, options). Aucun nom ne vient
# d'une entree. Chaque colonne ecrite par `Encryption.encrypt_password` (ou par
# `SecretExploitation` cote portail, meme schema) doit y figurer : une colonne
# oubliee devient illisible le jour ou OLD_SECRET_KEY est retiree.
#   enveloppe          : prefixe AJOUTE par l'ecrivain devant le chiffre
#                        (`routes/wazuh.py:_enc` ecrit 'aes:' + encrypt_password :
#                        sans ce retrait, 'aes:sodium:...' se lirait comme un CBC) ;
#   clair_herite_tolere: une valeur sans prefixe de chiffrement est un CLAIR
#                        historique (jeton Telegraf ecrit avant son chiffrement) :
#                        on la laisse, au lieu de la lire comme un CBC herite.
CIBLES = (
    ('machines', 'id', ('password', 'root_password'), {}),
    ('supervision_config', 'id', ('tls_psk_value',), {}),
    ('supervision_config', 'id', ('telegraf_output_token',), {'clair_herite_tolere': True}),
    ('wazuh_config', 'id', ('registration_password', 'api_password'), {'enveloppe': 'aes:'}),
)

_PREFIXES_CHIFFRES = ('gcm:', 'sodium:', 'aes:')


def rechiffre_table(conn, enc, table, pk, colonnes, appliquer,
                    enveloppe='', clair_herite_tolere=False):
    """Rend un bilan {lues, a_rechiffrer, rechiffrees, illisibles: [(id, col)]}."""
    bilan = {'lues': 0, 'a_rechiffrer': 0, 'rechiffrees': 0, 'illisibles': []}
    cur = conn.cursor(dictionary=True)
    # `table`, `pk` et `colonnes` sont des LITTERAUX de CIBLES ci-dessus.
    # nosemgrep: rw-sql-fstring-execute
    cur.execute(f"SELECT {pk}, {', '.join(colonnes)} FROM {table}")
    for ligne in cur.fetchall():
        for col in colonnes:
            valeur = ligne.get(col)
            if not valeur:
                continue
            # L'enveloppe n'est retiree (puis remise) que si elle est la : le
            # lecteur (`wazuh.py:_dec`) accepte aussi une valeur sans elle.
            prefixe = enveloppe if enveloppe and valeur.startswith(enveloppe) else ''
            interieur = valeur[len(prefixe):]
            if clair_herite_tolere and not interieur.startswith(_PREFIXES_CHIFFRES):
                continue
            bilan['lues'] += 1
            try:
                nouveau = enc.rechiffre(interieur)
            except ValueError as e:
                # La CLE est en cause (CleNonConforme), pas la valeur : tout s'arrete.
                # Reconnue par son nom : conftest remplace `encryption`.
                if type(e).__name__ == 'CleNonConforme':
                    raise

                bilan['illisibles'].append((ligne[pk], col))
                continue
            if nouveau is None:
                continue
            nouveau = prefixe + nouveau
            bilan['a_rechiffrer'] += 1
            if appliquer:
                maj = conn.cursor()
                # Meme garde : litteraux de CIBLES. La condition sur l'ANCIENNE
                # valeur empeche d'ecraser une modification concurrente.
                # nosemgrep: rw-sql-fstring-execute
                maj.execute(f"UPDATE {table} SET {col} = %s WHERE {pk} = %s AND {col} = %s",
                            (nouveau, ligne[pk], valeur))
                conn.commit()
                bilan['rechiffrees'] += maj.rowcount or 0
    return bilan


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[1])
    parser.add_argument('--appliquer', action='store_true',
                        help='reecrit les valeurs (sans cette option : simulation)')
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

    import mysql.connector
    from config import Config
    from encryption import Encryption

    enc = Encryption()
    if getattr(enc, 'refus_ecriture', None):
        _log.error("%s", enc.refus_ecriture)
        return 3
    # Une ancienne cle non conforme n'etait pas lue pareil par le portail : ses
    # secrets (mots de passe saisis a l'ecran) etaient deja illisibles pour le
    # backend. Ils se recuperent ici.
    enc.lit_aussi_comme_le_portail()
    if not Config.OLD_SECRET_KEY:
        _log.info("OLD_SECRET_KEY vide : seuls les formats herites sans MAC seront convertis")
    conn = mysql.connector.connect(**Config.DB_CONFIG)
    illisibles = 0
    try:
        for table, pk, colonnes, options in CIBLES:
            b = rechiffre_table(conn, enc, table, pk, colonnes, args.appliquer, **options)
            illisibles += len(b['illisibles'])
            _log.info("%s : %d valeur(s) lue(s), %d a rechiffrer, %d rechiffree(s)%s",
                      table, b['lues'], b['a_rechiffrer'], b['rechiffrees'],
                      '' if args.appliquer else ' (SIMULATION, rien n\'est ecrit)')
            for ident, col in b['illisibles']:
                _log.error("%s.%s id=%s : illisible sous SECRET_KEY comme sous OLD_SECRET_KEY",
                           table, col, ident)
    finally:
        conn.close()
    if illisibles:
        _log.error("%d valeur(s) illisible(s), laissee(s) telle(s) quelle(s) : ni SECRET_KEY ni OLD_SECRET_KEY "
                   "ne les ouvre. Les saisir de nouveau dans le portail, puis relancer cette simulation "
                   "(OPERATIONS.md, « Valeurs illisibles apres une rotation »).", illisibles)
    return 2 if illisibles else 0


if __name__ == '__main__':
    sys.exit(main())
