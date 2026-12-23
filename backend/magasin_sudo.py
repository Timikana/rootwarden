"""
magasin_sudo.py - Qui decide du fichier `/etc/sudoers.d/rootwarden-<compte>`.

Deux ecrans ecrivent ce fichier (audit n°3, P2-10) :
  - Politiques, tout de suite, machine par machine (`server_user_sudo_policies`) ;
  - Permissions, un prereglage par compte et par machine
    (`user_machine_access.sudo_preset`), applique au deploiement des cles.

Le prereglage vaut `none` tant que personne ne l'a choisi : un simple deploiement
de cles effacait donc une politique posee expres, sans le dire. LA REGLE :

  1. Une politique posee depuis Politiques, et toujours en place sur la machine,
     L'EMPORTE. Le deploiement des cles n'y touche pas, et le preflight l'annonce.
     Pour revenir au prereglage de Permissions : la retirer dans Politiques.
  2. Sinon, le prereglage de Permissions s'applique, et ce qui a ete pose est
     inscrit dans la meme table (`origine = 'deploiement'`) : la derive compare
     des etats constates.
  3. Un compte desactive, ou qui perd l'acces a la machine, perd TOUT son sudo,
     politique comprise : une revocation ne laisse pas de droit derriere elle.

Les fonctions recoivent une connexion ouverte : l'appelant la ferme.
"""

POLITIQUES = 'politiques'
DEPLOIEMENT = 'deploiement'


def politiques_de_l_ecran(conn, machine_id) -> dict:
    """`{compte: prereglage}` des politiques actives posees depuis l'ecran Politiques."""
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT sui.username AS compte, p.preset AS preset FROM server_user_sudo_policies p "
        "JOIN server_user_inventory sui ON sui.id = p.server_user_id "
        "WHERE p.machine_id = %s AND p.enabled = 1 AND p.origine = 'politiques'", (machine_id,))
    return {r['compte']: r['preset'] for r in cur.fetchall()}


def origine_en_vigueur(conn, machine_id, server_user_id):
    """L'origine de la politique active de ce compte, ou None s'il n'y en a pas."""
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT origine FROM server_user_sudo_policies "
                "WHERE machine_id = %s AND server_user_id = %s AND enabled = 1",
                (machine_id, server_user_id))
    ligne = cur.fetchone()
    return ligne['origine'] if ligne else None


def inscrit_pose(conn, machine_id, compte, politique, chemin):
    """Un deploiement a pose `politique`, et l'a verifie : l'etat reel est en base."""
    cur = conn.cursor(dictionary=True)
    # Un compte cree par ce deploiement n'est a l'inventaire qu'apres un scan.
    cur.execute(
        "INSERT IGNORE INTO server_user_inventory (machine_id, username, status, managed_by, notes) "
        "VALUES (%s, %s, 'managed', 'rootwarden', 'Inscrit par un deploiement')", (machine_id, compte))
    cur.execute("SELECT id FROM server_user_inventory WHERE machine_id = %s AND username = %s",
                (machine_id, compte))
    cur.execute(
        "INSERT INTO server_user_sudo_policies (machine_id, server_user_id, preset, custom_rules, "
        "nopasswd, runas, enabled, origine, last_deployed_at, last_deployed_path) "
        "VALUES (%s, %s, %s, %s, %s, %s, 1, 'deploiement', NOW(), %s) "
        "ON DUPLICATE KEY UPDATE preset = VALUES(preset), custom_rules = VALUES(custom_rules), "
        "nopasswd = VALUES(nopasswd), runas = VALUES(runas), enabled = VALUES(enabled), "
        "origine = VALUES(origine), last_deployed_at = VALUES(last_deployed_at), "
        "last_deployed_path = VALUES(last_deployed_path)",
        (machine_id, cur.fetchone()['id'], politique['preset'], politique.get('custom_rules') or None,
         1 if politique.get('nopasswd') else 0, politique.get('runas') or 'root', chemin))
    conn.commit()


def inscrit_retrait(conn, machine_id, compte):
    """Le fichier sudoers de ce compte n'est plus sur la machine, et c'est constate."""
    cur = conn.cursor()
    cur.execute(
        "UPDATE server_user_sudo_policies SET enabled = 0 WHERE machine_id = %s AND enabled = 1 "
        "AND server_user_id IN (SELECT id FROM server_user_inventory WHERE machine_id = %s AND username = %s)",
        (machine_id, machine_id, compte))
    conn.commit()
