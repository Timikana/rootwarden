"""
test_fail2ban_manager.py - E-174 : une adresse IP ne doit pas pouvoir porter une
commande root.

QA-003. Ecrit par la session QA, sans avoir lu la sonde de la session 4 : un test
qui tombe d'accord avec elle vaudra quelque chose, et une divergence serait un vrai
signal. Les faits sur le code viennent de sa lecture directe, ici et dans le
conteneur.

┌─ CE QU'ETAIT LE DEFAUT ──────────────────────────────────────────────────────┐
│ `_validate_ip` appelait `ipaddress.ip_address(ip)` pour son seul effet de     │
│ bord, jetait l'objet, et rendait la chaine RECUE. Or l'identifiant de portee  │
│ IPv6 — ce qui suit un `%` — n'est soumis a aucune contrainte. La valeur       │
│ repartait dans un f-string vers `fail2ban-client`, puis dans un `sh -c`       │
│ distant : execution de commande en root.                                      │
│                                                                               │
│ DEUX vecteurs, pas un. Le second est pire : dans `manage_whitelist`, la ligne │
│ composee part dans un `sed -i '/\\[DEFAULT\\]/a\\<ligne>'`, ou une apostrophe  │
│ FERME l'argument de `sed`.                                                    │
└───────────────────────────────────────────────────────────────────────────────┘

┌─ COMPTER LES VERROUS : UN SEUL LEVE NE ROUVRE RIEN ──────────────────────────┐
│ Le correctif en pose QUATRE, et ce fichier les mesure UN PAR UN — parce qu'un │
│ verrou dont on ne mesure que l'effet combine est un verrou qu'on peut retirer │
│ sans que rien ne rougisse :                                                   │
│                                                                               │
│   1. `_validate_ip` refuse le `%`            (la boucle)                      │
│   2. `_validate_ip` rend une forme NORMALISEE (elle ne rend plus le recu)     │
│   3. `shlex.quote` a l'interieur de la commande (la ceinture)                 │
│   4. le contenu RELU voyage en base64 : il ne passe plus par un shell         │
│   5. `_verifie_edition` refuse d'ecrire si une AUTRE valeur a change          │
└───────────────────────────────────────────────────────────────────────────────┘

Ce fichier ne joint aucune machine : `execute_as_root` est remplacee par un
enregistreur, ou par le banc local de `banc_fail2ban` quand l'effet compte.
"""

import ipaddress
from unittest.mock import patch

import pytest

import fail2ban_manager as f2b
from tests.banc_fail2ban import installe


# ── Les charges mesurees le 2026-08-27 ───────────────────────────────────────
#
# Chacune est une adresse IPv6 de lien-local SYNTAXIQUEMENT VALIDE suivie d'un
# identifiant de portee. C'est ce qui les rend dangereuses : `ip_address()` les
# accepte, et l'ancienne version rendait la chaine telle quelle.
#
# La liste couvre les familles de metacaracteres du shell separement — un filtre
# qui n'en fermerait qu'une passerait pour bon sur un echantillon plus etroit.

CHARGES_PORTEE = [
    'fe80::1%;id;',              # separateur de commande
    'fe80::1%$(id)',             # substitution moderne
    'fe80::1%`id`',              # substitution ancienne
    "fe80::1%'",                 # ferme l'apostrophe de `sed` — le second vecteur
    'fe80::1%"',                 # ferme un guillemet
    'fe80::1%|id',               # tube
    'fe80::1%&id',               # arriere-plan
    'fe80::1%\nid',              # saut de ligne
    'fe80::1%eth0',              # portee LEGITIME, refusee elle aussi : la regle
                                 # ne fait pas de tri, et c'est voulu
]


# ═════════════════════════════════════════════════════════════════════════════
# Verrou 1 — le `%` est refuse
# ═════════════════════════════════════════════════════════════════════════════

class TestRefusDeLIdentifiantDePortee:

    @pytest.mark.parametrize('charge', CHARGES_PORTEE)
    def test_toute_portee_est_refusee(self, charge):
        with pytest.raises(ValueError):
            f2b._validate_ip(charge)

    @pytest.mark.parametrize('charge', CHARGES_PORTEE)
    def test_la_bibliotheque_standard_les_accepterait(self, charge):
        """CE QUI REND CES CHARGES DANGEREUSES, mesure plutot qu'affirme.

        Sans cette assertion, on ne saurait pas si le refus vient du correctif ou
        du simple fait que la charge n'est pas une adresse. Elle etablit que
        `ipaddress` les accepte — donc que le refus est bien l'oeuvre du garde,
        et que le retirer rouvrirait quelque chose.

        Deux charges portent un metacaractere que `ipaddress` rejette de
        lui-meme ; elles sont ecartees ici, et c'est dit plutot que masque.
        """
        try:
            ipaddress.ip_address(charge)
        except ValueError:
            pytest.skip(f"{charge!r} est refusee par ipaddress elle-meme : "
                        "elle ne demontre rien du garde")

    def test_le_message_de_refus_nomme_la_cause(self):
        with pytest.raises(ValueError, match='portee'):
            f2b._validate_ip('fe80::1%eth0')


# ═════════════════════════════════════════════════════════════════════════════
# Verrou 2 — la valeur RENDUE est normalisee, pas la valeur recue
# ═════════════════════════════════════════════════════════════════════════════

class TestNormalisation:
    """LA PROPRIETE QUI DISTINGUE L'ANCIENNE VERSION DE LA NOUVELLE.

    L'ancienne appelait `ip_address()` pour son effet de bord et rendait la
    chaine RECUE. Une assertion « la fonction ne leve pas » passerait donc a
    l'identique sur les deux. Ce qui les separe est la valeur rendue.
    """

    @pytest.mark.parametrize('recu,attendu', [
        ('FE80::0001', 'fe80::1'),
        ('2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8::1'),
        (' 8.8.8.8 ', '8.8.8.8'),
        ('203.0.113.7', '203.0.113.7'),
        ('::1', '::1'),
    ])
    def test_la_valeur_rendue_est_la_forme_normalisee(self, recu, attendu):
        assert f2b._validate_ip(recu) == attendu

    def test_la_normalisation_rend_le_retrait_possible(self):
        """Effet de bord du correctif, dans le bon sens.

        Retirer `FE80::0001` d'une liste qui contient `fe80::1` echouait avec une
        comparaison textuelle. Ce n'est pas une propriete de securite, c'est une
        capacite — et une capacite non mesuree se reperd.
        """
        assert f2b._validate_ip('FE80::0001') == f2b._validate_ip('fe80::1')


class TestLeCasNormalNEstPasCasse:
    """UN CORRECTIF EVIDENT PEUT CASSER LE CAS NORMAL.

    Les trois classes ci-dessus seraient toutes vertes sur une fonction qui
    refuse TOUT. Celle-ci est la moitie qui manque.
    """

    @pytest.mark.parametrize('adresse', [
        '8.8.8.8', '203.0.113.7', '192.0.2.1', '10.0.0.1',
        '2001:db8::1', '::1', 'fe80::1',
    ])
    def test_une_adresse_legitime_passe(self, adresse):
        assert f2b._validate_ip(adresse) == str(ipaddress.ip_address(adresse))

    @pytest.mark.parametrize('valeur', ['', '   ', 'abc', '999.999.999.999',
                                        '8.8.8', 'localhost'])
    def test_ce_qui_n_est_pas_une_adresse_est_refuse(self, valeur):
        with pytest.raises(ValueError):
            f2b._validate_ip(valeur)

    def test_le_format_CIDR_est_refuse_par_cette_fonction(self):
        """CARACTERISATION DE L'ETAT ACTUEL, pas expression d'un souhait.

        `_validate_ip` refuse `10.0.0.0/8` — c'etait deja vrai avant le
        correctif, ce n'est donc pas une regression. La consequence, elle, merite
        d'etre ecrite : on ne peut pas ajouter un RESEAU a la liste blanche par
        cette route, alors que `_entree_whitelist_sure` en accepte (les deux
        entrees par defaut du module sont `127.0.0.1/8` et `::1`).

        Les deux fonctions n'ont donc pas le meme domaine, et c'est delibere :
        l'une valide ce que le CLIENT envoie, l'autre ce que le FICHIER contient.
        """
        with pytest.raises(ValueError):
            f2b._validate_ip('10.0.0.0/8')


# ═════════════════════════════════════════════════════════════════════════════
# Verrou 3 — la ceinture : `shlex.quote` A L'INTERIEUR de la commande
# ═════════════════════════════════════════════════════════════════════════════

class TestLaCeintureTientSansLaBoucle:
    """MESURER CHAQUE VERROU SEPAREMENT.

    `_validate_ip` ferme le vecteur connu ; `shlex.quote` ferme la CLASSE. Tant
    qu'on ne mesure que leur effet combine, retirer la citation ne ferait rougir
    aucun test — et le jour ou un autre caractere passerait le validateur, plus
    rien ne protegerait.

    On simule donc un validateur PERCE — celui d'avant le correctif, qui rendait
    la chaine recue — et on verifie que la commande composee porte quand meme la
    charge CITEE, c'est-a-dire inerte pour le `sh -c` distant.
    """

    CHARGE = "fe80::1%';id;'"

    def test_la_charge_repart_citee_et_non_interpretable(self):
        commandes = []

        def enregistre(client, commande, mot_de_passe, timeout=None):
            commandes.append(commande)
            return ('', '', 0)

        # Validateur d'AVANT le correctif : il rend ce qu'il recoit.
        with patch.object(f2b, '_validate_ip', side_effect=lambda v: v), \
             patch.object(f2b, 'execute_as_root', side_effect=enregistre):
            f2b.ban_ip(object(), 'mot-de-passe', 'sshd', self.CHARGE)

        assert len(commandes) == 1
        commande = commandes[0]

        # La charge est PRESENTE — on ne l'a pas filtree, c'est le postulat du
        # test — mais elle est enfermee : aucun `;` ni `$(` n'est actif.
        assert "'" in commande, 'la valeur doit etre citee'
        assert not commande.endswith(';id;'), \
            'la charge ne doit pas terminer la commande a decouvert'

        # La mesure qui vaut : ce que le shell distant en ferait. `shlex.split`
        # analyse comme un shell POSIX ; la charge doit rester UN SEUL argument.
        import shlex
        morceaux = shlex.split(commande)
        assert morceaux[:4] == ['fail2ban-client', 'set', 'sshd', 'banip']
        assert morceaux[4] == self.CHARGE, \
            f'la charge doit rester un argument unique, elle a ete decoupee : {morceaux}'
        assert len(morceaux) == 5, \
            f'aucun morceau supplementaire ne doit apparaitre : {morceaux}'

    def test_le_nom_de_jail_est_cite_lui_aussi(self):
        """La meme classe de defaut, sur l'autre valeur composee. `_validate_jail`
        la ferme deja ; la citation est le second verrou, et il se mesure a part."""
        commandes = []

        with patch.object(f2b, '_validate_jail', side_effect=lambda v: v), \
             patch.object(f2b, 'execute_as_root',
                          side_effect=lambda c, cmd, p, timeout=None: (commandes.append(cmd), ('', '', 0))[1]):
            f2b.ban_ip(object(), 'mot-de-passe', 'sshd;id', '8.8.8.8')

        import shlex
        assert shlex.split(commandes[0])[2] == 'sshd;id'


# ═════════════════════════════════════════════════════════════════════════════
# Verrou 4 — la RELECTURE du fichier distant est filtree, pas seulement l'ecriture
# ═════════════════════════════════════════════════════════════════════════════

class TestPredicatDeListeBlanche:
    """`_entree_whitelist_sure` est un predicat PUR : elle rend un booleen et ne
    leve pas. Son domaine n'est pas celui de `_validate_ip` — elle accepte le
    CIDR, parce que les deux entrees par defaut du module en sont."""

    @pytest.mark.parametrize('valeur', [
        '127.0.0.1/8', '::1', '10.0.0.0/8', '8.8.8.8', '2001:db8::/32', 'fe80::1',
    ])
    def test_une_entree_legitime_est_acceptee(self, valeur):
        assert f2b._entree_whitelist_sure(valeur) is True

    @pytest.mark.parametrize('valeur', CHARGES_PORTEE)
    def test_toute_portee_est_ecartee(self, valeur):
        assert f2b._entree_whitelist_sure(valeur) is False

    @pytest.mark.parametrize('valeur', [
        '', '   ', None, 'ignoreip', '; id', '$(id)', '`id`', "8.8.8.8'",
        '8.8.8.8 && id', '/etc/passwd',
    ])
    def test_ce_qui_n_est_ni_adresse_ni_reseau_est_ecarte(self, valeur):
        assert f2b._entree_whitelist_sure(valeur) is False

    def test_elle_ne_leve_jamais(self):
        """Un predicat qui leve la ou l'appelant attend un booleen transforme un
        filtre en panne. Les deux compréhensions de `manage_whitelist` l'appellent
        sur CHAQUE entree du fichier distant, dont le contenu n'est pas maitrise."""
        for valeur in ['', None, '\x00', 'a' * 5000, '::1%' * 100]:
            assert f2b._entree_whitelist_sure(valeur) in (True, False)


CHARGE = "fe80::1%';echo VOLE;'"


@pytest.fixture
def machine(monkeypatch, tmp_path):
    return installe(monkeypatch, tmp_path)


class TestRelectureDuFichierDistant:
    """La liste blanche a deux sources : ce que le client envoie, valide par
    `_validate_ip`, et ce qui est RELU dans jail.local, que personne n'a valide.

    Le contenu relu ne passe plus par un shell : il voyage en base64. Une entree
    hostile ou incomprise reste donc ou elle est, sans etre executee ni perdue.
    """

    def _pose(self, machine, liste):
        machine.jail_local.write_text(f'[DEFAULT]\nignoreip = {liste}\n')

    @pytest.mark.parametrize('action, ip', [('add', '8.8.8.8'), ('remove', '192.0.2.1')])
    def test_une_charge_relue_n_est_ni_executee_ni_perdue(self, machine, action, ip):
        temoin = machine.racine / 'VOLE'
        charge = f"fe80::1%';touch${{IFS}}{temoin};'$(touch${{IFS}}{temoin})"
        self._pose(machine, f'127.0.0.1/8 192.0.2.1 {charge} 10.0.0.0/8')

        vue = f2b.manage_whitelist(object(), 'pw', 'list')['ips']
        apres = f2b.manage_whitelist(object(), 'pw', action, ip)['ips']

        assert not temoin.exists(), 'la charge relue a ete executee'
        assert not [c for c in machine.commandes if charge in c]
        assert [x for x in vue if x not in apres] == ([ip] if action == 'remove' else []), \
            'une entree montree par la lecture a disparu'

    def test_la_lecture_seule_n_ecrit_rien(self, machine):
        self._pose(machine, '127.0.0.1/8 ::1')
        avant = machine.jail_local.stat().st_mtime_ns
        f2b.manage_whitelist(object(), 'pw', 'list')
        assert machine.jail_local.stat().st_mtime_ns == avant
        assert machine.redemarrages == 0

    def test_le_drapeau_lue_distingue_le_fichier_du_defaut(self, machine):
        """E-168 : une liste SUPPOSEE ne se presente pas comme une liste lue."""
        supposee = f2b.manage_whitelist(object(), 'pw', 'list')
        self._pose(machine, '8.8.8.8')
        lue = f2b.manage_whitelist(object(), 'pw', 'list')

        assert lue['lue'] is True and lue['ips'] == ['8.8.8.8']
        assert supposee['lue'] is False
        assert supposee['ips'] == ['127.0.0.1/8', '::1']

    def test_une_charge_envoyee_par_le_client_n_atteint_aucune_commande(self, machine):
        with pytest.raises(ValueError):
            f2b.manage_whitelist(object(), 'pw', 'add', CHARGE)
        assert machine.commandes == []


class TestGardeFailClosed:
    """`_verifie_edition` : une edition qui toucherait une AUTRE valeur n'est pas ecrite."""

    def test_une_edition_qui_deborde_est_refusee_sans_ecrire(self, machine, monkeypatch):
        machine.jail_local.write_text('[DEFAULT]\nbantime = 1h\nignoreip = ::1\n')

        def deborde(lignes, option, mot):
            lignes[1] = f'ignoreip = ::1 {mot}'
        monkeypatch.setattr(f2b, '_ajoute_mot', deborde)
        with pytest.raises(f2b.Fail2banRefus):
            f2b.manage_whitelist(object(), 'pw', 'add', '8.8.8.8')
        assert 'bantime = 1h' in machine.jail_local.read_text()

    def test_elle_laisse_passer_une_ligne_ordinaire(self, machine):
        machine.jail_local.write_text('[DEFAULT]\nbantime = 1h\nignoreip = ::1\n')
        assert f2b.manage_whitelist(object(), 'pw', 'add', '8.8.8.8')['success'] is True
        assert 'ignoreip = ::1 8.8.8.8' in machine.jail_local.read_text()
