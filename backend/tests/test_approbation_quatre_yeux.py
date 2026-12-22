"""
test_approbation_quatre_yeux.py - E-201 : une porte declaree, enfin interrogee.

QA-008. `Config.APPROVAL_ACTIONS` nommait quatre actions ; `gate()` n'etait
appele que par deux. L'approbation a quatre yeux sur les deux gestes de FLOTTE —
rotation de la paire de cles, kill-switch du compte de service — existait EN
CONFIGURATION SEULEMENT.

C'est la forme la plus difficile a voir de « une garde presente n'est pas une
garde qui garde » : ici la garde n'etait meme pas presente, seulement DECLAREE,
et sa declaration se relisait comme une protection.

┌─ LE DRAPEAU EST LE PIEGE DE CE FICHIER, ET IL EST MESURE ───────────────────┐
│ `APPROVAL_ENABLED` vaut :                                                    │
│    false  dans `srv-docker.env.example`, donc pour tout deploiement neuf     │
│    true   dans le conteneur de ce banc (l'exploitant l'a active)             │
│    false  dans la CI — le job `test-python` ne le definit pas                │
│                                                                              │
│ Un test qui ne le declare pas mesure donc l'ENVIRONNEMENT, pas le code : il  │
│ rend 200 en CI et 202 ici, pour le meme commit. Chaque test de ce fichier    │
│ POSE le drapeau qu'il veut mesurer, et les deux etats sont exerces.          │
└──────────────────────────────────────────────────────────────────────────────┘

Aucun geste reel : `gate()` est appelee directement quand c'est elle qu'on
mesure, et la rotation de cles est INTERCEPTEE quand on mesure la route. Aucune
machine n'est nommee — `machine_id` vaut 0 (la flotte) ou un identifiant
volontairement inexistant.
"""

import json
import logging
import sys
from datetime import datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

import approvals
from config import Config


# Une echeance encore a venir : celle d'une demande valide.
_DANS_UNE_HEURE = datetime.now() + timedelta(hours=1)
_IL_Y_A_UNE_HEURE = datetime.now() - timedelta(hours=1)

# Les deux gestes de FLOTTE : leur portee n'est pas une machine, c'est le parc.
FLOTTE = ('regenerate_platform_key', 'revoke_service_account')

# Les deux autres : une machine, un compte. Leur repli reste ouvert.
UNITAIRES = ('delete_remote_user', 'reboot_server')


@pytest.fixture
def approbation_active():
    """Pose `APPROVAL_ENABLED` a True POUR LA DUREE DU TEST, et le rend ensuite.

    On ne s'en remet pas a l'environnement : voir l'en-tete. Et on le REND —
    une fixture qui laisse un drapeau leve derriere elle contamine les tests
    suivants, qui echoueraient alors pour une cause etrangere.
    """
    ancien = Config.APPROVAL_ENABLED
    Config.APPROVAL_ENABLED = True
    yield
    Config.APPROVAL_ENABLED = ancien


@pytest.fixture
def approbation_inactive():
    ancien = Config.APPROVAL_ENABLED
    Config.APPROVAL_ENABLED = False
    yield
    Config.APPROVAL_ENABLED = ancien


class _Curseur:
    """Curseur d'approbation, PILOTABLE par test.

    Il repond selon la requete recue, et non par une valeur unique : `gate()` en
    pose desormais TROIS sortes — la recherche d'une approbation valide, celle
    d'une demande en attente, et depuis E-205 le COMPTAGE DES APPROBATEURS
    ELIGIBLES. Un curseur qui rend la meme chose aux trois melange des reponses
    qui ne se ressemblent pas.

    C'est ce qui a fait rougir ce fichier a son premier rejeu : il avait ete
    ecrit contre une version de `gate()` qui ne comptait pas encore. La suite a
    fait exactement ce qu'on lui demande — signaler qu'un contrat a bouge.
    """

    lastrowid = 7

    def __init__(self, approbateurs=1, en_attente=None, approuvee=None):
        self.approbateurs = approbateurs
        self.en_attente = en_attente
        self.approuvee = approuvee
        self.requetes = []
        self._derniere = ''
        self._params = ()

    def execute(self, sql, params=None):
        self.requetes.append((' '.join(sql.split()), params))
        self._derniere = ' '.join(sql.split()).lower()
        self._params = params or ()
        # Audit n°2, L2-04 : la consommation lit `rowcount`. Une ligne
        # `approved` posee par le test est consommee : UNE ligne modifiee.
        self.rowcount = 1 if self._derniere.startswith(
            "update approval_requests set status='executed'") else 0

    def fetchone(self):
        if 'count(*) as n' in self._derniere:
            return {'n': self.approbateurs}
        if 'from approval_requests' in self._derniere:
            # `find_request` passe le statut cherche en DERNIER parametre.
            statut = self._params[-1] if self._params else None
            return {'approved': self.approuvee, 'pending': self.en_attente}.get(statut)
        return None

    def fetchall(self):
        """SEC-PY-4 : `find_request` lit les CANDIDATS et compare leur contenu.

        `approuvee` / `en_attente` peuvent etre une ligne ou une LISTE de lignes,
        pour poser plusieurs demandes de meme cle et de contenus differents.
        """
        ligne = self.fetchone()
        if ligne is None:
            return []
        return list(ligne) if isinstance(ligne, list) else [ligne]

    def close(self):
        pass

    @property
    def insertions(self):
        return [r for r in self.requetes if r[0].lower().startswith('insert into approval_requests')]


class _Connexion:
    def __init__(self, curseur):
        self._curseur = curseur

    def cursor(self, dictionary=False):
        return self._curseur

    def commit(self):
        pass

    def close(self):
        pass


@pytest.fixture
def curseur():
    """Le curseur du test, accessible pour asserter ce qui a ete ECRIT."""
    return _Curseur()


@pytest.fixture
def base_disponible(curseur):
    with patch.object(approvals, '_conn', return_value=_Connexion(curseur)):
        yield curseur


@pytest.fixture
def base_indisponible():
    with patch.object(approvals, '_conn', side_effect=RuntimeError('base injoignable')):
        yield


# ═════════════════════════════════════════════════════════════════════════════
# 1. Le contournement du role 3 ne s'applique PLUS aux deux gestes de flotte
# ═════════════════════════════════════════════════════════════════════════════

class TestContournementLeve:
    """LA PROPRIETE CENTRALE.

    Les deux routes sont `@require_role(3)` et `gate()` contournait pour
    `role >= 3` : le SEUL role qui pouvait les appeler etait celui que la porte
    laissait passer. Brancher `gate()` sans lever le contournement aurait donc
    ete strictement inerte — une seconde garde declaree et sans effet.

    C'est aussi la propriete qu'une « simplification » de la condition
    emporterait en premier.
    """

    @pytest.mark.parametrize('action', FLOTTE)
    def test_un_role_3_ne_contourne_plus(self, action, approbation_active, base_disponible):
        verdict = approvals.gate(action, 0, 'flotte', {}, requested_by=1, role=3)

        assert verdict is not None, (
            f"{action} : un role 3 contourne encore la porte, donc elle ne peut "
            "jamais decider de rien")
        assert verdict['status'] == 'created'
        assert verdict['id'] == 7

    @pytest.mark.parametrize('action', UNITAIRES)
    def test_le_contournement_TIENT_ailleurs(self, action, approbation_active, base_disponible):
        """L'AUTRE MOITIE. Un correctif trop large l'emporterait, et sur un
        deploiement a un seul administrateur la regle des quatre yeux ne pourrait
        jamais etre satisfaite : elle bloquerait tout au lieu de proteger."""
        verdict = approvals.gate(action, 2, 'cible', {}, requested_by=1, role=3)

        assert verdict is None, f'{action} : le contournement du role 3 doit tenir ici'

    @pytest.mark.parametrize('action', FLOTTE + UNITAIRES)
    def test_un_role_2_ne_contourne_nulle_part(self, action, approbation_active, base_disponible):
        verdict = approvals.gate(action, 2, 'cible', {}, requested_by=1, role=2)

        assert verdict is not None, f'{action} : seul le role 3 contournait, jamais le 2'


# ═════════════════════════════════════════════════════════════════════════════
# 2. Une porte qui ECHOUE refuse — mais seulement la ou c'est voulu
# ═════════════════════════════════════════════════════════════════════════════

class TestRepliSurErreurDeBase:

    @pytest.mark.parametrize('action', FLOTTE)
    def test_les_gestes_de_flotte_LEVENT(self, action, approbation_active, base_indisponible):
        """Fail-closed. Une porte qui echoue REFUSE : la rotation de la paire de
        cles de la flotte entiere ne doit pas passer parce qu'une base est
        tombee.

        `pytest.raises(Exception)` serait TROP LARGE depuis E-205 : `AucunApprobateur`
        en herite, et un test qui l'accepterait ici passerait sur un refus motive
        au lieu d'une erreur de base. Ce sont deux causes differentes, et elles se
        corrigent differemment — on exige donc que ce ne soit PAS celle-la.
        """
        with pytest.raises(Exception) as leve:
            approvals.gate(action, 0, 'flotte', {}, requested_by=1, role=3)

        assert not isinstance(leve.value, approvals.AucunApprobateur), (
            "une base indisponible ne doit pas se presenter comme un manque "
            "d'approbateur : le diagnostic serait envoye au mauvais endroit")

    @pytest.mark.parametrize('action', UNITAIRES)
    def test_les_gestes_unitaires_LEVENT_aussi(self, action, approbation_active,
                                              base_indisponible):
        """FRT-11 (audit 2026-11-24). Le repli OUVERT de ces deux actions est
        retire : un redemarrage ou un `userdel` ne part plus sans second regard
        parce qu'une base a vacille. Ce test remplace celui qui exigeait le
        repli ouvert — la decision a change, la mesure suit."""
        with pytest.raises(Exception) as leve:
            approvals.gate(action, 2, 'cible', {}, requested_by=1, role=2)

        assert not isinstance(leve.value, approvals.AucunApprobateur)

    @pytest.mark.parametrize('action', UNITAIRES)
    def test_un_echec_n_est_JAMAIS_silencieux(self, action, approbation_active,
                                             base_indisponible, caplog):
        """Une porte qui refuse parce qu'une base est tombee doit laisser une
        trace lisible en exploitation."""
        with caplog.at_level(logging.DEBUG):
            with pytest.raises(Exception):
                approvals.gate(action, 2, 'cible', {}, requested_by=1, role=2)

        traces = [e for e in caplog.records if e.levelno >= logging.ERROR]
        assert traces, f'{action} : le refus sur erreur doit etre journalise en ERROR'


# ═════════════════════════════════════════════════════════════════════════════
# 3. La liste fermee, et sa coherence — un fail-closed sans objet ne ferme rien
# ═════════════════════════════════════════════════════════════════════════════

class TestCoherenceDesListes:

    def test_toute_action_SANS_REPLI_est_une_action_soumise_a_approbation(self):
        """Une action nommee fail-closed mais absente d'`APPROVAL_ACTIONS` ne
        passerait jamais par `gate()` : la liste la protegerait sur le papier et
        nulle part ailleurs. C'est le defaut meme d'E-201, reproduit un cran plus
        bas."""
        manquantes = approvals.ACTIONS_SANS_REPLI - set(Config.APPROVAL_ACTIONS)

        assert manquantes == set(), (
            f"{manquantes} sont declarees sans repli mais ne sont soumises a aucune "
            "approbation : la garde serait declaree et jamais interrogee")

    def test_la_liste_sans_repli_est_STRICTEMENT_incluse(self):
        """Elle ne doit pas tout couvrir : depuis FRT-11 elle ne gouverne plus
        que le CONTOURNEMENT du role 3, et si elle couvrait tout, ce
        contournement n'existerait plus nulle part — un deploiement a un seul
        administrateur ne pourrait plus ni redemarrer ni supprimer un compte
        distant. La mesure porte sur l'ECART, pas sur le contenu."""
        assert approvals.ACTIONS_SANS_REPLI < set(Config.APPROVAL_ACTIONS)


# ═════════════════════════════════════════════════════════════════════════════
# 4. Au niveau de la ROUTE : la levee n'est pas avalee, et rien n'est fait
# ═════════════════════════════════════════════════════════════════════════════

class TestLaRouteNAvalePasLaLevee:
    """`gate()` peut lever tant qu'elle veut : si l'appelant l'enveloppe d'un
    `try/except` qui journalise et continue, la levee est inutile. La propriete
    se mesure donc SUR L'APPEL, et par son EFFET — le geste destructeur n'a pas
    eu lieu — jamais sur `gate()` seule.
    """

    def test_la_rotation_de_cles_n_a_PAS_lieu_quand_la_porte_echoue(
            self, client, superadmin_headers, mock_db, approbation_active, base_indisponible):
        rotation = MagicMock()

        with patch.object(sys.modules['ssh_key_manager'], 'regenerate_platform_key', rotation):
            with pytest.raises(Exception):
                client.post('/regenerate_platform_key', headers=superadmin_headers)

        rotation.assert_not_called()

    def test_une_demande_en_attente_rend_202_et_ne_fait_RIEN(
            self, client, superadmin_headers, mock_db, approbation_active, base_disponible):
        rotation = MagicMock()

        with patch.object(sys.modules['ssh_key_manager'], 'regenerate_platform_key', rotation):
            reponse = client.post('/regenerate_platform_key', headers=superadmin_headers)

        assert reponse.status_code == 202
        corps = reponse.get_json()
        assert corps['success'] is False
        assert corps['pending_approval'] is True
        assert corps['request_id'] == 7
        rotation.assert_not_called()

    def test_drapeau_BAISSE_la_rotation_a_lieu(
            self, client, superadmin_headers, mock_db, approbation_inactive):
        """L'ETAT PAR DEFAUT D'UN DEPLOIEMENT NEUF, et celui de la CI.

        `APPROVAL_ENABLED=false` dans `srv-docker.env.example` : sans ce test, la
        suite ne dirait rien du comportement que la plupart des installations
        connaissent — et elle rendrait un verdict different ici et en CI sans que
        personne ne sache pourquoi.
        """
        rotation = MagicMock()

        with patch.object(sys.modules['ssh_key_manager'], 'regenerate_platform_key', rotation):
            reponse = client.post('/regenerate_platform_key', headers=superadmin_headers)

        assert reponse.status_code == 200
        assert reponse.get_json()['success'] is True
        rotation.assert_called_once()


# ═════════════════════════════════════════════════════════════════════════════
# 5. E-205 — un fail-closed qui masque son motif est un fail-closed qu'on croit
#    casse
# ═════════════════════════════════════════════════════════════════════════════

class TestAucunApprobateurEligible:
    """Compter les approbateurs AVANT de creer la demande.

    Sans ce comptage, `gate()` cree une demande que PERSONNE ne peut approuver :
    l'action reste bloquee, aucune interface ne dit pourquoi, et le mecanisme
    finit par passer pour cassé — puis par etre desactive.

    C'est la meme famille que `stopped_at_tamper` sur la chaine d'audit : une
    bonne idee posee sur une precondition invisible rend le seul remede
    definitivement inerte, tout en ecrivant une alarme a chaque appel.
    """

    @pytest.mark.parametrize('action', FLOTTE)
    def test_zero_approbateur_leve_un_refus_MOTIVE(self, action, approbation_active,
                                                   base_disponible):
        base_disponible.approbateurs = 0

        with pytest.raises(approvals.AucunApprobateur) as leve:
            approvals.gate(action, 0, 'flotte', {}, requested_by=1, role=3)

        # Le motif doit dire QUOI FAIRE. Un refus qui ne nomme que lui-meme
        # laisse l'exploitant devant un blocage sans issue.
        assert 'second' in str(leve.value).lower() or 'administrateur' in str(leve.value).lower()

    @pytest.mark.parametrize('action', FLOTTE)
    def test_zero_approbateur_ne_cree_AUCUNE_demande(self, action, approbation_active,
                                                     base_disponible):
        """LA PROPRIETE QUI COMPTE. Le refus doit arriver AVANT l'insertion :
        une demande orpheline resterait en attente pour toujours, et polluerait
        l'ecran d'approbation d'une ligne que personne ne peut lever."""
        base_disponible.approbateurs = 0

        with pytest.raises(approvals.AucunApprobateur):
            approvals.gate(action, 0, 'flotte', {}, requested_by=1, role=3)

        assert base_disponible.insertions == [], (
            f'une demande a ete creee alors que personne ne peut l\'approuver : '
            f'{base_disponible.insertions}')

    @pytest.mark.parametrize('action', FLOTTE)
    def test_un_approbateur_suffit(self, action, approbation_active, base_disponible):
        """L'AUTRE MOITIE. Un comptage trop strict bloquerait les deux gestes de
        flotte pour toujours — et le blocage serait indiscernable du defaut qu'on
        vient de corriger."""
        base_disponible.approbateurs = 1

        verdict = approvals.gate(action, 0, 'flotte', {}, requested_by=1, role=3)

        assert verdict == {'status': 'created', 'id': 7}
        assert len(base_disponible.insertions) == 1

    @pytest.mark.parametrize('action', UNITAIRES)
    def test_le_comptage_ne_s_applique_PAS_ailleurs(self, action, approbation_active,
                                                    base_disponible):
        """Ailleurs, une demande en attente reste utile : un approbateur cree plus
        tard pourra la valider. Etendre le refus a ces actions serait un
        durcissement que personne n'a demande."""
        base_disponible.approbateurs = 0

        verdict = approvals.gate(action, 2, 'cible', {}, requested_by=1, role=2)

        assert verdict == {'status': 'created', 'id': 7}
        assert len(base_disponible.insertions) == 1

    def test_le_demandeur_ne_se_compte_PAS_lui_meme(self, approbation_active, base_disponible):
        """La regle des quatre yeux est appliquee a la DECISION
        (`approved_by != requested_by`). Si le comptage ne la refletait pas, un
        administrateur SEUL se compterait lui-meme, la demande serait creee, et le
        blocage redeviendrait muet — exactement le defaut qu'E-205 ferme.

        ── POURQUOI CE TEST EXECUTE LA REQUETE ─────────────────────────────────

        Sa premiere version assertait que l'identifiant du demandeur figurait
        parmi les PARAMETRES de la requete. Une mutation l'a mise en defaut :
        retirer `u.id <> %s` du `WHERE` en gardant le parametre laisse
        l'assertion VERTE. Elle mesurait la FORME de l'appel, pas son EFFET —
        le travers que ce chantier reproche a ses propres gardes.

        La requete est donc EXECUTEE, sur un jeu de donnees connu et un moteur
        reel (SQLite en memoire). Et elle n'est pas recopiee : elle est RELEVEE
        sur le curseur, donc c'est bien celle du code qui est mesuree.
        """
        approvals.gate('regenerate_platform_key', 0, 'flotte', {}, requested_by=42, role=3)

        comptages = [r for r in base_disponible.requetes if 'COUNT(*) AS n' in r[0]]
        assert comptages, 'le comptage des approbateurs doit avoir lieu'
        sql, params = comptages[0]

        import sqlite3
        base = sqlite3.connect(':memory:')
        base.execute('CREATE TABLE users (id INT, active INT, role_id INT)')
        base.execute('CREATE TABLE permissions (user_id INT, can_admin_portal INT)')
        # Audit n°2, L2-19 : le comptage lit aussi les octrois TEMPORAIRES.
        base.execute('CREATE TABLE temporary_permissions '
                     '(user_id INT, permission TEXT, expires_at TEXT)')
        base.create_function('NOW', 0, lambda: datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        # Le demandeur, superadministrateur — et un SECOND, sans qui la regle des
        # quatre yeux ne peut pas etre satisfaite.
        base.executemany('INSERT INTO users VALUES (?,?,?)',
                         [(42, 1, 3), (43, 1, 3), (44, 0, 3)])   # 44 : inactif
        base.executemany('INSERT INTO permissions VALUES (?,?)', [(42, 1), (43, 1)])

        n = base.execute(sql.replace('%s', '?'), params).fetchone()[0]

        assert n == 1, (
            f'le comptage doit rendre 1 (le compte 43, ni le demandeur 42 ni '
            f"l'inactif 44) ; il rend {n}. Un administrateur seul se compterait "
            'lui-meme et le blocage redeviendrait muet.')


class TestUneDemandeDejaEnAttenteNEstPasDupliquee:
    """Une re-tentative doit retrouver sa demande, pas en creer une seconde.

    Deux demandes pour un meme geste, c'est deux lignes a approuver pour un seul
    acte — et la seconde survit a l'execution de la premiere.
    """

    def test_la_demande_existante_est_rendue_sans_insertion(self, approbation_active,
                                                            base_disponible):
        base_disponible.en_attente = {'id': 3, 'payload': '{}', 'expires_at': _DANS_UNE_HEURE}

        verdict = approvals.gate('regenerate_platform_key', 0, 'flotte', {},
                                 requested_by=1, role=3)

        assert verdict == {'status': 'pending', 'id': 3}
        assert base_disponible.insertions == []

    def test_une_approbation_valide_ouvre_et_se_consomme(self, approbation_active,
                                                         base_disponible):
        """`None` veut dire « passe » : c'est le seul chemin par lequel un geste
        de flotte s'execute, et il exige qu'un second administrateur ait valide."""
        base_disponible.approuvee = {'id': 5, 'payload': '{}', 'expires_at': _DANS_UNE_HEURE}

        verdict = approvals.gate('regenerate_platform_key', 0, 'flotte', {},
                                 requested_by=1, role=3)

        assert verdict is None
        consommations = [r for r in base_disponible.requetes
                         if "status='executed'" in r[0]]
        assert consommations, "une approbation utilisee doit etre MARQUEE, sinon elle resservirait"


# ═════════════════════════════════════════════════════════════════════════════
# 6. SEC-PY-4 — une approbation porte sur un CONTENU, pas sur une cle
# ═════════════════════════════════════════════════════════════════════════════

def _ligne(payload, id_=5, echeance=None):
    """Une demande telle que la base la rend : `payload` est du JSON en TEXTE."""
    return {'id': id_, 'payload': json.dumps(payload),
            'expires_at': echeance or _DANS_UNE_HEURE}


# Les trois rejeux de l'audit : la cle (action, machine, cible, demandeur) est
# la MEME, seul le contenu change — et c'est lui qui porte le danger.
_REJEUX = [
    ('revoke_service_account',
     {'machine_ids': [5], 'reason': 'incident'},
     {'machine_ids': [5, 6, 7, 8], 'reason': 'incident'}),
    ('delete_remote_user',
     {'username': 'alice', 'remove_home': False},
     {'username': 'alice', 'remove_home': True}),
    ('reboot_server',
     {'delay_minutes': 1440},
     {'delay_minutes': 0}),
]


class TestUneApprobationPorteSurLeContenu:

    @pytest.mark.parametrize('action, approuve, rejoue', _REJEUX)
    def test_un_contenu_different_ne_CONSOMME_PAS(self, action, approuve, rejoue,
                                                  approbation_active, base_disponible):
        base_disponible.approuvee = _ligne(approuve)

        verdict = approvals.gate(action, 5, 'cible', rejoue, requested_by=1, role=2)

        assert verdict == {'status': 'created', 'id': 7}, (
            f"{action} : l'approbation de {approuve} a autorise {rejoue}")
        assert not [r for r in base_disponible.requetes if "status='executed'" in r[0]], (
            "l'approbation d'un AUTRE contenu a ete consommee")
        # Une NOUVELLE demande, qui porte le contenu reellement demande : c'est
        # elle que le second administrateur verra.
        assert len(base_disponible.insertions) == 1
        assert json.loads(base_disponible.insertions[0][1][3]) == rejoue

    @pytest.mark.parametrize('action, approuve, rejoue', _REJEUX)
    def test_le_MEME_contenu_consomme(self, action, approuve, rejoue,
                                      approbation_active, base_disponible):
        """L'autre moitie : un correctif qui ne consommerait plus jamais rien
        rendrait le quatre-yeux impraticable."""
        base_disponible.approuvee = _ligne(approuve)

        verdict = approvals.gate(action, 5, 'cible', dict(approuve), requested_by=1, role=2)

        assert verdict is None
        assert [r for r in base_disponible.requetes if "status='executed'" in r[0]]

    def test_l_ORDRE_des_cles_ne_compte_pas(self, approbation_active, base_disponible):
        """La base (colonne JSON) peut rendre les cles dans un autre ordre que
        celui de l'insertion : l'empreinte est canonique."""
        base_disponible.approuvee = {'id': 5, 'payload': '{"remove_home": false, "username": "alice"}',
                                     'expires_at': _DANS_UNE_HEURE}

        verdict = approvals.gate('delete_remote_user', 5, 'alice',
                                 {'username': 'alice', 'remove_home': False},
                                 requested_by=1, role=2)

        assert verdict is None

    def test_la_bonne_demande_est_retrouvee_parmi_plusieurs(self, approbation_active,
                                                            base_disponible):
        """Deux approbations de meme cle : seule celle du contenu demande sert."""
        base_disponible.approuvee = [_ligne({'delay_minutes': 1440}, 9),
                                     _ligne({'delay_minutes': 0}, 4)]

        verdict = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)

        assert verdict is None
        consommees = [r for r in base_disponible.requetes if "status='executed'" in r[0]]
        assert consommees and consommees[0][1] == (4,)

    def test_une_demande_EN_ATTENTE_d_un_autre_contenu_n_est_pas_rendue(
            self, approbation_active, base_disponible):
        base_disponible.en_attente = _ligne({'delay_minutes': 1440}, 3)

        verdict = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)

        assert verdict == {'status': 'created', 'id': 7}

    @pytest.mark.parametrize('stocke', [None, '', 'pas du json'])
    def test_un_payload_ILLISIBLE_ne_consomme_rien(self, stocke, approbation_active,
                                                    base_disponible):
        base_disponible.approuvee = {'id': 5, 'payload': stocke, 'expires_at': _DANS_UNE_HEURE}

        verdict = approvals.gate('reboot_server', 5, 'reboot', {}, requested_by=1, role=2)

        assert verdict is not None

    def test_la_ROUTE_de_revocation_ne_s_etend_pas_au_parc(
            self, client, superadmin_headers, mock_db, approbation_active, base_disponible):
        """Le scenario de l'audit, de bout en bout : approuvee pour [5], rejouee
        avec quatre machines. Aucune session SSH ne doit partir."""
        base_disponible.approuvee = _ligne({'machine_ids': [5], 'reason': 'incident'})
        session = MagicMock()

        with patch('routes.ssh.ssh_session', session):
            reponse = client.post('/revoke_service_account', headers=superadmin_headers,
                                  json={'machine_ids': [5, 6, 7, 8], 'reason': 'incident'})

        assert reponse.status_code == 202
        assert reponse.get_json()['pending_approval'] is True
        session.assert_not_called()


# ═════════════════════════════════════════════════════════════════════════════
# 7. SEC-PY-13 — une approbation accordee perime
# ═════════════════════════════════════════════════════════════════════════════

class _CurseurDecision:
    """Curseur des deux chemins de DECISION (route web, ChatOps)."""

    def __init__(self, demande):
        self.demande = demande
        self.requetes = []
        self.rowcount = 1

    def execute(self, sql, params=None):
        self.requetes.append((' '.join(sql.split()), params))

    def fetchone(self):
        return self.demande

    @property
    def decisions(self):
        return [r for r in self.requetes
                if r[0].startswith('UPDATE') and 'approved_by' in r[0]]

    @property
    def peremptions(self):
        return [r for r in self.requetes if "status='expired'" in r[0]]


class _ConnexionDecision(_Connexion):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def _demande_en_attente(echeance):
    return {'id': 12, 'status': 'pending', 'requested_by': 99, 'payload': '{}',
            'expires_at': echeance}


@pytest.mark.accorde('can_admin_portal')
class TestUneApprobationPerime:

    def test_une_approbation_PERIMEE_ne_se_consomme_pas(self, approbation_active,
                                                        base_disponible):
        base_disponible.approuvee = _ligne({'delay_minutes': 0}, echeance=_IL_Y_A_UNE_HEURE)

        verdict = approvals.gate('reboot_server', 5, 'reboot', {'delay_minutes': 0},
                                 requested_by=1, role=2)

        assert verdict == {'status': 'created', 'id': 7}
        assert not [r for r in base_disponible.requetes if "status='executed'" in r[0]]

    @pytest.mark.parametrize('echeance', [None, 'pas une date'])
    def test_une_approbation_SANS_echeance_ne_se_consomme_pas(self, echeance,
                                                               approbation_active,
                                                               base_disponible):
        base_disponible.approuvee = {'id': 5, 'payload': '{}', 'expires_at': echeance}

        assert approvals.gate('reboot_server', 5, 'reboot', {}, requested_by=1, role=2) is not None

    def test_la_purge_couvre_aussi_les_approuvees(self, approbation_active, base_disponible):
        approvals.gate('reboot_server', 5, 'reboot', {}, requested_by=1, role=2)

        purges = [r for r in base_disponible.requetes if "SET status='expired'" in r[0]]
        assert purges and "'approved'" in purges[0][0]

    @pytest.mark.parametrize('route', ['approve', 'reject'])
    def test_la_route_web_refuse_de_DECIDER_une_demande_perimee(
            self, route, client, admin_headers, mock_db):
        curseur = _CurseurDecision(_demande_en_attente(_IL_Y_A_UNE_HEURE))

        with patch('routes.approvals.get_db_connection',
                   return_value=_ConnexionDecision(curseur)):
            reponse = client.post(f'/approvals/12/{route}', headers=admin_headers, json={})

        assert reponse.status_code == 409
        assert curseur.decisions == []
        assert curseur.peremptions, 'la demande perimee doit etre marquee expired'

    def test_la_route_web_decide_encore_une_demande_valide(self, client, admin_headers,
                                                           mock_db):
        curseur = _CurseurDecision(_demande_en_attente(_DANS_UNE_HEURE))

        with patch('routes.approvals.get_db_connection',
                   return_value=_ConnexionDecision(curseur)):
            reponse = client.post('/approvals/12/approve', headers=admin_headers, json={})

        assert reponse.status_code == 200
        assert len(curseur.decisions) == 1

    def test_le_chatops_refuse_de_DECIDER_une_demande_perimee(self):
        import chatops
        curseur = _CurseurDecision(_demande_en_attente(_IL_Y_A_UNE_HEURE))

        with patch.object(chatops, '_conn', return_value=_ConnexionDecision(curseur)):
            reponse = chatops._decide('12', 'approved', actor_id=1, actor_role=2)

        assert 'expiree' in reponse
        assert curseur.decisions == []


# ═════════════════════════════════════════════════════════════════════════════
# 8. FRT-11 — au niveau des ROUTES, une garde qui echoue REFUSE
# ═════════════════════════════════════════════════════════════════════════════

def _gate_en_panne(*args, **kwargs):
    raise RuntimeError('base injoignable')


@pytest.mark.accorde('can_update_linux', 'can_manage_remote_users')
class TestLesRoutesEchouentFermees:
    """La propriete se mesure par l'EFFET : aucune session SSH ne part."""

    def test_reboot_porte_d_approbation_en_panne(self, client, admin_headers, mock_db):
        session = MagicMock()
        with patch.object(approvals, 'gate', _gate_en_panne), \
                patch('routes.monitoring.ssh_session', session):
            reponse = client.post('/reboot_server', headers=admin_headers,
                                  json={'machine_id': 999})

        assert reponse.status_code == 503
        session.assert_not_called()

    @pytest.mark.parametrize('panne', [
        RuntimeError('base injoignable'),          # l'appel leve
        (True, 'fail-open'),                       # `is_allowed` se replie lui-meme
    ])
    def test_reboot_fenetre_de_maintenance_en_panne(self, panne, client, admin_headers,
                                                    mock_db):
        import maintenance
        session = MagicMock()
        porte = MagicMock(return_value=None)
        fenetre = (MagicMock(side_effect=panne) if isinstance(panne, Exception)
                   else MagicMock(return_value=panne))
        with patch.object(maintenance, 'is_allowed', fenetre), \
                patch.object(approvals, 'gate', porte), \
                patch('routes.monitoring.ssh_session', session):
            reponse = client.post('/reboot_server', headers=admin_headers,
                                  json={'machine_id': 999})

        assert reponse.status_code == 503
        porte.assert_not_called()
        session.assert_not_called()

    def test_reboot_temoin_les_gardes_qui_repondent_laissent_passer(
            self, client, admin_headers, mock_db):
        """Le temoin : gardes saines, la route va jusqu'a la base (machine
        inexistante -> 404). Sans lui, un 503 permanent passerait les tests."""
        import maintenance
        with patch.object(maintenance, 'is_allowed', MagicMock(return_value=(True, 'no-window'))), \
                patch.object(approvals, 'gate', MagicMock(return_value=None)):
            reponse = client.post('/reboot_server', headers=admin_headers,
                                  json={'machine_id': 999})

        assert reponse.status_code == 404

    def test_suppression_distante_porte_en_panne(self, client, admin_headers, mock_db,
                                                 mock_cursor):
        mock_cursor._results = [{'id': 999, 'name': 'banc', 'ip': '203.0.113.9', 'port': 22,
                                 'user': 'exploitant', 'password': 'x', 'root_password': 'x',
                                 'service_account_deployed': 0}]
        session = MagicMock()
        with patch.object(approvals, 'gate', _gate_en_panne), \
                patch('routes.ssh.ssh_session', session):
            reponse = client.post('/delete_remote_user', headers=admin_headers,
                                  json={'machine_id': 999, 'username': 'alice',
                                        'remove_home': True})

        assert reponse.status_code == 503
        session.assert_not_called()
