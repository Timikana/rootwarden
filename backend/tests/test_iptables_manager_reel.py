"""
test_iptables_manager_reel.py - le VRAI `iptables_manager`, joue contre une
machine simulee (audit n°2, L3-24 ; mutations I01, I02, I03).

`conftest.py` remplace `iptables_manager` par un MagicMock : aucun test
n'executait le module, et le correctif SEC-017 (valider, charger, n'installer
qu'apres) n'etait couvert par rien. Ici le fichier est charge sous un autre
nom, et son `execute_as_root` est remplace par `_Machine`, qui INTERPRETE les
commandes : un systeme de fichiers, un noyau par famille, des codes de retour.

Les assertions portent sur l'ETAT de la machine (fichiers de demarrage, regles
chargees, temporaires restants), jamais sur le texte des commandes : un
correctif qui rendrait un echec en ayant quand meme ecrit doit rougir.
"""

import base64
import importlib.util
import pathlib
import shlex

import pytest

_CHEMIN = pathlib.Path(__file__).resolve().parent.parent / 'iptables_manager.py'
_spec = importlib.util.spec_from_file_location('iptables_manager_reel', _CHEMIN)
im = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(im)

V4 = '/etc/iptables/rules.v4'
V6 = '/etc/iptables/rules.v6'


class _Machine:
    """Un hote distant reduit a ce que touchent les commandes d'iptables_manager."""

    def __init__(self, refus=(), ecriture_tronquee=False, instantane_impossible=False):
        self.fichiers = {V4: 'ANCIEN-V4', V6: 'ANCIEN-V6'}
        self.noyau = {'iptables': 'ANCIEN-V4', 'ip6tables': 'ANCIEN-V6'}
        self.refus = set(refus)          # {('ip6tables-restore', 'charge'), ...}
        self.ecriture_tronquee = ecriture_tronquee
        self.instantane_impossible = instantane_impossible
        self.etrangeres = []             # commandes que la machine ne reconnait pas

    def temporaires(self):
        return sorted(f for f in self.fichiers if '/.rootwarden-ipt-' in f)

    def __call__(self, client, cmd, root_password, timeout=None, **k):
        try:
            return self._execute(cmd)
        except (ValueError, KeyError, IndexError):
            self.etrangeres.append(cmd)
            return '', 'commande inattendue', 127

    def _execute(self, cmd):
        m = shlex.split(cmd)
        if m[:7] == ['install', '-m', '0640', '-o', 'root', '-g', 'root'] and len(m) == 9:
            self.fichiers[m[8]] = ''
            return '', '', 0
        if m[:7] == ['install', '-m', '0600', '-o', 'root', '-g', 'root'] and m[9:] == ['&&', 'iptables-save', '>', m[8]]:
            if self.instantane_impossible:
                return '', 'iptables-save: echec', 1
            self.fichiers[m[8]] = self.noyau['iptables']
            return '', '', 0
        if m[0] == 'printf' and m[3:7] == ['|', 'base64', '-d', '>'] and len(m) == 8:
            contenu = base64.b64decode(m[2]).decode('utf-8')
            self.fichiers[m[7]] = '' if self.ecriture_tronquee else contenu
            return '', '', 0
        if m[:3] == ['wc', '-c', '<'] and len(m) == 4:
            if m[3] not in self.fichiers:
                return '', 'absent', 1
            return str(len(self.fichiers[m[3]].encode())), '', 0
        if m[0] in ('iptables-restore', 'ip6tables-restore'):
            famille = m[0].replace('-restore', '')
            if m[1:3] == ['--test', '<'] and len(m) == 4:
                if (m[0], 'test') in self.refus:
                    return '', 'line 2 failed', 1
                return '', '', 0
            if m[1] == '<' and len(m) == 3:
                if (m[0], 'charge') in self.refus and '.avant' not in m[2]:
                    return '', 'cible inexistante', 2
                if (m[0], 'retour') in self.refus and '.avant' in m[2]:
                    return '', 'retour impossible', 1
                self.noyau[famille] = self.fichiers[m[2]]
                return '', '', 0
        if m[0] == 'mv' and m[3:] == ['&&', 'chown', 'root:root', m[2], '&&', 'chmod', '0640', m[2]]:
            self.fichiers[m[2]] = self.fichiers.pop(m[1])
            return '', '', 0
        if m[:2] == ['rm', '-f'] and len(m) == 3:
            self.fichiers.pop(m[2], None)
            return '', '', 0
        raise ValueError(cmd)


@pytest.fixture
def machine(monkeypatch):
    def fabrique(**options):
        m = _Machine(**options)
        monkeypatch.setattr(im, 'execute_as_root', m)
        return m
    return fabrique


# ── IPv4 seul : SEC-017 ──────────────────────────────────────────────────────

def test_temoin_un_jeu_valide_est_charge_et_installe(machine):
    m = machine()
    im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4')
    assert m.noyau['iptables'] == 'NOUVEAU-V4'
    assert m.fichiers[V4] == 'NOUVEAU-V4'
    assert m.noyau['ip6tables'] == 'ANCIEN-V6' and m.fichiers[V6] == 'ANCIEN-V6'
    assert m.temporaires() == [] and m.etrangeres == []


def test_sec017_un_chargement_refuse_laisse_le_fichier_de_demarrage_intact(machine):
    # Mutation I01 (`if code != 0` apres le chargement -> `if False`) : le `mv`
    # aurait lieu, et rules.v4 porterait un jeu que le noyau a refuse.
    m = machine(refus={('iptables-restore', 'charge')})
    with pytest.raises(RuntimeError, match='INTACT'):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4')
    assert m.fichiers[V4] == 'ANCIEN-V4'
    assert m.noyau['iptables'] == 'ANCIEN-V4'
    assert m.temporaires() == []


def test_un_jeu_refuse_par_test_ne_touche_rien(machine):
    m = machine(refus={('iptables-restore', 'test')})
    with pytest.raises(RuntimeError, match='--test'):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4')
    assert m.fichiers[V4] == 'ANCIEN-V4' and m.noyau['iptables'] == 'ANCIEN-V4'
    assert m.temporaires() == []


def test_un_temporaire_vide_n_est_ni_valide_ni_charge(machine):
    # Mutation I03 (controle de taille retire) : un jeu VIDE passe `--test`,
    # se charge, et remplace rules.v4.
    m = machine(ecriture_tronquee=True)
    with pytest.raises(RuntimeError, match='vide'):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4')
    assert m.fichiers[V4] == 'ANCIEN-V4' and m.noyau['iptables'] == 'ANCIEN-V4'
    assert m.temporaires() == []


def test_le_chemin_de_destination_est_un_seul_mot_pour_le_shell(machine):
    # Mutation I02 (`shlex.quote` retire) : le shell couperait le chemin et
    # executerait la suite comme une commande root.
    m = machine()
    hostile = "/etc/iptables/a b;touch /tmp/rw-preuve"
    im._write_rules_safe(object(), 'rp', 'CONTENU', hostile)
    assert m.fichiers.get(hostile) == 'CONTENU'
    assert m.etrangeres == []


# ── IPv4 + IPv6 : tout ou rien (L3-24) ───────────────────────────────────────

def test_temoin_les_deux_familles_sont_appliquees(machine):
    m = machine()
    im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4', 'NOUVEAU-V6')
    assert m.noyau == {'iptables': 'NOUVEAU-V4', 'ip6tables': 'NOUVEAU-V6'}
    assert m.fichiers[V4] == 'NOUVEAU-V4' and m.fichiers[V6] == 'NOUVEAU-V6'
    assert m.temporaires() == [] and m.etrangeres == []


def test_v6_refuse_par_test_rien_n_est_charge(machine):
    # Avant : IPv4 etait charge ET installe, puis IPv6 echouait.
    m = machine(refus={('ip6tables-restore', 'test')})
    with pytest.raises(RuntimeError):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4', 'NOUVEAU-V6')
    assert m.noyau == {'iptables': 'ANCIEN-V4', 'ip6tables': 'ANCIEN-V6'}
    assert m.fichiers[V4] == 'ANCIEN-V4' and m.fichiers[V6] == 'ANCIEN-V6'
    assert m.temporaires() == []


def test_v6_refuse_au_chargement_ipv4_est_remis(machine):
    m = machine(refus={('ip6tables-restore', 'charge')})
    with pytest.raises(RuntimeError, match='IPv4 remis'):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4', 'NOUVEAU-V6')
    assert m.noyau == {'iptables': 'ANCIEN-V4', 'ip6tables': 'ANCIEN-V6'}
    assert m.fichiers[V4] == 'ANCIEN-V4' and m.fichiers[V6] == 'ANCIEN-V6'
    assert m.temporaires() == []


def test_sans_instantane_l_echec_le_dit(machine):
    m = machine(refus={('ip6tables-restore', 'charge')}, instantane_impossible=True)
    with pytest.raises(RuntimeError, match="pas ete defait"):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4', 'NOUVEAU-V6')
    # Le noyau IPv4 porte le nouveau jeu, mais le fichier de demarrage n'a pas
    # ete installe : la machine ne se releve pas sur un etat mixte.
    assert m.noyau['iptables'] == 'NOUVEAU-V4' and m.fichiers[V4] == 'ANCIEN-V4'
    assert m.temporaires() == []


def test_un_retour_ipv4_impossible_le_dit(machine):
    m = machine(refus={('ip6tables-restore', 'charge'), ('iptables-restore', 'retour')})
    with pytest.raises(RuntimeError, match='retour'):
        im.apply_iptables_rules(object(), 'rp', 'NOUVEAU-V4', 'NOUVEAU-V6')
    assert m.fichiers[V4] == 'ANCIEN-V4'
    assert m.temporaires() == []
