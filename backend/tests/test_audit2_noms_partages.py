"""
Audit n°2, L1-02 / L1-29 — la regle de nom, rejouee sur les cas PARTAGES avec
le portail (`tests/donnees/noms_de_compte.json`, relu par
`laravel/tests/Feature/ComptesDistantsNomsTest.php`). Deux implementations,
une seule liste de cas : elles ne peuvent pas diverger en silence.
"""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from identite_distante import motif_nom_invalide, nom_utilisable_dans_sudoers  # noqa: E402

_CAS = json.loads((Path(__file__).parent / 'donnees' / 'noms_de_compte.json')
                  .read_text(encoding='utf-8'))['cas']


@pytest.mark.parametrize('nom, motif, sudoers', _CAS)
def test_regle_de_nom(nom, motif, sudoers):
    assert motif_nom_invalide(nom) == motif
    assert nom_utilisable_dans_sudoers(nom) is sudoers


def test_la_liste_couvre_chaque_motif():
    assert {m for _n, m, _s in _CAS} >= {None, 'vide', 'trop_long', 'composant_de_chemin',
                                          'caracteres_interdits', 'nom_reserve'}
