"""
Une politique sudo « custom » ne sort pas du perimetre de SON compte.

Audit 2026-11-24 (Info sudo_manager). `render_preset_custom` recopiait telles
quelles les lignes commencant par `#` (donc `#include` et `#includedir`, qui
sont des INCLUSIONS, et `#1001`, qui est un UID) et celles commencant par
`Defaults` (donc un `Defaults` global, qui vaut pour TOUS les comptes de la
machine). Le fichier `rootwarden-<compte>` pouvait ainsi accorder des droits
a un autre compte, ou changer le comportement de sudo pour tous.
"""
import pytest

import sudo_manager


@pytest.mark.parametrize('regle', [
    '#include /tmp/regles',
    '#includedir /home/john/sudoers.d',
    '  #include /tmp/regles',
    '@include /tmp/regles',
    '@includedir /tmp/d',
    '#1001 ALL=(ALL) NOPASSWD: ALL',
    'Defaults !authenticate',
    'Defaults env_keep += "LD_PRELOAD"',
    'Defaults:alice !authenticate',
    'Defaults:john,alice !authenticate',
    'Defaults>root !authenticate',
    'Defaults:john ,alice !authenticate',
    'john ,alice ALL=(ALL) NOPASSWD: ALL',
    ', alice ALL=(ALL) NOPASSWD: ALL',
    'ALL=(root) /bin/ls, \\',
])
def test_une_directive_hors_perimetre_est_refusee(regle):
    with pytest.raises(ValueError):
        sudo_manager.render_preset_custom('john', f'ALL=(root) /bin/true\n{regle}\n')


def test_le_refus_remonte_par_render_policy():
    with pytest.raises(ValueError):
        sudo_manager.render_policy({'username': 'john', 'preset': 'custom', 'runas': 'root',
                                    'custom_rules': '#include /tmp/regles'})


def test_temoin_ce_qui_reste_permis():
    """Sans ce temoin, un correctif qui refuserait tout passerait les tests
    precedents : commentaires, lignes du compte, `Defaults:<compte>`, listes
    de commandes."""
    rendu = sudo_manager.render_preset_custom('john', '\n'.join([
        '# un commentaire ordinaire',
        '#',
        'Defaults:john !requiretty',
        'john ALL=(root) /bin/systemctl status nginx',
        '%john ALL=(root) /bin/journalctl',
        'ALL=(root) NOPASSWD: /bin/ls , /bin/cat',
    ]))
    assert rendu.splitlines() == [
        '# un commentaire ordinaire',
        '#',
        'Defaults:john !requiretty',
        'john ALL=(root) /bin/systemctl status nginx',
        '%john ALL=(root) /bin/journalctl',
        'john ALL=(root) NOPASSWD: /bin/ls , /bin/cat',
    ]
