"""
releve_gardes.py - Releve, par lecture de l'AST (sans importer le backend), des
gardes declarees sur chaque route de `backend/routes/`.

Sert a `test_inventaire_des_gardes.py` (test de completude) et a regenerer la
table de reference apres un changement VOULU de garde :

    cd backend && python3 tests/releve_gardes.py > tests/gardes_backend.json
"""
import ast
import json
import sys
from pathlib import Path

_ROUTES = Path(__file__).resolve().parents[1] / 'routes'


def _nom(dec):
    cible = dec.func if isinstance(dec, ast.Call) else dec
    return cible.id if isinstance(cible, ast.Name) else None


def releve():
    """Rend la liste des routes et de leurs gardes, telles que le SOURCE les
    declare. Ordre stable : fichier, puis ligne."""
    lignes = []
    for fichier in sorted(_ROUTES.glob('*.py')):
        arbre = ast.parse(fichier.read_text(encoding='utf-8'))
        fonctions = [n for n in ast.walk(arbre) if isinstance(n, ast.FunctionDef)]
        for fn in sorted(fonctions, key=lambda n: n.lineno):
            regles = []
            for dec in fn.decorator_list:
                if (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
                        and dec.func.attr == 'route'):
                    chemin = dec.args[0].value
                    methodes = ['GET']
                    for kw in dec.keywords:
                        if kw.arg == 'methods':
                            methodes = [e.value for e in kw.value.elts]
                    regles.append([chemin, sorted(methodes)])
            if not regles:
                continue
            role, permissions, machine, cle = None, None, False, False
            for dec in fn.decorator_list:
                nom = _nom(dec)
                if nom == 'require_api_key':
                    cle = True
                elif nom == 'require_role':
                    role = dec.args[0].value
                elif nom == 'require_permission':
                    permissions = sorted(a.value for a in dec.args)
                elif nom == 'require_machine_access':
                    machine = True
            lignes.append({'route': f'{fichier.stem}.{fn.name}', 'regles': regles,
                           'cle_api': cle, 'role': role, 'permissions': permissions,
                           'machine': machine})
    return lignes



if __name__ == '__main__':
    json.dump(releve(), sys.stdout, ensure_ascii=False, indent=1)
    sys.stdout.write('\n')
