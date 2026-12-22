"""
Seul le point d'entree configure le logger racine — audit 2026-11-24, BUG-PY-5.

server_checks.py faisait `logging.basicConfig(level=logging.INFO)` A L'IMPORT.
Importe par routes/monitoring.py, lui-meme importe par server.py AVANT son
propre basicConfig, il configurait le logger racine le premier : le basicConfig
de server.py (FileHandler server.log, handler GELF, LOG_LEVEL) devenait sans
effet. server.log restait vide alors que « GELF forwarding active » etait
journalise.
"""
import ast
import importlib
import importlib.util
import logging
import pathlib
import sys

_BACKEND = pathlib.Path(__file__).resolve().parent.parent
# Points d'entree : ils ont le droit (et le devoir) de configurer la racine.
_POINTS_D_ENTREE = {'server.py'}


def _est_main(noeud):
    """`if __name__ == '__main__':`"""
    t = noeud.test
    return (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name)
            and t.left.id == '__name__')


def _appels_a_l_import(arbre):
    """Les appels executes a l'import : hors fonctions, classes et bloc __main__."""
    pile = list(arbre.body)
    while pile:
        n = pile.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(n, ast.If) and _est_main(n):
            continue
        if isinstance(n, ast.Call):
            yield n
        pile.extend(ast.iter_child_nodes(n))


def _configure_la_racine(appel):
    f = appel.func
    return isinstance(f, ast.Attribute) and f.attr == 'basicConfig'


def test_aucun_module_importe_ne_configure_la_racine():
    fichiers = sorted(list(_BACKEND.glob('*.py')) + list(_BACKEND.glob('routes/*.py')))
    assert len(fichiers) > 30, 'temoin : le releve doit voir les modules du backend'
    fautifs = []
    for f in fichiers:
        if f.name in _POINTS_D_ENTREE:
            continue
        arbre = ast.parse(f.read_text(encoding='utf-8'))
        for appel in _appels_a_l_import(arbre):
            if _configure_la_racine(appel):
                fautifs.append(f"{f.relative_to(_BACKEND)}:{appel.lineno}")
    assert fautifs == [], f"basicConfig execute a l'import : {fautifs}"


def test_le_releve_voit_un_basicconfig_a_l_import():
    """Temoin : le detecteur mord sur la forme fautive, pas sur un __main__."""
    fautif = ast.parse("import logging\nlogging.basicConfig(level=logging.INFO)\n")
    sain = ast.parse("import logging\nif __name__ == '__main__':\n    logging.basicConfig()\n")
    assert any(_configure_la_racine(a) for a in _appels_a_l_import(fautif))
    assert not any(_configure_la_racine(a) for a in _appels_a_l_import(sain))


def _charge_vrai(nom):
    spec = importlib.util.spec_from_file_location(nom, _BACKEND / f'{nom}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_server_branche_ses_handlers_meme_apres_server_checks(monkeypatch, tmp_path):
    """Ordre REEL : server_checks est importe (via les routes) avant le
    basicConfig de server.py. La racine doit finir avec le fichier server.log.

    La racine est videe DANS le test : pytest y pose ses propres handlers de
    capture pendant l'execution, et un basicConfig ne fait rien sur une racine
    qui a deja un handler — c'est precisement le defaut mesure.
    """
    # `import server` est sans danger ICI : le banc (conftest.py) fait lever
    # `start_scheduler`, pointe ssh_key_manager sur un dossier du test et bloque
    # reseau et base. Les migrations sont remplacees ci-dessous : contre une base
    # injoignable, le vrai `run_migrations` attend 4 x 3 s avant d'abandonner.
    # Seul /app/logs n'est pas inscriptible dans le conteneur de test : les
    # fichiers vont dans tmp_path, et l'on retient le chemin DEMANDE.
    import db_migrate
    monkeypatch.setattr(db_migrate, 'run_migrations', lambda *a, **k: None)
    vrai_fh = logging.FileHandler

    class _FH(vrai_fh):
        def __init__(self, chemin, *a, **k):
            self.chemin_demande = str(chemin)
            super().__init__(str(tmp_path / pathlib.Path(chemin).name), *a, **k)
    monkeypatch.setattr(logging, 'FileHandler', _FH)
    # Le dossier aussi : `server.py` y cree ses journaux a l'import. /app/logs
    # existe dans le conteneur, pas sur le runner de la CI.
    monkeypatch.setenv('LOG_DIR', str(tmp_path))

    racine = logging.getLogger()
    avant_h, avant_n = racine.handlers[:], racine.level
    ancien = sys.modules.pop('server', None)
    try:
        racine.handlers = []
        # On recharge server_checks dans l'etat ou le processus l'importe —
        # racine encore vierge.
        monkeypatch.setitem(sys.modules, 'server_checks', _charge_vrai('server_checks'))
        assert racine.handlers == [], "server_checks a configure la racine a l'import"

        importlib.import_module('server')
        demandes = [getattr(h, 'chemin_demande', '') for h in racine.handlers]
        assert any(d.endswith('/server.log') for d in demandes), \
            f"server.log non branche : {racine.handlers}"
    finally:
        for h in racine.handlers:
            if h not in avant_h:
                try:
                    h.close()
                except Exception:
                    pass
        racine.handlers = avant_h
        racine.setLevel(avant_n)
        if ancien is not None:
            sys.modules['server'] = ancien
        else:
            sys.modules.pop('server', None)
