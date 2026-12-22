"""
Chaque appel a `send_webhook` respecte sa signature — suite de l'audit
2026-11-24 (BUG-PY-17).

La signature est `send_webhook(title, message, event='', severity='info',
fields=None)`. Quatre appels passaient `send_webhook('<evenement>', {'title':
..., 'message': ...})` : le titre valait le NOM de l'evenement, le message un
dict, et l'evenement etait vide — filtre des que WEBHOOK_EVENTS est renseigne.
Le scheduler, routes/monitoring.py (reboot) et routes/ssh.py (deux fois).
"""
import ast
import pathlib

_BACKEND = pathlib.Path(__file__).resolve().parent.parent


def _appels():
    for f in sorted(list(_BACKEND.glob('*.py')) + list(_BACKEND.glob('routes/*.py'))):
        for n in ast.walk(ast.parse(f.read_text(encoding='utf-8'))):
            if isinstance(n, ast.Call) and getattr(n.func, 'id', getattr(n.func, 'attr', '')) == 'send_webhook':
                yield f"{f.relative_to(_BACKEND)}:{n.lineno}", n


def test_aucun_appel_ne_passe_un_dict_en_message():
    appels = list(_appels())
    assert len(appels) >= 4, 'temoin : le releve doit voir les appels du backend'
    fautifs = [ou for ou, n in appels
               if len(n.args) >= 2 and isinstance(n.args[1], ast.Dict)]
    assert fautifs == [], f"message passe en dict : {fautifs}"


def test_chaque_appel_nomme_son_evenement():
    """Sans evenement, l'appel est filtre des que WEBHOOK_EVENTS est renseigne."""
    sans = [ou for ou, n in _appels()
            if not ou.startswith('webhooks.py')
            and len(n.args) < 3 and not any(k.arg == 'event' for k in n.keywords)]
    assert sans == [], f"appel sans evenement : {sans}"
