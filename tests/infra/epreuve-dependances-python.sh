#!/usr/bin/env bash
# Audit n°2, L7-08 / L8-02 / L8-08 : les dependances Python DECLAREES sont
# celles que le code IMPORTE.
#
#   - un paquet de requirements.txt que rien n'importe est une surface
#     d'attaque sans usage (flask-cors, marshmallow, paramiko-expect, quart,
#     quart-cors l'etaient ; flask-cors portait meme une exception pip-audit) ;
#   - un module tiers importe et non declare n'est present dans l'image que
#     par hasard (`packaging`, importe par routes/supervision.py, n'arrivait
#     qu'avec pytest — absent de l'image de production ; la comparaison de
#     versions s'en passe desormais, et il n'est plus declare).
#
# Les imports sont lus par le LANGAGE (module ast), fonctions comprises :
# `croniter` n'est importe que dans le corps de fonctions.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
B="$RACINE/backend"

python3 - "$B" > "$T/imports" <<'PY'
import ast, pathlib, sys
b = pathlib.Path(sys.argv[1])
locaux = {p.stem for p in b.glob('*.py')} | {p.name for p in b.iterdir() if p.is_dir()}
vus = set()
for p in b.rglob('*.py'):
    if 'tests' in p.relative_to(b).parts:
        continue
    for n in ast.walk(ast.parse(p.read_text(), str(p))):
        if isinstance(n, ast.Import):
            mods = [a.name for a in n.names]
        elif isinstance(n, ast.ImportFrom) and n.level == 0 and n.module:
            mods = [n.module]
        else:
            continue
        for m in mods:
            t = m.split('.')[0]
            if t not in sys.stdlib_module_names and t not in locaux:
                vus.add(t)
print('\n'.join(sorted(vus)))
PY

# module importe -> distribution PyPI. Un module ABSENT de cette table fait
# echouer l'epreuve : on ne devine pas une correspondance.
declare -A DIST=(
    [flask]=flask [mysql]=mysql-connector-python [paramiko]=paramiko
    [Crypto]=pycryptodome [cryptography]=cryptography [nacl]=pynacl
    [requests]=requests [croniter]=croniter [werkzeug]=werkzeug
)
# Declare sans import, pour une raison VERIFIEE ci-dessous.
#   hypercorn : lance en ligne de commande par entrypoint.sh.
# werkzeug est importe (server.py) ET dependance de flask, epingle pour ses CVE.
# Importe sans etre declare : graypy, transfert GELF OPTIONNEL (OPERATIONS.md).
noms() { sed -e 's/#.*//' -e 's/[<>=!~;[ ].*//' "$1" | tr 'A-Z_' 'a-z-' | grep -v '^$' | sort -u; }
noms "$B/requirements.txt" > "$T/declares"

verifie "temoin : des imports tiers sont lus ($(wc -l < "$T/imports"))" test "$(wc -l < "$T/imports")" -ge 8
verifie "temoin : flask est vu comme import tiers" grep -qx flask "$T/imports"
verifie "temoin : croniter (importe DANS une fonction) est vu" grep -qx croniter "$T/imports"

: > "$T/utilises"
while read -r m; do
    if [ "$m" = graypy ]; then
        verifie "graypy reste optionnel (import sous try/except ImportError)" \
            python3 - "$B/server.py" <<'PY'
import ast, sys
arbre = ast.parse(open(sys.argv[1]).read())
for n in ast.walk(arbre):
    if isinstance(n, ast.Try) and any(
            isinstance(i, (ast.Import, ast.ImportFrom)) and 'graypy' in ast.dump(i)
            for c in n.body for i in ast.walk(c)):
        noms = {ast.unparse(h.type) for h in n.handlers if h.type is not None}
        sys.exit(0 if noms & {'ImportError', 'ModuleNotFoundError', 'Exception'} else 1)
sys.exit(1)
PY
        continue
    fi
    d="${DIST[$m]:-}"
    verifie "import tiers « ${m} » : distribution connue de l'epreuve" test -n "$d"
    [ -n "$d" ] || continue
    echo "$d" >> "$T/utilises"
    verifie "import tiers « ${m} » : ${d} est declare dans requirements.txt" grep -qx "$d" "$T/declares"
done < "$T/imports"

verifie "werkzeug : flask, qui en depend, est declare" grep -qx flask "$T/declares"
verifie "hypercorn (declare sans import) : entrypoint.sh le lance" grep -qE '^[^#]*exec .*hypercorn ' "$B/entrypoint.sh"
sort -u "$T/utilises" -o "$T/utilises"
printf '%s\n' hypercorn >> "$T/utilises"
while read -r d; do
    verifie "requirements.txt : ${d} sert a quelque chose" grep -qx "$d" "$T/utilises"
done < "$T/declares"

# pip-audit n'a plus d'exception pour flask-cors, qui n'est plus declare.
refute "ci.yml : plus d'exception pip-audit pour flask-cors (PYSEC-2024-271)" \
    grep -qE -- '--ignore-vuln[ =]PYSEC-2024-271' "$RACINE/.github/workflows/ci.yml"

# L8-08 : les deux tests de test_invariant_semgrep_motifs.py qui exigent PyYAML
# sautaient en CI faute du module.
refute "packaging n'est plus declare (plus aucun import)" grep -qx packaging "$T/declares"
verifie "requirements-dev.txt fixe pyyaml (tests des motifs semgrep)" grep -qiE '^pyyaml==[0-9]' "$B/requirements-dev.txt"
bilan
