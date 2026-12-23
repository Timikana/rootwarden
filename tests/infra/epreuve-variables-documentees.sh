#!/usr/bin/env bash
# Audit n°3, P6-13 : srv-docker.env.example et le code parlent des memes variables.
#   - une variable documentee que personne ne lit fait croire a un reglage
#     (SESSION_TIMEOUT=15 laissait 120 minutes) ;
#   - une variable lue et absente de l'exemple n'arrive jamais dans une
#     installation existante : env-merge.sh ne connait que l'exemple.
# Les commentaires du code sont retires avant la lecture : citer n'est pas lire.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

cat > "$T/vars.py" <<'PY'
import ast, glob, os, re, sys
racine = sys.argv[1]
os.chdir(racine)
def lit(f): return open(f, encoding='utf-8').read()
def sans(t, *debuts):
    return '\n'.join(l for l in t.split('\n') if not l.lstrip().startswith(debuts))
NOM = re.compile(r'[A-Z][A-Z0-9_]{2,}\Z')
backend, portail, reste = {}, {}, {}
for f in glob.glob('backend/*.py') + glob.glob('backend/routes/*.py'):
    for n in ast.walk(ast.parse(lit(f))):
        # getenv('X'), environ.get('X'), environ['X'], et toute fonction maison dont le nom dit « env ».
        if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant):
            nom = ast.unparse(n.func)
            if 'env' in nom.lower() and isinstance(n.args[0].value, str) and NOM.match(n.args[0].value):
                backend.setdefault(n.args[0].value, f)
        if isinstance(n, ast.Subscript) and ast.unparse(n.value).endswith('environ') \
                and isinstance(n.slice, ast.Constant):
            backend.setdefault(n.slice.value, f)
for f in glob.glob('laravel/config/*.php'):
    t = sans(re.sub(r'/\*.*?\*/', '', lit(f), flags=re.S), '//', '#', '*')
    for n in re.findall(r'''\benv\(\s*['"]([A-Z][A-Z0-9_]+)['"]''', t):
        portail.setdefault(n, f)
for f in ['docker-compose.yml', 'docker-compose.prod.yml', 'maj.sh', 'start.sh', 'stop.sh', 'backend/entrypoint.sh',
          *glob.glob('laravel/*.sh'), *glob.glob('laravel/apache-*'), *glob.glob('scripts/*.sh')]:
    t = sans(lit(f), '#')
    for groupe in re.findall(r'(?<!\$)\$\{([A-Z][A-Z0-9_]+)|valeur_env "[^"]+" ([A-Z][A-Z0-9_]+)|\^\S*?([A-Z][A-Z0-9_]{3,})\S*?=', t):
        reste.setdefault(next(g for g in groupe if g), f)
for n in ('MYSQL_ROOT_PASSWORD', 'MYSQL_DATABASE', 'MYSQL_USER', 'MYSQL_PASSWORD'):
    reste.setdefault(n, "l'image mysql")
exemple = lit('srv-docker.env.example')
doc = set(re.findall(r'(?m)^# ?([A-Z][A-Z0-9_]+)=|^([A-Z][A-Z0-9_]+)=', exemple))
doc = {a or b for a, b in doc}
lues = {**reste, **portail, **backend}
# Une variable qui ne sert qu'a en composer une autre est lue par elle.
for cible, corps in re.findall(r'(?m)^([A-Z][A-Z0-9_]+)=(.*\$\{.*)$', exemple):
    for n in re.findall(r'\$\{([A-Z][A-Z0-9_]+)', corps):
        lues.setdefault(n, f'la valeur de {cible}')
print('NOMBRE', len(doc), len(backend), len(portail))
for n in sorted(doc - set(lues)): print('SANS_LECTEUR', n)
# Volontairement hors de l'exemple :
HORS = {
    'API_KEY_BOOTSTRAP': "ouvre l'API sans cle en base, secours ponctuel",
    'ENCRYPTION_KEY': 'lue par config.py, employee par rien',
    'LOG_DIR': 'chemin interne au conteneur, change par les tests',
}
# Cote portail, les autres fichiers de config/ sont ceux du cadriciel : seuls ceux
# que ce projet ecrit sont tenus d'etre documentes.
DU_PROJET = ('laravel/config/rootwarden.php', 'laravel/config/trustedproxy.php')
a_documenter = {**backend, **{n: f for n, f in portail.items() if f in DU_PROJET}}
for n in ('MAIL_MAILER', 'SESSION_LIFETIME', 'SESSION_ABSOLUTE_LIFETIME', 'SESSION_SECURE_COOKIE'):
    a_documenter[n] = portail.get(n, '?')
for n in sorted(set(a_documenter) - doc - set(HORS)): print('NON_DOCUMENTEE', n, a_documenter[n])
for n in sorted(set(HORS) - set(backend)): print('EXCEPTION_SANS_OBJET', n)
PY

python3 -I "$T/vars.py" "$RACINE" > "$T/sortie"
read -r _ n_doc n_backend n_portail < <(grep '^NOMBRE' "$T/sortie")
verifie "temoin : ${n_doc} variables documentees, ${n_backend} lues par le backend, ${n_portail} par le portail" \
    test "$n_doc" -ge 80 -a "$n_backend" -ge 60 -a "$n_portail" -ge 40
refute "chaque variable documentee a un lecteur" grep '^SANS_LECTEUR' "$T/sortie"
refute "chaque variable lue est documentee" grep '^NON_DOCUMENTEE' "$T/sortie"
refute "aucune exception devenue inutile" grep '^EXCEPTION_SANS_OBJET' "$T/sortie"

# Temoins : une variable ajoutee d'un seul cote est vue.
mkdir -p "$T/copie"
( cd "$RACINE" && tar -cf - --exclude=node_modules --exclude=vendor --exclude=storage --exclude=logs --exclude=ssl \
    backend/*.py backend/routes backend/entrypoint.sh laravel/config laravel/*.sh laravel/apache-* scripts \
    maj.sh start.sh stop.sh docker-compose*.yml srv-docker.env.example ) | tar -xf - -C "$T/copie"
echo '# REGLAGE_FANTOME=1' >> "$T/copie/srv-docker.env.example"
echo "import os; os.getenv('VARIABLE_CACHEE')" >> "$T/copie/backend/config.py"
echo "# os.getenv('SEULEMENT_CITEE')" >> "$T/copie/backend/config.py"
python3 -I "$T/vars.py" "$T/copie" > "$T/temoin"
verifie "temoin : un reglage sans lecteur est vu" contient "$T/temoin" "SANS_LECTEUR REGLAGE_FANTOME"
verifie "temoin : une variable non documentee est vue" contient "$T/temoin" "NON_DOCUMENTEE VARIABLE_CACHEE"
refute "temoin : une variable citee en commentaire n'est pas lue" contient "$T/temoin" "SEULEMENT_CITEE"

# L'ordre compte : sans --env-file, compose resout `${X}` avec les lignes d'AVANT.
python3 -I - "$RACINE/srv-docker.env.example" > "$T/ordre" <<'PY'
import re, sys
vues = set()
for l in open(sys.argv[1], encoding='utf-8'):
    m = re.match(r'([A-Z][A-Z0-9_]*)=(.*)', l)
    if m:
        for n in re.findall(r'\$\{([A-Z][A-Z0-9_]*)', m[2]):
            if n not in vues: print(m[1], 'emploie', n, 'avant sa definition')
        vues.add(m[1])
PY
refute "aucune valeur n'emploie une variable definie plus bas" test -s "$T/ordre"
bilan
