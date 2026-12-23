#!/usr/bin/env bash
# Audit n°3, P6-09 a P6-11, P6-18 : les procedures ecrites citaient des adresses,
# des conteneurs et des options disparus, et un `docker compose up -d` qui ignore
# srv-docker.env. Ici : chaque bloc de commandes est du shell valide, et ce qu'il
# nomme (script, option, conteneur, programme, titre) existe dans CE depot.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
cat > "$T/doc.py" <<'PY'
import glob, os, re, subprocess, sys
os.chdir(sys.argv[1])
lit = lambda f: open(f, encoding='utf-8').read()
DOCS = ['README.md', 'README.en.md', 'OPERATIONS.md', 'docs/KUBERNETES.md', 'srv-docker.env.example']
conteneurs = set(re.findall(r'container_name: *(\S+)', lit('docker-compose.yml')))
artisan = set(re.findall(r"signature = '(rootwarden:[\w-]+)", ''.join(lit(f) for f in glob.glob('laravel/app/Console/Commands/*.php'))))
nb = {'blocs': 0, 'conteneurs': 0, 'scripts': 0}
def faute(ou, quoi): print(f'FAUTE {ou} : {quoi}')
def commandes(doc):
    t = lit(doc)
    if doc.endswith('.example'):
        yield 'commentaires', '\n'.join(re.findall(r'(?m)^#.*?((?:docker (?:exec|compose|restart)|\./\w+\.sh) .*)$', t)), False
        return
    for m in re.finditer(r'(?ms)^( *)```(?:bash|sh)\n(.*?)^ *```', t):
        yield f'ligne {t[:m.start()].count(chr(10)) + 1}', re.sub(rf'(?m)^{m[1]}', '', m[2]), True
    # Une commande citee dans le texte compte aussi.
    for c in re.findall(r'`((?:docker (?:exec|restart|start|stop|logs)|\./\w+\.sh|scripts/\S+\.sh|deploy/\S+\.sh)[^`]*)`', t):
        yield 'texte', c, False
for doc in DOCS:
    for ou, bloc, entier in commandes(doc):
        ou = f'{doc}, {ou}'
        nb['blocs'] += 1
        sans = re.sub(r'<[^<>\n]+>', 'X', bloc)
        if entier:
            r = subprocess.run(['bash', '-n'], input=sans, text=True, capture_output=True)
            if r.returncode: faute(ou, f'shell invalide : {r.stderr.strip()[:120]}')
        for l in sans.replace('\\\n', ' ').split('\n'):
            l = l.split(' #')[0]
            if re.search(r'docker[ -]compose\b.*\bup\b', l) and '--env-file srv-docker.env' not in l:
                faute(ou, f'docker compose up sans --env-file : {l.strip()[:80]}')
            for m in re.finditer(r'docker (?:exec|restart|stop|start|logs)((?: +(?:-[a-zA-Z]+(?: +(?:www-data|rootwarden|\d+)\b(?!_))?|--tail \d+))*)((?: +rootwarden_\w+)+)', l):
                for c in m[2].split():
                    nb['conteneurs'] += 1
                    if c not in conteneurs: faute(ou, f'conteneur inconnu : {c}')
            for s, options in re.findall(r'(?:^|[\s(])((?:\./|scripts/|deploy/)[\w./-]+\.(?:sh|py))((?: +--?[\w=-]+)*)', l):
                s = s[2:] if s.startswith('./') else s
                nb['scripts'] += 1
                if not os.path.exists(s): faute(ou, f'script absent : {s}'); continue
                for o in options.split():
                    # `start.sh -d` passe ses options a `up`.
                    if s != 'start.sh' and o.split('=')[0] not in lit(s): faute(ou, f'{s} ne connait pas {o}')
            for p, options in re.findall(r'python3? (?:/app/)?(\w+\.py)((?: +--?[\w-]+)*)', l):
                f = f'backend/{p}'
                if not os.path.exists(f): faute(ou, f'programme absent : {f}'); continue
                for o in options.split():
                    if o not in lit(f): faute(ou, f'{p} ne connait pas {o}')
            for c in re.findall(r'rootwarden:[a-z-]+', l):
                if c not in artisan: faute(ou, f'commande artisan inconnue : {c}')
    for perime in ('api_proxy.php', 'rootwarden_php', '.first_run_credentials', 'INIT_SUPERADMIN_PASSWORD', ':8444'):
        if perime in lit(doc): faute(doc, f'nom disparu : {perime}')

def titres(doc): return re.findall(r'(?m)^#+ (.+)$', re.sub(r'(?ms)^ *```.*?^ *```', '', lit(doc)))
def ancre(t): return re.sub(r'[^\w\- ]', '', t.lower()).replace(' ', '-')
for doc in DOCS[:4] + ['ARCHITECTURE.md']:
    for cible, a in re.findall(r'\]\(([\w./-]*)#([^)]+)\)', lit(doc)):
        vise = os.path.normpath(os.path.join(os.path.dirname(doc), cible)) if cible else doc
        if not os.path.exists(vise) or a not in {ancre(t) for t in titres(vise)}: faute(doc, f'lien mort : {cible}#{a}')
# Ce que le code et les autres pages citent d'OPERATIONS.md.
import unicodedata
nu = lambda s: ''.join(c for c in unicodedata.normalize('NFD', s.lower()) if not unicodedata.combining(c)).replace('’', "'")
ops = titres('OPERATIONS.md'); numeros = {m[1] for t in ops if (m := re.match(r'(\d+)\.', t))}
sources = [f for f in subprocess.run(['git', 'ls-files', '-co', '--exclude-standard', '*.sh', 'backend/*.py', '*.example', '*.md', 'laravel/*.sh'], text=True, capture_output=True).stdout.split('\n')
           if f and not f.startswith(('docs/migration', 'CHANGELOG', 'tests/', '.claude', 'backend/tests'))]
for f in sources:
    t = lit(f)
    for n in re.findall(r'OPERATIONS\.md[`)\](a-zA-Z.]*,? *\(?§(\d+)', t):
        if n not in numeros: faute(f, f'OPERATIONS.md §{n} inexistant')
    for titre in re.findall(r'OPERATIONS\.md`?,\s*(?:#\s*)?«\s*([^»]+?)\s*»', t):
        if not any(nu(titre) in nu(x) for x in ops): faute(f, f'titre absent d OPERATIONS.md : {titre}')
print('LU', nb['blocs'], nb['conteneurs'], nb['scripts'])
PY
python3 -I "$T/doc.py" "$RACINE" > "$T/sortie"
read -r _ blocs conteneurs scripts < <(grep '^LU ' "$T/sortie")
verifie "temoin : ${blocs} commandes ou blocs, ${conteneurs} noms de conteneurs, ${scripts} scripts lus" \
    test "$blocs" -ge 60 -a "$conteneurs" -ge 40 -a "$scripts" -ge 40
refute "aucune commande, option, titre ou nom disparu" grep '^FAUTE' "$T/sortie"
bilan
