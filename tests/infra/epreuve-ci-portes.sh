#!/usr/bin/env bash
# Audit 2026-11-24, INF-9 : les controles dont depend `auto-tag` (donc maj.sh,
# depuis INF-2) BLOQUENT, et les outils installes par la CI ont une version fixe.
# Audit n°2, L7-10/L7-15/L8-08 : 14 mutations de ci.yml survivaient a cette
# epreuve (M01, M03, M05 a M07, M09 a M17). Chacune a maintenant sa mesure :
# epinglage SHA, `|| true` et `continue-on-error` de pas, pip-audit, permissions,
# `needs` d'auto-tag, `if` de job, cliquet semgrep, jeton persiste, delais.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
node "$RACINE/tests/infra/lit-yaml.js" "$RACINE/.github/workflows/ci.yml" > "$T/ci.json"

# Toutes les mesures en un passage : chaque ligne « OK|ECHEC<TAB>libelle ».
python3 - "$T/ci.json" "$RACINE" "${AUJOURDHUI:-$(date +%F)}" > "$T/verdicts" <<'PY'
import json, os, re, sys
ci = json.load(open(sys.argv[1]))
racine = sys.argv[2]
aujourdhui = sys.argv[3]
brut = open(os.path.join(racine, '.github/workflows/ci.yml')).read()
jobs = ci['jobs']
def dit(ok, libelle): print(('OK' if ok else 'ECHEC') + '\t' + libelle)

# 1. Chaque scan Trivy de RAPPORT a sa PORTE dans le meme job, sur la meme cible.
n_trivy = 0
for nom, job in jobs.items():
    pas = [p for p in job.get('steps', []) if 'aquasecurity/trivy-action' in str(p.get('uses', ''))]
    for p in pas:
        w = p.get('with', {})
        n_trivy += 1
        if str(w.get('exit-code')) != '0':
            continue
        cible = w.get('image-ref') or w.get('scan-ref')
        portes = [q for q in pas if (q.get('with', {}).get('image-ref') or q.get('with', {}).get('scan-ref')) == cible
                  and str(q['with'].get('exit-code')) == '1'
                  and str(q['with'].get('severity')) == 'CRITICAL'
                  and q['with'].get('ignore-unfixed') is True]
        dit(len(portes) == 1, f'{nom} : le rapport Trivy sur {cible} a sa porte CRITICAL corrigeable')
dit(n_trivy >= 6, f'temoin : {n_trivy} pas Trivy lus (6 attendus : 3 rapports, 3 portes)')

# 2. Ce que attend auto-tag ne peut pas echouer en silence.
needs = jobs['auto-tag']['needs']
for j in ('sast-semgrep-custom', 'sast-custom-temoin', 'trivy-fs', 'security-scan', 'infra'):
    dit(j in needs, f'auto-tag attend {j}')
for j in needs:
    dit(jobs[j].get('continue-on-error') is not True, f'{j} (attendu par auto-tag) sans continue-on-error de JOB')
# 2b. TOUT job est attendu par auto-tag, directement ; seuls les deux lints le
#     sont par transitivite (build-docker les attend). M09, M10.
PAR_TRANSITIVITE = {'lint-python', 'lint-php'}
for j in jobs:
    if j == 'auto-tag':
        continue
    if j in PAR_TRANSITIVITE:
        dit(j in jobs['build-docker'].get('needs', []), f'{j} attendu par auto-tag via build-docker')
    else:
        dit(j in needs, f'auto-tag attend directement {j}')
# 2c. Un `if` de job ne s'ecrit pas en silence (M13) : seuls ceux-ci sont admis.
IF_DECLARES = {
    'security-scan': "github.event_name == 'push'",
    'auto-tag': "github.ref == 'refs/heads/main' && github.event_name == 'push'",
}
for nom, job in jobs.items():
    if 'if' in job:
        dit(IF_DECLARES.get(nom) == str(job['if']).strip(), f"{nom} : `if` de job declare ({job['if']!r})")
dit(len(IF_DECLARES) == sum(1 for j in jobs.values() if 'if' in j), 'temoin : les `if` declares sont tous lus')

# 2d. Dans les jobs attendus, aucun pas ne passe en silence.
#     `continue-on-error` de PAS : seulement ceux-ci, chacun justifie dans ci.yml.
COE_DECLARES = {
    ('test-python', 'Upload test results'),   # televersement du rapport, pas une mesure
    ('secrets-scan', "Gitleaks — l'ARBRE ENTIER (MESURE, pas encore une porte)"),
}
#     `|| true` / `|| :` : jamais derriere un outil de controle (M03, M14, M16).
OUTILS = re.compile(r'\b(ruff|bandit|semgrep|pip-audit|composer|phpunit|artisan|pytest|trivy|gitleaks|helm|kubeconform|lancer\.sh|curl|php|node|docker)\b')
# Sur la FERMETURE des `needs` : un lint attendu par build-docker compte aussi.
ferme, pile = set(), list(needs)
while pile:
    j = pile.pop()
    if j not in ferme:
        ferme.add(j)
        n = jobs[j].get('needs', [])
        pile.extend([n] if isinstance(n, str) else n)
dit({'lint-python', 'lint-php'} <= ferme, f'temoin : la fermeture des needs compte {len(ferme)} jobs, lints compris')
coe_vus = set()
for j in sorted(ferme):
    for p in jobs[j].get('steps', []):
        if p.get('continue-on-error') is not None and p.get('continue-on-error') is not False:
            coe_vus.add((j, p.get('name', '')))
            dit((j, p.get('name', '')) in COE_DECLARES, f"{j} : pas « {p.get('name', p.get('uses', '?'))} » sans continue-on-error non declare")
        for ligne in str(p.get('run', '')).splitlines():
            code = ligne.split(' #')[0]
            if code.strip().startswith('#'):
                continue
            for m in re.finditer(r'\|\|\s*(true|:)\b', code):
                avant = re.split(r'&&|;|\$\(|\bthen\b|\bdo\b', code[:m.start()])[-1]
                # La COMMANDE de chaque etage du tube (pas un mot quelconque :
                # `command -v gitleaks` ou `ls .../gitleaks` ne lancent rien).
                cmds = []
                for etage in avant.split('|'):
                    mots = [w for w in etage.split() if not re.match(r'^\w+=', w)]
                    while mots and mots[0] in ('bash', 'sh', 'python3', 'python', 'npx', 'sudo', 'env', 'time', '-m'):
                        mots = mots[1:]
                    if mots:
                        cmds.append(os.path.basename(mots[0]))
                dit(not any(OUTILS.fullmatch(c) for c in cmds), f'{j} : « {ligne.strip()} » — un controle avale par || true')
dit(coe_vus == COE_DECLARES, f'temoin : les continue-on-error de pas declares sont lus ({len(coe_vus)})')

# 2e. Le cliquet semgrep fait echouer quand le compte CROIT (M15).
cliquet = [p for p in jobs['sast-semgrep-custom']['steps'] if 'reference-trouvailles' in str(p.get('run', ''))]
dit(len(cliquet) == 1 and re.search(r'if \[ "\$n" -gt "\$ref" \]; then\n(?:[^\n]*\n)*?\s*exit 1\n\s*fi', cliquet[0]['run']) is not None,
    'sast-semgrep-custom : un compte qui CROIT fait echouer (exit 1)')
dit(any('--error' in str(p.get('run', '')) for p in jobs['sast-semgrep']['steps']), 'sast-semgrep : --error (une trouvaille fait echouer)')

# 2f. pip-audit : --strict, et toute exception porte une echeance future (M05).
audit = [l for p in jobs['sca-python']['steps'] for l in str(p.get('run', '')).splitlines() if 'pip-audit -r' in l]
dit(len(audit) == 1 and '--strict' in audit[0], 'sca-python : pip-audit --strict')
for vid in re.findall(r'--ignore-vuln[ =](\S+)', ' '.join(audit)):
    m = re.search(re.escape(vid) + r'[^\n]*echeance (\d{4}-\d{2}-\d{2})', brut)
    dit(m is not None and m.group(1) >= aujourdhui,
        f'sca-python : exception {vid} avec echeance future ({m.group(1) if m else "aucune"})')

# 2g. Permissions : lecture seule par defaut ; seul auto-tag ecrit, et seulement le contenu (M06, M07).
dit(ci.get('permissions') == {'contents': 'read'}, f"permissions globales = contents: read ({ci.get('permissions')})")
for nom, job in jobs.items():
    if 'permissions' in job:
        dit(nom == 'auto-tag' and job['permissions'] == {'contents': 'write'},
            f"{nom} : permissions de job {job['permissions']} (seul auto-tag : contents: write)")

# 2h. Toute action est epinglee par SHA complet (M01, M17).
n_uses = 0
for nom, job in jobs.items():
    for p in job.get('steps', []):
        u = p.get('uses')
        if u is None:
            continue
        n_uses += 1
        dit(u.startswith('./') or re.fullmatch(r'[\w.-]+/[\w./-]+@[0-9a-f]{40}', u) is not None, f'{nom} : {u} epinglee par SHA')
dit(n_uses >= 30, f'temoin : {n_uses} `uses:` lus')

# 2i. Jeton : jamais persiste dans .git/config, sauf pour auto-tag qui pousse l'etiquette.
for nom, job in jobs.items():
    for p in job.get('steps', []):
        if str(p.get('uses', '')).startswith('actions/checkout@'):
            attendu = (nom == 'auto-tag')
            dit(p.get('with', {}).get('persist-credentials') is attendu,
                f'{nom} : checkout persist-credentials: {str(attendu).lower()}')
# 2j. Chaque job a un delai ; un run de PR remplace le precedent, jamais un run de main.
for nom, job in jobs.items():
    t = job.get('timeout-minutes')
    dit(isinstance(t, int) and 0 < t <= 120, f'{nom} : timeout-minutes ({t})')
c = ci.get('concurrency', {})
dit('group' in c and 'pull_request' in str(c.get('cancel-in-progress')),
    f"concurrency : annulation reservee aux PR ({c.get('cancel-in-progress')!r})")

# 3. Les outils installes par pip ont TOUS une version fixe (audit n°2, L8-08 :
#    les trois exceptions bandit, semgrep, pip-audit sont epinglees).
vus = set()
for nom, job in jobs.items():
    for p in job.get('steps', []):
        for ligne in str(p.get('run', '')).splitlines():
            m = re.match(r'\s*pip install (.*)', ligne)
            if not m:
                continue
            jetons = [t.strip('"\'') for t in m.group(1).split('#')[0].split()]
            i = 0
            while i < len(jetons):
                t = jetons[i]
                if t in ('-r', '--requirement'):
                    # Le fichier est lu : chacune de ses lignes doit etre fixee.
                    chemin = os.path.join(racine, p.get('working-directory', ''), jetons[i + 1])
                    dit(os.path.isfile(chemin), f'{nom} : {jetons[i + 1]} existe')
                    if os.path.isfile(chemin):
                        for l in open(chemin):
                            l = l.split('#')[0].strip()
                            if not l:
                                continue
                            vus.add(l)
                            dit('==' in l, f'{nom} : {jetons[i + 1]} : {l} en version fixe')
                    i += 2; continue
                if t.startswith('-'):
                    i += 1; continue
                vus.add(t)
                dit('==' in t, f'{nom} : pip install {t} en version fixe')
                i += 1
dit('ruff==0.17.5' in vus, 'temoin : ruff est installe en version fixe (ruff==0.17.5 lu)')
dit(len(vus) >= 4, f'temoin : {len(vus)} paquets pip lus dans ci.yml')
PY
while IFS=$'\t' read -r verdict libelle; do
    if [ "$verdict" = OK ]; then reussit "$libelle"; else echoue "$libelle"; fi
done < "$T/verdicts"
verifie "temoin : des verdicts ont ete produits" test -s "$T/verdicts"
bilan
