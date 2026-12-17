#!/usr/bin/env bash
# Audit 2026-11-24, INF-9 : les controles dont depend `auto-tag` (donc maj.sh,
# depuis INF-2) BLOQUENT, et les outils installes par la CI ont une version fixe.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
node "$RACINE/tests/infra/lit-yaml.js" "$RACINE/.github/workflows/ci.yml" > "$T/ci.json"

# Toutes les mesures en un passage : chaque ligne « OK|ECHEC<TAB>libelle ».
python3 - "$T/ci.json" "$RACINE" > "$T/verdicts" <<'PY'
import json, os, re, sys
ci = json.load(open(sys.argv[1]))
racine = sys.argv[2]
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

# 3. Les outils installes par pip ont une version fixe, sauf exceptions DECLAREES.
#    Exceptions : aucune version verifiable hors reseau au moment du correctif
#    (audit 2026-11-24) — a epingler des qu'une version est mesuree.
NON_EPINGLES_DECLARES = {'bandit[toml]', 'semgrep', 'pip-audit'}
vus = set()
for nom, job in jobs.items():
    for p in job.get('steps', []):
        for ligne in str(p.get('run', '')).splitlines():
            m = re.match(r'\s*pip install (.*)', ligne)
            if not m:
                continue
            jetons = m.group(1).split()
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
                if '==' not in t:
                    dit(t in NON_EPINGLES_DECLARES, f'{nom} : pip install {t} sans version fixe')
                i += 1
dit('ruff==0.17.5' in vus, 'temoin : ruff est installe en version fixe (ruff==0.17.5 lu)')
dit(len(vus) >= 4, f'temoin : {len(vus)} paquets pip lus dans ci.yml')
PY
while IFS=$'\t' read -r verdict libelle; do
    if [ "$verdict" = OK ]; then reussit "$libelle"; else echoue "$libelle"; fi
done < "$T/verdicts"
verifie "temoin : des verdicts ont ete produits" test -s "$T/verdicts"
bilan
