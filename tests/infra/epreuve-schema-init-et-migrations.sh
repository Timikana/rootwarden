#!/usr/bin/env bash
# Une table creee a la fois par mysql/init.sql et par une migration doit finir
# avec les memes colonnes. `CREATE TABLE IF NOT EXISTS` ne fait rien quand la
# table est deja la : une colonne que seule la migration declare manque alors sur
# toute base neuve, sans une erreur (ssh_audit_policies.policy, migration 082).
# Dans l'autre sens, une migration ne lit pas une colonne que seul init.sql cree
# (ssh_audit_results.created_at, migration 041) : la mise a jour s'arretait la.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"

cat > "$T/schema.py" <<'PY'
import glob, re, sys
def sans_commentaire(t): return re.sub(r'(?m)--.*$', '', t)
def tables(t):
    rendu = {}
    for m in re.finditer(r'(?is)CREATE TABLE IF NOT EXISTS\s+`?(\w+)`?\s*\((.*?)\)\s*ENGINE', sans_commentaire(t)):
        cles = {'PRIMARY', 'KEY', 'INDEX', 'UNIQUE', 'FOREIGN', 'CONSTRAINT', 'ON', 'REFERENCES'}
        mots = (re.match(r'\s*`?(\w+)`?\s+\w+', l) for l in m[2].split('\n'))
        rendu[m[1]] = {w[1] for w in mots if w and w[1].upper() not in cles}
    return rendu
racine = sys.argv[1]
init = tables(open(f'{racine}/mysql/init.sql', encoding='utf-8').read())
fichiers = sorted(glob.glob(f'{racine}/mysql/migrations/*.sql'))
ajouts, communes = {}, 0
for f in fichiers:
    for m in re.finditer(r'(?is)ALTER TABLE\s+`?(\w+)`?\s+(ADD COLUMN.*?)(?:;|$)', sans_commentaire(open(f, encoding='utf-8').read())):
        ajouts.setdefault(m[1], set()).update(re.findall(r'(?i)ADD COLUMN\s+`?(\w+)', m[2]))
for f in fichiers:
    for nom, cols in tables(open(f, encoding='utf-8').read()).items():
        if nom not in init: continue
        communes += 1
        manque = cols - init[nom] - ajouts.get(nom, set())
        if manque: print(f'MANQUE {f.rsplit("/", 1)[1]} {nom} : {sorted(manque)}')
print('COMMUNES', communes)
PY
python3 -I "$T/schema.py" "$RACINE" > "$T/sortie"
verifie "temoin : des tables sont declarees des deux cotes ($(grep COMMUNES "$T/sortie"))" \
    test "$(sed -n 's/^COMMUNES //p' "$T/sortie")" -ge 10
refute "aucune colonne de migration absente d'une base neuve" grep '^MANQUE' "$T/sortie"

# Une base nee en v1.11.0 tient ssh_audit_results de la 021, sans created_at.
F="$RACINE/mysql/migrations/041_ssh_audit_results_counts.sql"
verifie "041 : la recopie depuis created_at existe" grep -q 'SET audited_at = created_at' "$F"
refute "041 : elle n'est jamais executee sans condition" grep -qE '^UPDATE .*created_at' "$F"

# Droits : les migrations posent des cles etrangeres, la restauration supprime des tables.
verifie "init.sql accorde tous les droits sur la base" \
    grep -qE "^GRANT ALL PRIVILEGES ON rootwarden\.\* TO 'rootwarden_user'@'%';" "$RACINE/mysql/init.sql"
refute "init.sql n'accorde rien au-dela de la base" grep -qE '^GRANT .* ON \*\.\*' "$RACINE/mysql/init.sql"

bilan
