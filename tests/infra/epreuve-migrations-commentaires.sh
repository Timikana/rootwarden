#!/usr/bin/env bash
# Audit 2026-11-24, INF-18 : aucune migration ne porte de `;` dans un
# commentaire. Le runner (backend/db_migrate.py) decoupe sur `;` AVANT de
# retirer les commentaires : un `;` en commentaire coupe un statement en deux.
# 057 l'affirmait (« Pas de point-virgule en commentaire ») et en portait un,
# ligne 7.
#
# Audit n°2, L7-27 (mutants M52, M53) : le motif `^\s*--.*;` ne voyait que le
# commentaire SEUL sur sa ligne. `SQL; -- a ; b` (commentaire de fin de ligne)
# et `/* ; */` (bloc) cassaient l'instruction suivante sans qu'il rougisse.
# Les commentaires sont maintenant reconnus par un LECTEUR (chaines, `--`,
# `#`, `/* */`), pas par un motif de ligne.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
D="$RACINE/mysql/migrations"

# lecteur.py <fichier>... : une ligne « fichier:ligne: extrait » par `;` situe
# dans un commentaire. Les `;` dans une chaine ('...', "...", `...`) ne
# comptent pas : le runner les coupe aussi, mais ce n'est pas l'objet ici.
cat > "$T/lecteur.py" <<'PY'
import sys
def fautes(texte):
    etat, i, ligne, n = 'code', 0, 1, len(texte)
    while i < n:
        c = texte[i]; d = texte[i:i + 2]
        if c == '\n':
            ligne += 1
        if etat == 'code':
            if d == '--' and (i + 2 >= n or texte[i + 2] in ' \t\r\n'):
                etat = 'ligne'; i += 2; continue
            if c == '#':
                etat = 'ligne'
            elif d == '/*':
                etat = 'bloc'; i += 2; continue
            elif c in '\'"`':
                etat = c
        elif etat == 'ligne':
            if c == '\n':
                etat = 'code'
            elif c == ';':
                yield ligne
        elif etat == 'bloc':
            if d == '*/':
                etat = 'code'; i += 2; continue
            if c == ';':
                yield ligne
        else:  # dans une chaine
            if c == '\\':
                i += 2; continue
            if c == etat:
                if texte[i + 1:i + 2] == etat:
                    i += 2; continue
                etat = 'code'
        i += 1
for f in sys.argv[1:]:
    lignes = open(f, encoding='utf-8').read().split('\n')
    for l in sorted(set(fautes(open(f, encoding='utf-8').read()))):
        print(f'{f}:{l}: {lignes[l - 1].strip()[:100]}')
PY

n=$(ls "$D"/*.sql | wc -l)
verifie "temoin : ${n} migrations lues" test "$n" -ge 50
python3 "$T/lecteur.py" "$D"/*.sql > "$T/fautes"
if [ -s "$T/fautes" ]; then
    echoue "point-virgule dans un commentaire de migration :"
    sed "s|$D/|          |" "$T/fautes"
else
    reussit "aucune migration n'a de point-virgule dans un commentaire"
fi

# Temoins : chaque forme fautive est vue, chaque forme saine ne l'est pas.
mkdir -p "$T/t"
fautif() { printf '%b' "$2" > "$T/t/$1.sql"; verifie "temoin fautif vu : $1" test -n "$(python3 "$T/lecteur.py" "$T/t/$1.sql")"; }
sain()   { printf '%b' "$2" > "$T/t/$1.sql"; verifie "temoin sain ignore : $1" test -z "$(python3 "$T/lecteur.py" "$T/t/$1.sql")"; }
fautif seul-sur-sa-ligne      '-- une demande est creee ;\nSELECT 1;\n'
fautif fin-de-ligne           'SELECT 1; -- a ; b\nCREATE TABLE b (y INT);\n'
fautif bloc                   '/* ; */\nSELECT 1;\n'
fautif bloc-multiligne        '/* debut\n  milieu ;\n fin */\nSELECT 1;\n'
fautif diese                  '# note ; ici\nSELECT 1;\n'
sain   instruction-puis-note  'SELECT 1; -- fin\n'
sain   dans-une-chaine        "SELECT ';' AS x;\nSELECT \"--;\";\n"
sain   apostrophe-doublee     "SELECT 'l''an ; 1' AS x; -- ok\n"
sain   tiret-sans-espace      'SELECT 1--1;\n'
bilan
