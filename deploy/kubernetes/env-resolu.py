"""Resout un fichier d'environnement Docker Compose en paires CLE=valeur brutes.

    python3 -I env-resolu.py srv-docker.env > env-resolu

Compose interpole `${VAR}` dans un `env_file` ; `kubectl create secret
--from-env-file` ne le fait pas : `MYSQL_DATABASE=${DB_NAME}` y arriverait tel
quel. On resout donc ici, avec les memes sources que Compose : les autres
variables du fichier, puis l'environnement du shell.

Regles de citation, CELLES DE COMPOSE (audit n°2, L7-04) :
  - `'...'` : valeur LITTERALE, aucune interpolation. Ce script interpolait aussi
    entre apostrophes : `MDP='ab$Bcd'` arrivait `ab` dans le Secret, alors que
    Compose garde `ab$Bcd`. C'est la forme a conseiller pour un secret ;
  - `"..."` : sequences `\\n \\t \\r \\" \\\\ \\$` traduites, puis interpolation ;
  - sans guillemets : commentaire ` #` retire, puis interpolation.

Interpolation : `$$`, `$VAR`, `${VAR}`, `${VAR:-def}` (vide OU absente),
`${VAR-def}` (absente seulement), `${VAR:+alt}`, `${VAR+alt}`, `${VAR:?msg}`,
`${VAR?msg}`.

⛔ UNE VARIABLE INCONNUE EST UNE ERREUR, pas une chaine vide. Compose la
remplace par du vide en avertissant ; pour un Secret Kubernetes, un mot de passe
qui contient `$` arriverait TRONQUE avec un rc=0. On s'arrete donc en nommant la
cle et la variable : mettre la valeur entre apostrophes, ou doubler le `$`.
"""
import os
import re
import sys

NOM = r'[A-Za-z_][A-Za-z0-9_]*'
# `\$` devient `$$`, que l'interpolation rend `$` : litteral, comme dans Compose.
ECHAPPEMENTS = {'n': '\n', 't': '\t', 'r': '\r', '"': '"', '\\': '\\', '$': '$$'}


class Erreur(Exception):
    pass


def _fin_de_citation(texte, guillemet):
    """Index du guillemet fermant (non echappe pour `"`), ou -1."""
    i = 1
    while i < len(texte):
        c = texte[i]
        if guillemet == '"' and c == '\\':
            i += 2
            continue
        if c == guillemet:
            return i
        i += 1
    return -1


def lit(chemin):
    """Rend {cle: (valeur, a_interpoler)} dans l'ordre du fichier."""
    brut = {}
    for n, ligne in enumerate(open(chemin, encoding='utf-8'), 1):
        s = ligne.strip()
        if not s or s.startswith('#'):
            continue
        if s.startswith('export '):
            s = s[7:].lstrip()
        if '=' not in s:
            raise Erreur(f"{chemin}:{n} : ligne sans '=' : {s[:40]!r}")
        cle, val = s.split('=', 1)
        cle = cle.strip()
        if not re.fullmatch(NOM, cle):
            raise Erreur(f"{chemin}:{n} : nom de variable invalide : {cle!r}")
        val = val.strip()
        if val[:1] in ('"', "'"):
            q = val[0]
            fin = _fin_de_citation(val, q)
            if fin < 0:
                raise Erreur(f"{chemin}:{n} : {cle} : guillemet {q} non referme")
            reste = val[fin + 1:].strip()
            if reste and not reste.startswith('#'):
                raise Erreur(f"{chemin}:{n} : {cle} : texte apres le guillemet fermant : {reste[:20]!r}")
            interieur = val[1:fin]
            if q == "'":
                brut[cle] = (interieur, False)
            else:
                interieur = re.sub(r'\\(.)', lambda m: ECHAPPEMENTS.get(m.group(1), m.group(0)), interieur)
                brut[cle] = (interieur, True)
        else:
            if ' #' in val:
                val = val.split(' #', 1)[0].rstrip()
            brut[cle] = (val, True)
    return brut


MOTIF = re.compile(r'\$\$|\$\{(' + NOM + r')(?:(:?[-+?])((?:[^{}]|\{[^{}]*\})*))?\}|\$(' + NOM + r')|\$')


def resout(brut, environ=None):
    environ = os.environ if environ is None else environ
    inconnues = []

    def valeur(nom, pile):
        if nom in pile:
            raise Erreur(f"reference circulaire : {' -> '.join(pile + [nom])}")
        if nom in brut:
            texte, a_interpoler = brut[nom]
            return remplace(texte, pile + [nom]) if a_interpoler else texte
        if nom in environ:
            return environ[nom]
        return None

    def remplace(texte, pile):
        def un(m):
            tout = m.group(0)
            if tout == '$$':
                return '$'
            if tout == '$':
                # `$` seul (suivi d'un caractere qui n'ouvre pas un nom) : garde.
                return '$'
            nom = m.group(1) or m.group(4)
            op, arg = m.group(2), m.group(3)
            v = valeur(nom, pile)
            vide = v is None or v == ''
            if op in (':-', '-'):
                if (v is None) or (op == ':-' and vide):
                    return remplace(arg or '', pile)
                return v
            if op in (':+', '+'):
                present = (v is not None) and (op == '+' or not vide)
                return remplace(arg or '', pile) if present else ''
            if op in (':?', '?'):
                if (v is None) or (op == ':?' and vide):
                    raise Erreur(f"{pile[0]} : {nom} requise : {arg or 'absente'}")
                return v
            if v is None:
                inconnues.append((pile[0], nom))
                return ''
            return v
        return MOTIF.sub(un, texte)

    sortie = {}
    for cle, (texte, a_interpoler) in brut.items():
        sortie[cle] = remplace(texte, [cle]) if a_interpoler else texte
    if inconnues:
        vues = sorted(set(inconnues))
        detail = ', '.join(f"{c} -> ${n}" for c, n in vues)
        raise Erreur(
            f"variable(s) inconnue(s) : {detail}. Une valeur qui contient un `$` "
            "litteral (mot de passe...) doit etre entre apostrophes ('...') ou "
            "doubler le `$` ($$) ; sinon, definir la variable.")
    return sortie


def main(argv):
    if len(argv) != 2:
        print("usage : env-resolu.py <fichier.env>", file=sys.stderr)
        return 2
    try:
        resolu = resout(lit(argv[1]))
    except Erreur as e:
        print(f"[env] {e}", file=sys.stderr)
        return 1
    lignes = []
    for cle, val in resolu.items():
        if '\n' in val:
            print(f"[env] {cle} : valeur sur plusieurs lignes, non representable", file=sys.stderr)
            return 1
        lignes.append(f"{cle}={val}")
    print('\n'.join(lignes))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
