"""
banc_fail2ban.py - Une machine fail2ban de poche, pour les tests.

Les scripts de `fail2ban_manager` s'executent POUR DE VRAI (`sh`, `sed`, `mv`,
`sha256sum`) sur un dossier temporaire. Seuls `fail2ban-client` et `systemctl`
sont des doubles ; leurs sorties et leurs codes sont ceux releves sur
fail2ban 1.1.0 (`unbanip` d'une adresse inconnue : « 0 », code 0 ;
configuration fautive : motif sur stderr, code 255) et sur l'unite Debian
(`Type=simple` : `restart` sort en 0 meme si le service meurt aussitot).
"""
import os
import subprocess

FAIL2BAN_CLIENT = r'''#!/bin/sh
b="$BANC"; e="$b/etat"
case "$1" in
  --help) [ -e "$e/sans_test" ] || echo "    -t, --test              test configuration"; exit 0 ;;
  -t)
    if [ -n "$(awk '/^\[/{s=$0} s=="[nginx-http-auth]" && /^enabled *= *true/' "$b"/f/jail.local 2>/dev/null)" ]; then
      echo "2026-12-23 05:19:39,135 fail2ban                [41]: ERROR   Failed during configuration: Have not found any log file for nginx-http-auth jail" >&2
      echo "2026-12-23 05:19:39,135 fail2ban                [41]: ERROR   ERROR: test configuration failed" >&2
      exit 255
    fi
    echo "OK: configuration test is successful"; exit 0 ;;
  ping) [ -e "$e/tourne" ] && echo "Server replied: pong" && exit 0; exit 255 ;;
  status)
    [ -e "$e/tourne" ] || exit 255
    if [ -z "$2" ]; then
      echo "Status"; echo "|- Number of jail:	1"
      echo "\`- Jail list:	$(ls "$e/jails" | paste -sd, | sed 's/,/, /g')"; exit 0
    fi
    [ -e "$e/jails/$2" ] || { echo "Sorry but the jail '$2' does not exist"; exit 255; }
    echo "   |- Currently banned:	$(grep -c . "$e/jails/$2")"
    echo "   |- Total banned:	9"
    echo "   \`- Banned IP list:	$(paste -sd' ' "$e/jails/$2")"; exit 0 ;;
  set)
    [ "$3" = unbanip ] || exit 255
    j="$e/jails/$2"; n=0; shift 3
    [ ! -e "$e/une_a_la_fois" ] || set -- "$1"
    for ip in "$@"; do
      if [ "$ip" != "$(cat "$e/tenace" 2>/dev/null)" ] && grep -qxF -- "$ip" "$j"; then
        grep -vxF -- "$ip" "$j" > "$j.n"; mv "$j.n" "$j"; n=$((n+1))
      fi
    done
    echo $n; exit 0 ;;
esac
exit 255
'''

SYSTEMCTL = r'''#!/bin/sh
b="$BANC"; e="$b/etat"
case "$1" in
  restart)
    echo restart >> "$e/redemarrages"; rm -f "$e/tourne"
    if [ -e "$e/meurt_si" ] && grep -qsf "$e/meurt_si" "$b"/f/jail.local; then exit 0; fi
    touch "$e/tourne"
    # une jail tourne si sa derniere consigne est enabled = true
    awk '/^\[/{s=substr($0,2,index($0,"]")-2)} /^[ \t]*enabled/{v[s]=$NF} END{for(x in v) print x, v[x]}' \
      "$b"/f/jail.local 2>/dev/null | while read -r j v; do
        if [ "$v" = true ]; then touch "$e/jails/$j"; else rm -f "$e/jails/$j"; fi
      done
    exit 0 ;;
  is-active) if [ -e "$e/tourne" ]; then echo active; else echo failed; exit 3; fi ;;
esac
'''


class BancFail2ban:
    """`execute_as_root` de remplacement : execute la commande sur le dossier `f/`."""

    def __init__(self, racine):
        self.racine, self.commandes = racine, []
        self.f = racine / 'f'
        self.etat = racine / 'etat'
        (self.f / 'jail.d').mkdir(parents=True)
        (self.etat / 'jails').mkdir(parents=True)
        (self.etat / 'tourne').touch()
        for nom, corps in (('fail2ban-client', FAIL2BAN_CLIENT), ('systemctl', SYSTEMCTL),
                           ('sleep', '#!/bin/sh\nexit 0\n')):
            p = racine / 'bin' / nom
            p.parent.mkdir(exist_ok=True)
            p.write_text(corps)
            p.chmod(0o755)

    @property
    def jail_local(self):
        return self.f / 'jail.local'

    @property
    def redemarrages(self):
        p = self.etat / 'redemarrages'
        return p.read_text().count('restart') if p.exists() else 0

    def bannies(self, jail, *adresses):
        (self.etat / 'jails' / jail).write_text(''.join(a + '\n' for a in adresses))

    def execute(self, client, commande, mot_de_passe, logger=None, timeout=120, sensible=False):
        self.commandes.append(commande)
        r = subprocess.run(
            ['sh', '-s'], input=commande, capture_output=True, text=True, timeout=30,
            env={'PATH': f"{self.racine / 'bin'}:{os.environ['PATH']}", 'BANC': str(self.racine),
                 'TMPDIR': str(self.racine), 'LC_ALL': 'C'})
        return r.stdout.strip(), r.stderr.strip(), r.returncode


def installe(monkeypatch, tmp_path):
    """Pose le banc a la place de la machine distante."""
    import fail2ban_manager as f2b
    b = BancFail2ban(tmp_path)
    monkeypatch.setattr(f2b, '_DOSSIER', str(b.f))
    monkeypatch.setattr(f2b, 'execute_as_root', b.execute)
    return b
