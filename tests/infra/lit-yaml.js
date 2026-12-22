// lit-yaml.js <fichier.yml> : imprime le document en JSON (une ligne).
// Les epreuves lisent ci.yml en STRUCTURE (jobs, pas, needs), jamais par
// motif de texte : un commentaire qui cite `exit-code: 0` n'est pas un pas.
// js-yaml : paquet Debian (/usr/share/nodejs) en local, installe par la CI.
const fs = require('fs');
let yaml;
try { yaml = require('js-yaml'); } catch (e) {
  try { yaml = require('/usr/share/nodejs/js-yaml'); } catch (e2) {
    console.error('js-yaml introuvable : cette epreuve ne peut rien mesurer');
    process.exit(2);
  }
}
process.stdout.write(JSON.stringify(yaml.load(fs.readFileSync(process.argv[2], 'utf8'))));
