#!/usr/bin/env bash
# Audit n°2, L8-14 : tests/e2e/helpers.mjs `login` VERIFIE l'issue de la
# connexion. Avant, il rendait la page quelle qu'elle soit : un mot de passe
# refuse laissait la suite asserter sur la page de connexion.
#
# Aucun navigateur : `login` est appele avec une FAUSSE page qui joue le
# scenario (URL apres soumission, champs encore presents). `puppeteer`, importe
# par helpers.mjs mais non appele ici, est remplace par un module vide.
source "$(dirname "${BASH_SOURCE[0]}")/commun.sh"
command -v node >/dev/null || { echoue "node absent : rien n'est mesure"; bilan; }

D="$T/e2e"; mkdir -p "$D/node_modules/puppeteer"
cp "$RACINE/tests/e2e/helpers.mjs" "$RACINE/tests/e2e/lib-identifiants.mjs" "$D/"
printf '{"name":"puppeteer","type":"module","main":"index.js"}\n' > "$D/node_modules/puppeteer/package.json"
printf 'export default {};\n' > "$D/node_modules/puppeteer/index.js"

cat > "$D/scenario.mjs" <<'JS'
// node scenario.mjs <cas> : 0 si login resout, 1 s'il rejette (message sur stderr).
const { login } = await import('./helpers.mjs');
const cas = process.argv[2];
// etats successifs de la page : [url, champ mot de passe, champ 2fa]
const ETAPES = {
    reussite:            [['/auth/login.php', true, false], ['/index.php', false, false]],
    mot_de_passe_refuse: [['/auth/login.php', true, false], ['/auth/login.php', true, false]],
    second_facteur:      [['/auth/login.php', true, false], ['/auth/verify_2fa.php', false, true], ['/index.php', false, false]],
    code_refuse:         [['/auth/login.php', true, false], ['/auth/verify_2fa.php', false, true], ['/auth/verify_2fa.php', false, true]],
}[cas];
let i = 0;
const etat = () => ETAPES[Math.min(i, ETAPES.length - 1)];
const page = {
    goto: async () => { i = 0; },
    waitForNavigation: async () => { i += 1; },
    url: () => 'https://banc.invalid' + etat()[0],
    $: async (sel) => (sel.includes('2fa_code') && etat()[2]) ? {} : null,
    evaluateHandle: async () => ({ asElement: () => null }),
    evaluate: async (fn, ...args) => {
        const [, mdp, totp] = etat();
        const doc = { querySelector: (sel) => {
            if (sel.includes('password')) return mdp ? { value: '' } : null;
            if (sel.includes('2fa_code')) return totp ? { value: '' } : null;
            if (sel.includes('username')) return { value: '' };
            if (sel === 'form') return { submit() {} };
            return null;
        } };
        globalThis.document = doc;
        try { return fn(...args); } finally { delete globalThis.document; }
    },
};
try { await login(page, 'rw-test-user', 'x'); process.exit(0); }
catch (e) { console.error(e.message); process.exit(1); }
JS

joue() {   # joue <cas> [secret]
    ( cd "$D" && env -i PATH="$PATH" E2E_PASS=x E2E_TOTP_SECRET="${2:-}" node scenario.mjs "$1" ) > "$T/sortie" 2>&1 && rc=0 || rc=$?
}
joue reussite
verifie "temoin : une connexion reussie est rendue (rc=${rc} $(head -c 160 "$T/sortie"))" test "$rc" -eq 0
joue mot_de_passe_refuse
verifie "mot de passe refuse : login ECHOUE (rc=${rc})" test "$rc" -eq 1
verifie "mot de passe refuse : le compte et la page sont nommes" grep -q 'rw-test-user.*NON etablie.*auth/login.php' "$T/sortie"
joue second_facteur JBSWY3DPEHPK3PXP
verifie "temoin : second facteur avec secret, connexion rendue (rc=${rc} $(head -c 160 "$T/sortie"))" test "$rc" -eq 0
joue second_facteur ''
verifie "second facteur SANS secret : login ECHOUE (rc=${rc})" test "$rc" -eq 1
verifie "second facteur sans secret : E2E_TOTP_SECRET est nomme" grep -q 'E2E_TOTP_SECRET absent' "$T/sortie"
joue code_refuse JBSWY3DPEHPK3PXP
verifie "code refuse (page du second facteur encore la) : login ECHOUE (rc=${rc})" test "$rc" -eq 1
bilan
