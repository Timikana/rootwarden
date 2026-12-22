<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

/**
 * L'acces SFTP/SSH d'un compte distant — module `adm/`, sous-lot D9b.
 *
 * Porte `legacy/adm/server_user_sftp.php`. Complete D9a (`Politiques`), avec
 * lequel il partage le module backend (`routes/policies.py`) et, cote legacy, le
 * meme fichier JS — `server_user_policy.js`, aiguille par une variable `TYPE`.
 *
 * ══ LE DEFAUT : L'ECRAN CONSEILLE L'INVERSE DE CE QU'IL LIVRE ═════════════
 *
 * D9a avait une aide qui DISAIT FAUX. Ici les aides disent VRAI, et c'est ce qui
 * rend le defaut plus net :
 *
 *   « Decoche : il DOIT utiliser une cle SSH (nettement plus sur, RECOMMANDE). »
 *   « Si ce n'est pas necessaire, DECOCHE : c'est plus sur. »        (tunnels)
 *   « Si ce n'est pas necessaire, DECOCHE. »                    (rebond de cle)
 *
 * Les trois cases correspondantes sont **cochees par defaut**
 * (`server_user_sftp.php:97-99`, `?? true`). Mesure de la suite sur le legacy :
 * cinq cases lues, trois cochees dont l'aide recommande de les decocher.
 *
 * ══ ET LE MODULE SE CONTREDIT A SIX LIGNES D'INTERVALLE ═══════════════════
 *
 * `backend/sftp_manager.py`, `render_policy()`. Sa docstring donne l'exemple de
 * reference — `sftp_only: True`, les trois autorisations a `False`. Son code, six
 * lignes plus bas, prend l'inverse sur QUATRE de ces cinq cles. Mesure derivee
 * du fichier lui-meme, a chaque execution de la suite : 4 ecarts, tous vers le
 * permissif ; `x11_forwarding` concorde, ce qui montre que la comparaison ne
 * signale pas tout indistinctement.
 *
 * ══ CE QUE CELA PRODUIT, ET POURQUOI C'EST PLUS QU'UN REGLAGE MOU ═════════
 *
 * Corps reellement intercepte au premier clic sur « Deployer », legacy :
 *
 *   {"sftp_only":false,"chroot_dir":null,"working_dir":null,
 *    "allow_password_auth":true,"allow_tcp_forwarding":true,
 *    "allow_agent_forwarding":true,"x11_forwarding":false}
 *
 * `render_policy` en tire :
 *
 *   Match User <x>
 *       PasswordAuthentication yes
 *       AllowTcpForwarding yes
 *       AllowAgentForwarding yes
 *       X11Forwarding no
 *
 * Sans `ForceCommand internal-sftp`, sans `ChrootDirectory`, sans `PermitTTY no`
 * — ceux-la ne sont ajoutes que si `sftp_only`. **Ce n'est pas une restriction
 * SFTP : c'est un shell complet avec tunnels**, sur une page qui s'intitule
 * « Acces SFTP ».
 *
 * Et un bloc `Match User` FIXE ces directives pour ce compte, a la place de ce
 * que la configuration globale de la machine aurait donne. Sur une machine
 * durcie, deployer ce bloc ELARGIT l'acces du compte au lieu de le restreindre —
 * c'est le contraire de ce que la page laisse attendre.
 *
 * ══ CE QUE LA MESURE DEDOUANE ════════════════════════════════════════════
 *
 * Comme en D9a, et pour les memes raisons : gardes completes aux trois niveaux
 * (page en `checkAuth([ROLE_SUPERADMIN])` — role 2 mesure a 403 —, `/policy/`
 * en prefixe d'administration du proxy, `@require_role(3)` sur les routes), et
 * ⚠ CORRECTION DU 2026-09-08 : CETTE PHRASE DISAIT L'ORDRE A L'ENVERS.
 *
 * Elle affirmait que `sftp_manager` « ecrit un temporaire, lance `sshd -t` […] et
 * ne deplace qu'ensuite ». **L'ordre reel est l'inverse** (`sftp_manager.py`) :
 *
 *     :227  cp -a target backup          sauvegarde de l'ancien
 *     :231  mv tmpfile target            LE FICHIER FAUTIF EST EN PLACE
 *     :236  sshd -t                      validation GLOBALE, apres le deplacement
 *     :240  mv backup target / rm        restauration si KO
 *     :253  systemctl reload             seulement si OK
 *
 * `sudo_manager`, lui, valide le TEMPORAIRE avant de deplacer. **Les deux modules
 * du meme depot n'ont pas le meme ordre, et le commentaire decrivait le bon.**
 *
 * Ce qui reste VRAI : le sshd en service n'est jamais recharge avec un bloc
 * invalide — la validation precede le `reload`. Ce qui est FAUX : « ne deplace
 * qu'ensuite ». **Entre `:231` et `:236` le fichier fautif est a son chemin
 * definitif** : un `reload` declenche par ailleurs dans cette fenetre
 * l'appliquerait, et un arret du processus le laisserait en place.
 *
 * ⚠ CE QUE CE COMMENTAIRE AFFIRMAIT, ET QUI ETAIT FAUX A MOITIE.
 *
 * Il disait : « les chemins `chroot_dir` ET `working_dir` passent par
 * `_validate_path` […] verifie AU BACKEND, donc une requete forgee ne le
 * contourne pas. » **Vrai pour `chroot_dir`, FAUX pour `working_dir` quand
 * `sftp_only` est vrai.** Mesure du 2026-09-08 sur `backend/sftp_manager.py` :
 *
 *     :127  working_dir = policy.get('working_dir')     de la BASE, non valide
 *     :151  if sftp_only:
 *     :153      "ForceCommand internal-sftp" + f" -d {working_dir}"   BRUT
 *     :157  elif working_dir:
 *     :158      working_dir = _validate_path(working_dir, 'working_dir')
 *     :162      lines.append(f"    # working_dir={working_dir} …")    COMMENTAIRE
 *
 * **La validation est presente exactement la ou la valeur est inoffensive, et
 * absente exactement la ou elle est employee.** Et `routes/policies.py:370`
 * prend `data.get('working_dir')` brut a l'ecriture.
 *
 * ⚠ CE N'EST PAS UNE INJECTION DE SHELL — le contenu part par un heredoc CITE.
 * C'est une injection dans `sshd_config` : un saut de ligne ecrit des directives
 * arbitraires dans le bloc `Match User`, et un `reload` suit.
 *
 * ⚠ ET LA PORTEE SE MESURE, elle ne se suppose pas. Eprouve le 2026-09-08 sur
 * OpenSSH 9.2, dans un conteneur JETABLE `--network none` (aucune machine du parc
 * jointe), avec `sshd -T -C user=bob` qui rend la configuration EFFECTIVE :
 *
 * ⚠ ET LE PERIMETRE SE LIT DANS L'ORDRE D'EMISSION, PAS DANS LE CONTENU.
 *
 * Mon premier essai portait un bloc ECRIT A LA MAIN : il mesurait ma
 * reconstruction, pas le produit — et la propriete qui decide ici est l'ORDRE des
 * lignes, c'est-a-dire exactement ce qu'une reconstruction ne preserve pas.
 * Refait en rendant le bloc par `render_policy()` LUI-MEME, `working_dir` porteur
 * de sauts de ligne, verdict par `sshd -T -C user=bob` :
 *
 *     directive                    propre  injecte   verdict
 *     forcecommand                 idem    idem      PROTEGE  (premier gagne)
 *     allowtcpforwarding           no      no        PROTEGE  (emis AVANT :153)
 *     chrootdirectory              idem    idem      PROTEGE  (emis AVANT)
 *     permittunnel                 no      YES       FLIPPE   (emis APRES :153)
 *     permittty                    no      YES       FLIPPE   (emis APRES)
 *     gatewayports                 no      YES       FLIPPE   (ABSENTE du bloc)
 *     sshd -t sur les deux         code 0, aucune sortie
 *
 * **Les cinq directives emises AVANT le point d'injection sont protegees par la
 * regle du premier gagnant ; seules celles qui SUIVENT et celles qui MANQUENT
 * sont retournables.** Mon essai a la main annoncait `AllowTcpForwarding` comme
 * retournable : c'est FAUX avec ce generateur, qui l'emet onze lignes plus haut.
 *
 * ⚠ ET UN TROU DE PROFIL, DISTINCT DU DEFAUT D'INJECTION — TROIS DIRECTIVES.
 *
 * Mesure sur le bloc PROPRE (aucune injection), `sshd -T -C user=bob` :
 *
 *     allowtcpforwarding           no     <- FERME par le bloc
 *     gatewayports                 no     <- ferme par le DEFAUT d'OpenSSH
 *     allowstreamlocalforwarding   yes    <- OUVERT, non nomme par le bloc
 *     permitopen                   any    <- OUVERT, non nomme
 *     permitlisten                 any    <- OUVERT, non nomme
 *
 * **Le profil « SFTP restreint » ferme cinq leviers et en laisse TROIS ouverts** :
 * la redirection de sockets Unix, et les deux listes `PermitOpen`/`PermitListen`
 * qui valent `any`. *Ce n'est PAS retourne par l'injection — c'est absent du
 * profil, donc une decision a prendre, pas un defaut a corriger.*
 *
 * ⚠ LIMITE DE L'INSTRUMENT, ET ELLE DECIDE DE LA SUITE. `sshd -T` rend la
 * configuration RESOLUE, pas le comportement. Il ne peut donc PAS dire si
 * `PermitOpen any` a un effet quand `AllowTcpForwarding` vaut `no` — c'est une
 * question de comportement a l'execution, qui exigerait une connexion reelle.
 * **On m'a proposé le raisonnement « ces trois ne gouvernent que la redirection
 * TCP, donc elles sont inertes » : il est plausible et je ne l'ai PAS mesure.**
 * Il reste donc une hypothese, et le trou de profil doit etre traite comme
 * potentiellement reel jusqu'a ce qu'une connexion le tranche.
 *
 * ⛔ MAIS CETTE QUESTION OUVERTE NE RETIENT AUCUN GESTE — et il faut le dire ici,
 * sinon ce commentaire fabrique lui-meme l'attente qu'il decrit.
 *
 *     correctif de VALIDATION  faire dominer `_validate_path` les DEUX branches
 *                              -> ferme l'injection de saut de ligne
 *                              -> ne touche AUCUNE des trois directives ouvertes
 *                              -> NE DEPEND PAS de l'hypothese. A ecrire.
 *     trou de PROFIL           nommer les trois directives dans le bloc
 *                              -> exige de decider ce qu'un compte restreint doit
 *                                 pouvoir faire : un ARBITRAGE, pas une mesure
 *
 * **Les deux defauts sont disjoints, et mesure : l'injection ne peut pas elargir
 * le trou de profil** (les trois valent deja `yes`/`any`/`any`, y injecter la
 * meme valeur ne change rien et l'inverse restreindrait). *La question ouverte
 * informe la DECISION ; elle ne bloque pas le CORRECTIF.*
 *
 * ⚠ Et la voie « remonter a la documentation » est fermee d'ici : la page de
 * manuel `sshd_config` n'est dans AUCUN conteneur — `rootwarden_test_server`
 * porte le binaire sans la page, les autres n'ont ni l'un ni l'autre. Mesure
 * faite pour que personne ne la refasse.
 *
 * **Donc `sshd -t` ne rejette pas le doublon, et la directive la plus consequente
 * de cet endroit — `ForceCommand` — est neutralisee par la regle du premier
 * gagnant d'OpenSSH.** Le residu reel : un role 3 peut ACTIVER sur ce compte ce
 * que le bloc ne fixait pas — redirection TCP, tunnel — c'est-a-dire elargir un
 * compte SFTP restreint sans defaire son `ForceCommand`.
 *
 * ⚠ BORNE DE SEVERITE, pour ne ni dramatiser ni minimiser : la page est en
 * `ROLE_SUPERADMIN` et les routes en `@require_role(3)`. **Ce n'est donc pas une
 * elevation de privilege, c'est un defaut de defense en profondeur** — un role 3
 * peut ecrire des directives sshd par un champ qui n'est pas fait pour ca.
 *
 * ⚠ ET LE CORRECTIF N'EST PAS DE MON COTE. Il vit dans `backend/sftp_manager.py`,
 * hors de mon perimetre d'ecriture. Ce commentaire dit donc l'etat REEL en
 * attendant, plutot que de promettre un controle absent : **un commentaire qui
 * affirme plus que le code est pire que pas de commentaire — il dispense le
 * lecteur de verifier.**
 *
 * Ce qui EST vrai aujourd'hui : `chroot_dir` passe par `_validate_path`, et
 * cette fonction est saine — eprouve le 2026-09-08, les deux sens :
 * saut de ligne AU MILIEU refuse, traversee refusee, chemin nominal ACCEPTE
 * (`_PATH_RE` sans `re.MULTILINE`, donc `$` ne s'apparie pas en milieu de
 * chaine). Le correctif consiste donc a la faire DOMINER les deux branches, pas
 * a en ecrire une nouvelle.
 */
class AccesSftp
{
    /**
     * Les reglages proposes, et ce que chacun VAUT quand il est actif.
     *
     *   'restreint' l'activer RESSERRE l'acces ;
     *   'ouvre'     l'activer l'ELARGIT.
     *
     * Cette colonne est ce qui permet a l'ecran de proposer un etat initial
     * coherent SANS recopier la liste des valeurs par defaut du backend : le
     * defaut du portage est « tout ce qui restreint est actif, tout ce qui
     * ouvre ne l'est pas ». Voir `INITIAL`.
     */
    public const REGLAGES = [
        'sftp_only'              => 'restreint',
        'allow_password_auth'    => 'ouvre',
        'allow_tcp_forwarding'   => 'ouvre',
        'allow_agent_forwarding' => 'ouvre',
        'x11_forwarding'         => 'ouvre',
    ];

    /**
     * L'etat d'une politique NEUVE, cote portage.
     *
     * DIVERGENCE ASSUMEE, declaree au CHANGELOG et a PARITE. Le legacy livre
     * `allow_password_auth`, `allow_tcp_forwarding` et `allow_agent_forwarding`
     * a `true` — c'est-a-dire l'inverse de ce que ses propres aides recommandent,
     * et l'inverse de l'exemple que `sftp_manager.render_policy` donne dans sa
     * docstring.
     *
     * Le portage part de la position que le module documente : restreint d'abord.
     * Ce n'est pas une preference — c'est la seule position ou l'ecran ne se
     * contredit pas lui-meme.
     *
     * Derive de `REGLAGES`, jamais ecrit a la main : ajouter un reglage ne peut
     * donc pas faire naitre un defaut permissif par oubli.
     */
    public static function initial(): array
    {
        $etat = [];
        foreach (self::REGLAGES as $cle => $effet) {
            $etat[$cle] = ($effet === 'restreint');
        }

        return $etat;
    }

    /** Les machines proposables — les archivees sont hors du choix. */
    public function machines(): array
    {
        return DB::select(
            'SELECT id, name, ip, port FROM machines '
            . "WHERE lifecycle_status IS NULL OR lifecycle_status != 'archived' "
            . 'ORDER BY name'
        );
    }

    /**
     * Les comptes distants sur lesquels une politique a un sens.
     *
     * Meme filtre que le legacy et que D9a : `managed` et `pending_review`. Un
     * compte `excluded` est un compte qu'on a decide de ne pas gerer.
     */
    public function comptes(int $machine): array
    {
        // Audit n°2, L1-02 : un nom que le backend refuse pour une politique
        // (`ALL`, un alias en majuscules, un point, un tiret en tete) n'est plus
        // propose. Le refus du backend reste la garde ; ceci evite d'offrir un
        // geste voue a l'echec — ou, avant le correctif, a `ALL ALL=...`.
        return array_values(array_filter(
            DB::select(
                'SELECT id, username, status FROM server_user_inventory '
                . "WHERE machine_id = ? AND status IN ('managed','pending_review') "
                . 'ORDER BY username',
                [$machine]
            ),
            static fn (object $c): bool => ComptesDistants::nomPourSudoers($c->username ?? null),
        ));
    }

    /** La politique SFTP en vigueur pour ce couple, ou `null`. */
    public function politique(int $machine, int $compte): ?object
    {
        $lignes = DB::select(
            'SELECT * FROM server_user_sftp_policies WHERE machine_id = ? AND server_user_id = ?',
            [$machine, $compte]
        );

        return $lignes[0] ?? null;
    }

    /**
     * L'etat a afficher : celui de la politique existante, sinon `initial()`.
     *
     * `(bool) (int)` explicite sur chaque colonne. **Mesure du 2026-08-26 : ce
     * pilote rend les `tinyint(1)` en ENTIERS**, donc `(bool)` seul suffirait
     * ici et maintenant. Le double transtypage est garde parce que la reponse
     * depend du pilote et du mode de preparation : avec des requetes emulees,
     * PDO rend des CHAINES, et `"0"` est VRAI en PHP faible — une case decochee
     * en base s'afficherait alors cochee, du cote permissif, ce qui est
     * precisement le defaut que ce sous-lot corrige.
     */
    public function etat(?object $politique): array
    {
        if ($politique === null) {
            return self::initial();
        }
        $etat = [];
        foreach (array_keys(self::REGLAGES) as $cle) {
            $etat[$cle] = (bool) ((int) ($politique->{$cle} ?? 0));
        }

        return $etat;
    }

    /**
     * L'historique des deploiements SFTP du couple, le plus recent d'abord.
     *
     * Meme table et memes colonnes qu'en D9a — il n'y a pas de colonne `action`,
     * un retrait ou une annulation se lisent dans `status`. `new_file_content`
     * porte le bloc REELLEMENT ECRIT, seule source de verite du depot sur ce qui
     * a ete accorde.
     */
    public function historique(int $machine, int $compte, int $limite = 20): array
    {
        return DB::select(
            'SELECT d.id, d.status, d.target_path, d.deployed_at, d.rolled_back_at, '
            . 'd.new_file_content, u.name AS auteur '
            . 'FROM policy_deployments d '
            . 'LEFT JOIN users u ON u.id = d.deployed_by '
            . "WHERE d.machine_id = ? AND d.server_user_id = ? AND d.policy_type = 'sftp' "
            . 'ORDER BY d.deployed_at DESC LIMIT ' . max(1, min(100, $limite)),
            [$machine, $compte]
        );
    }
}
