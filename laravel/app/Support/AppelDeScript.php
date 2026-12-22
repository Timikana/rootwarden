<?php

declare(strict_types=1);

namespace App\Support;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * UN REFUS DE SESSION QU'UN SCRIPT PEUT LIRE — audit 2026-11-24, JS-6.
 *
 * ══ LE DEFAUT ══════════════════════════════════════════════════════════════
 *
 * `SessionAuthentifiee`, `SessionRevoquee` et `ChangementMotDePasseExige`
 * repondaient a TOUTE requete par une REDIRECTION. `fetch` suit les
 * redirections sans le dire : un geste lance depuis une page dont la session
 * avait expire recevait **200 et la page de connexion en HTML**. Les appelants
 * qui ne jugeaient que `r.ok`, ou `success !== false`, annoncaient alors une
 * REUSSITE — liste blanche posee, ticket cree, planification enregistree, flux
 * de mise a jour « termine » — pour un geste qui n'avait jamais atteint son
 * controleur.
 *
 * ══ LE CRITERE ═════════════════════════════════════════════════════════════
 *
 * Deux signaux, l'un OU l'autre :
 *
 *   `expectsJson()`         l'appel le demande (`Accept: application/json`, ou
 *                           `X-Requested-With` sans preference de type) ;
 *   `Sec-Fetch-Dest: empty` le NAVIGATEUR l'atteste : c'est un `fetch` ou un
 *                           XHR, jamais une navigation (`document`).
 *
 * Le second est indispensable : plusieurs `fetch` du portail — liste blanche
 * et planifications des CVE, ticket et re-priorisation du scan — n'envoient ni
 * `Accept` ni `X-Requested-With`. `Sec-Fetch-Dest` est pose par le navigateur
 * lui-meme, et un script de page ne peut pas le modifier (en-tete interdit) :
 * c'est la meme famille que `Sec-Fetch-Site`, sur lequel s'appuie deja le
 * controle d'origine de `PreventRequestForgery`.
 *
 * Le critere ne decide d'AUCUN droit : il ne choisit que la FORME du refus. Un
 * client qui le forgerait obtiendrait un 401 en JSON au lieu d'une
 * redirection — le meme refus.
 *
 * Une NAVIGATION normale (lien, formulaire, barre d'adresse) porte
 * `Sec-Fetch-Dest: document` et pas de preference JSON : elle garde sa
 * redirection, inchangee.
 *
 * ══ CE QUE LE CORPS DIT ════════════════════════════════════════════════════
 *
 * `success: false` d'abord — c'est ce que tous les appelants lisent — et un
 * message traduit qui dit que RIEN n'a ete fait. Le drapeau nomme la raison,
 * pour qu'un script qui voudrait proposer la reconnexion n'ait pas a analyser
 * une phrase.
 */
final class AppelDeScript
{
    public static function est(Request $requete): bool
    {
        return $requete->expectsJson()
            || strtolower((string) $requete->headers->get('Sec-Fetch-Dest', '')) === 'empty';
    }

    /** La session n'existe pas, ou plus : 401. */
    public static function sessionAbsente(): JsonResponse
    {
        return response()->json([
            'success' => false,
            'session_expiree' => true,
            'message' => __('auth.script_session_absente'),
        ], 401);
    }

    /** Le compte doit changer son mot de passe avant toute autre action : 409. */
    public static function motDePasseAChanger(): JsonResponse
    {
        return response()->json([
            'success' => false,
            'mot_de_passe_a_changer' => true,
            'message' => __('auth.script_mot_de_passe_a_changer'),
        ], 409);
    }
}
