<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Une valeur de requete attendue comme TEXTE, et refusee si elle n'en est pas un.
 *
 * ══ LE DEFAUT ════════════════════════════════════════════════════════════
 *
 * `?q[]=x` ou `name[]=x` fait arriver un TABLEAU la ou le controleur attend une
 * chaine. `(string) $requete->input('q')` leve alors « Array to string
 * conversion », que le cadre convertit en `ErrorException` : un 500, sur
 * n'importe quel ecran, pour une requete que personne n'enverrait sans la
 * forger. `$requete->string('q')` ne protege de rien — il fait le meme
 * `(string)` dans le constructeur de `Stringable` (Laravel 13.25, verifie).
 *
 * ══ POURQUOI UN 422, ET PAS UNE CHAINE VIDE ══════════════════════════════
 *
 * Traiter le tableau comme « absent » donnerait un SENS a une requete
 * malformee. Or sur plusieurs ecrans, vide en a un : des regles de pare-feu
 * vides, un reglage efface, une confirmation qui compare a la saisie. Un 422
 * ne peut etre confondu avec aucune valeur legitime, et aucun formulaire du
 * portail n'envoie de liste sous ces noms : seule une requete forgee le voit.
 *
 * Tout le reste est rendu EXACTEMENT comme le faisait le `(string)` : `null`
 * devient `''`, un entier venu d'un corps JSON devient sa chaine. L'appelant
 * garde son `input('x', 'defaut')` ou son `?? ''` tels quels — le defaut ne
 * change donc pas de sens d'un ecran a l'autre.
 */
final class Saisie
{
    public static function texte(mixed $valeur): string
    {
        if ($valeur === null || is_scalar($valeur)) {
            return (string) $valeur;
        }

        abort(422, __('acces.saisie_invalide'));
    }
}
