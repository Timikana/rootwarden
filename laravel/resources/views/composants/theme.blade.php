{{--
    LE BASCULE DE THEME — soleil et lune, comme le legacy (`menu.php:200`).

    ⚠ CETTE CAPACITE N'AVAIT JAMAIS ETE PORTEE, et elle ne figurait dans AUCUNE
    des 16 capacites de l'inventaire : cet inventaire a ete construit a partir
    des ENTREES DE MENU, et un bascule n'en est pas une. L'unite d'un inventaire
    decide de ce qu'il peut voir. Trouvee par l'exploitant en se servant du
    produit, le 2026-09-05.

    LES DEUX ICONES SONT DANS LE DOM ; c'est le theme APPLIQUE qui decide
    laquelle se voit, par CSS. Le script n'a donc rien a synchroniser, et un
    etat impossible — les deux visibles, ou aucune — ne peut pas se produire
    par oubli de mise a jour.

    On affiche ce qu'on PROPOSE, pas ce qu'on subit : en clair, la lune.

    Le clic est traite par `public/js/socle.js`, charge en tete par le gabarit
    et qui ecoute le DOCUMENT : la CSP appliquee interdit le script en ligne
    (audit 2026-11-24, INJ-5). Le bouton n'a besoin que de son `data-rw`.
--}}
<button class="rw-theme" type="button" data-rw="theme-bascule"
        title="{{ __('nav.theme_basculer') }}"
        aria-label="{{ __('nav.theme_basculer') }}">
    <span class="rw-theme__soleil" aria-hidden="true"><x-icone nom="sun" /></span>
    <span class="rw-theme__lune" aria-hidden="true"><x-icone nom="moon" /></span>
</button>
