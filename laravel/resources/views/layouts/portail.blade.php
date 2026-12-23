<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    {{-- Jeton CSRF : la passerelle est dans le groupe `web`, toute requete
         mutante doit le porter (en-tete X-CSRF-TOKEN). --}}
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <title>{{ $titre ?? config('app.name') }} · {{ config('app.name') }}</title>
    {{-- FAVICON. Le portage n'en declarait AUCUN, et `public/favicon.ico`
         faisait ZERO octet : le navigateur recevait un 200 et une image vide.
         Un fichier vide servi en 200 est pire qu'un 404 — il ne fait chercher
         nulle part. Les deux declarations reprennent celles du legacy
         (`head.php:31-32`), `apple-touch-icon` comprise. --}}
    <link rel="icon" type="image/png" sizes="32x32"
          href="/img/favicon.png?v={{ @filemtime(public_path('img/favicon.png')) ?: '0' }}">
    <link rel="apple-touch-icon" href="/img/favicon.png">
    <link rel="stylesheet" href="/css/rw.css?v={{ @filemtime(public_path('css/rw.css')) ?: '0' }}">
    @include('composants.theme-tete')
</head>
<body>

<div class="rw-portail">

    <aside class="rw-laterale">
        <a class="rw-laterale__marque" href="{{ route('accueil') }}"><x-icone nom="shield" classe="rw-marque__icone" />{{ config('app.name') }}</a>

        {{-- La legende explique la fleche UNE FOIS, au lieu de repeter
             « ancien portail » sur chaque entree non portee. --}}
        {{-- ⚠ CONDITIONNEE, ET NON SUPPRIMEE. Elle expliquait la fleche « ↗ »
             alors que le menu est passe a 32 entrees `route` et ZERO
             `legacy` : elle decrivait un marqueur qu'aucune entree ne
             porte plus. La supprimer serait correct aujourd'hui et faux
             des qu'une entree repasse en `legacy` — ce menu est passe de
             24 a 32 en une nuit. Le predicat la rend juste dans les deux
             regimes, et personne n'a a se souvenir de la remettre.
        
             AUX DEUX ENDROITS : barre laterale ET tiroir mobile. Le
             second est celui qu'on oublie, et celui que personne ne
             regarde. --}}
        @if (\App\Support\Navigation::porteDuLegacy($menu ?? []))
        <p class="rw-laterale__legende">
            <span class="rw-fleche">↗</span> {{ __('nav.legende_ancien_portail') }}
        </p>
        @endif

        <nav class="rw-menu">
            @include('composants.entrees-menu', ['variante' => 'laterale'])
        </nav>
    </aside>

    <div class="rw-principal">
        <header class="rw-entete">
            {{-- UN VRAI BOUTON. Un `<label>` lie a une case `hidden` ne recoit
                 jamais le focus : sur petit ecran, le menu etait inatteignable au
                 clavier. L'API Popover ouvre sans JavaScript, ferme a Echap et au
                 clic exterieur, et rend le focus au bouton. --}}
            <button type="button" class="rw-entete__bascule" popovertarget="rw-tiroir" data-rw="menu-ouvrir"
                    aria-label="{{ __('nav.ouvrir_menu') }}" title="{{ __('nav.ouvrir_menu') }}">☰</button>
            <span class="rw-entete__titre">{{ $titre ?? config('app.name') }}</span>

            {{-- Compte et deconnexion DANS L'EN-TETE : c'est la qu'on les
                 cherche. En pied de barre laterale, ils bornaient la liste du
                 menu, qui se coupait en plein libelle. --}}
            <div class="rw-entete__compte">
                {{-- LA RECHERCHE VIVANTE, DANS LE GROUPE DE DROITE.

                     ⚠ Sa place n'est pas cosmetique : le panneau s'ancre par
                     `right: 0`. Pose entre le titre et ce groupe, il s'ouvrait
                     VERS LA GAUCHE et sortait de l'ecran — libelles coupes au bord.
                     Treize assertions etaient vertes pendant ce temps : c'est un
                     defaut que seule l'image montre.

                     Le panneau appelle LE MEME chemin que la page `/recherche`
                     (`GET /api/gateway/search`) : pas de second endpoint. Le
                     partiel porte la garde de la route (`role:2` +
                     `can_admin_portal`) — un champ offert a qui ne peut pas s'en
                     servir est une panne promise a chaque frappe. --}}
                @include('composants.recherche-menu')

                {{-- La cloche vit dans l'EN-TETE, comme celle du legacy — donc sur
                     toutes les pages. Le compte est rendu PAR LE SERVEUR, pas
                     recupere par un appel au chargement : un appel de moins par
                     page, et une pastille qui ne peut pas etre en retard sur ce
                     que la page affiche. --}}
                {{--
                    ⚠ CETTE LIGNE RESTE SUR UNE SEULE LIGNE. C'EST UNE MINE.

                    La forme expression de Blade — `@php(...)` — est reconnue par un
                    motif qui ne traverse PAS les sauts de ligne. Ecrite sur deux
                    lignes, elle tombait dans la forme BLOC : Blade rendait
                    `<?php(` suivi du texte litteral, et attendait un `@endphp`.
                    Tant qu'il n'y en avait aucun dans le fichier, le compile
                    restait valide par accident.

                    Mesure du 2026-08-27 : en ajoutant un `@php … @endphp` pour le
                    pied de page, ce `@endphp` s'est apparie avec CE `@php(` — tout
                    le bloc intermediaire a ete avale comme du PHP, et le gabarit
                    ENTIER a cesse de compiler (« unexpected token class »). Donc
                    toutes les pages, d'un coup, pour une ligne ajoutee ailleurs.

                    Remise sur une ligne : la forme expression est reconnue, elle se
                    ferme, et un futur `@endphp` n'a plus rien a quoi s'apparier.
                --}}
                @php($rwNonLues = app(\App\Services\Notifications::class)->nonLues((int) session('utilisateur_id', 0), (int) session('role_id', 0)))
                <a class="rw-lien" href="{{ route('notifications') }}"
                   title="{{ __('notif.title') }}" aria-label="{{ __('notif.title') }}" data-rw="notif-cloche"><x-icone nom="bell" />
                    <span class="rw-badge rw-badge--alerte" data-rw="notif-pastille"
                          @if ($rwNonLues === 0) hidden @endif>{{ $rwNonLues }}</span>
                </a>
                @include('composants.langue')
                {{-- UNE CLASSE, PARCE QUE C'EST CE LIBELLE-LA QU'ON MASQUE SUR
                     PETIT ECRAN. La regle visait `.rw-entete__compte span` et
                     attrapait AUSSI la pastille de notification et la langue
                     active — trois elements caches la ou un seul devait l'etre. --}}
                {{-- LE BASCULE DE THEME. Absent du portage depuis le debut : le
                     legacy l'avait (`menu.php:200`), et il ne figurait dans AUCUNE
                     des 16 capacites inventoriees — cet inventaire etait construit
                     a partir des ENTREES DE MENU, et un bascule n'en est pas une. --}}
                @include('composants.theme')

                {{-- LE COMPTE EN PASTILLE. Le libelle complet occupait l'en-tete et
                     devait etre masque sur petit ecran par une regle qui attrapait
                     aussi la cloche et la langue. Une pastille tient a toutes les
                     tailles, et le menu porte le nom en entier. --}}
                @include('composants.profil')
            </div>
        </header>

        <main class="rw-contenu">
            @yield('corps')
        </main>

        {{--
            ── LE NUMERO DE VERSION, LU ET JAMAIS CALCULE ──────────────────

            Le portage n'affichait AUCUNE version : mesure du 2026-08-27, zero
            lecteur de `version.txt` dans `laravel/`. A l'extinction du legacy, le
            numero aurait donc disparu de l'interface — une 2.0 qui ne peut pas
            dire son numero.

            La source est unique, et elle a DEMENAGE le 2026-09-09 (patch 08) :
            c'est `laravel/version.txt`, et il n'y a plus AUCUN montage de
            fichier. `laravel/` etant monte sur `/var/www/html`, le fichier y
            apparait de lui-meme et `Version::numero()` le trouve par
            `base_path('version.txt')` — chemin inchange.

            ⚠ CE QUE CE COMMENTAIRE DISAIT AVANT, ET QUI ETAIT DEVENU FAUX SANS
            QU'UN SEUL COMMIT LE TOUCHE : « la source est `legacy/version.txt`,
            monte en lecture seule ». Ce montage RECOUVRAIT le jumeau
            `laravel/version.txt`, et les deux avaient DIVERGE — mesure du
            2026-09-09 juste avant le demenagement : 2.0.183 servi, 2.0.470
            recouvert, 2.0.78 derive. Le montage etait la CAUSE de la
            divergence, pas son remede.

            Une version inconnue se DIT, elle ne se rend pas par un vide.
        --}}
        <footer class="rw-pied" data-rw="pied-version">
            <span data-rw="pied-numero">{{ \App\Support\Version::numero() !== null
                ? __('nav.version', ['numero' => \App\Support\Version::numero()])
                : __('nav.version_inconnue') }}</span>

            {{-- LES CONDITIONS D'UTILISATION ETAIENT INJOIGNABLES. La page existe
                 (`cgu.blade.php`), la route existe (`GET /cgu`), et AUCUN lien n'y
                 menait : zero occurrence dans ce gabarit et dans l'ecran de
                 connexion. Une page d'engagement qui ne se rejoint pas equivaut a
                 ne pas en avoir — elle n'existe que pour etre opposable, et elle
                 ne l'est que si on peut y arriver.
                 C'est le defaut SYMETRIQUE de celui corrige ce matin : la un lien
                 vers une page absente, ici une page presente sans lien. --}}
            <a class="rw-pied__lien" href="{{ route('cgu') }}"
               data-rw="pied-cgu">{{ __('nav.cgu') }}</a>

            {{-- Le legacy porte ce lien depuis toujours (`footer.php:20`). Le
                 portage ne l'avait pas repris. --}}
            <a class="rw-pied__lien" href="https://buymeacoffee.com/timikana"
               target="_blank" rel="noopener" data-rw="pied-cafe"
               title="{{ __('nav.cafe_titre') }}"><x-icone nom="coffee" /> {{ __('nav.cafe') }}</a>
        </footer>
    </div>

    {{-- Tiroir : MEME partiel que la barre laterale. --}}
    <nav class="rw-tiroir__panneau" id="rw-tiroir" popover="auto" aria-label="{{ __('nav.menu') }}">
        <div class="rw-tiroir__entete">
            <span>{{ config('app.name') }}</span>
            {{-- `autofocus` : a l'ouverture, le focus entre dans le menu. --}}
            <button type="button" class="rw-tiroir__fermer" popovertarget="rw-tiroir" popovertargetaction="hide"
                    autofocus aria-label="{{ __('nav.fermer_menu') }}" title="{{ __('nav.fermer_menu') }}">✕</button>
        </div>
        {{-- ⚠ CONDITIONNEE, ET NON SUPPRIMEE. Elle expliquait la fleche « ↗ »
             alors que le menu est passe a 32 entrees `route` et ZERO
             `legacy` : elle decrivait un marqueur qu'aucune entree ne
             porte plus. La supprimer serait correct aujourd'hui et faux
             des qu'une entree repasse en `legacy` — ce menu est passe de
             24 a 32 en une nuit. Le predicat la rend juste dans les deux
             regimes, et personne n'a a se souvenir de la remettre.
        
             AUX DEUX ENDROITS : barre laterale ET tiroir mobile. Le
             second est celui qu'on oublie, et celui que personne ne
             regarde. --}}
        @if (\App\Support\Navigation::porteDuLegacy($menu ?? []))
        <p class="rw-laterale__legende">
            <span class="rw-fleche">↗</span> {{ __('nav.legende_ancien_portail') }}
        </p>
        @endif
        <div class="rw-menu">
            @include('composants.entrees-menu', ['variante' => 'tiroir'])
        </div>
    </nav>

</div>
</body>
</html>
