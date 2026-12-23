@extends('layouts.portail', ['titre' => __('cve.titre')])

@section('corps')
    {{-- LE SEUIL PAR DEFAUT VIENT DE `CVE_MIN_CVSS`, comme cote backend. Un seuil
         hors des quatre paliers (5.5, 7.5...) devient une option de plus plutot
         que d'etre arrondi : on propose ce que l'exploitant a configure. --}}
    @php($seuilsProposes = collect([0.0, 4.0, 7.0, 9.0, (float) $seuilDefaut])->unique()->sort()->values()->all())
    <div class="rw-entete-page">
        <div>
            <h1 class="rw-titre">{{ __('cve.titre') }}</h1>
            <p class="rw-sous-titre rw-prose">{{ __('cve.description') }}</p>
        </div>
    </div>

    @if ($machines === [])
        {{-- Un etat vide doit dire ce qui manque ET pourquoi : « aucun serveur »
             sans la raison laisse croire a une panne. --}}
        <div class="rw-vide">
            <p class="rw-vide__titre">{{ __('cve.aucun_serveur') }}</p>
            <p class="rw-vide__texte rw-prose">{{ __('cve.aucun_serveur_aide') }}</p>
        </div>
    @else
        {{-- RESUME BORNE AUX MACHINES CI-DESSOUS (E-47). Le legacy agrege le
             dernier scan de TOUTE la base, archivees comprises, et l'affiche des
             que le compte voit deux machines : un lecteur y lisait les compteurs
             de la flotte entiere. Chaque legende dit donc sur QUOI porte le
             nombre — une legende qui ne le dit pas laisse deviner. --}}
        <section class="rw-section">
            <div class="rw-section__entete">
                <h2 class="rw-sous-titre-fort">{{ __('cve.section_resume') }}</h2>
            </div>
            {{-- Un parc non scanne n'a pas « 0 vulnerabilite critique » : rien n'y a ete
                 cherche. Aucun nombre, et le vert seulement si TOUT a ete scanne. --}}
            @php($scannes = $resume['serveurs_scannes'])
            @php($couverture = trans_choice('cve.couverture', count($machines), ['scannes' => $scannes, 'total' => count($machines)]))
            <div class="rw-grille rw-grille--compacte">
                <div class="rw-tuile">
                    <span class="rw-tuile__titre">{{ __('cve.serveurs_scannes') }}</span>
                    <span class="rw-tuile__valeur" data-rw="tuile-valeur">{{ $scannes }} / {{ count($machines) }}</span>
                    <p class="rw-tuile__texte">{{ __('cve.tuile_scannes_aide') }}</p>
                </div>
                <div class="rw-tuile">
                    <span class="rw-tuile__titre">{{ __('cve.total_cve') }}</span>
                    <span class="rw-tuile__valeur" data-rw="tuile-valeur">{{ $scannes > 0 ? $resume['total'] : '—' }}</span>
                    <p class="rw-tuile__texte">{{ __('cve.tuile_total_aide') }}</p>
                </div>
                <div class="rw-tuile">
                    <span class="rw-tuile__titre">{{ __('cve.critiques') }}</span>
                    <span @class(['rw-tuile__valeur',
                              'rw-tuile__valeur--alerte' => $resume['critiques'] > 0,
                              'rw-tuile__valeur--ok' => $resume['critiques'] === 0 && $scannes === count($machines)])
                          data-rw="cve-critiques">{{ $scannes > 0 ? $resume['critiques'] : '—' }}</span>
                    @if ($scannes < count($machines))
                        <p class="rw-tuile__texte" data-rw="cve-couverture">{{ $couverture }}</p>
                    @endif
                </div>
                <div class="rw-tuile">
                    <span class="rw-tuile__titre">{{ __('cve.hautes') }}</span>
                    <span class="rw-tuile__valeur" data-rw="tuile-valeur">{{ $scannes > 0 ? $resume['hautes'] : '—' }}</span>
                </div>
                <div class="rw-tuile">
                    <span class="rw-tuile__titre">{{ __('cve.moyennes') }}</span>
                    <span class="rw-tuile__valeur" data-rw="tuile-valeur">{{ $scannes > 0 ? $resume['moyennes'] : '—' }}</span>
                </div>
            </div>
        </section>

        @if ($peutPlanifier)
            {{-- PLANIFICATION — sous-lot S4. Rendu SEULEMENT au-dela du role 2,
                 comme le bloc du legacy. La difference : ici le script ne
                 s'initialise pas non plus, alors que le legacy branche son
                 chargeur pour tous les roles et emet donc un appel refuse a
                 chaque affichage de page. --}}
            <section class="rw-section" id="planification">
                <div class="rw-section__entete">
                    <h2 class="rw-sous-titre-fort">{{ __('planif.titre') }}</h2>
                    <span class="rw-aide" id="schedule-count"></span>
                </div>
                <p class="rw-aide rw-prose">{{ __('planif.description') }}</p>

                <div class="rw-carte rw-carte--pleine">
                    <div class="rw-barre-filtres">
                        <label class="rw-etiquette-champ">
                            <span class="rw-champ__etiquette">{{ __('planif.champ_nom') }}</span>
                            <input type="text" id="sched-name" class="rw-saisie rw-saisie--compacte"
                                   maxlength="100" data-rw="planif-nom">
                        </label>
                        <label class="rw-etiquette-champ">
                            <span class="rw-champ__etiquette">{{ __('planif.champ_cron') }}</span>
                            <input type="text" id="sched-cron" class="rw-saisie rw-saisie--compacte"
                                   maxlength="50" value="0 3 * * *" data-rw="planif-cron">
                        </label>
                        <label class="rw-etiquette-champ">
                            <span class="rw-champ__etiquette">{{ __('planif.champ_seuil') }}</span>
                            <select id="sched-cvss" class="rw-saisie rw-saisie--compacte">
                                @foreach ($seuilsProposes as $seuil)
                                    <option value="{{ $seuil }}" @selected($seuil === (float) $seuilDefaut)>{{ $seuil }}</option>
                                @endforeach
                            </select>
                        </label>
                        <label class="rw-etiquette-champ">
                            <span class="rw-champ__etiquette">{{ __('planif.champ_source') }}</span>
                            <select id="sched-source" class="rw-saisie rw-saisie--compacte"
                                    aria-describedby="sched-source-aide">
                                <option value="fast">{{ __('planif.source_fast') }}</option>
                                <option value="hybrid" selected>{{ __('planif.source_hybrid') }}</option>
                                <option value="precise">{{ __('planif.source_precise') }}</option>
                            </select>
                        </label>
                        <label class="rw-etiquette-champ">
                            <span class="rw-champ__etiquette">{{ __('planif.champ_cible') }}</span>
                            {{-- L'OPTION « tout le parc » A ETE RETIREE, et c'est une
                                 capacite en moins ; `portee_exigee` dit seulement quoi choisir.

                                 Elle etait le premier choix de la liste, et le
                                 defaut a quatre etages jusqu'a
                                 `_run_scheduled_scan`, qui ne filtre pas les
                                 machines archivees : une planification sans
                                 portee explicite armait un scan SSH sur la
                                 PRODUCTION.

                                 ⚠ Le libelle `planif.cible_all` est CONSERVE :
                                 `planification-cve.js:60` en a besoin pour NOMMER
                                 une ligne existante de type `all`. Cesser de
                                 l'offrir n'est pas cesser de savoir le lire. --}}
                            <select id="sched-target" class="rw-saisie rw-saisie--compacte">
                                @foreach ($tags as $tag)
                                    <option value="tag:{{ $tag }}">{{ __('planif.cible_tag') }} — {{ $tag }}</option>
                                @endforeach
                                <option value="multi">{{ __('planif.cible_machines') }}</option>
                            </select>
                            <span class="rw-aide" data-rw="planif-portee-exigee">{{ __('planif.portee_exigee') }}</span>
                        </label>
                    </div>
                    {{-- Ce que chaque source implique se lit sans survol : le choix
                         engage la duree du scan et le taux de faux positifs. --}}
                    <p class="rw-aide" id="sched-source-aide">{{ __('planif.source_aide') }}</p>

                    {{-- Selection multiple : masquee tant que la cible ne la
                         demande pas. Une liste vide est refusee par le service
                         (le planificateur, lui, l'ignorerait : WHERE 1=0). --}}
                    <div id="sched-multi-list" class="rw-barre-filtres" hidden>
                        @foreach ($machines as $m)
                            <label class="rw-case">
                                <input type="checkbox" class="sched-multi-cb"
                                       value="{{ (int) $m->id }}" data-nom="{{ $m->name }}">
                                <span>{{ $m->name }}</span>
                            </label>
                        @endforeach
                        <span class="rw-aide" id="sched-multi-count"></span>
                        <button type="button" class="rw-bouton rw-bouton--minuscule"
                                data-rw="planif-tout-cocher">{{ __('planif.tout_cocher') }}</button>
                        <button type="button" class="rw-bouton rw-bouton--minuscule"
                                data-rw="planif-tout-decocher">{{ __('planif.tout_decocher') }}</button>
                    </div>

                    {{-- L'apercu remplace la PHRASE du legacy, fabriquee en Python
                         et donc intraduisible (E-53) : les cinq dates reelles,
                         mises en forme dans la langue de la session. --}}
                    <p class="rw-aide" id="cron-preview" aria-live="polite"></p>

                    <div class="rw-actions">
                        <div class="rw-actions__gauche">
                            <button type="button" class="rw-bouton rw-bouton--discret"
                                    data-rw="planif-presets">{{ __('planif.presets') }}</button>
                        </div>
                        <button type="button" class="rw-bouton"
                                data-rw="planif-ajouter">{{ __('planif.ajouter') }}</button>
                    </div>
                </div>

                {{-- Modeles de recurrence : un panneau EN LIGNE, pas une boite
                     native — elle recouvre la ligne sur laquelle on decide, ne se
                     style pas, et bloque Puppeteer. --}}
                <div class="rw-panneau-decision" id="cron-presets-modal" hidden>
                    <p class="rw-panneau-decision__texte">{{ __('planif.presets_titre') }}</p>
                    <div class="rw-barre-filtres">
                        <button type="button" class="rw-onglet" data-cron="0 * * * *">{{ __('planif.preset_horaire') }}</button>
                        <button type="button" class="rw-onglet" data-cron="0 */6 * * *">{{ __('planif.preset_6h') }}</button>
                        <button type="button" class="rw-onglet" data-cron="0 3 * * *">{{ __('planif.preset_quotidien') }}</button>
                        <button type="button" class="rw-onglet" data-cron="0 3 * * 1">{{ __('planif.preset_hebdo') }}</button>
                    </div>
                    <div class="rw-panneau-decision__actions">
                        <button type="button" class="rw-bouton rw-bouton--discret"
                                data-rw="planif-presets-fermer">{{ __('planif.confirmer_non') }}</button>
                    </div>
                </div>

                <div class="rw-tableau-cadre">
                    <table class="rw-tableau">
                        <thead>
                            <tr>
                                <th>{{ __('planif.col_nom') }}</th>
                                <th>{{ __('planif.col_recurrence') }}</th>
                                <th class="rw-colonne-secondaire">{{ __('planif.col_cible') }}</th>
                                <th>{{ __('planif.col_prochaine') }}</th>
                                <th class="rw-colonne-secondaire">{{ __('planif.col_derniere') }}</th>
                                <th class="rw-colonne-secondaire">{{ __('planif.col_auteur') }}</th>
                                <th>{{ __('planif.col_etat') }}</th>
                                {{-- « Actions », et non « Suivi » : cette colonne
                                     porte les boutons, pas l'etat de remediation
                                     de S5. Un en-tete doit nommer ce que la
                                     colonne CONTIENT. --}}
                                <th>{{ __('planif.col_actions') }}</th>
                            </tr>
                        </thead>
                        <tbody id="schedules-list"></tbody>
                    </table>
                </div>
            </section>
        @endif

    {{-- ══ LISTE BLANCHE DES CVE — portage a ISO-PERIMETRE ══════════════════

         `legacy/security/index.php` a ete archive en acceptant la perte de
         cette capacite. Ses trois routes backend etaient pourtant restees
         VIVANTES et passent deja la passerelle : elle n'etait pas perdue,
         elle etait SANS INTERFACE. Cette section lui en rend une.

         MEME GARDE QUE LA PLANIFICATION, et pour la meme raison : le bloc
         n'est pas rendu en dessous du role 2, donc le script ne s'initialise
         pas et aucun appel refuse n'est emis a l'affichage. --}}
    @if ($peutBlanchir)
        <section class="rw-section" id="liste-blanche">
            <div class="rw-section__entete">
                <h2 class="rw-sous-titre-fort">{{ __('liste_blanche.titre') }}</h2>
                <span class="rw-aide" data-rw="lb-compte"></span>
            </div>
            <p class="rw-aide rw-prose">{{ __('liste_blanche.description') }}</p>

            <div class="rw-carte rw-carte--pleine">
                <div class="rw-barre-filtres">
                    <label class="rw-etiquette-champ">
                        <span class="rw-champ__etiquette">{{ __('liste_blanche.champ_cve') }}</span>
                        {{-- `pattern` et `maxlength` sont des gardes du NAVIGATEUR : ils
                             evitent une frappe malheureuse, ils ne controlent rien.
                             `ListeBlancheCve::valide()` tranche, et lui seul. --}}
                        <input type="text" class="rw-saisie rw-saisie--compacte"
                               placeholder="CVE-2024-1234" maxlength="20"
                               pattern="CVE-[0-9]{4}-[0-9]{4,7}"
                               title="{{ __('liste_blanche.champ_cve_aide') }}"
                               data-rw="lb-cve">
                    </label>
                    <label class="rw-etiquette-champ">
                        <span class="rw-champ__etiquette">{{ __('liste_blanche.champ_machine') }}</span>
                        <select class="rw-saisie rw-saisie--compacte"
                                aria-describedby="lb-machine-aide"
                                data-rw="lb-machine">
                            {{-- L'option GLOBALE est offerte, mais elle n'est PAS le
                                 defaut : elle blanchit tout le parc, et un defaut a
                                 portee maximale se choisit sans y penser. --}}
                            @foreach ($machines as $m)
                                <option value="{{ $m->id }}">{{ $m->name }}</option>
                            @endforeach
                            <option value="">{{ __('liste_blanche.machine_toutes') }}</option>
                        </select>
                        {{-- La portee GLOBALE se dit sans survol : c'est elle qui engage. --}}
                        <span class="rw-aide" id="lb-machine-aide">{{ __('liste_blanche.champ_machine_aide') }}</span>
                    </label>
                    <label class="rw-etiquette-champ">
                        <span class="rw-champ__etiquette">{{ __('liste_blanche.champ_expiration') }}</span>
                        <input type="date" class="rw-saisie rw-saisie--compacte"
                               title="{{ __('liste_blanche.champ_expiration_aide') }}"
                               data-rw="lb-expiration">
                    </label>
                    <label class="rw-etiquette-champ rw-etiquette-champ--case">
                        <input type="checkbox" data-rw="lb-sans-expiration">
                        <span class="rw-champ__etiquette">{{ __('liste_blanche.champ_sans_expiration') }}</span>
                    </label>
                </div>

                <label class="rw-etiquette-champ rw-etiquette-champ--large">
                    <span class="rw-champ__etiquette">{{ __('liste_blanche.champ_motif') }}</span>
                    <input type="text" class="rw-saisie" maxlength="500"
                           data-rw="lb-motif">
                </label>
                <p class="rw-aide">{{ __('liste_blanche.champ_motif_aide') }}</p>

                <div class="rw-actions">
                    <button type="button" class="rw-bouton rw-bouton--primaire" data-rw="lb-poser">
                        {{ __('liste_blanche.poser') }}
                    </button>
                </div>

                <div data-rw="lb-annonce" aria-live="polite"></div>

                <div class="rw-tableau-cadre">
                    <table class="rw-tableau">
                        <thead>
                            <tr>
                                <th scope="col">{{ __('liste_blanche.col_cve') }}</th>
                                <th scope="col">{{ __('liste_blanche.col_portee') }}</th>
                                <th scope="col">{{ __('liste_blanche.col_motif') }}</th>
                                <th scope="col">{{ __('liste_blanche.col_auteur') }}</th>
                                <th scope="col">{{ __('liste_blanche.col_echeance') }}</th>
                                <th scope="col">{{ __('liste_blanche.col_pose') }}</th>
                                <th scope="col"><span class="rw-invisible">{{ __('liste_blanche.retirer') }}</span></th>
                            </tr>
                        </thead>
                        <tbody data-rw="lb-corps"></tbody>
                    </table>
                </div>
            </div>
        </section>
    @endif

        <section class="rw-section">
            <div class="rw-section__entete">
                <h2 class="rw-sous-titre-fort">{{ __('cve.section_serveurs') }}</h2>
            </div>

            @foreach ($machines as $m)
                @php($id = (int) $m->id)
                @php($scan = $derniers[$id] ?? null)
                @php($f = $facettes[$id] ?? ['severites' => [], 'annees' => [], 'total' => 0])
                <article class="rw-carte rw-carte--pleine" id="server-card-{{ $id }}">
                    <div class="rw-section__entete">
                        <div>
                            <h3 class="rw-sous-titre-fort">{{ $m->name }}</h3>
                            <p class="rw-aide">
                                <span class="rw-colonne-secondaire">{{ $m->ip }}</span>
                                @if ($m->environment)<span class="rw-pastille rw-pastille--neutre">{{ $m->environment }}</span>@endif
                                @if ($m->criticality)<span class="rw-pastille rw-pastille--neutre">{{ $m->criticality }}</span>@endif
                            </p>
                        </div>
                        <div class="rw-entete-page__actions">
                            {{-- Les compteurs et la date vivent dans des elements
                                 NOMMES : la suite de caracterisation les vise par
                                 ces identifiants, sur les deux portails. --}}
                            <span id="badges-{{ $id }}">
                                @if ($scan)
                                    @if ((int) $scan->critical_count > 0)
                                        <span class="rw-badge rw-badge--alerte">{{ (int) $scan->critical_count }} CRITICAL</span>
                                    @endif
                                    @if ((int) $scan->high_count > 0)
                                        <span class="rw-badge rw-badge--attention">{{ (int) $scan->high_count }} HIGH</span>
                                    @endif
                                    @if ((int) $scan->medium_count > 0)
                                        <span class="rw-badge">{{ (int) $scan->medium_count }} MEDIUM</span>
                                    @endif
                                @endif
                            </span>
                            {{-- LE BOUTON DE SCAN EXISTE AVEC OU SANS SCAN PRECEDENT :
                                 c'est justement une machine jamais scannee qu'on
                                 veut pouvoir scanner. Le legacy le rend aussi dans
                                 les deux cas ; le portage le rendait nulle part. --}}
                            <button type="button" class="rw-bouton rw-bouton--discret"
                                    id="btn-{{ $id }}" data-rw="cve-scanner-{{ $id }}"
                                    data-machine="{{ $id }}" data-nom="{{ $m->name }}"
                                    title="{{ __('cve.scan_aide') }}">{{ __('cve.scan') }}</button>
                            @if ($scan)
                                <a class="rw-bouton rw-bouton--discret" data-rw="export-csv-{{ $id }}"
                                   href="{{ route('export-cve', ['machine_id' => $id]) }}">{{ __('cve.export_csv') }}</a>
                                <button type="button" class="rw-bouton rw-bouton--discret"
                                        data-rw="comparer-{{ $id }}" data-machine="{{ $id }}"
                                        title="{{ __('cve.comparer_aide') }}">{{ __('cve.comparer') }}</button>
                            @endif
                        </div>
                    </div>

                    {{-- LA DECISION DE SCANNER SE PREND DANS LA PAGE, et elle NOMME
                         ce qu'un scan coute : une session SSH sur la machine, neuf
                         commandes, plusieurs minutes, une ligne de plus en base — et
                         un RAPPORT PAR COURRIEL. Le legacy declenche tout cela sur un
                         simple clic, sans rien annoncer : un clic de travers sur une
                         machine de PRODUCTION suffit. Les deux parametres du scan
                         (seuil CVSS et source des donnees) vivent ICI plutot que dans
                         l'en-tete de la carte : on les choisit au moment ou on decide,
                         et la carte ne s'elargit pas (lecon E-63). --}}
                    <div class="rw-panneau-decision" id="scan-panneau-{{ $id }}" hidden>
                        <div class="rw-panneau-decision__texte">
                            <strong>{{ __('cve.scan_confirmer_titre', ['nom' => $m->name]) }}</strong>
                            <p class="rw-aide">{{ __('cve.scan_avertissement') }}</p>
                        </div>
                        <label class="rw-etiquette-champ">
                            <span class="rw-etiquette">{{ __('cve.scan_seuil') }}</span>
                            <select class="rw-saisie rw-saisie--compacte" id="scan-seuil-{{ $id }}">
                                @foreach ($seuilsProposes as $seuil)
                                    <option value="{{ $seuil }}" @selected($seuil === (float) $seuilDefaut)>{{ $seuil }}+</option>
                                @endforeach
                            </select>
                        </label>
                        <label class="rw-etiquette-champ">
                            <span class="rw-etiquette">{{ __('cve.scan_source') }}</span>
                            <select class="rw-saisie rw-saisie--compacte" id="scan-source-{{ $id }}">
                                @foreach (['fast', 'hybrid', 'precise'] as $src)
                                    <option value="{{ $src }}" @selected($src === 'hybrid')>{{ __('cve.scan_source_' . $src) }}</option>
                                @endforeach
                            </select>
                        </label>
                        <div class="rw-panneau-decision__actions">
                            <button type="button" class="rw-bouton rw-bouton--discret"
                                    data-rw="cve-scan-annuler-{{ $id }}"
                                    data-scan-annule="{{ $id }}">{{ __('cve.scan_annuler') }}</button>
                            <button type="button" class="rw-bouton rw-bouton--danger"
                                    data-rw="cve-scan-confirmer-{{ $id }}"
                                    data-scan-confirme="{{ $id }}">{{ __('cve.scan_confirmer') }}</button>
                        </div>
                    </div>

                    {{-- L'AVANCEMENT. Le flux du backend emet des evenements
                         `progress` avec un paquet courant et un total : sans zone
                         pour les rendre, un scan de plusieurs minutes n'aurait
                         aucun signe de vie. --}}
                    <div class="rw-scan-avancement" id="scan-avancement-{{ $id }}" hidden>
                        <p class="rw-aide" id="scan-etape-{{ $id }}"></p>
                        <div class="rw-jauge"><span class="rw-jauge__part" id="scan-jauge-{{ $id }}"></span></div>
                    </div>

                    {{-- Une tentative echouee plus recente que le resultat affiche : sans
                         elle, une vieille date passe pour l'etat du jour. --}}
                    @if ($echec = $echecs[$id] ?? null)
                        <p class="rw-annonce rw-annonce--attention" data-rw="cve-tentative-{{ $id }}">
                            {{ __($scan ? 'cve.tentative_echouee' : 'cve.tentative_echouee_seule', ['date' => \App\Support\Horodatage::affiche($echec->scan_date)]) }}
                        </p>
                    @endif

                    @if (! $scan)
                        <div class="rw-vide rw-vide--compact">
                            <p class="rw-vide__titre">{{ __('cve.jamais_scanne') }}</p>
                            <p class="rw-vide__texte rw-prose">{{ __('cve.jamais_scanne_aide') }}</p>
                        </div>
                        {{-- Les deux conteneurs existent MEME sans scan : la suite
                             verifie qu'ils sont vides, ce qui ne veut rien dire
                             s'ils sont absents. --}}
                        <div id="results-{{ $id }}" hidden></div>
                        <div id="results-detail-{{ $id }}" hidden></div>
                    @else
                        <p class="rw-aide" id="last-scan-{{ $id }}">
                            {{ __('cve.dernier_scan') }} : {{ \App\Support\Horodatage::affiche($scan->scan_date) }}
                            — {{ (int) $scan->packages_scanned }} {{ __('cve.paquets_scannes') }}
                            — {{ __('cve.seuil_du_scan') }} {{ $scan->min_cvss }}
                        </p>

                        {{-- LE BLOC EST REPLIE AU PREMIER RENDU, comme sur le
                             legacy : 1458 lignes deployees d'office noieraient la
                             page. Le resume reste cliquable et le dit. --}}
                        <button type="button" class="rw-repliable" id="results-{{ $id }}"
                                data-rw="deplier-{{ $id }}" data-cible="results-detail-{{ $id }}"
                                aria-expanded="false" aria-controls="results-detail-{{ $id }}">
                            <span id="cve-chevron-{{ $id }}" class="rw-repliable__chevron" aria-hidden="true">›</span>
                            <span>{{ __('cve.nb_cve', ['nombre' => $f['total']]) }}</span>
                            <span class="rw-repliable__aide">{{ __('cve.voir_details') }}</span>
                        </button>

                        {{-- L'ADRESSE DU DETAIL EST POSEE PAR LE SERVEUR, carte par carte :
                             le script ne fabrique aucune URL. Les lignes ne sont
                             plus dans la page — 85 133 findings y epuisaient les
                             128 Mo de PHP — elles arrivent a l'ouverture. --}}
                        <div id="results-detail-{{ $id }}" hidden
                             data-url-findings="{{ route('scan-cve.findings', ['machine' => $id]) }}">
                            @if ($f['total'] === 0)
                                <p class="rw-aide">{{ __('cve.aucune_cve') }}</p>
                            @else
                                <div class="rw-barre-filtres" data-machine="{{ $id }}">
                                    <span class="rw-filtre__etiquette">{{ __('cve.filtre_severite') }}</span>
                                    <button type="button" class="rw-onglet rw-onglet--actif" data-sev="ALL">
                                        {{ __('cve.filtre_tout') }} ({{ $f['total'] }})</button>
                                    @foreach ($f['severites'] as $sev => $n)
                                        <button type="button" class="rw-onglet" data-sev="{{ $sev }}">{{ $sev }} ({{ $n }})</button>
                                    @endforeach
                                    {{-- KEV n'est PAS une severite : c'est le
                                         constat qu'une faille est exploitee. Le
                                         bouton partage pourtant la barre des
                                         severites, comme sur le legacy, parce que
                                         les deux repondent a la meme question —
                                         « que dois-je regarder d'abord ? » — et
                                         qu'une seule pastille doit rester active.
                                         Il n'existe que s'il y a de quoi filtrer :
                                         un « KEV (0) » invite a un clic vide. --}}
                                    @if ($f['kev'] > 0)
                                        <button type="button" class="rw-onglet rw-onglet--kev" data-sev="KEV"
                                                title="{{ __('cve.kev_aide') }}">KEV ({{ $f['kev'] }})</button>
                                    @endif
                                </div>
                                <div class="rw-barre-filtres" data-machine="{{ $id }}">
                                    <span class="rw-filtre__etiquette">{{ __('cve.filtre_annee') }}</span>
                                    <button type="button" class="rw-onglet rw-onglet--actif" data-an="ALL">
                                        {{ __('cve.filtre_toutes') }}</button>
                                    @foreach ($f['annees'] as $an => $n)
                                        <button type="button" class="rw-onglet" data-an="{{ $an }}">{{ $an }} ({{ $n }})</button>
                                    @endforeach
                                </div>
                                <div class="rw-recherche">
                                    <label>
                                        <span class="rw-visuellement-cache">{{ __('cve.recherche') }}</span>
                                        <input type="text" class="rw-saisie rw-saisie--compacte" data-machine="{{ $id }}"
                                               placeholder="{{ __('cve.recherche') }}">
                                    </label>
                                </div>

                                {{-- LE TRI SE DIT. Un HIGH place au-dessus d'un
                                     CRITICAL ressemble a un defaut tant que la
                                     page n'explique pas pourquoi : ce qui est
                                     REELLEMENT exploite passe devant ce qui est
                                     grave en theorie. Le legacy applique ce tri
                                     sans jamais l'annoncer. --}}
                                <div class="rw-cve-priorite-barre">
                                    <p class="rw-aide rw-cve-priorite-note">{{ __('cve.tri_explication') }}</p>
                                    {{-- LA RE-PRIORISATION EST DESTRUCTRICE : elle
                                         reecrit les six colonnes d'enrichissement
                                         de TOUS les findings du scan, sans retour
                                         en arriere. Le bouton n'agit donc pas : il
                                         ouvre une decision EN LIGNE qui nomme la
                                         consequence, selon la convention du
                                         portage (jamais de boite native). --}}
                                    <button type="button" class="rw-bouton rw-bouton--discret"
                                            id="reprio-btn-{{ $id }}" data-rw="cve-reprioriser-{{ $id }}"
                                            data-machine="{{ $id }}" data-total="{{ $f['total'] }}"
                                            title="{{ __('cve.reprio_aide') }}">↻ {{ __('cve.reprio') }}</button>
                                </div>
                                <div class="rw-panneau-decision" id="reprio-panneau-{{ $id }}" hidden>
                                    <div class="rw-panneau-decision__texte">
                                        <strong>{{ __('cve.reprio_confirmer_titre') }}</strong>
                                        <p class="rw-aide">{{ __('cve.reprio_avertissement', ['nombre' => $f['total']]) }}</p>
                                    </div>
                                    <div class="rw-panneau-decision__actions">
                                        <button type="button" class="rw-bouton rw-bouton--discret"
                                                data-rw="cve-reprio-annuler-{{ $id }}"
                                                data-reprio-annule="{{ $id }}">{{ __('cve.reprio_annuler') }}</button>
                                        <button type="button" class="rw-bouton rw-bouton--danger"
                                                data-rw="cve-reprio-confirmer-{{ $id }}"
                                                data-reprio-confirme="{{ $id }}">{{ __('cve.reprio_confirmer') }}</button>
                                    </div>
                                </div>

                                {{-- L'EN-TETE EST RENDU ICI, UNE FOIS, ET TRADUIT.
                                     Cote legacy il est fabrique par le script en
                                     six colonnes, alors que trois de ses quatre
                                     generateurs de lignes n'en produisent que
                                     cinq : le tableau se desaligne des qu'on le
                                     pagine ou qu'on le filtre (E-49). Ici le
                                     script ne remplit QUE le corps, par un seul
                                     generateur. --}}
                                <div class="rw-tableau-cadre">
                                    <table class="rw-tableau">
                                        <thead>
                                            <tr>
                                                <th class="rw-cve-id">{{ __('cve.col_cve') }}</th>
                                                <th>{{ __('cve.col_paquet') }}</th>
                                                <th class="rw-colonne-secondaire">{{ __('cve.col_version') }}</th>
                                                <th>{{ __('cve.col_severite') }}</th>
                                                <th class="rw-colonne-secondaire rw-cve-resume">{{ __('cve.col_resume') }}</th>
                                                <th>{{ __('cve.col_suivi') }}</th>
                                            </tr>
                                        </thead>
                                        <tbody id="findings-body-{{ $id }}"></tbody>
                                    </table>
                                </div>

                                {{-- Compteur et bouton PRESENTS MEME sous 50 CVE :
                                     le legacy ne les cree que s'il existe une page
                                     suivante, alors que la recherche et les
                                     filtres s'en servent toujours. Le bouton se
                                     cache quand il n'y a plus rien a charger, il
                                     ne disparait pas du DOM. --}}
                                <div class="rw-pagination">
                                    <span class="rw-aide" id="findings-count-{{ $id }}"></span>
                                    <button type="button" class="rw-bouton rw-bouton--discret"
                                            id="load-more-{{ $id }}" hidden>{{ __('cve.voir_plus') }}</button>
                                </div>
                            @endif
                        </div>

                        {{-- Le panneau de comparaison s'ouvre EN LIGNE, sous la
                             machine concernee : aucune boite native dans le
                             portage — elle recouvre la ligne sur laquelle on
                             decide, ne se style pas, et bloque Puppeteer. --}}
                        <div class="rw-panneau-decision" id="comparaison-{{ $id }}" hidden
                             data-rw="panneau-comparaison-{{ $id }}"></div>
                    @endif
                </article>
            @endforeach
        </section>
    @endif

    {{-- Les libelles partent EN DONNEES, pas en HTML fabrique : le script rend par
         `textContent`, et une valeur qui contient des caracteres de balisage reste
         du texte. Cote legacy tout passe par `innerHTML` (E-50).
         @json sur UNE SEULE ligne : multiligne, il casse le PHP compile.
         Les FINDINGS et leur suivi n'y sont plus : ils arrivent par page, avec la
         ligne qu'ils peignent. `peut_ticket` voyage avec les libelles du suivi :
         le script en a besoin pour desactiver le bouton, pas pour decider —
         c'est le backend qui refuse. --}}
    <script id="suivi-libelles" type="application/json">@json($libellesSuivi + ['peut_ticket' => $peutTicket])</script>
    <script id="cve-libelles" type="application/json">@json($libelles)</script>
    @if ($peutPlanifier)
        <script id="planif-libelles" type="application/json">@json($libellesPlanif)</script>
    @endif
    @if ($peutBlanchir)
        <script id="lb-libelles" type="application/json">@json($libellesListeBlanche)</script>
    @endif
    <script src="/js/scan-cve.js?v={{ @filemtime(public_path('js/scan-cve.js')) ?: '0' }}"></script>
    @if ($peutPlanifier)
        <script src="/js/planification-cve.js?v={{ @filemtime(public_path('js/planification-cve.js')) ?: '0' }}"></script>
    @endif
    @if ($peutBlanchir)
        <script src="/js/liste-blanche-cve.js?v={{ @filemtime(public_path('js/liste-blanche-cve.js')) ?: '0' }}"></script>
    @endif
@endsection
