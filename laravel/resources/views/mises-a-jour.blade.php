@extends('layouts.portail', ['titre' => __('maj.title')])

@section('corps')
    <div class="rw-entete-page">
        <div>
            <h1 class="rw-titre">{{ __('maj.title') }}</h1>
            <p class="rw-sous-titre rw-prose">{{ __('maj.desc') }}</p>
        </div>
        <div class="rw-entete-page__actions">
            <button class="rw-bouton rw-bouton--discret" id="refresh-list-btn" type="button"
                    data-rw="rafraichir" title="{{ __('maj.tip_refresh') }}">{{ __('maj.btn_refresh') }}</button>
        </div>
    </div>

    <div class="rw-barre-filtres">
        <label class="rw-filtre">
            <span class="rw-filtre__etiquette">{{ __('maj.f_environment') }}</span>
            <select class="rw-saisie rw-saisie--compacte" id="environment" data-rw="f-environnement">
                <option value="">{{ __('maj.tous') }}</option>
                @foreach (['PROD', 'DEV', 'TEST', 'OTHER'] as $valeur)
                    <option value="{{ $valeur }}">{{ $valeur }}</option>
                @endforeach
            </select>
        </label>

        <label class="rw-filtre">
            <span class="rw-filtre__etiquette">{{ __('maj.f_criticality') }}</span>
            <select class="rw-saisie rw-saisie--compacte" id="criticality" data-rw="f-criticite">
                <option value="">{{ __('maj.tous') }}</option>
                @foreach (['CRITIQUE', 'NON CRITIQUE'] as $valeur)
                    <option value="{{ $valeur }}">{{ $valeur }}</option>
                @endforeach
            </select>
        </label>

        <label class="rw-filtre">
            <span class="rw-filtre__etiquette">{{ __('maj.f_network') }}</span>
            <select class="rw-saisie rw-saisie--compacte" id="network-type" data-rw="f-reseau">
                <option value="">{{ __('maj.tous') }}</option>
                @foreach (['INTERNE', 'EXTERNE'] as $valeur)
                    <option value="{{ $valeur }}">{{ $valeur }}</option>
                @endforeach
            </select>
        </label>

        {{-- Etiquettes. Elles sont posees par le module `adm/`, non porte : cette
             page ne fait que les lire. Aucune etiquette au parc est un etat
             normal — le champ le DIT au lieu de proposer une liste vide. --}}
        <label class="rw-filtre">
            <span class="rw-filtre__etiquette">{{ __('maj.f_tag') }}</span>
            <select class="rw-saisie rw-saisie--compacte" id="tag-filter" data-rw="f-etiquette"
                    @if (! count($etiquettes)) disabled @endif
                    title="{{ count($etiquettes) ? __('maj.tip_tag') : __('maj.tip_tag_vide') }}">
                <option value="">{{ count($etiquettes) ? __('maj.tous') : __('maj.tag_aucune') }}</option>
                @foreach ($etiquettes as $etiquette)
                    <option value="{{ $etiquette }}">{{ $etiquette }}</option>
                @endforeach
            </select>
        </label>

        <button class="rw-bouton rw-bouton--discret" id="filter-btn" type="button"
                data-rw="filtrer">{{ __('maj.btn_filter') }}</button>
    </div>


    {{-- Actions groupees, sous-lots U3 a U6b : constat des paquets en attente,
         simulation, mises a jour de securite, mise a jour complete, reparation
         dpkg, redemarrage. Toutes portent sur la MEME selection, d'ou le
         compteur ci-dessous et un seul panneau de decision ouvert a la fois.
         La simulation EST portee depuis que la fuite du mot de passe root qui
         la retenait au legacy est corrigee (CHANGELOG v1.37.17). --}}
    <div class="rw-actions rw-actions--groupe">
        <p class="rw-actions__compteur" id="selection-count" data-rw="compteur-selection"
           data-nombre="0" role="status" aria-live="polite">{{ __('maj.selection_vide') }}</p>
        <button class="rw-bouton rw-bouton--discret" id="pending-packages-btn" type="button"
                data-rw="paquets-en-attente"
                title="{{ __('maj.tip_paquets') }}">{{ __('maj.btn_paquets') }}</button>
        <button class="rw-bouton rw-bouton--discret" id="dry-run-btn" type="button"
                data-rw="simulation"
                title="{{ __('maj.tip_simulation') }}">{{ __('maj.btn_simulation') }}</button>
        {{-- UNE SEULE ACTION PRINCIPALE. Quatre boutons pleins (deux orange, deux
             rouges) se disputaient l'attention ; les trois gestes lourds passent
             dans un menu, colores par leur texte. Chacun ouvre toujours son
             panneau de decision avec un mot a recopier. --}}
        <button class="rw-bouton" id="security-update-btn" type="button"
                data-rw="maj-securite"
                title="{{ __('maj.tip_secu_action') }}">{{ __('maj.btn_secu_action') }}</button>
        <div class="rw-menu-ligne">
            <button type="button" class="rw-bouton rw-bouton--discret rw-menu-ligne__bouton"
                    popovertarget="maj-menu-autres" aria-expanded="false"
                    data-rw="maj-menu-autres">{{ __('maj.btn_autres') }}<x-icone nom="chevron-down" /></button>
            <div class="rw-menu-ligne__liste" id="maj-menu-autres" popover="auto">
                <button class="rw-bouton rw-bouton--avertissement" id="full-update-btn" type="button"
                        data-rw="maj-complete"
                        title="{{ __('maj.tip_complete') }}">{{ __('maj.btn_complete') }}</button>
                <button class="rw-bouton rw-bouton--danger" id="dpkg-repair-btn" type="button"
                        data-rw="reparation-dpkg"
                        title="{{ __('maj.tip_dpkg') }}">{{ __('maj.btn_dpkg') }}</button>
                @if ($estAdmin)
                    <button class="rw-bouton rw-bouton--danger" id="reboot-btn" type="button"
                            data-rw="redemarrer"
                            title="{{ __('maj.tip_reboot_action') }}">{{ __('maj.btn_reboot_action') }}</button>
                @endif
            </div>
        </div>
    </div>

    {{-- Panneau de decision GENERIQUE — sous-lot U6b.
         Les deux actions qu'il sert (mise a jour complete, reparation dpkg) ont
         la meme forme : nommer les machines, dire les consequences, dire la
         reserve, exiger un mot recopie. Un seul panneau parametre plutot que
         deux de plus : U4, U5 et U6a en ont deja chacun le leur, et les
         multiplier n'apprendrait rien de neuf a la page. --}}
    <div class="rw-panneau-decision" id="action-panneau" data-rw="panneau-action" hidden>
        <div class="rw-panneau-decision__texte">
            <strong id="action-titre" data-rw="action-titre"></strong>
            <p class="rw-aide" id="action-machines" data-rw="action-machines"></p>
            <p class="rw-aide" id="action-consequences" data-rw="action-consequences"></p>
            <p class="rw-aide" id="action-reserve" data-rw="action-reserve"></p>
        </div>

        <label class="rw-etiquette-champ">
            <span id="action-consigne" data-rw="action-consigne"></span>
            <input type="text" class="rw-saisie rw-saisie--compacte" id="action-confirmation"
                   data-rw="action-confirmation" autocomplete="off">
        </label>

        <div class="rw-panneau-decision__actions">
            <button class="rw-bouton rw-bouton--discret" id="action-annuler" type="button"
                    data-rw="action-annuler">{{ __('maj.btn_cancel') }}</button>
            <button class="rw-bouton rw-bouton--danger" id="action-confirmer" type="button"
                    data-rw="action-confirmer" disabled></button>
        </div>
    </div>

    {{-- Mises a jour de securite — sous-lot U6a. La decision se prend en ligne,
         et le panneau DIT ce que le libelle du legacy passe sous silence : si
         apt ou dpkg tourne deja, la route les TUE et supprime leurs verrous
         avant de reparer. --}}
    <div class="rw-panneau-decision" id="secu-panneau" data-rw="panneau-securite" hidden>
        <div class="rw-panneau-decision__texte">
            <strong>{{ __('maj.secu_titre') }}</strong>
            <p class="rw-aide" id="secu-machines" data-rw="securite-machines"></p>
            <p class="rw-aide">{{ __('maj.secu_consequences') }}</p>
            <p class="rw-aide">{{ __('maj.secu_verrous') }}</p>
        </div>

        <label class="rw-etiquette-champ">
            <span id="secu-consigne" data-rw="securite-consigne"></span>
            <input type="text" class="rw-saisie rw-saisie--compacte" id="secu-confirmation"
                   data-rw="securite-confirmation" autocomplete="off">
        </label>

        <div class="rw-panneau-decision__actions">
            <button class="rw-bouton rw-bouton--discret" id="secu-annuler" type="button"
                    data-rw="securite-annuler">{{ __('maj.btn_cancel') }}</button>
            <button class="rw-bouton rw-bouton--danger" id="secu-confirmer" type="button"
                    data-rw="securite-confirmer" disabled>{{ __('maj.btn_secu_confirmer') }}</button>
        </div>
    </div>

    {{-- Redemarrage — sous-lot U5. La decision se prend EN LIGNE, sous l'action,
         et non dans deux `confirm()` natifs empiles : le legacy pose deux fois la
         MEME question, ce qui se clique deux fois par reflexe et n'empeche rien.

         Ici le bouton naît desactive et ne s'active que si le nombre de machines
         est recopie. Le panneau NOMME les machines, dit ce qui sera interrompu,
         et annonce AVANT le geste qu'un second administrateur devra valider. --}}
    <div class="rw-panneau-decision" id="reboot-panneau" data-rw="panneau-redemarrage" hidden>
        <div class="rw-panneau-decision__texte">
            <strong>{{ __('maj.reboot_titre') }}</strong>
            <p class="rw-aide" id="reboot-machines" data-rw="redemarrage-machines"></p>
            <p class="rw-aide">{{ __('maj.reboot_consequences') }}</p>
            <p class="rw-aide" id="reboot-approbation" data-rw="redemarrage-approbation">
                {{ __('maj.reboot_quatre_yeux') }}
            </p>
        </div>

        <label class="rw-etiquette-champ">
            {{ __('maj.reboot_delai') }}
            <select class="rw-saisie rw-saisie--compacte" id="reboot-delai" data-rw="redemarrage-delai">
                <option value="0">{{ __('maj.reboot_delai_0') }}</option>
                <option value="5">{{ __('maj.reboot_delai_5') }}</option>
                <option value="15">{{ __('maj.reboot_delai_15') }}</option>
                <option value="60">{{ __('maj.reboot_delai_60') }}</option>
            </select>
        </label>

        {{-- Recopier le nombre : un geste delibere, la ou deux « OK » d'affilee
             ne sont qu'un reflexe. --}}
        <label class="rw-etiquette-champ">
            <span id="reboot-consigne" data-rw="redemarrage-consigne"></span>
            <input type="text" class="rw-saisie rw-saisie--compacte" id="reboot-nombre"
                   data-rw="redemarrage-nombre" autocomplete="off" inputmode="numeric">
        </label>

        <div class="rw-panneau-decision__actions">
            <button class="rw-bouton rw-bouton--discret" id="reboot-annuler" type="button"
                    data-rw="redemarrage-annuler">{{ __('maj.btn_cancel') }}</button>
            <button class="rw-bouton rw-bouton--danger" id="reboot-confirmer" type="button"
                    data-rw="redemarrage-confirmer" disabled>{{ __('maj.btn_reboot_confirmer') }}</button>
        </div>
    </div>

    {{-- Planification — sous-lot U4. Un SEUL formulaire pour les deux natures
         (generale, securite) : les champs sont les memes, seule la route et la
         lecture de la recurrence changent. Le legacy a deux fenetres modales
         qui repetent le meme formulaire.

         `hidden` plutot qu'une classe : l'etat se lit sur la geometrie. --}}
    <form class="rw-carte rw-carte--pleine" id="schedule-form" data-rw="formulaire-planification"
          hidden data-sans-envoi>
        <h2 class="rw-sous-titre-fort" id="sched-titre" data-rw="titre-planification"></h2>
        <p class="rw-sous-titre rw-prose" id="sched-machine" data-rw="machine-planification"></p>

        {{-- Ce qui est DEJA sur la machine, lu sur la machine elle-meme : la base
             ne garde que la planification actuelle, et deux anciennes routes y
             posaient des fichiers cron que rien ne montrait. --}}
        <div class="rw-planifs-machine" data-rw="planifs-machine">
            <h3 class="rw-champ__etiquette">{{ __('maj.existantes_titre') }}</h3>
            <p class="rw-sous-titre" id="sched-existantes-etat" role="status" aria-live="polite"
               data-rw="planifs-machine-etat"></p>
            <ul class="rw-planifs-machine__liste" id="sched-existantes" data-rw="planifs-machine-liste" hidden></ul>
        </div>

        <div class="rw-grille rw-grille--compacte">
            <label class="rw-champ">
                <span class="rw-champ__etiquette">{{ __('maj.f_date') }}</span>
                <input type="date" id="sched-date" class="rw-saisie" data-rw="date">
            </label>

            <label class="rw-champ">
                <span class="rw-champ__etiquette">{{ __('maj.f_time') }}</span>
                <input type="time" id="sched-time" class="rw-saisie" data-rw="heure">
            </label>

            <label class="rw-champ">
                <span class="rw-champ__etiquette">{{ __('maj.f_repeat') }}</span>
                <select id="sched-repeat" class="rw-saisie" data-rw="recurrence">
                    <option value="none">{{ __('maj.repeat_none') }}</option>
                    <option value="daily">{{ __('maj.repeat_daily') }}</option>
                    <option value="weekly">{{ __('maj.repeat_weekly') }}</option>
                    <option value="monthly">{{ __('maj.repeat_monthly') }}</option>
                </select>
            </label>
        </div>

        {{-- CE QUE LE BACKEND VA REELLEMENT ECRIRE, avant le geste. Les quatre
             recurrences ne veulent pas dire ce que leur nom laisse croire :
             « ne pas repeter » revient chaque annee, et la planification
             generale place l'hebdomadaire le LUNDI et le mensuel le PREMIER du
             mois, quelle que soit la date choisie. --}}
        <p class="rw-apercu" id="sched-apercu" role="status" aria-live="polite"
           data-rw="apercu"></p>

        <div class="rw-actions">
            <button class="rw-bouton rw-bouton--discret rw-actions__gauche" id="sched-cancel"
                    type="button" data-rw="annuler-planification">{{ __('maj.btn_cancel') }}</button>
            {{-- `disabled` au depart comme les trois autres confirmations : le
                 script ne l'active qu'une fois la date ET l'heure choisies. --}}
            <button class="rw-bouton" id="sched-save" type="button" data-rw="enregistrer-planification"
                    title="{{ __('maj.tip_save_sched') }}" disabled>{{ __('maj.btn_save_sched') }}</button>
        </div>
    </form>

    {{-- Les identifiants et les CLASSES de colonne sont ceux du legacy
         (`server-table-body`, `.linux-version`, `.maj-secu-date`...) : le MEME
         test de caracterisation vise les deux cibles. --}}
    <div class="rw-tableau-cadre">
        <table class="rw-tableau">
            <thead>
                <tr>
                    <th>{{ __('maj.th_selection') }}</th>
                    <th>{{ __('maj.th_name') }}</th>
                    <th>{{ __('maj.th_actions') }}</th>
                    <th>{{ __('maj.th_linux') }}</th>
                    <th>{{ __('maj.th_last_check') }}</th>
                    <th>{{ __('maj.th_status') }}</th>
                    <th>{{ __('maj.th_planification') }}</th>
                    <th>{{ __('maj.th_last_reboot') }}</th>
                </tr>
            </thead>
            <tbody id="server-table-body"></tbody>
        </table>
    </div>

    <p class="rw-annonce" id="maj-annonce" role="status" aria-live="polite" data-rw="annonce"></p>

    {{-- Journal d'execution — sous-lot U2. Presentation pure : il est alimente
         par les autres sous-lots via `window.rwJournal`. Les identifiants et
         les classes sont ceux du legacy (`logs-container`, `logs`,
         `.server-log-window`, `.log-window`, `.log-line`) : le MEME test vise
         les deux cibles. --}}
    <section class="rw-journal-section" data-rw="journal">
        <div class="rw-entete-page">
            <div>
                <h2 class="rw-sous-titre-fort">{{ __('maj.journal_titre') }}</h2>
                <p class="rw-sous-titre rw-prose">{{ __('maj.journal_desc') }}</p>
            </div>
            <div class="rw-entete-page__actions">
                <button class="rw-bouton rw-bouton--discret" id="clear-logs-btn" type="button"
                        data-rw="vider-journal"
                        title="{{ __('maj.tip_vider') }}">{{ __('maj.btn_vider') }}</button>
            </div>
        </div>

        {{-- Zone GENERALE. Le legacy la rend aussi mais ne l'alimente jamais :
             `appendLog` y est defini deux fois et la seconde definition ecrase
             la premiere. Ici elle recoit vraiment les messages sans serveur. --}}
        <div class="rw-journal__general" id="logs" data-rw="journal-general"
             aria-label="{{ __('maj.journal_general') }}"></div>

        {{-- Un panneau par serveur, cree a la premiere ligne. --}}
        <div class="rw-journal__panneaux" id="logs-container" data-rw="journal-panneaux"></div>
    </section>

    {{-- Le parc est rendu par le script a partir de ces donnees : le MEME code
         sert le premier rendu et les suivants, il ne peut donc pas exister deux
         versions du tableau qui divergent. --}}
    <script id="maj-parc" type="application/json">@json($machines)</script>
    <script id="maj-admin" type="application/json">@json($estAdmin)</script>
    @php($libelles = ['non_verifie' => __('maj.non_verifie'), 'inconnu' => __('maj.inconnu'), 'en_ligne' => __('maj.en_ligne'), 'hors_ligne' => __('maj.hors_ligne'), 'aucune' => __('maj.aucune'), 'en_cours' => __('maj.en_cours'), 'btn_actions' => __('maj.btn_actions'), 'planif_execution' => __('maj.planif_execution'), 'heure_machine' => __('maj.heure_machine'), 'execution_non_relevee' => __('maj.execution_non_relevee'), 'redemarrage_requis' => __('maj.redemarrage_requis'), 'redemarrage_requis_aide' => __('maj.redemarrage_requis_aide'), 'issue_inconnue' => __('maj.issue_inconnue'), 'paquets_aucun_perime' => __('maj.paquets_aucun_perime'), 'paquets_fin_perimee' => __('maj.paquets_fin_perimee'), 'actions_pour' => __('maj.actions_pour'), 'selectionner' => __('maj.selectionner'), 'btn_version' => __('maj.btn_version'), 'tip_version' => __('maj.tip_version'), 'btn_statut' => __('maj.btn_statut'), 'tip_statut' => __('maj.tip_statut'), 'btn_reboot' => __('maj.btn_reboot'), 'tip_reboot' => __('maj.tip_reboot'), 'vide' => __('maj.vide'), 'vide_aide' => __('maj.vide_aide'), 'vide_filtre' => __('maj.vide_filtre'), 'vide_filtre_aide' => __('maj.vide_filtre_aide'), 'maj_ok' => __('maj.maj_ok'), 'filtre_ok' => __('maj.filtre_ok'), 'err_load' => __('maj.err_load'), 'err_releve' => __('maj.err_releve'), 'releve_ok' => __('maj.releve_ok'), 'selection' => __('maj.selection'), 'selection_vide' => __('maj.selection_vide'), 'aucune_selection' => __('maj.aucune_selection'), 'paquets_en_cours' => __('maj.paquets_en_cours'), 'paquets_err' => __('maj.paquets_err'), 'paquets_aucun' => __('maj.paquets_aucun'), 'paquets_aucun_reserve' => __('maj.paquets_aucun_reserve'), 'paquets_nombre' => __('maj.paquets_nombre'), 'paquets_fin' => __('maj.paquets_fin'), 'paquets_fin_partielle' => __('maj.paquets_fin_partielle'), 'btn_planifier_secu' => __('maj.btn_planifier_secu'), 'tip_planifier_secu' => __('maj.tip_planifier_secu'), 'reboot_machines' => __('maj.reboot_machines'), 'reboot_consigne' => __('maj.reboot_consigne'), 'reboot_en_cours' => __('maj.reboot_en_cours'), 'reboot_demande' => __('maj.reboot_demande'), 'reboot_attente' => __('maj.reboot_attente'), 'reboot_envoye' => __('maj.reboot_envoye'), 'reboot_fenetre' => __('maj.reboot_fenetre'), 'reboot_err' => __('maj.reboot_err'), 'reboot_fin' => __('maj.reboot_fin'), 'reboot_fin_attente' => __('maj.reboot_fin_attente'), 'reboot_fin_partielle' => __('maj.reboot_fin_partielle'), 'secu_machines' => __('maj.secu_machines'), 'secu_consigne' => __('maj.secu_consigne'), 'secu_mot' => __('maj.secu_mot'), 'flux_debut' => __('maj.flux_debut'), 'flux_fini' => __('maj.flux_fini'), 'flux_err' => __('maj.flux_err'), 'flux_fin_partielle' => __('maj.flux_fin_partielle'), 'simulation_en_cours' => __('maj.simulation_en_cours'), 'simulation_fin' => __('maj.simulation_fin'), 'secu_en_cours' => __('maj.secu_en_cours'), 'secu_fin' => __('maj.secu_fin'), 'complete_titre' => __('maj.complete_titre'), 'complete_consequences' => __('maj.complete_consequences'), 'complete_reserve' => __('maj.complete_reserve'), 'complete_mot' => __('maj.complete_mot'), 'complete_consigne' => __('maj.complete_consigne'), 'complete_bouton' => __('maj.complete_bouton'), 'complete_en_cours' => __('maj.complete_en_cours'), 'complete_fin' => __('maj.complete_fin'), 'dpkg_titre' => __('maj.dpkg_titre'), 'dpkg_consequences' => __('maj.dpkg_consequences'), 'dpkg_reserve' => __('maj.dpkg_reserve'), 'dpkg_mot' => __('maj.dpkg_mot'), 'dpkg_consigne' => __('maj.dpkg_consigne'), 'dpkg_bouton' => __('maj.dpkg_bouton'), 'dpkg_en_cours' => __('maj.dpkg_en_cours'), 'dpkg_fin' => __('maj.dpkg_fin'), 'dpkg_err' => __('maj.dpkg_err'), 'err_reseau' => __('maj.err_reseau'), 'action_machines' => __('maj.action_machines')])
    {{-- @json sur UNE SEULE ligne : multiligne, il casse le PHP compile. --}}
    <script id="maj-libelles" type="application/json">@json($libelles)</script>

    @php($planif = ['titre_secu' => __('maj.titre_secu'), 'desc_secu' => __('maj.desc_secu'), 'apercu_incomplet' => __('maj.apercu_incomplet'), 'apercu_daily' => __('maj.apercu_daily'), 'apercu_weekly' => __('maj.apercu_weekly'), 'apercu_monthly' => __('maj.apercu_monthly'), 'apercu_none' => __('maj.apercu_none'), 'sched_incomplet' => __('maj.sched_incomplet'), 'sched_en_cours' => __('maj.sched_en_cours'), 'sched_pose' => __('maj.sched_pose'), 'sched_ok' => __('maj.sched_ok'), 'sched_err' => __('maj.sched_err'), 'existantes_lecture' => __('maj.existantes_lecture'), 'existantes_aucune' => __('maj.existantes_aucune'), 'existantes_err' => __('maj.existantes_err'), 'execution_ok' => __('maj.execution_ok'), 'execution_echec' => __('maj.execution_echec'), 'execution_aucune' => __('maj.execution_aucune'), 'execution_non_suivie' => __('maj.execution_non_suivie'), 'fichiers' => ['auto_security_update_advanced' => __('maj.fichier_auto_security_update_advanced'), 'auto_update_advanced' => __('maj.fichier_auto_update_advanced'), 'auto_update' => __('maj.fichier_auto_update')], 'btn_retirer' => __('maj.btn_retirer'), 'btn_confirmer_retrait' => __('maj.btn_confirmer_retrait'), 'btn_annuler' => __('maj.btn_cancel'), 'retrait_en_cours' => __('maj.retrait_en_cours'), 'retrait_ok' => __('maj.retrait_ok'), 'retrait_err' => __('maj.retrait_err'), 'jours' => [__('maj.j_lundi'), __('maj.j_mardi'), __('maj.j_mercredi'), __('maj.j_jeudi'), __('maj.j_vendredi'), __('maj.j_samedi'), __('maj.j_dimanche')]])
    <script id="maj-planif-libelles" type="application/json">@json($planif)</script>

    @php($journal = ['suivre' => __('maj.suivre'), 'suivre_aide' => __('maj.suivre_aide'), 'vide' => __('maj.journal_vide')])
    <script id="journal-libelles" type="application/json">@json($journal)</script>

    {{-- Le journal AVANT la page : les autres sous-lots s'appuieront sur
         `window.rwJournal`, il doit exister quand ils s'initialisent. --}}
    <script src="/js/journal-execution.js?v={{ @filemtime(public_path('js/journal-execution.js')) ?: '0' }}"></script>
    <script src="/js/menu-ligne.js?v={{ @filemtime(public_path('js/menu-ligne.js')) ?: '0' }}"></script>
    <script src="/js/mises-a-jour.js?v={{ @filemtime(public_path('js/mises-a-jour.js')) ?: '0' }}"></script>
@endsection
