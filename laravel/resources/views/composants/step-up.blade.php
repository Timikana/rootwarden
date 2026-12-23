{{-- Le defi de re-authentification : panneau, libelles et module partage. Le
     script de la page l'INSTALLE (`rwStepUp.installe`), il se charge donc apres.
     `$prefixe` nomme les `data-rw` ; `$aide` est une cle de `step_up`. --}}
<div class="rw-panneau-decision" data-rw="{{ $prefixe }}-panneau-stepup" hidden>
    <p class="rw-panneau-decision__texte">{{ __('step_up.panneau_titre') }}</p>
    <p class="rw-aide rw-prose">{{ __('step_up.' . ($aide ?? 'panneau_aide')) }}</p>
    <label class="rw-champ">
        <span class="rw-champ__etiquette">{{ __('step_up.panneau_code') }}</span>
        <input type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code"
               class="rw-saisie rw-saisie--code" data-rw="{{ $prefixe }}-stepup-code">
    </label>
    <div class="rw-panneau-decision__actions">
        <button type="button" class="rw-bouton rw-bouton--discret"
                data-rw="{{ $prefixe }}-stepup-annuler">{{ __('step_up.panneau_annuler') }}</button>
        <button type="button" class="rw-bouton"
                data-rw="{{ $prefixe }}-stepup-valider">{{ __('step_up.panneau_valider') }}</button>
    </div>
</div>
<script id="{{ $prefixe }}-stepup-libelles" type="application/json">@json(__('step_up'))</script>
<script src="/js/step-up.js?v={{ @filemtime(public_path('js/step-up.js')) ?: '0' }}"></script>
