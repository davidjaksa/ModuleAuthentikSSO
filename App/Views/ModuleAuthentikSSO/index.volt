<form method="post" autocomplete="off"
      action="{{ url('module-authentik-s-s-o/module-authentik-s-s-o/save') }}"
      class="ui large form" id="module-authentik-sso-form" role="form">
    {{ settingsForm.render('id') }}
    <input type="hidden" name="dirrty" id="dirrty">

    <div class="ui segment">
        <div class="ui toggle checkbox field">
            {{ settingsForm.render('enabled') }}
            <label>{{ t._('authentik_sso_Enable') }}</label>
        </div>

        <div class="required field">
            <label>{{ t._('authentik_sso_Issuer') }}</label>
            {{ settingsForm.render('issuer') }}
        </div>
        <div class="required field">
            <label>{{ t._('authentik_sso_ClientId') }}</label>
            {{ settingsForm.render('clientId') }}
        </div>
        <div class="field">
            <label>{{ t._('authentik_sso_ClientSecret') }}</label>
            {{ settingsForm.render('clientSecret') }}
            <div class="ui pointing label">{{ t._('authentik_sso_SecretHint') }}</div>
        </div>
        <div class="required field">
            <label>{{ t._('authentik_sso_RequiredGroup') }}</label>
            {{ settingsForm.render('requiredGroup') }}
        </div>
        <div class="required field">
            <label>{{ t._('authentik_sso_CanonicalUrl') }}</label>
            {{ settingsForm.render('canonicalUrl') }}
        </div>
        <div class="required field">
            <label>{{ t._('authentik_sso_SessionHours') }}</label>
            {{ settingsForm.render('sessionLimitHours') }}
        </div>

        <div class="ui info message">
            <div class="header">{{ t._('authentik_sso_AuthentikSetup') }}</div>
            <p><strong>{{ t._('authentik_sso_Callback') }}:</strong>
                <code id="authentik-callback-url">{{ callbackUrl }}</code></p>
            <p><strong>{{ t._('authentik_sso_LocalLogin') }}:</strong>
                <code>{{ localLoginUrl }}</code></p>
            <p><strong>{{ t._('authentik_sso_BackchannelLogout') }}:</strong>
                <code>{{ backchannelLogoutUrl }}</code></p>
        </div>

        <button type="button" class="ui basic button" id="test-authentik-discovery">
            <i class="plug icon"></i>{{ t._('authentik_sso_TestDiscovery') }}
        </button>
        <button type="button" class="ui green submit button" id="submitbutton">
            <i class="save icon"></i>Save settings
        </button>
        <div class="ui hidden message" id="authentik-test-result"></div>
    </div>

    <a class="ui labeled icon button" href="{{ url('extensions/index') }}">
        <i class="list icon"></i>{{ t._('authentik_sso_BackToList') }}
    </a>
</form>
