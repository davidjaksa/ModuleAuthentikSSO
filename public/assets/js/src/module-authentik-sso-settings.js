/* global Config, Form, PbxApi */
/* ModuleAuthentikSSO - GPL-3.0-or-later */
(() => {
    'use strict';
    const button = $('#test-authentik-discovery');
    const result = $('#authentik-test-result');
    const form = $('#module-authentik-sso-form');

    $('.ui.checkbox').checkbox();

    Form.$formObj = form;
    Form.$submitButton = $('#submitbutton');
    Form.url = `${globalRootUrl}module-authentik-s-s-o/module-authentik-s-s-o/save`;
    Form.cbBeforeSendForm = (settings) => {
        const request = settings;
        request.data = form.form('get values');
        form.find('.checkbox').each((index, element) => {
            const input = $(element).find('input');
            request.data[input.attr('id')] = $(element).checkbox('is checked') ? '1' : '0';
        });
        return request;
    };
    Form.initialize();

    button.on('click', () => {
        button.addClass('loading disabled');
        result.removeClass('hidden positive negative').empty();
        $.api({
            url: `${Config.pbxUrl}/pbxcore/api/modules/ModuleAuthentikSSO/test-discovery`,
            on: 'now',
            method: 'POST',
            beforeSend(settings) {
                settings.data.issuer = $('#issuer').val();
                return settings;
            },
            successTest: PbxApi.successTest,
            onSuccess(response) {
                result.addClass('positive').text(`Connected to ${response.data.issuer} (${response.data.signingKeys} RSA signing key(s)).`);
            },
            onFailure(response) {
                result.addClass('negative').text(response?.messages?.error?.join(' ') || 'Discovery test failed.');
            },
            onComplete() {
                button.removeClass('loading disabled');
            },
        });
    });
})();
