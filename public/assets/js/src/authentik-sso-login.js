/* global TokenManager */
/* ModuleAuthentikSSO - GPL-3.0-or-later */
(() => {
    'use strict';
    const suppressFlag = 'authentikSsoSuppressOnce';
    const endpoint = '/pbxcore/api/v3/authentik-sso';

    const messages = (payload, fallback) => payload?.messages?.error?.join(' ') || fallback;
    const cleanCallbackUrl = () => history.replaceState({}, document.title, '/admin-cabinet/session/index');
    const showError = (message) => {
        document.querySelectorAll('.message.ajax').forEach((element) => element.remove());
        const box = document.createElement('div');
        box.className = 'ui negative message ajax';
        box.innerHTML = `<div class="header">Authentik login failed</div><p></p>
            <button type="button" class="ui small button">Try Authentik again</button>`;
        box.querySelector('p').textContent = message;
        box.querySelector('button').addEventListener('click', () => {
            sessionStorage.removeItem(suppressFlag);
            window.location.assign('/admin-cabinet/session/index');
        });
        document.querySelector('#login-form')?.prepend(box);
    };
    const jsonRequest = async (url, options = {}) => {
        const response = await fetch(url, { credentials: 'same-origin', ...options });
        const payload = await response.json().catch(() => ({}));
        if (!response.ok || !payload.result) {
            throw new Error(messages(payload, `Request failed (${response.status})`));
        }
        return payload.data;
    };

    const completeCallback = async (params) => {
        cleanCallbackUrl();
        const finished = await jsonRequest(`${endpoint}:finish`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ code: params.get('code'), state: params.get('state') }),
        });
        const body = new URLSearchParams({ sessionToken: finished.sessionToken, rememberMe: 'false' });
        const login = await jsonRequest('/pbxcore/api/v3/auth:login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
            body,
        });
        try {
            await jsonRequest(`${endpoint}:finalizeSession`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${login.accessToken}` },
            });
        } catch (error) {
            // Do not leave a partially created PBX session behind if the
            // confirmation request fails. The server hook also caps it.
            await fetch('/pbxcore/api/v3/auth:logout', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { Authorization: `Bearer ${login.accessToken}` },
            }).catch(() => {});
            throw error;
        }
        if (window.TokenManager && typeof TokenManager.setAccessToken === 'function') {
            TokenManager.setAccessToken(login.accessToken, login.expiresIn);
        }
        window.location.replace('/admin-cabinet/extensions/index');
    };

    const initialize = async () => {
        const params = new URLSearchParams(window.location.search);
        if (params.get('local') === '1') return;
        if (params.has('error')) {
            cleanCallbackUrl();
            sessionStorage.setItem(suppressFlag, '1');
            showError(params.get('error_description') || params.get('error') || 'Authorization was denied.');
            return;
        }
        if (params.has('code') || params.has('state')) {
            if (!params.get('code') || !params.get('state')) {
                cleanCallbackUrl();
                sessionStorage.setItem(suppressFlag, '1');
                showError('The Authentik callback was incomplete.');
                return;
            }
            try {
                await completeCallback(params);
            } catch (error) {
                sessionStorage.setItem(suppressFlag, '1');
                showError(error.message || 'Unable to complete Authentik login.');
            }
            return;
        }
        if (sessionStorage.getItem(suppressFlag) === '1') {
            sessionStorage.removeItem(suppressFlag);
            return;
        }
        try {
            const started = await jsonRequest(`${endpoint}:start`);
            window.location.replace(started.authorizationUrl);
        } catch (error) {
            sessionStorage.setItem(suppressFlag, '1');
            showError(error.message || 'Authentik is currently unavailable.');
        }
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initialize);
    else initialize();
})();
