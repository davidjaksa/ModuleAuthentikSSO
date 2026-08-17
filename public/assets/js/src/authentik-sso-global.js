/* ModuleAuthentikSSO - GPL-3.0-or-later */
(() => {
    'use strict';
    const flag = 'authentikSsoSuppressOnce';
    const markLogout = (url) => {
        if (String(url || '').includes('/pbxcore/api/v3/auth:logout')
            || String(url || '').includes('/session/end')) {
            sessionStorage.setItem(flag, '1');
        }
    };

    markLogout(window.location.pathname);

    if (typeof window.fetch === 'function') {
        const originalFetch = window.fetch.bind(window);
        window.fetch = (input, init) => {
            markLogout(typeof input === 'string' ? input : input?.url);
            return originalFetch(input, init);
        };
    }
    document.addEventListener('click', (event) => {
        markLogout(event.target?.closest?.('a')?.href);
    }, true);
    if (window.jQuery) {
        window.jQuery(document).ajaxSend((_event, _xhr, settings) => markLogout(settings?.url));
    }
})();
