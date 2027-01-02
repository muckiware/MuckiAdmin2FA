/**
 * MuckiAdmin2FA administration bundle.
 *
 * The bundle runs twice per page in some setups: once through the login page loader
 * (views/administration/index.html.twig) and again through Shopware's own plugin loading (6.6 always,
 * Vite when the URLs differ). Imported modules therefore only export; everything with a side effect
 * happens below, behind the guard. At top level neither Shopware.Context nor the init container is touched
 * (6.6: "this.State.get is not a function" before Application.start()).
 *
 * Snippets (snippet/de-DE.json, snippet/en-GB.json): delivered by the server once logged in; on the login page
 * the components merge them in created() (snippet/index.js), because the registry is empty at this point.
 */
import MuckiAdmin2faApiService from './service/mucki-admin-2fa.api.service';
import installTokenRequestInterceptor from './init/token-request-interceptor';
import loginStep from './component/mucki-2fa-login-step';
import totpSetup from './component/mucki-2fa-totp-setup';
import emailSetup from './component/mucki-2fa-email-setup';
import recoveryCodes from './component/mucki-2fa-recovery-codes';
import loginOverride from './extension/sw-login-login';
import inactivityLoginOverride from './extension/sw-inactivity-login';
import profileIndexOverride from './extension/sw-profile-index';
import adminMenuOverride from './extension/sw-admin-menu';
import registerProfileRoute from './extension/sw-profile-index/route';
import profileView from './view/mucki-2fa-profile';
import { installHintReset } from './init/two-factor-hint';
import registerPrivileges from './acl';
import userCard from './component/mucki-2fa-user-card';
import userDetailOverride from './extension/sw-users-permissions-user-detail';
import userListingOverride from './extension/sw-users-permissions-user-listing';

function registerServices() {
    Shopware.Service().register('muckiAdmin2faApiService', (container) => {
        const initContainer = Shopware.Application.getContainer('init');

        return new MuckiAdmin2faApiService(initContainer.httpClient, container.loginService);
    });
}

function registerComponents() {
    Shopware.Component.register('mucki-2fa-login-step', loginStep);
    Shopware.Component.register('mucki-2fa-totp-setup', totpSetup);
    Shopware.Component.register('mucki-2fa-email-setup', emailSetup);
    Shopware.Component.register('mucki-2fa-recovery-codes', recoveryCodes);
    Shopware.Component.override('sw-login-login', loginOverride);
    Shopware.Component.override('sw-inactivity-login', inactivityLoginOverride);
    Shopware.Component.register('mucki-2fa-profile', profileView);
    Shopware.Component.override('sw-profile-index', profileIndexOverride);
    // Trigger of the post-login hint (init/two-factor-hint.js).
    Shopware.Component.override('sw-admin-menu', adminMenuOverride);
    Shopware.Component.register('mucki-2fa-user-card', userCard);
    Shopware.Component.override('sw-users-permissions-user-detail', userDetailOverride);
    Shopware.Component.override('sw-users-permissions-user-listing', userListingOverride);
}

if (!window.__muckiAdmin2faLoaded) {
    window.__muckiAdmin2faLoaded = true;

    registerServices();
    registerPrivileges();
    installTokenRequestInterceptor();
    installHintReset();
    registerComponents();
    registerProfileRoute();
}
