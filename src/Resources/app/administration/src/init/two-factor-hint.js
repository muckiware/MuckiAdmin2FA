import ensureSnippets from '../snippet';
import { formatDate, hintKind } from '../helper/profile-status';
import { PROFILE_ROUTE_NAME } from '../extension/sw-profile-index/route';

export const HINT_SESSION_KEY = 'mucki-admin-2fa-hint-shown';

function alreadyShown() {
    try {
        return window.sessionStorage.getItem(HINT_SESSION_KEY) === '1';
    } catch {
        // No sessionStorage (privacy mode): better no hint than one on every page load.
        return true;
    }
}

function markShown() {
    try {
        window.sessionStorage.setItem(HINT_SESSION_KEY, '1');
    } catch {
        // see alreadyShown()
    }
}

function hintMessage(vm, kind, status) {
    if (kind === 'grace') {
        const date = formatDate(status.graceEndsAt);

        return date
            ? vm.$t('mucki-admin-2fa.hint.messageGrace', { date })
            : vm.$t('mucki-admin-2fa.hint.messageGraceNoDate');
    }

    return vm.$t('mucki-admin-2fa.hint.messageOptional');
}

/**
 * 6.7/master: pinia store "notification"; 6.6: Vuex module "notification".
 */
function notificationStore() {
    try {
        const store = Shopware.Store?.get?.('notification');

        return store && typeof store.createNotification === 'function' ? store : null;
    } catch {
        // 6.6: the pinia wrapper exists, but "notification" is still a Vuex module.
        return null;
    }
}

function createNotification(notification) {
    const store = notificationStore();
    if (store) {
        return store.createNotification(notification);
    }

    return Shopware.State.dispatch('notification/createNotification', notification);
}

/**
 * Post-login hint "protect your account with 2FA" / "2FA is mandatory from {date}".
 *
 * Trigger: called from the sw-admin-menu override (extension/sw-admin-menu). sw-admin-menu is rendered by
 * sw-desktop only, i.e. after the boot with a logged-in user and never on the login or inactivity page; its
 * createdComponent() is also where the core fires loginService.notifyOnLoginListener() (6.6, 6.7, master).
 * This covers a fresh login and a reload with a still valid session (new tab: new sessionStorage).
 *
 * Shown at most once per browser session (sessionStorage), only for policy optional without method or during
 * the grace period; never for policy off, exempt or configured users. The flag is set before the request, so a
 * failing me() does not retry on every menu render. Errors are swallowed: the hint must never break the admin.
 */
export default function showTwoFactorHint(vm) {
    if (alreadyShown()) {
        return Promise.resolve(false);
    }
    markShown();

    return Promise.resolve().then(() => {
        const api = Shopware.Service('muckiAdmin2faApiService');

        return api ? api.me() : null;
    }).then((status) => {
        const kind = hintKind(status);
        if (!kind) {
            return false;
        }

        ensureSnippets(vm);
        createNotification({
            variant: 'info',
            title: vm.$t('mucki-admin-2fa.hint.title'),
            message: hintMessage(vm, kind, status),
            actions: [{
                label: vm.$t('mucki-admin-2fa.hint.action'),
                route: { name: PROFILE_ROUTE_NAME },
            }],
        });

        return true;
    }).catch(() => false);
}

/**
 * A logout ends the "session" of the hint: the next login (possibly another user in the same tab) checks again.
 * Registered through a loginService decorator, like the token interceptor (fires on first use, also on the
 * login page; nothing else is touched at top level).
 */
export function installHintReset() {
    Shopware.Application.addServiceProviderDecorator('loginService', (service) => {
        if (typeof service?.addOnLogoutListener === 'function') {
            service.addOnLogoutListener(() => {
                try {
                    window.sessionStorage.removeItem(HINT_SESSION_KEY);
                } catch {
                    // see alreadyShown()
                }
            });
        }

        return service;
    });
}
