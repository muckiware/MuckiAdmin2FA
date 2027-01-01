import template from './sw-login-login.html.twig';
import ensureSnippets from '../../snippet';
import { removeDeviceToken } from '../../helper/device-token-storage';
import { ERROR_LOCKED, ERROR_REQUIRED, readChallenge, retryAfterMinutes, twoFactorErrorType } from '../../helper/two-factor-response';

export const RELOGIN_NOTICE_KEY = 'mucki-admin-2fa-relogin';

function consumeReloginNotice() {
    try {
        const flag = window.sessionStorage.getItem(RELOGIN_NOTICE_KEY);
        window.sessionStorage.removeItem(RELOGIN_NOTICE_KEY);

        return flag === '1';
    } catch {
        return false;
    }
}

/**
 * Second login step. handleLoginError() catches mucki_2fa_required / mucki_2fa_locked BEFORE $super:
 * the 6.6/master core handler reads data.errors and throws on the flat OAuth body.
 * Success path as determined by the spike (Task 10): setBearerAuthentication, updateLastUserActivity,
 * redirectFromLogin, handleLoginSuccess() (forward + reload).
 */
export default {
    template,

    data() {
        // In data(): runs for sure on the core component, unlike a merged lifecycle hook.
        ensureSnippets(this);

        return {
            muckiTwoFactor: null,
            muckiTwoFactorNotice: consumeReloginNotice()
                ? { variant: 'info', key: 'mucki-admin-2fa.login.noticeRelogin', params: {} }
                : null,
        };
    },

    methods: {
        handleLoginError(response) {
            const type = twoFactorErrorType(response);

            if (type === ERROR_REQUIRED) {
                this.password = '';
                this.muckiTwoFactorNotice = null;
                // The server did not accept a stored device token (revoked, expired, reset): forget it.
                removeDeviceToken(this.username);
                this.muckiTwoFactor = readChallenge(response, this.username);
                return;
            }

            if (type === ERROR_LOCKED) {
                this.password = '';
                this.muckiTwoFactorNotice = {
                    variant: 'critical',
                    key: 'mucki-admin-2fa.login.errorLocked',
                    params: { minutes: retryAfterMinutes(response) },
                };
                return;
            }

            this.$super('handleLoginError', response);
        },

        muckiOnTwoFactorAuthenticated(tokens) {
            this.loginService.setBearerAuthentication({
                access: tokens.access_token,
                refresh: tokens.refresh_token,
                expiry: tokens.expires_in,
            });
            Shopware.Service('userActivityService').updateLastUserActivity();
            window.sessionStorage.setItem('redirectFromLogin', 'true');

            return this.handleLoginSuccess();
        },

        muckiOnTwoFactorCancel() {
            this.muckiTwoFactor = null;
            this.password = '';
        },
    },
};
