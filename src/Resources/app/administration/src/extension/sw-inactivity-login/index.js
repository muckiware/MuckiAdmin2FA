import ensureSnippets from '../../snippet';
import { ERROR_LOCKED, ERROR_REQUIRED, retryAfterMinutes, twoFactorErrorType } from '../../helper/two-factor-response';
import { RELOGIN_NOTICE_KEY } from '../sw-login-login';

/**
 * The inactivity re-login calls loginByUsername and swallows every error.
 * - mucki_2fa_required: Stage 1 sends the user to the normal login page, which runs the second step. The route
 *   the user came from is handed over the way sw-login-login's forwardLogin() expects it; the inactivity keys
 *   are consumed like the core's forwardLogin() does (lastKnownUser, sw-admin-previous-route_<hash>), the
 *   component state is reset like the core's onBackToLogin().
 * - mucki_2fa_locked: the lock message is shown in place of the password error.
 * Everything else behaves like the core method.
 */
export default {
    methods: {
        loginUserWithPassword() {
            this.isLoading = true;
            this.loginService.setRememberMe(this.rememberMe);

            return this.loginService
                .loginByUsername(this.lastKnownUser, this.password)
                .then(() => {
                    this.handleLoginSuccess();
                    this.isLoading = false;
                })
                .catch((error) => {
                    this.password = '';
                    const type = twoFactorErrorType(error);

                    if (type === ERROR_REQUIRED) {
                        this.muckiRedirectToLogin();
                        return;
                    }

                    this.passwordError = {
                        detail: type === ERROR_LOCKED ? this.muckiLockedText(error) : this.muckiPasswordErrorText(),
                    };
                    this.isLoading = false;
                });
        },

        muckiRedirectToLogin() {
            try {
                const routeKey = `sw-admin-previous-route_${this.hash}`;
                const previousRoute = window.sessionStorage.getItem(routeKey);
                if (previousRoute) {
                    window.sessionStorage.setItem('sw-admin-previous-route', previousRoute);
                }
                // As the core's forwardLogin(): the inactivity hand-over is used up.
                window.sessionStorage.removeItem(routeKey);
                window.sessionStorage.removeItem('lastKnownUser');
                window.sessionStorage.setItem(RELOGIN_NOTICE_KEY, '1');
            } catch {
                // Without sessionStorage the login page simply starts at the dashboard.
            }

            // As the core's onBackToLogin().
            this.isLoading = true;
            this.lastKnownUser = '';
            this.password = '';
            void this.$router.push({ name: 'sw.login.index' });
        },

        muckiLockedText(error) {
            ensureSnippets(this);

            return this.$t('mucki-admin-2fa.login.errorLocked', { minutes: retryAfterMinutes(error) });
        },

        muckiPasswordErrorText() {
            // 6.7/master: global.sw-inactivity-login..., 6.6: sw-inactivity-login...
            const key = 'global.sw-inactivity-login.modal.errors.password';
            const text = this.$t(key);

            return text !== key ? text : this.$t('sw-inactivity-login.modal.errors.password');
        },
    },
};
