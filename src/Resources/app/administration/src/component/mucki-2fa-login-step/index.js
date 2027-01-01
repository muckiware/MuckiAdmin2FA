import template from './mucki-2fa-login-step.html.twig';
import './mucki-2fa-login-step.scss';
import ensureSnippets from '../../snippet';
import { storeDeviceToken } from '../../helper/device-token-storage';
import { classifyExchangeError, classifySetupError } from '../../helper/two-factor-response';
import applyCodeInputAttributes from '../../helper/code-input-attributes';

const TOTP_CODE = /^\d{6}$/;
const SNIPPET = 'mucki-admin-2fa.login';

/**
 * Second login step after the password: code entry (TOTP or recovery code), forced TOTP setup
 * (challenge.setupRequired) and the recovery code view after a setup.
 *
 * Emits "authenticated" with {access_token, refresh_token, expires_in} - the parent finishes the login.
 * Emits "cancel" to go back to the password form. Secrets, codes and tokens only live in this component's state.
 */
export default {
    template,

    inject: ['muckiAdmin2faApiService'],

    emits: ['authenticated', 'cancel'],

    props: {
        challenge: {
            type: Object,
            required: true,
        },
    },

    data() {
        return {
            view: this.challenge.setupRequired ? 'setup' : 'code',
            method: this.initialMethod(),
            code: '',
            rememberDevice: false,
            isLoading: false,
            isFinished: false,
            needsRefocus: false,
            errorMessage: '',
            fatalMessage: '',
            setup: null,
            recoveryCodes: [],
            pendingTokens: null,
        };
    },

    computed: {
        codeMethods() {
            return this.challenge.methods.filter((method) => method !== 'recovery');
        },

        showMethodSelection() {
            return this.view === 'code' && this.codeMethods.length > 1;
        },

        showRememberDevice() {
            return this.challenge.rememberDeviceDays > 0;
        },

        activeMethod() {
            return this.view === 'recovery' ? 'recovery' : this.method;
        },

        normalisedCode() {
            return this.code.replace(/[\s-]+/g, '');
        },

        canSubmit() {
            if (this.isLoading || this.isFinished) {
                return false;
            }

            return this.view === 'recovery' ? this.normalisedCode.length > 0 : TOTP_CODE.test(this.normalisedCode);
        },

        headline() {
            if (this.view === 'recoveryCodes') {
                return this.$t(`${SNIPPET}.headlineRecoveryCodes`);
            }

            return this.$t(this.view === 'setup' ? `${SNIPPET}.headlineSetup` : `${SNIPPET}.headline`);
        },

        codeLabel() {
            return this.$t(this.view === 'recovery' ? `${SNIPPET}.labelRecoveryCode` : `${SNIPPET}.labelCode`);
        },
    },

    watch: {
        view() {
            this.focusCodeField();
        },
    },

    created() {
        ensureSnippets(this);

        if (this.view === 'setup') {
            this.loadSetup();
        }
    },

    mounted() {
        this.focusCodeField();
    },

    methods: {
        initialMethod() {
            const methods = this.challenge.methods.filter((method) => method !== 'recovery');
            const preferred = this.challenge.preferredMethod;

            return methods.includes(preferred) ? preferred : (methods[0] ?? 'totp');
        },

        loadSetup() {
            this.isLoading = true;

            return this.muckiAdmin2faApiService.startChallengeSetup(this.challenge.challenge)
                .then((setup) => {
                    this.setup = setup;
                })
                .catch((error) => {
                    const result = classifySetupError(error);
                    this.fatalMessage = result.type === 'challenge'
                        ? this.challengeMessage(result.reason)
                        : this.$t(`${SNIPPET}.errorSetupFailed`);
                })
                .finally(() => {
                    this.isLoading = false;
                });
        },

        onSelectMethod(method) {
            this.method = method;
            this.resetCode();
        },

        onUseRecoveryCode() {
            this.view = 'recovery';
            this.resetCode();
        },

        onUseAuthenticator() {
            this.view = 'code';
            this.resetCode();
        },

        onCodeInput(value) {
            this.code = String(value ?? '');
        },

        onSubmitCode() {
            if (!this.canSubmit) {
                return Promise.resolve();
            }

            return this.exchange(this.activeMethod, this.normalisedCode);
        },

        onSubmitSetupCode(code) {
            return this.exchange('totp', code);
        },

        exchange(method, code) {
            if (this.isLoading || this.isFinished) {
                return Promise.resolve();
            }

            this.isLoading = true;
            this.errorMessage = '';

            return this.muckiAdmin2faApiService.exchange({
                challenge: this.challenge.challenge,
                method,
                code,
                rememberDevice: this.showRememberDevice && this.rememberDevice,
            })
                .then((data) => this.complete(data))
                .catch((error) => this.handleExchangeError(error))
                .finally(() => {
                    this.isLoading = false;
                    this.refocusAfterError();
                });
        },

        complete(data) {
            storeDeviceToken(this.challenge.username, data?.mucki_2fa_device);

            const tokens = {
                access_token: data.access_token,
                refresh_token: data.refresh_token,
                expires_in: data.expires_in,
            };
            const codes = Array.isArray(data?.mucki_2fa_recovery_codes) ? data.mucki_2fa_recovery_codes : [];

            this.code = '';
            this.setup = null;
            this.isFinished = true;

            if (codes.length > 0) {
                // Shown before the login completes: handleLoginSuccess() reloads the page.
                this.recoveryCodes = codes;
                this.pendingTokens = tokens;
                this.view = 'recoveryCodes';
                return;
            }

            this.$emit('authenticated', tokens);
        },

        onRecoveryCodesConfirmed() {
            const tokens = this.pendingTokens;
            this.recoveryCodes = [];
            this.pendingTokens = null;

            this.$emit('authenticated', tokens);
        },

        handleExchangeError(error) {
            const result = classifyExchangeError(error);

            if (result.type === 'invalidCode') {
                this.errorMessage = this.$t(`${SNIPPET}.errorInvalidCode`);
                this.code = '';
                this.needsRefocus = true;
                return;
            }

            if (result.type === 'throttled') {
                // Core rate limiter, not the 2FA lock: the challenge is still valid, stay in the step.
                this.errorMessage = this.$t(`${SNIPPET}.errorThrottled`);
                return;
            }

            if (result.type === 'locked') {
                this.fatalMessage = this.$t(`${SNIPPET}.errorLocked`, { minutes: result.minutes });
                return;
            }

            if (result.type === 'challenge') {
                this.fatalMessage = this.challengeMessage(result.reason);
                return;
            }

            this.errorMessage = this.$t(`${SNIPPET}.errorGeneral`);
        },

        challengeMessage(reason) {
            const keys = {
                expired: 'errorChallengeExpired',
                exhausted: 'errorChallengeExhausted',
            };

            return this.$t(`${SNIPPET}.${keys[reason] ?? 'errorChallengeInvalid'}`);
        },

        refocusAfterError() {
            // Only after isLoading is false again: a disabled input cannot take the focus.
            if (!this.needsRefocus) {
                return;
            }

            this.needsRefocus = false;
            if (this.$refs.totpSetup?.clearAndFocus) {
                this.$refs.totpSetup.clearAndFocus();
                return;
            }

            this.focusCodeField();
        },

        resetCode() {
            this.code = '';
            this.focusCodeField();
        },

        focusCodeField() {
            this.$nextTick(() => {
                const input = this.$el?.querySelector?.('.mucki-2fa-login-step__code input');
                applyCodeInputAttributes(input, this.view === 'recovery' ? 'off' : 'one-time-code');
                input?.focus();
            });
        },

        onBackToLogin() {
            this.code = '';
            this.setup = null;
            this.$emit('cancel');
        },
    },
};
