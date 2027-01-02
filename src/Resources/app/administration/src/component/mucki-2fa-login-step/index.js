import template from './mucki-2fa-login-step.html.twig';
import './mucki-2fa-login-step.scss';
import ensureSnippets from '../../snippet';
import { storeDeviceToken } from '../../helper/device-token-storage';
import { classifyEmailSendError, classifyExchangeError, classifySetupError } from '../../helper/two-factor-response';
import applyCodeInputAttributes from '../../helper/code-input-attributes';
import { startResendCountdown, stopResendCountdown } from '../../helper/resend-countdown';

const SIX_DIGIT_CODE = /^\d{6}$/;
const SNIPPET = 'mucki-admin-2fa.login';
const METHOD_TOTP = 'totp';
const METHOD_EMAIL = 'email';
const SETUP_METHODS = [METHOD_TOTP, METHOD_EMAIL];

/**
 * Second login step after the password: code entry (TOTP, e-mail code or recovery code), forced setup of TOTP or
 * e-mail (challenge.setupRequired; the offered methods are challenge.methods) and the recovery code view after a
 * setup.
 *
 * E-mail: the server may already have sent a code with the password login (challenge.emailSent, only when e-mail is
 * the user's only usable method); otherwise "send" requests one via /challenge/email. The resend countdown follows
 * the server's resend_in / retry_after.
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
            view: this.initialView(),
            method: this.initialMethod(),
            code: '',
            rememberDevice: false,
            isLoading: false,
            isFinished: false,
            needsRefocus: false,
            errorMessage: '',
            fatalMessage: '',
            setup: null,
            setupMethod: this.initialSetupMethod(),
            recoveryCodes: [],
            pendingTokens: null,
            emailHint: this.challenge.emailHint ?? null,
            emailSendState: {
                sent: this.challenge.emailSent === true,
                resendIn: this.challenge.emailSent === null ? 0 : this.challenge.emailResendIn,
            },
            emailSending: false,
            emailSendError: '',
            resendRemaining: 0,
            resendTimer: null,
        };
    },

    computed: {
        codeMethods() {
            return this.challenge.methods.filter((method) => method !== 'recovery');
        },

        showMethodSelection() {
            return this.view === 'code' && this.codeMethods.length > 1;
        },

        setupMethods() {
            const methods = this.challenge.methods.filter((method) => SETUP_METHODS.includes(method));

            return methods.length > 0 ? methods : [METHOD_TOTP];
        },

        showSetupSelection() {
            return this.setupMethods.length > 1;
        },

        isEmailCode() {
            return this.view === 'code' && this.method === METHOD_EMAIL;
        },

        canSendEmail() {
            return !this.emailSending && !this.isLoading && !this.isFinished && this.resendRemaining === 0;
        },

        codeDescription() {
            if (this.view === 'recovery') {
                return this.$t(`${SNIPPET}.descriptionRecovery`);
            }
            if (this.method !== METHOD_EMAIL) {
                return this.$t(`${SNIPPET}.descriptionCode`);
            }

            const key = this.emailSendState.sent ? 'descriptionEmailSent' : 'descriptionEmail';

            return this.$t(`${SNIPPET}.${key}`, { hint: this.emailHintText });
        },

        emailHintText() {
            return this.emailHint || this.$t('mucki-admin-2fa.emailSetup.unknownAddress');
        },

        backToCodeLabel() {
            return this.method === METHOD_EMAIL
                ? this.$t(`${SNIPPET}.buttonUseEmail`)
                : this.$t(`${SNIPPET}.buttonUseAuthenticator`);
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

            if (this.view === 'recovery') {
                return this.normalisedCode.length > 0;
            }
            if (this.method === METHOD_EMAIL && !this.emailSendState.sent) {
                // No code was sent in this step: a submit would only spend one of the challenge's attempts.
                return false;
            }

            return SIX_DIGIT_CODE.test(this.normalisedCode);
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

        emailSendState(state) {
            startResendCountdown(this, state?.resendIn);
        },
    },

    created() {
        ensureSnippets(this);
        this.applyAutoSendResult();

        if (this.view === 'setup' && this.setupMethod === METHOD_TOTP) {
            this.loadSetup();
        }
    },

    mounted() {
        this.focusCodeField();
    },

    beforeUnmount() {
        stopResendCountdown(this);
    },

    methods: {
        /**
         * No offerable method (e.g. the e-mail binding cannot be decrypted after an APP_SECRET change): only a
         * recovery code (or an admin reset) gets the user in, so start with the recovery code entry.
         */
        initialView() {
            if (this.challenge.setupRequired) {
                return 'setup';
            }

            return this.challenge.methods.some((method) => method !== 'recovery') ? 'code' : 'recovery';
        },

        initialMethod() {
            const methods = this.challenge.methods.filter((method) => method !== 'recovery');
            const preferred = this.challenge.preferredMethod;

            return methods.includes(preferred) ? preferred : (methods[0] ?? METHOD_TOTP);
        },

        initialSetupMethod() {
            const methods = this.challenge.methods.filter((method) => SETUP_METHODS.includes(method));

            return methods.length === 0 || methods.includes(METHOD_TOTP) ? METHOD_TOTP : METHOD_EMAIL;
        },

        /**
         * Result of the automatic send with the password login (only for a user whose only usable method is e-mail).
         */
        applyAutoSendResult() {
            startResendCountdown(this, this.emailSendState.resendIn);
            if (this.challenge.emailError === 'send_failed') {
                this.emailSendError = this.$t(`${SNIPPET}.errorEmailFailed`);
            } else if (this.challenge.emailError === 'throttled') {
                this.emailSendError = this.$t(`${SNIPPET}.errorEmailThrottled`);
            }
        },

        loadSetup() {
            this.isLoading = true;

            return this.muckiAdmin2faApiService.startChallengeSetup(this.challenge.challenge)
                .then((setup) => {
                    this.setup = setup;
                    // The TOTP setup replaced a pending e-mail method: a code sent before no longer counts.
                    this.emailSendState = { sent: false, resendIn: this.resendRemaining };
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
            this.errorMessage = '';
            this.resetCode();
        },

        onSelectSetupMethod(method) {
            if (this.isLoading || method === this.setupMethod) {
                return;
            }
            this.setupMethod = method;
            this.errorMessage = '';
            if (method === METHOD_EMAIL) {
                // The e-mail setup is created anew: hand over the seconds still left, not the original resend_in.
                this.emailSendState = { sent: this.emailSendState.sent, resendIn: this.resendRemaining };
            }
            if (method === METHOD_TOTP && !this.setup) {
                this.loadSetup();
            }
        },

        methodLabel(method) {
            if (method !== METHOD_EMAIL) {
                return this.$t(`${SNIPPET}.method.${method}`);
            }

            return this.emailHint
                ? this.$t(`${SNIPPET}.method.email`, { hint: this.emailHint })
                : this.$t(`${SNIPPET}.method.emailNoHint`);
        },

        onSendEmail() {
            if (!this.canSendEmail) {
                return Promise.resolve();
            }
            this.emailSending = true;
            this.emailSendError = '';

            return this.muckiAdmin2faApiService.sendChallengeEmail(this.challenge.challenge)
                .then((data) => this.onEmailSent(data))
                .catch((error) => this.handleEmailSendError(error))
                .finally(() => {
                    this.emailSending = false;
                });
        },

        onEmailSent(data) {
            if (typeof data?.email_hint === 'string' && data.email_hint !== '') {
                this.emailHint = data.email_hint;
            }
            this.emailSendState = { sent: true, resendIn: Number(data?.resend_in ?? 0) };
            if (this.view === 'setup') {
                // The e-mail setup replaced the pending TOTP method of the challenge.
                this.setup = null;
            } else {
                this.focusCodeField();
            }
        },

        handleEmailSendError(error) {
            const result = classifyEmailSendError(error);

            if (result.type === 'throttled') {
                this.emailSendError = this.$t(`${SNIPPET}.errorEmailThrottled`);
                this.emailSendState = { sent: this.emailSendState.sent, resendIn: result.retryAfter };
                return;
            }
            if (result.type === 'exhausted') {
                this.fatalMessage = this.$t(`${SNIPPET}.errorEmailExhausted`);
                return;
            }
            if (result.type === 'challenge') {
                this.fatalMessage = this.challengeMessage(result.reason);
                return;
            }

            this.emailSendError = this.$t(result.type === 'failed' ? `${SNIPPET}.errorEmailFailed` : `${SNIPPET}.errorGeneral`);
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
            return this.exchange(this.setupMethod, code);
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
            const setupComponent = this.$refs.totpSetup ?? this.$refs.emailSetup;
            if (setupComponent?.clearAndFocus) {
                setupComponent.clearAndFocus();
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
