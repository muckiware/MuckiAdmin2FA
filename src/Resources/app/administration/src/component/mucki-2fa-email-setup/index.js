import template from './mucki-2fa-email-setup.html.twig';
import './mucki-2fa-email-setup.scss';
import ensureSnippets from '../../snippet';
import applyCodeInputAttributes from '../../helper/code-input-attributes';
import { startResendCountdown, stopResendCountdown } from '../../helper/resend-countdown';

const EMAIL_CODE = /^\d{6}$/;

/**
 * Presentational e-mail setup: send button with resend countdown, the code field and the submit button.
 * Used by the forced setup in the login (mode "login") and by the profile (mode "profile", also for the
 * re-confirmation after an address change).
 *
 * The parent sends the mails: "send" asks for a (new) code; the parent answers by replacing sendState
 * ({sent: bool, resendIn: seconds}) - every new object restarts the countdown - or by setting sendError.
 * Emits "submit" with the 6-digit code. The code only lives in this component's state.
 */
export default {
    template,

    emits: ['send', 'submit'],

    props: {
        emailHint: {
            type: String,
            required: false,
            default: null,
        },

        sendState: {
            type: Object,
            required: false,
            default: () => ({ sent: false, resendIn: 0 }),
        },

        isSending: {
            type: Boolean,
            required: false,
            default: false,
        },

        sendError: {
            type: String,
            required: false,
            default: '',
        },

        isLoading: {
            type: Boolean,
            required: false,
            default: false,
        },

        errorMessage: {
            type: String,
            required: false,
            default: '',
        },

        mode: {
            type: String,
            required: false,
            default: 'login',
            validator: (value) => ['login', 'profile'].includes(value),
        },
    },

    data() {
        return {
            code: '',
            resendRemaining: 0,
            resendTimer: null,
        };
    },

    computed: {
        hint() {
            return this.emailHint || this.$t('mucki-admin-2fa.emailSetup.unknownAddress');
        },

        descriptionText() {
            const key = this.mode === 'profile' ? 'descriptionProfile' : 'description';

            return this.$t(`mucki-admin-2fa.emailSetup.${key}`, { hint: this.hint });
        },

        isSent() {
            return this.sendState?.sent === true;
        },

        sendButtonText() {
            return this.isSent
                ? this.$t('mucki-admin-2fa.email.buttonResend')
                : this.$t('mucki-admin-2fa.email.buttonSend');
        },

        canSend() {
            return !this.isSending && !this.isLoading && this.resendRemaining === 0;
        },

        submitText() {
            return this.mode === 'profile'
                ? this.$t('mucki-admin-2fa.totpSetup.buttonConfirmProfile')
                : this.$t('mucki-admin-2fa.totpSetup.buttonConfirm');
        },

        normalisedCode() {
            return this.code.replace(/\s+/g, '');
        },

        canSubmit() {
            return this.isSent && !this.isLoading && EMAIL_CODE.test(this.normalisedCode);
        },
    },

    watch: {
        sendState(state) {
            startResendCountdown(this, state?.resendIn);
            if (state?.sent === true) {
                this.focusCode();
            }
        },
    },

    created() {
        ensureSnippets(this);
        startResendCountdown(this, this.sendState?.resendIn);
    },

    mounted() {
        this.focusCode();
    },

    beforeUnmount() {
        stopResendCountdown(this);
    },

    methods: {
        onSend() {
            if (!this.canSend) {
                return;
            }

            this.$emit('send');
        },

        onCodeInput(value) {
            this.code = String(value ?? '');
        },

        onSubmit() {
            if (!this.canSubmit) {
                return;
            }

            this.$emit('submit', this.normalisedCode);
        },

        clearAndFocus() {
            this.code = '';
            this.focusCode();
        },

        focusCode() {
            this.$nextTick(() => {
                const input = this.$el?.querySelector?.('.mucki-2fa-email-setup__code input');
                applyCodeInputAttributes(input, 'one-time-code');
                if (this.isSent) {
                    input?.focus();
                }
            });
        },
    },
};
