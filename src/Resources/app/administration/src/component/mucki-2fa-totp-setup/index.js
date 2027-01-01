import template from './mucki-2fa-totp-setup.html.twig';
import './mucki-2fa-totp-setup.scss';
import ensureSnippets from '../../snippet';
import applyCodeInputAttributes from '../../helper/code-input-attributes';

const TOTP_CODE = /^\d{6}$/;
const COPIED_FEEDBACK_MS = 2000;

/**
 * Presentational TOTP setup: QR code, plain secret (grouped, copyable) and the code field.
 * Reused by the forced setup in the login and by the profile (Task 12).
 *
 * The QR code is the server-rendered SVG (bacon/bacon-qr-code). It is shown as <img src="data:image/svg+xml,...">,
 * never via v-html: an SVG inside <img> cannot run scripts or reach the page.
 *
 * Props: setup {secret, svg, uri}, mode "login" (forced setup, default) or "profile" (self-service: other intro
 * and button text). Emits "submit" with the 6-digit code.
 */
export default {
    template,

    emits: ['submit'],

    props: {
        setup: {
            type: Object,
            required: true,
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
            secretCopied: false,
            copyTimer: null,
        };
    },

    computed: {
        descriptionText() {
            return this.mode === 'profile'
                ? this.$t('mucki-admin-2fa.totpSetup.descriptionProfile')
                : this.$t('mucki-admin-2fa.totpSetup.description');
        },

        submitText() {
            return this.mode === 'profile'
                ? this.$t('mucki-admin-2fa.totpSetup.buttonConfirmProfile')
                : this.$t('mucki-admin-2fa.totpSetup.buttonConfirm');
        },

        qrCodeSource() {
            const svg = typeof this.setup?.svg === 'string' ? this.setup.svg.trim() : '';
            if (!svg.startsWith('<') || !svg.includes('<svg')) {
                return null;
            }

            return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
        },

        plainSecret() {
            return String(this.setup?.secret ?? '').replace(/\s+/g, '');
        },

        groupedSecret() {
            return (this.plainSecret.match(/.{1,4}/g) ?? []).join(' ');
        },

        otpauthUri() {
            const uri = String(this.setup?.uri ?? '');

            return uri.startsWith('otpauth://') ? uri : null;
        },

        normalisedCode() {
            return this.code.replace(/\s+/g, '');
        },

        canSubmit() {
            return !this.isLoading && TOTP_CODE.test(this.normalisedCode);
        },
    },

    created() {
        ensureSnippets(this);
    },

    mounted() {
        this.focusCode();
    },

    beforeUnmount() {
        window.clearTimeout(this.copyTimer);
    },

    methods: {
        onCodeInput(value) {
            this.code = String(value ?? '');
        },

        onSubmit() {
            if (!this.canSubmit) {
                return;
            }

            this.$emit('submit', this.normalisedCode);
        },

        onCopySecret() {
            if (!navigator.clipboard?.writeText) {
                return Promise.resolve();
            }

            return navigator.clipboard.writeText(this.plainSecret).then(() => {
                this.secretCopied = true;
                window.clearTimeout(this.copyTimer);
                this.copyTimer = window.setTimeout(() => {
                    this.secretCopied = false;
                }, COPIED_FEEDBACK_MS);
            }).catch(() => {
                this.secretCopied = false;
            });
        },

        clearAndFocus() {
            this.code = '';
            this.focusCode();
        },

        focusCode() {
            this.$nextTick(() => {
                const input = this.$el?.querySelector?.('.mucki-2fa-totp-setup__code input');
                applyCodeInputAttributes(input, 'one-time-code');
                input?.focus();
            });
        },
    },
};
