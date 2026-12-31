import template from './mucki-2fa-recovery-codes.html.twig';
import './mucki-2fa-recovery-codes.scss';
import ensureSnippets from '../../snippet';

const COPIED_FEEDBACK_MS = 2000;
const DOWNLOAD_FILE_NAME = 'shopware-admin-recovery-codes.txt';

/**
 * Shows freshly generated recovery codes once: copy, download as .txt and the mandatory
 * "I have saved the codes" checkbox before "continue". Reused by the profile (Task 12).
 * The codes are only kept in the parent's state; nothing is stored or logged here.
 */
export default {
    template,

    emits: ['confirm'],

    props: {
        codes: {
            type: Array,
            required: true,
        },

        isLoading: {
            type: Boolean,
            required: false,
            default: false,
        },
    },

    data() {
        return {
            saved: false,
            copied: false,
            copyTimer: null,
        };
    },

    computed: {
        codesAsText() {
            return this.codes.join('\n');
        },
    },

    created() {
        ensureSnippets(this);
    },

    beforeUnmount() {
        window.clearTimeout(this.copyTimer);
    },

    methods: {
        onCopy() {
            if (!navigator.clipboard?.writeText) {
                return Promise.resolve();
            }

            return navigator.clipboard.writeText(this.codesAsText).then(() => {
                this.copied = true;
                window.clearTimeout(this.copyTimer);
                this.copyTimer = window.setTimeout(() => {
                    this.copied = false;
                }, COPIED_FEEDBACK_MS);
            }).catch(() => {
                this.copied = false;
            });
        },

        onDownload() {
            const content = `${this.$t('mucki-admin-2fa.recoveryCodes.fileHeader')}\n\n${this.codesAsText}\n`;
            const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }));
            const link = document.createElement('a');
            link.href = url;
            link.download = DOWNLOAD_FILE_NAME;
            document.body.appendChild(link);
            link.click();
            link.remove();
            window.setTimeout(() => URL.revokeObjectURL(url), 0);
        },

        onConfirm() {
            if (!this.saved || this.isLoading) {
                return;
            }

            this.$emit('confirm');
        },
    },
};
