import template from './mucki-2fa-profile.html.twig';
import './mucki-2fa-profile.scss';
import ensureSnippets from '../../snippet';
import {
    POLICY_OFF,
    POLICY_REQUIRED,
    STATE_ACTIVE,
    STATE_EXEMPT,
    STATE_GRACE,
    STATE_SETUP_REQUIRED,
    apiErrorCode,
    formatDate,
    statusState,
} from '../../helper/profile-status';
import { enrolmentText } from '../../helper/enrolment';

const { Mixin } = Shopware;

const CODE_INVALID_CODE = 'MUCKI_ADMIN_2FA__INVALID_CODE';
const CODE_USER_VERIFICATION_REQUIRED = 'MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED';
const NAME_MAX_LENGTH = 64;
const FEW_RECOVERY_CODES = 3;

/**
 * Profile tab "Two-factor authentication" (child route of sw.profile.index).
 *
 * Changes (add/remove a method, new recovery codes) need a password confirmation: the core sw-verify-user-modal
 * answers "verified" with a context whose authToken.access is a token with scope user-verified. That token is
 * kept only in this component's state for the running action sequence (setup start + confirm share it) and is
 * dropped afterwards; it is never written to a storage. Cancelling the modal ("close" without "verified") drops
 * the pending action, nothing is changed. Secret and recovery codes only live in the state while shown.
 *
 * sw-profile-index passes its own props (user, languages, ...) to every child route: inheritAttrs is off.
 */
export default {
    template,

    inheritAttrs: false,

    inject: ['muckiAdmin2faApiService'],

    mixins: [Mixin.getByName('notification')],

    data() {
        return {
            isLoading: true,
            loadFailed: false,
            status: null,
            devices: [],
            busy: false,
            showVerifyModal: false,
            pendingAction: null,
            verifiedToken: null,
            modalStep: null,
            methodName: '',
            setup: null,
            setupError: '',
            recoveryCodes: [],
            methodToRemove: null,
            showRegenerateConfirm: false,
        };
    },

    computed: {
        state() {
            return statusState(this.status);
        },

        isPolicyOff() {
            return this.status?.policy === POLICY_OFF;
        },

        isPolicyRequired() {
            return this.status?.policy === POLICY_REQUIRED;
        },

        methods2fa() {
            return Array.isArray(this.status?.methods) ? this.status.methods : [];
        },

        isConfigured() {
            return this.status?.configured === true;
        },

        recoveryRemaining() {
            return Number(this.status?.recoveryRemaining ?? 0);
        },

        fewRecoveryCodes() {
            return this.isConfigured && this.recoveryRemaining <= FEW_RECOVERY_CODES;
        },

        statusVariant() {
            return {
                [STATE_ACTIVE]: 'positive',
                [STATE_EXEMPT]: 'neutral',
                [STATE_SETUP_REQUIRED]: 'critical',
                [STATE_GRACE]: 'attention',
            }[this.state] ?? 'info';
        },

        statusTitle() {
            if (this.state === STATE_GRACE) {
                const date = formatDate(this.status?.graceEndsAt);

                return date
                    ? this.$t('mucki-admin-2fa.profile.status.grace', { date })
                    : this.$t('mucki-admin-2fa.profile.status.graceNoDate');
            }

            return this.$t(`mucki-admin-2fa.profile.status.${this.state}`);
        },

        statusDescription() {
            return this.$t(`mucki-admin-2fa.profile.status.${this.state}Description`);
        },

        isLastMethod() {
            return this.methods2fa.length <= 1;
        },


        addModalTitle() {
            return this.modalStep === 'codes'
                ? this.$t('mucki-admin-2fa.profile.recovery.modalTitle')
                : this.$t('mucki-admin-2fa.profile.methods.addTitle');
        },
    },

    created() {
        ensureSnippets(this);
        this.loadAll();
    },

    beforeUnmount() {
        this.endSequence();
    },

    methods: {
        loadAll() {
            this.isLoading = true;
            this.loadFailed = false;

            return Promise.all([
                this.muckiAdmin2faApiService.me(),
                this.muckiAdmin2faApiService.devices(),
            ]).then(([status, devices]) => {
                this.status = status;
                this.devices = Array.isArray(devices?.devices) ? devices.devices : [];
            }).catch(() => {
                this.loadFailed = true;
            }).finally(() => {
                this.isLoading = false;
            });
        },

        methodLabel(method) {
            return method?.name || this.$t('mucki-admin-2fa.profile.methods.defaultName');
        },

        methodTypeLabel(method) {
            return method?.type === 'totp'
                ? this.$t('mucki-admin-2fa.login.method.totp')
                : String(method?.type ?? '');
        },

        methodEnrolment(method) {
            return enrolmentText(
                this,
                { at: method?.confirmedAt, via: method?.confirmedVia, ip: method?.confirmedIp },
                'mucki-admin-2fa.profile.methods.enrolment',
                'mucki-admin-2fa.profile.methods.enrolmentDateOnly',
            );
        },

        dateOrNever(value) {
            return formatDate(value) || this.$t('mucki-admin-2fa.profile.never');
        },

        dateOf(value) {
            return formatDate(value);
        },

        // ---- password confirmation -------------------------------------------------------------------------

        requireVerification(action) {
            if (this.busy) {
                return;
            }
            this.pendingAction = action;
            this.showVerifyModal = true;
        },

        onVerified(context) {
            const token = context?.authToken?.access;
            const action = this.pendingAction;
            this.pendingAction = null;
            this.showVerifyModal = false;
            if (typeof token !== 'string' || token === '' || typeof action !== 'function') {
                return;
            }

            this.verifiedToken = token;
            // Not returned: an error here must not end up in the modal's "wrong password" catch.
            action();
        },

        onVerifyClose() {
            // Cancel (or wrong password): drop the pending action, nothing changes.
            this.showVerifyModal = false;
            this.pendingAction = null;
        },

        endSequence() {
            this.verifiedToken = null;
            this.setup = null;
            this.setupError = '';
            this.recoveryCodes = [];
            this.methodName = '';
            this.modalStep = null;
        },

        handleActionError(error) {
            if (apiErrorCode(error) === CODE_USER_VERIFICATION_REQUIRED) {
                this.endSequence();
                this.createNotificationError({ message: this.$t('mucki-admin-2fa.profile.errorVerification') });

                return;
            }

            this.createNotificationError({ message: this.$t('mucki-admin-2fa.profile.errorGeneral') });
        },

        // ---- add method ------------------------------------------------------------------------------------

        onAddMethod() {
            this.requireVerification(() => {
                this.methodName = '';
                this.modalStep = 'name';
            });
        },

        onMethodNameInput(value) {
            this.methodName = String(value ?? '').slice(0, NAME_MAX_LENGTH);
        },

        onStartSetup() {
            if (this.busy) {
                return Promise.resolve();
            }
            this.busy = true;

            return this.muckiAdmin2faApiService.startTotp(this.methodName, this.verifiedToken).then((setup) => {
                this.setup = setup;
                this.setupError = '';
                this.modalStep = 'setup';
            }).catch((error) => {
                this.closeAddModal(true);
                this.handleActionError(error);
            }).finally(() => {
                this.busy = false;
            });
        },

        onConfirmSetup(code) {
            if (this.busy || !this.setup?.methodId) {
                return Promise.resolve();
            }
            this.busy = true;
            this.setupError = '';

            return this.muckiAdmin2faApiService.confirmTotp(this.setup.methodId, code, this.verifiedToken)
                .then((response) => this.onSetupConfirmed(response))
                .catch((error) => this.onSetupFailed(error))
                .finally(() => {
                    this.busy = false;
                });
        },

        onSetupConfirmed(response) {
            const codes = Array.isArray(response?.recoveryCodes) ? response.recoveryCodes : [];
            this.setup = null;
            this.verifiedToken = null;
            this.createNotificationSuccess({ message: this.$t('mucki-admin-2fa.profile.methods.notificationAdded') });
            if (codes.length > 0) {
                this.recoveryCodes = codes;
                this.modalStep = 'codes';

                return;
            }

            this.closeAddModal(true);
        },

        onSetupFailed(error) {
            if (apiErrorCode(error) === CODE_INVALID_CODE) {
                this.setupError = this.$t('mucki-admin-2fa.login.errorInvalidCode');
                // The code field is disabled while busy: refocus once the request has ended.
                window.setTimeout(() => this.$refs.totpSetup?.clearAndFocus?.(), 0);

                return;
            }

            this.closeAddModal(true);
            this.handleActionError(error);
        },

        /**
         * Closes the add/codes modal and ends the sequence (drops token, secret and codes). Ignored while a
         * request of the modal runs, unless forced by the request's own result handling.
         */
        closeAddModal(force = false) {
            if (this.busy && !force) {
                return;
            }
            this.endSequence();
            this.loadAll();
        },

        // ---- remove method ---------------------------------------------------------------------------------

        onRemoveMethod(method) {
            this.methodToRemove = method;
        },

        onCancelRemove() {
            this.methodToRemove = null;
        },

        onConfirmRemove() {
            const method = this.methodToRemove;
            this.methodToRemove = null;
            if (!method?.id) {
                return;
            }

            this.requireVerification(() => this.removeMethod(method));
        },

        removeMethod(method) {
            this.busy = true;

            return this.muckiAdmin2faApiService.removeMethod(method.id, this.verifiedToken).then(() => {
                this.createNotificationSuccess({
                    message: this.$t('mucki-admin-2fa.profile.methods.notificationRemoved'),
                });
            }).catch((error) => {
                this.handleActionError(error);
            }).finally(() => {
                this.busy = false;
                this.endSequence();
                this.loadAll();
            });
        },

        // ---- recovery codes --------------------------------------------------------------------------------

        onRegenerate() {
            this.showRegenerateConfirm = true;
        },

        onCancelRegenerate() {
            this.showRegenerateConfirm = false;
        },

        onConfirmRegenerate() {
            this.showRegenerateConfirm = false;
            this.requireVerification(() => this.regenerateCodes());
        },

        regenerateCodes() {
            this.busy = true;

            return this.muckiAdmin2faApiService.regenerateRecoveryCodes(this.verifiedToken).then((response) => {
                this.verifiedToken = null;
                const codes = Array.isArray(response?.recoveryCodes) ? response.recoveryCodes : [];
                if (codes.length > 0) {
                    this.recoveryCodes = codes;
                    this.modalStep = 'codes';
                }
            }).catch((error) => {
                this.endSequence();
                this.handleActionError(error);
            }).finally(() => {
                this.busy = false;
            });
        },

        // ---- devices ---------------------------------------------------------------------------------------

        onRevokeDevice(device) {
            if (this.busy || !device?.id) {
                return Promise.resolve();
            }
            this.busy = true;

            return this.muckiAdmin2faApiService.revokeDevice(device.id).then(() => {
                this.createNotificationSuccess({
                    message: this.$t('mucki-admin-2fa.profile.devices.notificationRevoked'),
                });
            }).catch((error) => {
                this.handleActionError(error);
            }).finally(() => {
                this.busy = false;
                this.loadAll();
            });
        },
    },
};
