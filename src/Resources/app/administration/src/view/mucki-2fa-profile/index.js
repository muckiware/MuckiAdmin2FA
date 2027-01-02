import template from './mucki-2fa-profile.html.twig';
import './mucki-2fa-profile.scss';
import ensureSnippets from '../../snippet';
import {
    METHOD_EMAIL,
    POLICY_OFF,
    POLICY_REQUIRED,
    STATE_ACTIVE,
    STATE_EXEMPT,
    STATE_GRACE,
    STATE_SETUP_REQUIRED,
    apiErrorCode,
    emailMethodOf,
    emailSetupAllowed,
    formatDate,
    isMethodUsable,
    statusState,
} from '../../helper/profile-status';
import { enrolmentText } from '../../helper/enrolment';
import { classifyEmailSendError } from '../../helper/two-factor-response';
import methodTypeLabel from '../../helper/method-type';

const { Mixin } = Shopware;

const CODE_INVALID_CODE = 'MUCKI_ADMIN_2FA__INVALID_CODE';
const CODE_USER_VERIFICATION_REQUIRED = 'MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED';
const CODE_METHOD_NOT_ALLOWED = 'MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED';
const CODE_INVALID_INPUT = 'MUCKI_ADMIN_2FA__INVALID_INPUT';
const EMAIL_SNIPPET = 'mucki-admin-2fa.profile.email';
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
 * E-mail: "add" (emailSetupAllowed and no e-mail method) and "re-confirm" (the e-mail method became unusable because
 * the address changed) both start with POST /me/email, which sends the first code; the server replaces the
 * unusable method once the new one is sent.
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
            emailSetup: null,
            emailMode: 'add',
            emailSendState: { sent: false, resendIn: 0 },
            emailSending: false,
            emailSendError: '',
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

        /**
         * The method to remove is the last usable one: no other usable method remains (an e-mail method disabled by
         * an address change does not count for the login).
         */
        isLastMethod() {
            const id = this.methodToRemove?.id;

            return !this.methods2fa.some((method) => method.id !== id && isMethodUsable(method));
        },

        /**
         * Other methods remain, but none of them is usable: the server keeps recovery codes and devices then.
         */
        keepsUnusableMethods() {
            const id = this.methodToRemove?.id;

            return this.methods2fa.some((method) => method.id !== id);
        },

        emailMethod() {
            return emailMethodOf(this.status);
        },

        canAddEmail() {
            return emailSetupAllowed(this.status) && !this.emailMethod;
        },

        canReconfirmEmail() {
            return emailSetupAllowed(this.status) && Boolean(this.emailMethod) && !isMethodUsable(this.emailMethod);
        },

        addModalTitle() {
            if (this.modalStep === 'codes') {
                return this.$t('mucki-admin-2fa.profile.recovery.modalTitle');
            }
            if (this.modalStep === 'email') {
                return this.$t(this.emailMode === 'reconfirm' ? `${EMAIL_SNIPPET}.reconfirmTitle` : `${EMAIL_SNIPPET}.addTitle`);
            }

            return this.$t('mucki-admin-2fa.profile.methods.addTitle');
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
            if (method?.name) {
                return method.name;
            }

            return method?.type === METHOD_EMAIL
                ? this.$t(`${EMAIL_SNIPPET}.defaultName`)
                : this.$t('mucki-admin-2fa.profile.methods.defaultName');
        },

        methodTypeLabel(method) {
            return methodTypeLabel(this, method?.type);
        },

        isUsable(method) {
            return isMethodUsable(method);
        },

        removeText(method) {
            const key = method?.type === METHOD_EMAIL
                ? 'mucki-admin-2fa.profile.methods.removeTextEmail'
                : 'mucki-admin-2fa.profile.methods.removeText';

            return this.$t(key, { name: this.methodLabel(method) });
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
            this.emailSetup = null;
            this.emailSendState = { sent: false, resendIn: 0 };
            this.emailSending = false;
            this.emailSendError = '';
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
            const added = this.modalStep === 'email'
                ? `${EMAIL_SNIPPET}.notificationAdded`
                : 'mucki-admin-2fa.profile.methods.notificationAdded';
            this.setup = null;
            this.emailSetup = null;
            this.verifiedToken = null;
            this.createNotificationSuccess({ message: this.$t(added) });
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
                window.setTimeout(() => (this.$refs.totpSetup ?? this.$refs.emailSetup)?.clearAndFocus?.(), 0);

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

        // ---- e-mail method ---------------------------------------------------------------------------------

        onAddEmail() {
            this.requireVerification(() => this.startEmailSetup('add'));
        },

        onReconfirmEmail() {
            this.requireVerification(() => this.startEmailSetup('reconfirm'));
        },

        startEmailSetup(mode) {
            this.busy = true;

            return this.muckiAdmin2faApiService.startEmail(this.verifiedToken).then((response) => {
                this.emailMode = mode;
                this.emailSetup = { methodId: response?.methodId, emailHint: response?.emailHint || null };
                this.emailSendState = { sent: true, resendIn: Number(response?.resendIn ?? 0) };
                this.emailSendError = '';
                this.setupError = '';
                this.modalStep = 'email';
            }).catch((error) => {
                this.endSequence();
                this.notifyEmailStartError(error);
            }).finally(() => {
                this.busy = false;
            });
        },

        notifyEmailStartError(error) {
            const result = classifyEmailSendError(error);
            if (result.type === 'general' && result.code === CODE_METHOD_NOT_ALLOWED) {
                this.createNotificationError({ message: this.$t(`${EMAIL_SNIPPET}.errorNotAllowed`) });
                this.loadAll();

                return;
            }
            if (result.type === 'general') {
                this.handleActionError(error);

                return;
            }

            const message = result.type === 'throttled'
                ? this.$t(`${EMAIL_SNIPPET}.errorThrottledStart`, { seconds: result.retryAfter })
                : this.emailSendErrorText(result);
            this.createNotificationError({ message });
        },

        emailSendErrorText(result) {
            const keys = { throttled: 'errorThrottled', exhausted: 'errorExhausted', failed: 'errorFailed' };

            return this.$t(`${EMAIL_SNIPPET}.${keys[result.type] ?? 'errorFailed'}`);
        },

        onResendEmail() {
            if (this.emailSending || !this.emailSetup?.methodId) {
                return Promise.resolve();
            }
            this.emailSending = true;
            this.emailSendError = '';

            return this.muckiAdmin2faApiService.resendEmail(this.emailSetup.methodId, this.verifiedToken)
                .then((response) => {
                    this.emailSendState = { sent: true, resendIn: Number(response?.resendIn ?? 0) };
                })
                .catch((error) => this.onResendFailed(error))
                .finally(() => {
                    this.emailSending = false;
                });
        },

        onResendFailed(error) {
            const result = classifyEmailSendError(error);
            if (result.type === 'throttled') {
                this.emailSendState = { sent: true, resendIn: result.retryAfter };
            }
            if (result.type !== 'general') {
                this.emailSendError = this.emailSendErrorText(result);

                return;
            }
            if (result.code === CODE_INVALID_INPUT) {
                this.emailSendError = this.$t(`${EMAIL_SNIPPET}.errorExpired`);

                return;
            }

            this.closeAddModal(true);
            this.handleActionError(error);
        },

        onConfirmEmail(code) {
            if (this.busy || !this.emailSetup?.methodId) {
                return Promise.resolve();
            }
            this.busy = true;
            this.setupError = '';

            return this.muckiAdmin2faApiService.confirmEmail(this.emailSetup.methodId, code, this.verifiedToken)
                .then((response) => this.onSetupConfirmed(response))
                .catch((error) => this.onSetupFailed(error))
                .finally(() => {
                    this.busy = false;
                });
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
