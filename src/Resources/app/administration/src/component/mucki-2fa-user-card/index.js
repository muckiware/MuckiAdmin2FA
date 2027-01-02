import template from './mucki-2fa-user-card.html.twig';
import './mucki-2fa-user-card.scss';
import ensureSnippets from '../../snippet';
import { PRIVILEGE_EXEMPT, PRIVILEGE_RESET } from '../../acl';
import { apiErrorCode } from '../../helper/profile-status';
import { enrolmentText } from '../../helper/enrolment';
import methodTypeLabel from '../../helper/method-type';
import { USER_STATE_ACTIVE, USER_STATE_EXEMPT, USER_STATE_GRACE, statusMap, userState } from '../../helper/user-status';

const { Mixin } = Shopware;

const ERROR_SNIPPETS = {
    MUCKI_ADMIN_2FA__SELF_FORBIDDEN: 'errorSelf',
    MUCKI_ADMIN_2FA__ADMIN_TARGET_FORBIDDEN: 'errorAdminTarget',
    MUCKI_ADMIN_2FA__NOT_FOUND: 'errorNotFound',
};
const HTTP_FORBIDDEN = 403;
const CODE_USER_VERIFICATION_REQUIRED = 'MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED';

/**
 * Card "Two-factor authentication" in the user detail (sw-users-permissions-user-detail).
 *
 * Shows the target's status (GET /users/status with the one id) and offers reset and the service account flag.
 * With the reset privilege the status also carries lastEnrolment ({at, via, ip}), shown as "last set up".
 * The buttons follow the server rules (privilege, not on yourself, an administrator target only for
 * administrators); the server stays the authority, its 403/404 answers end up in an error notification.
 * The exempt state only changes after the server confirmed it.
 *
 * Reset and the service account flag (on and off) need a password confirmation: the core sw-verify-user-modal
 * answers "verified" with a context whose authToken.access has scope user-verified. Order: confirm modal first,
 * it closes, then the verify modal opens (never two modals at once); "remove exempt" has no confirm modal and
 * verifies directly. The token lives only in the closure of the one call and is dropped afterwards; cancelling
 * the verify modal changes nothing.
 */
export default {
    template,

    inject: ['acl', 'muckiAdmin2faApiService'],

    mixins: [Mixin.getByName('notification')],

    props: {
        userId: {
            type: String,
            required: true,
        },
        targetIsAdmin: {
            type: Boolean,
            required: false,
            default: false,
        },
        currentUserId: {
            type: String,
            required: false,
            default: null,
        },
    },

    data() {
        return {
            isLoading: true,
            loadFailed: false,
            status: null,
            busy: false,
            showResetModal: false,
            showExemptModal: false,
            showVerifyModal: false,
            pendingAction: null,
        };
    },

    computed: {
        isSelf() {
            return Boolean(this.currentUserId) && this.currentUserId.toLowerCase() === this.userId.toLowerCase();
        },

        mayAdministrate() {
            if (!this.currentUserId || this.isSelf) {
                return false;
            }

            return !this.targetIsAdmin || this.acl.isAdmin();
        },

        hasAnyPrivilege() {
            return this.acl.can(PRIVILEGE_RESET) || this.acl.can(PRIVILEGE_EXEMPT);
        },

        canReset() {
            return this.mayAdministrate && this.acl.can(PRIVILEGE_RESET);
        },

        canExempt() {
            return this.mayAdministrate && this.acl.can(PRIVILEGE_EXEMPT);
        },

        restrictionHint() {
            if (!this.currentUserId || !this.hasAnyPrivilege || this.mayAdministrate) {
                return '';
            }

            return this.isSelf
                ? this.$t('mucki-admin-2fa.userAdmin.hintSelf')
                : this.$t('mucki-admin-2fa.userAdmin.hintAdminTarget');
        },

        state() {
            return userState(this.status);
        },

        isExempt() {
            return this.state === USER_STATE_EXEMPT;
        },

        statusTitle() {
            return this.state ? this.$t(`mucki-admin-2fa.userAdmin.status.${this.state}`) : '';
        },

        statusDescription() {
            return this.state ? this.$t(`mucki-admin-2fa.userAdmin.status.${this.state}Description`) : '';
        },

        /**
         * Only present when the caller has mucki_admin_2fa.reset (the server omits lastEnrolment otherwise).
         */
        lastEnrolmentText() {
            const entry = this.status?.lastEnrolment;
            if (!entry || typeof entry !== 'object') {
                return '';
            }

            return enrolmentText(
                this,
                entry,
                'mucki-admin-2fa.userAdmin.lastEnrolment',
                'mucki-admin-2fa.userAdmin.lastEnrolmentDateOnly',
            );
        },

        /**
         * Labels of the usable method types (status.types), e.g. "Authenticator-App, E-Mail-Code".
         */
        methodTypesText() {
            const types = Array.isArray(this.status?.types) ? this.status.types : [];

            return types
                .map((type) => methodTypeLabel(this, type))
                .join(', ');
        },

        statusVariant() {
            return {
                [USER_STATE_ACTIVE]: 'positive',
                [USER_STATE_EXEMPT]: 'neutral',
                [USER_STATE_GRACE]: 'attention',
            }[this.state] ?? 'info';
        },
    },

    watch: {
        userId() {
            this.loadStatus();
        },
    },

    created() {
        ensureSnippets(this);
        this.loadStatus();
    },

    methods: {
        loadStatus() {
            const id = this.userId.toLowerCase();
            this.isLoading = true;
            this.loadFailed = false;

            return this.muckiAdmin2faApiService.usersStatus([id]).then((response) => {
                if (id !== this.userId.toLowerCase()) {
                    return;
                }
                this.status = statusMap(response)[id] ?? null;
                this.loadFailed = this.status === null;
            }).catch(() => {
                this.status = null;
                this.loadFailed = true;
            }).finally(() => {
                this.isLoading = false;
            });
        },

        onReset() {
            this.showResetModal = true;
        },

        onCancelReset() {
            this.showResetModal = false;
        },

        onConfirmReset() {
            this.showResetModal = false;
            this.requireVerification((token) => this.runAction(
                () => this.muckiAdmin2faApiService.resetUser(this.userId, token),
                'mucki-admin-2fa.userAdmin.resetSuccess',
            ));
        },

        onSetExempt() {
            this.showExemptModal = true;
        },

        onCancelExempt() {
            this.showExemptModal = false;
        },

        onConfirmExempt() {
            this.showExemptModal = false;
            this.requireVerification((token) => this.changeExempt(true, token));
        },

        onRemoveExempt() {
            this.requireVerification((token) => this.changeExempt(false, token));
        },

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

            // Not returned: an error here must not end up in the modal's "wrong password" catch.
            action(token);
        },

        onVerifyClose() {
            // Cancel (or wrong password): drop the pending action, nothing changes.
            this.showVerifyModal = false;
            this.pendingAction = null;
        },

        changeExempt(exempt, token) {
            return this.runAction(
                () => this.muckiAdmin2faApiService.setExempt(this.userId, exempt, token).then(() => {
                    this.status = { ...(this.status ?? {}), exempt };
                }),
                exempt ? 'mucki-admin-2fa.userAdmin.exemptSetSuccess' : 'mucki-admin-2fa.userAdmin.exemptRemovedSuccess',
            );
        },

        runAction(action, successKey) {
            if (this.busy) {
                return Promise.resolve();
            }
            this.busy = true;

            return action().then(() => {
                this.createNotificationSuccess({ message: this.$t(successKey) });

                return this.loadStatus();
            }).catch((error) => {
                this.createNotificationError({ message: this.errorMessage(error) });
            }).finally(() => {
                this.busy = false;
            });
        },

        errorMessage(error) {
            if (apiErrorCode(error) === CODE_USER_VERIFICATION_REQUIRED) {
                return this.$t('mucki-admin-2fa.userAdmin.errorVerification');
            }
            const key = ERROR_SNIPPETS[apiErrorCode(error)]
                ?? (error?.response?.status === HTTP_FORBIDDEN ? 'errorForbidden' : 'errorGeneral');

            return this.$t(`mucki-admin-2fa.userAdmin.${key}`);
        },
    },
};
