import template from './mucki-2fa-user-card.html.twig';
import './mucki-2fa-user-card.scss';
import ensureSnippets from '../../snippet';
import { PRIVILEGE_EXEMPT, PRIVILEGE_RESET } from '../../acl';
import { apiErrorCode } from '../../helper/profile-status';
import { USER_STATE_ACTIVE, USER_STATE_EXEMPT, USER_STATE_GRACE, statusMap, userState } from '../../helper/user-status';

const { Mixin } = Shopware;

const ERROR_SNIPPETS = {
    MUCKI_ADMIN_2FA__SELF_FORBIDDEN: 'errorSelf',
    MUCKI_ADMIN_2FA__ADMIN_TARGET_FORBIDDEN: 'errorAdminTarget',
    MUCKI_ADMIN_2FA__NOT_FOUND: 'errorNotFound',
};
const HTTP_FORBIDDEN = 403;

/**
 * Card "Two-factor authentication" in the user detail (sw-users-permissions-user-detail).
 *
 * Shows the target's status (GET /users/status with the one id) and offers reset and the service account flag.
 * The buttons follow the server rules (privilege, not on yourself, an administrator target only for
 * administrators); the server stays the authority, its 403/404 answers end up in an error notification.
 * The exempt state only changes after the server confirmed it.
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
            this.runAction(
                () => this.muckiAdmin2faApiService.resetUser(this.userId),
                'mucki-admin-2fa.userAdmin.resetSuccess',
            );
        },

        onSetExempt() {
            this.showExemptModal = true;
        },

        onCancelExempt() {
            this.showExemptModal = false;
        },

        onConfirmExempt() {
            this.showExemptModal = false;
            this.changeExempt(true);
        },

        onRemoveExempt() {
            this.changeExempt(false);
        },

        changeExempt(exempt) {
            this.runAction(
                () => this.muckiAdmin2faApiService.setExempt(this.userId, exempt).then(() => {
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
            const key = ERROR_SNIPPETS[apiErrorCode(error)]
                ?? (error?.response?.status === HTTP_FORBIDDEN ? 'errorForbidden' : 'errorGeneral');

            return this.$t(`mucki-admin-2fa.userAdmin.${key}`);
        },
    },
};
