import template from './sw-users-permissions-user-listing.html.twig';
import './sw-users-permissions-user-listing.scss';
import { pageIds, statusMap, userState } from '../../helper/user-status';
import methodTypeLabel from '../../helper/method-type';

/**
 * 2FA badge next to the user name in the user listing (block sw_settings_user_list_column_username_content).
 *
 * Exactly one GET /users/status per loaded page: after the core getList() (search, paging, sorting, delete all go
 * through it) resolved, with the ids of the page in this.user. A newer getList() makes older answers stale.
 * A failing status call only means no badges (silent).
 */
export default {
    template,

    inject: ['muckiAdmin2faApiService'],

    data() {
        return {
            muckiAdmin2faStatus: {},
            muckiAdmin2faRequest: 0,
        };
    },

    methods: {
        getList() {
            this.muckiAdmin2faRequest += 1;
            const request = this.muckiAdmin2faRequest;
            this.muckiAdmin2faStatus = {};

            return Promise.resolve(this.$super('getList')).then((result) => {
                this.muckiAdmin2faLoadStatus(request);

                return result;
            });
        },

        muckiAdmin2faLoadStatus(request) {
            const ids = pageIds(this.user);
            if (ids.length === 0 || request !== this.muckiAdmin2faRequest) {
                return Promise.resolve();
            }

            return this.muckiAdmin2faApiService.usersStatus(ids).then((response) => {
                if (request === this.muckiAdmin2faRequest) {
                    this.muckiAdmin2faStatus = statusMap(response);
                }
            }).catch(() => {
                // No badges; the listing itself keeps working.
            });
        },

        muckiAdmin2faState(item) {
            const id = typeof item?.id === 'string' ? item.id.toLowerCase() : '';

            return id ? userState(this.muckiAdmin2faStatus[id]) : null;
        },

        muckiAdmin2faBadgeClass(item) {
            return `mucki-2fa-badge--${this.muckiAdmin2faState(item)}`;
        },

        muckiAdmin2faBadgeText(item, suffix) {
            const state = this.muckiAdmin2faState(item);

            return state ? this.$t(`mucki-admin-2fa.userAdmin.badge.${state}${suffix}`) : '';
        },

        /**
         * Tooltip: state text plus the labels of the usable method types, e.g. "… (Authenticator-App, E-Mail-Code)".
         */
        muckiAdmin2faBadgeTitle(item) {
            const title = this.muckiAdmin2faBadgeText(item, 'Title');
            const id = typeof item?.id === 'string' ? item.id.toLowerCase() : '';
            const types = Array.isArray(this.muckiAdmin2faStatus[id]?.types) ? this.muckiAdmin2faStatus[id].types : [];
            const labels = types.map((type) => methodTypeLabel(this, type));

            return labels.length > 0 ? `${title} (${labels.join(', ')})` : title;
        },
    },
};
