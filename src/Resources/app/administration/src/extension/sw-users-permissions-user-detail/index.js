import template from './sw-users-permissions-user-detail.html.twig';

/**
 * Adds the card "Two-factor authentication" at the end of the user detail (block
 * sw_settings_user_detail_content_inner, same in 6.6, 6.7 and master).
 *
 * sw-users-permissions-user-create extends this page; a user that is not saved yet has no 2FA state, so the
 * card stays hidden there. The SSO detail route of 6.7/master (sw-sso-users-permission-user-detail) is not
 * covered: SSO logins are outside the plugin (spec §2).
 */
export default {
    template,

    computed: {
        muckiAdmin2faShowCard() {
            const user = this.user;
            if (this.isLoading || !user || typeof user.id !== 'string' || user.id === '') {
                return false;
            }

            return !(typeof user.isNew === 'function' ? user.isNew() : user._isNew === true);
        },

        muckiAdmin2faCurrentUserId() {
            return typeof this.currentUser?.id === 'string' ? this.currentUser.id : null;
        },
    },
};
