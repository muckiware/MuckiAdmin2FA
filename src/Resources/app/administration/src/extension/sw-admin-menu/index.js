import showTwoFactorHint from '../../init/two-factor-hint';

/**
 * Trigger point of the post-login hint (see init/two-factor-hint.js). The core method keeps running unchanged;
 * the hint runs afterwards and never throws.
 */
export default {
    methods: {
        createdComponent() {
            this.$super('createdComponent');

            try {
                void showTwoFactorHint(this);
            } catch {
                // The hint is optional; the menu must render in any case.
            }
        },
    },
};
