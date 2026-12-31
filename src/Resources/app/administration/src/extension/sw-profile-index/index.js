import template from './sw-profile-index.html.twig';
import { PROFILE_ROUTE_NAME } from './route';

const SEARCH_PREFERENCES_ROUTE = 'sw.profile.index.searchPreferences';

/**
 * Adds the tab "Two-factor authentication" to the profile.
 * - sw-tabs (6.6, master, 6.7 without flag v6.8.0.0): block sw_profile_index_tabs_item_search_preferences.
 * - mt-tabs (6.7 with flag v6.8.0.0): computed profileTabs. Only 6.7 has it; computed properties are lazy and
 *   the 6.6/master template never reads it, so the $super call never runs there.
 * The tab is placed after "search preferences" in both variants.
 */
export default {
    template,

    computed: {
        muckiAdmin2faRouteName() {
            return PROFILE_ROUTE_NAME;
        },

        profileTabs() {
            const tabs = this.$super('profileTabs');
            if (!Array.isArray(tabs) || tabs.some((tab) => tab?.name === PROFILE_ROUTE_NAME)) {
                return tabs;
            }

            const tab = {
                label: this.$t('mucki-admin-2fa.profile.tabTitle'),
                name: PROFILE_ROUTE_NAME,
                onClick: () => {
                    void this.$router.push({ name: PROFILE_ROUTE_NAME });
                },
            };
            const index = tabs.findIndex((item) => item?.name === SEARCH_PREFERENCES_ROUTE);
            const result = [...tabs];
            result.splice(index >= 0 ? index + 1 : result.length, 0, tab);

            return result;
        },
    },
};
