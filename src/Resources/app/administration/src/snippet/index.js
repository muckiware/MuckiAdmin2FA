import deDE from './de-DE.json';
import enGB from './en-GB.json';

const MESSAGES = { 'de-DE': deDE, 'en-GB': enGB };
const PROBE_KEY = 'mucki-admin-2fa.login.headline';

function hasProbe(messages) {
    return Boolean(messages?.['mucki-admin-2fa']?.login?.headline);
}

/**
 * Makes the plugin snippets available, also on the login page.
 *
 * Logged in, the server's admin snippet finder delivers snippet/*.json. Unauthenticated, 6.7 and master only
 * deliver the "global" and "sw-login" namespaces, and the locale registry is only filled by the locale
 * initializer after this bundle ran - so a top-level Shopware.Locale.extend() is not possible.
 * Called from created() of the plugin components:
 * - Shopware.Locale.extend() keeps the registry complete (6.7 rewrites i18n messages from it on every extend),
 * - mergeLocaleMessage() on the running i18n instance makes the texts visible immediately (6.6 extend does not).
 */
export default function ensureSnippets(vm) {
    Object.entries(MESSAGES).forEach(([locale, messages]) => {
        try {
            const registry = Shopware.Locale.getLocaleRegistry?.();
            if (registry?.has(locale) && !hasProbe(registry.get(locale))) {
                Shopware.Locale.extend(locale, messages);
            }
        } catch {
            // Registry not available: the i18n merge below still applies.
        }

        try {
            const i18n = vm?.$i18n;
            if (i18n?.mergeLocaleMessage && !i18n.te?.(PROBE_KEY, locale)) {
                i18n.mergeLocaleMessage(locale, messages);
            }
        } catch {
            // Without i18n the snippet keys are shown; the login itself keeps working.
        }
    });
}
