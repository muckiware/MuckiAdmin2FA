/**
 * Pure helpers for the profile tab and the post-login hint. They only read the answer of
 * GET /_action/mucki-admin-2fa/me: {policy, configured, methods, recoveryRemaining, inGrace, graceEndsAt,
 * setupRequired, exempt}.
 */
export const POLICY_OFF = 'off';
export const POLICY_OPTIONAL = 'optional';
export const POLICY_REQUIRED = 'required';

export const STATE_EXEMPT = 'exempt';
export const STATE_ACTIVE = 'active';
export const STATE_SETUP_REQUIRED = 'setupRequired';
export const STATE_GRACE = 'grace';
export const STATE_NOT_CONFIGURED = 'notConfigured';

/**
 * State of the status card. Exempt wins: for a service account the password grant never asks for a factor,
 * even if methods exist.
 */
export function statusState(status) {
    if (!status || typeof status !== 'object') {
        return STATE_NOT_CONFIGURED;
    }
    if (status.exempt === true) {
        return STATE_EXEMPT;
    }
    if (status.configured === true) {
        return STATE_ACTIVE;
    }
    if (status.setupRequired === true) {
        return STATE_SETUP_REQUIRED;
    }
    if (status.inGrace === true) {
        return STATE_GRACE;
    }

    return STATE_NOT_CONFIGURED;
}

/**
 * Which hint (if any) to show once per session after the login: "optional" for policy optional without a
 * method, "grace" while the setup period runs. Never for policy off, exempt or configured users.
 */
export function hintKind(status) {
    if (!status || typeof status !== 'object' || status.exempt === true || status.configured === true) {
        return null;
    }
    if (status.policy === POLICY_REQUIRED && status.inGrace === true) {
        return 'grace';
    }
    if (status.policy === POLICY_OPTIONAL) {
        return 'optional';
    }

    return null;
}

/**
 * Error code of a Shopware API error answer ({errors: [{code}]}), or null.
 */
export function apiErrorCode(error) {
    const errors = error?.response?.data?.errors;
    const first = Array.isArray(errors) ? errors[0] : null;

    return first && typeof first.code === 'string' ? first.code : null;
}

/**
 * Date (and time) in the admin's locale and time zone, via the core date formatter. Empty for missing or
 * invalid values; never throws.
 */
export function formatDate(value) {
    if (!value) {
        return '';
    }

    try {
        return Shopware.Utils.format.date(value) || '';
    } catch {
        return '';
    }
}
