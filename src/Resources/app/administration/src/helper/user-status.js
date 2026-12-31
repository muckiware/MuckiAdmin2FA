/**
 * State of another user's second factor, from one entry of GET /users/status ({configured, exempt, inGrace}).
 * Exempt wins over active (the password grant never asks an exempt user for a second factor).
 */
export const USER_STATE_EXEMPT = 'exempt';
export const USER_STATE_ACTIVE = 'active';
export const USER_STATE_GRACE = 'grace';
export const USER_STATE_MISSING = 'missing';

export const MAX_STATUS_IDS = 100;

export function userState(entry) {
    if (!entry || typeof entry !== 'object') {
        return null;
    }
    if (entry.exempt === true) {
        return USER_STATE_EXEMPT;
    }
    if (entry.configured === true) {
        return USER_STATE_ACTIVE;
    }

    return entry.inGrace === true ? USER_STATE_GRACE : USER_STATE_MISSING;
}

/**
 * The users map of a /users/status answer, keyed by lower case id; an empty object for anything else.
 */
export function statusMap(response) {
    const users = response?.users;
    if (!users || typeof users !== 'object' || Array.isArray(users)) {
        return {};
    }

    return Object.fromEntries(Object.entries(users).map(([id, entry]) => [id.toLowerCase(), entry]));
}

/**
 * Distinct ids of a loaded page (EntityCollection or array), at most MAX_STATUS_IDS (the route's limit; the
 * core pagination offers at most 100 per page).
 */
export function pageIds(items) {
    const ids = Array.from(items ?? [])
        .map((item) => (typeof item?.id === 'string' ? item.id.toLowerCase() : null))
        .filter(Boolean);

    return [...new Set(ids)].slice(0, MAX_STATUS_IDS);
}
