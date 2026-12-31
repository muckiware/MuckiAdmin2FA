/**
 * Remembered-device tokens of MuckiAdmin2FA, one per username, in localStorage
 * (key "mucki-admin-2fa-device:<username>", username trimmed and lowercased).
 * The token is only ever sent with the password grant of the admin API (see init/token-request-interceptor.js).
 */
export const DEVICE_STORAGE_PREFIX = 'mucki-admin-2fa-device:';

export function deviceStorageKey(username) {
    return DEVICE_STORAGE_PREFIX + String(username ?? '').trim().toLowerCase();
}

function hasUsername(username) {
    return String(username ?? '').trim() !== '';
}

export function readDeviceToken(username) {
    if (!hasUsername(username)) {
        return null;
    }

    try {
        const token = window.localStorage.getItem(deviceStorageKey(username));

        return token === '' ? null : token;
    } catch {
        return null;
    }
}

export function storeDeviceToken(username, token) {
    if (!hasUsername(username) || typeof token !== 'string' || token === '') {
        return;
    }

    try {
        window.localStorage.setItem(deviceStorageKey(username), token);
    } catch {
        // Storage full or disabled: the next login simply asks for the code again.
    }
}

export function removeDeviceToken(username) {
    if (!hasUsername(username)) {
        return;
    }

    try {
        window.localStorage.removeItem(deviceStorageKey(username));
    } catch {
        // Nothing to clean up.
    }
}
