import { readDeviceToken } from '../helper/device-token-storage';

/**
 * Request interceptor on the administration's http client, only for POST <admin api>/oauth/token
 * (same origin) with grant_type=password:
 * - appends mucki_2fa_device when a remembered-device token is stored for the username,
 * - for scope "user-verified" (password confirmation of a logged-in admin) sends the current bearer token,
 *   so that the server accepts the password alone (spec 5.2). An existing Authorization header wins.
 * The device token is never sent anywhere else.
 */
const TOKEN_PATH = '/oauth/token';
const USER_VERIFIED_SCOPE = 'user-verified';
const ABSOLUTE_URL = /^[a-z][a-z\d+\-.]*:\/\//i;

function apiPathname() {
    const apiPath = Shopware.Context.api.apiPath || '/api';

    return new URL(apiPath, window.location.href).pathname.replace(/\/+$/, '');
}

function requestUrl(config, defaultBaseUrl) {
    const url = String(config.url ?? '');
    if (ABSOLUTE_URL.test(url)) {
        return new URL(url);
    }

    const base = String(config.baseURL ?? defaultBaseUrl ?? '').replace(/\/+$/, '');

    return new URL(`${base}/${url.replace(/^\/+/, '')}`, window.location.href);
}

export function isAdminTokenRequest(config, defaultBaseUrl) {
    try {
        if (String(config.method ?? '').toLowerCase() !== 'post') {
            return false;
        }

        const target = requestUrl(config, defaultBaseUrl);

        return target.origin === window.location.origin && target.pathname === `${apiPathname()}${TOKEN_PATH}`;
    } catch {
        return false;
    }
}

function readBody(data) {
    if (data && typeof data === 'object' && !(data instanceof FormData) && !(data instanceof URLSearchParams)) {
        return { body: data, asString: false };
    }

    if (typeof data !== 'string') {
        return null;
    }

    try {
        const body = JSON.parse(data);

        return body && typeof body === 'object' ? { body, asString: true } : null;
    } catch {
        return null;
    }
}

function scopesOf(body) {
    // 6.6 sends "scopes" (core typo) for the login, 6.7/master "scope"; both may be a string or a list.
    return ['scope', 'scopes'].flatMap((key) => {
        const value = body[key];
        if (Array.isArray(value)) {
            return value.map(String);
        }

        return typeof value === 'string' ? value.split(/\s+/) : [];
    });
}

function hasAuthorization(headers) {
    if (!headers) {
        return false;
    }

    if (typeof headers.has === 'function') {
        return headers.has('Authorization');
    }

    return Boolean(headers.Authorization || headers.authorization);
}

function setAuthorization(config, token) {
    config.headers = config.headers ?? {};
    if (typeof config.headers.set === 'function') {
        config.headers.set('Authorization', `Bearer ${token}`);
        return;
    }

    config.headers.Authorization = `Bearer ${token}`;
}

function appendDeviceToken(config, parsed) {
    const token = readDeviceToken(parsed.body.username);
    if (!token) {
        return;
    }

    const body = { ...parsed.body, mucki_2fa_device: token };
    config.data = parsed.asString ? JSON.stringify(body) : body;
}

export function createTokenRequestInterceptor(loginService, httpClient) {
    return (config) => {
        try {
            if (!isAdminTokenRequest(config, httpClient?.defaults?.baseURL)) {
                return config;
            }

            const parsed = readBody(config.data);
            if (!parsed || parsed.body.grant_type !== 'password') {
                return config;
            }

            appendDeviceToken(config, parsed);

            const token = scopesOf(parsed.body).includes(USER_VERIFIED_SCOPE) ? loginService.getToken() : null;
            if (token && !hasAuthorization(config.headers)) {
                setAuthorization(config, token);
            }
        } catch {
            // Never break a login request because of the 2FA additions.
        }

        return config;
    };
}

/**
 * The decorator fires on the first access to loginService (startBootProcess); the login loader makes sure the
 * bundle runs before that. Neither Shopware.Context nor the init container is touched at module top level.
 */
export default function installTokenRequestInterceptor() {
    Shopware.Application.addServiceProviderDecorator('loginService', (loginService) => {
        const httpClient = Shopware.Application.getContainer('init').httpClient;
        httpClient.interceptors.request.use(createTokenRequestInterceptor(loginService, httpClient));

        return loginService;
    });
}
