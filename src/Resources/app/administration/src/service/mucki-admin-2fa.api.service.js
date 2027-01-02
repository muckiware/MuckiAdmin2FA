const ApiService = Shopware.Classes.ApiService;

const CLIENT_ID = 'administration';
const GRANT_TYPE = 'mucki_2fa';

/**
 * Admin API of MuckiAdmin2FA (routes under /api/_action/mucki-admin-2fa) and the mucki_2fa grant.
 *
 * Routes that need a password confirmation ("user-verified") take the verified access token as last argument;
 * without it the normal bearer token of the session is used.
 */
export default class MuckiAdmin2faApiService extends ApiService {
    constructor(httpClient, loginService, apiEndpoint = '_action/mucki-admin-2fa') {
        super(httpClient, loginService, apiEndpoint);
        this.name = 'muckiAdmin2faApiService';
    }

    /**
     * Second login step: exchanges challenge + code for tokens. Sent without Authorization header
     * (there is no session yet). code and remember_device are strings, as the grant expects.
     */
    exchange({ challenge, method, code, rememberDevice = false }) {
        return this.httpClient
            .post('/oauth/token', {
                grant_type: GRANT_TYPE,
                client_id: CLIENT_ID,
                challenge,
                method,
                code: String(code ?? ''),
                remember_device: rememberDevice ? '1' : '0',
            }, {
                baseURL: Shopware.Context.api.apiPath,
                headers: this.publicHeaders(),
            })
            .then((response) => response.data);
    }

    /**
     * Forced setup during the login: the setup challenge is the only permission.
     * Answers {methodId, secret, uri, svg}.
     */
    startChallengeSetup(challenge) {
        return this.postWithChallenge('challenge/totp', challenge);
    }

    /**
     * Sends an e-mail code for the login or the forced setup challenge. Answers {resend_in, email_hint}.
     */
    sendChallengeEmail(challenge) {
        return this.postWithChallenge('challenge/email', challenge);
    }

    /**
     * POST without session; the challenge is the only permission.
     */
    postWithChallenge(path, challenge) {
        // fetch instead of the http client: its refresh interceptor would answer a 401 (dead challenge)
        // with a token refresh although there is no session yet.
        const url = `${String(Shopware.Context.api.apiPath).replace(/\/+$/, '')}/${this.getApiBasePath()}/${path}`;

        return window.fetch(url, {
            method: 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: this.publicHeaders(),
            body: JSON.stringify({ challenge, client_id: CLIENT_ID }),
        }).then(async (response) => {
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                // Same shape as an axios error, so that helper/two-factor-response.js reads both.
                throw { response: { status: response.status, data, headers: response.headers } };
            }

            return data;
        });
    }

    me() {
        return this.httpClient
            .get(`${this.getApiBasePath()}/me`, { headers: this.getBasicHeaders() })
            .then((response) => ApiService.handleResponse(response));
    }

    /**
     * Starts a TOTP setup in the profile. name is the optional display name of the method (empty: none).
     * Answers {methodId, secret, uri, svg}.
     */
    startTotp(name = null, verifiedToken = null) {
        const trimmed = typeof name === 'string' ? name.trim() : '';
        const body = trimmed === '' ? {} : { name: trimmed };

        return this.httpClient
            .post(`${this.getApiBasePath()}/me/totp`, body, { headers: this.verifiedHeaders(verifiedToken) })
            .then((response) => ApiService.handleResponse(response));
    }

    confirmTotp(methodId, code, verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/me/totp/${methodId}/confirm`, { code: String(code ?? '') }, {
                headers: this.verifiedHeaders(verifiedToken),
            })
            .then((response) => ApiService.handleResponse(response));
    }

    /**
     * Starts the e-mail setup in the profile and sends the first code. Answers {methodId, emailHint, resendIn}.
     */
    startEmail(verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/me/email`, {}, { headers: this.verifiedHeaders(verifiedToken) })
            .then((response) => ApiService.handleResponse(response));
    }

    /**
     * Sends a new code for the pending e-mail method. Answers {resendIn}.
     */
    resendEmail(methodId, verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/me/email/${methodId}/resend`, {}, {
                headers: this.verifiedHeaders(verifiedToken),
            })
            .then((response) => ApiService.handleResponse(response));
    }

    /**
     * Answers {recoveryCodes} (codes for the first method, [] otherwise).
     */
    confirmEmail(methodId, code, verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/me/email/${methodId}/confirm`, { code: String(code ?? '') }, {
                headers: this.verifiedHeaders(verifiedToken),
            })
            .then((response) => ApiService.handleResponse(response));
    }

    removeMethod(methodId, verifiedToken = null) {
        return this.httpClient
            .delete(`${this.getApiBasePath()}/me/methods/${methodId}`, { headers: this.verifiedHeaders(verifiedToken) })
            .then((response) => ApiService.handleResponse(response));
    }

    regenerateRecoveryCodes(verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/me/recovery-codes`, {}, { headers: this.verifiedHeaders(verifiedToken) })
            .then((response) => ApiService.handleResponse(response));
    }

    devices() {
        return this.httpClient
            .get(`${this.getApiBasePath()}/me/devices`, { headers: this.getBasicHeaders() })
            .then((response) => ApiService.handleResponse(response));
    }

    revokeDevice(deviceId) {
        return this.httpClient
            .delete(`${this.getApiBasePath()}/me/devices/${deviceId}`, { headers: this.getBasicHeaders() })
            .then((response) => ApiService.handleResponse(response));
    }

    usersStatus(ids) {
        return this.httpClient
            .get(`${this.getApiBasePath()}/users/status`, {
                headers: this.getBasicHeaders(),
                params: { ids: Array.isArray(ids) ? ids : [] },
            })
            .then((response) => ApiService.handleResponse(response));
    }

    resetUser(userId, verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/users/${userId}/reset`, {}, { headers: this.verifiedHeaders(verifiedToken) })
            .then((response) => ApiService.handleResponse(response));
    }

    setExempt(userId, exempt, verifiedToken = null) {
        return this.httpClient
            .post(`${this.getApiBasePath()}/users/${userId}/exempt`, { exempt: Boolean(exempt) }, {
                headers: this.verifiedHeaders(verifiedToken),
            })
            .then((response) => ApiService.handleResponse(response));
    }

    publicHeaders() {
        return { Accept: 'application/json', 'Content-Type': 'application/json' };
    }

    verifiedHeaders(verifiedToken) {
        if (!verifiedToken) {
            return this.getBasicHeaders();
        }

        return this.getBasicHeaders({ Authorization: `Bearer ${verifiedToken}` });
    }
}
