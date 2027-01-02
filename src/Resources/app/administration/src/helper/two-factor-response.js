/**
 * Reading the error answers of the MuckiAdmin2FA server side.
 *
 * - Password grant: HTTP 401 {error: "mucki_2fa_required", challenge, expires_in, methods, preferred_method,
 *   setup_required, remember_device_days} (flat body in 6.6, next to "errors" in 6.7).
 * - Lockout: HTTP 429 {error: "mucki_2fa_locked", retry_after} (+ header Retry-After). Any other 429 (core rate
 *   limiter) is no 2FA lock: the challenge stays valid, the user may retry shortly.
 * - Grant mucki_2fa: HTTP 400 invalid_grant; the hint names a dead challenge (expired, consumed, exhausted,
 *   invalid), an empty hint means a wrong code. 6.6 only sends errors[0] (detail = hint).
 * - Setup route: HTTP 401 with errors[0].code "MUCKI_ADMIN_2FA__CHALLENGE_<REASON>".
 * - 401 e-mail fields (stage 2): email_hint (string|null) always; only after an automatic send email_sent,
 *   email_resend_in and (when not sent) email_error "send_failed" | "throttled".
 * - Code mail routes (/challenge/email, /me/email*): 429 errors[0].code "MUCKI_ADMIN_2FA__EMAIL_THROTTLED" with
 *   errors[0].meta.retry_after (0 = no further mail for this challenge), 503 "MUCKI_ADMIN_2FA__EMAIL_FAILED".
 */
export const ERROR_REQUIRED = 'mucki_2fa_required';
export const ERROR_LOCKED = 'mucki_2fa_locked';

const CHALLENGE_REASONS = ['expired', 'consumed', 'exhausted', 'invalid'];
const SETUP_CHALLENGE_CODE_PREFIX = 'MUCKI_ADMIN_2FA__CHALLENGE_';
const LEAGUE_INVALID_GRANT_CODE = '10';
const EMAIL_THROTTLED_CODE = 'MUCKI_ADMIN_2FA__EMAIL_THROTTLED';
const EMAIL_FAILED_CODE = 'MUCKI_ADMIN_2FA__EMAIL_FAILED';
const EMAIL_ERRORS = ['send_failed', 'throttled'];

function responseOf(error) {
    return error && typeof error === 'object' && error.response ? error.response : null;
}

function bodyOf(error) {
    const data = responseOf(error)?.data;

    return data && typeof data === 'object' ? data : {};
}

function firstError(body) {
    const errors = Array.isArray(body.errors) ? body.errors : [body.errors];

    return errors[0] && typeof errors[0] === 'object' ? errors[0] : {};
}

function positiveNumber(value) {
    const number = Number(value);

    return Number.isFinite(number) && number > 0 ? number : 0;
}

export function twoFactorErrorType(error) {
    const body = bodyOf(error);

    return body.error === ERROR_REQUIRED || body.error === ERROR_LOCKED ? body.error : null;
}

export function readChallenge(error, username) {
    const body = bodyOf(error);
    const methods = Array.isArray(body.methods) ? body.methods.filter((method) => typeof method === 'string') : [];

    return {
        challenge: typeof body.challenge === 'string' ? body.challenge : '',
        // A login challenge may offer no method (undecryptable e-mail binding): the step then asks for a recovery
        // code. A setup challenge always offers at least TOTP.
        methods: methods.length > 0 || body.setup_required !== true ? methods : ['totp'],
        preferredMethod: typeof body.preferred_method === 'string' ? body.preferred_method : null,
        setupRequired: body.setup_required === true,
        rememberDeviceDays: Math.floor(positiveNumber(body.remember_device_days)),
        expiresIn: positiveNumber(body.expires_in),
        username: String(username ?? '').trim(),
        ...readEmailFields(body),
    };
}

/**
 * emailSent is null when the server did not send automatically (nothing to show yet).
 */
function readEmailFields(body) {
    const hint = typeof body.email_hint === 'string' && body.email_hint !== '' ? body.email_hint : null;
    if (typeof body.email_sent !== 'boolean') {
        return { emailHint: hint, emailSent: null, emailResendIn: 0, emailError: null };
    }

    return {
        emailHint: hint,
        emailSent: body.email_sent,
        emailResendIn: Math.ceil(positiveNumber(body.email_resend_in)),
        emailError: EMAIL_ERRORS.includes(body.email_error) ? body.email_error : null,
    };
}

export function retryAfterMinutes(error) {
    const response = responseOf(error);
    const headers = response?.headers ?? {};
    const header = typeof headers.get === 'function' ? headers.get('retry-after') : headers['retry-after'];
    const seconds = positiveNumber(bodyOf(error).retry_after) || positiveNumber(header) || 60;

    return Math.max(1, Math.ceil(seconds / 60));
}

/**
 * @returns {{type: 'locked'|'throttled'|'invalidCode'|'challenge'|'general', reason?: string, minutes?: number}}
 */
export function classifyExchangeError(error) {
    const response = responseOf(error);
    const body = bodyOf(error);
    if (!response) {
        return { type: 'general' };
    }

    if (body.error === ERROR_LOCKED) {
        return { type: 'locked', minutes: retryAfterMinutes(error) };
    }

    if (response.status === 429) {
        return { type: 'throttled' };
    }

    const first = firstError(body);
    const isInvalidGrant = body.error === 'invalid_grant' || String(first.code ?? '') === LEAGUE_INVALID_GRANT_CODE;
    if (response.status !== 400 || !isInvalidGrant) {
        return { type: 'general' };
    }

    const hint = String(body.hint ?? first.detail ?? '');

    return CHALLENGE_REASONS.includes(hint) ? { type: 'challenge', reason: hint } : { type: 'invalidCode' };
}

/**
 * @returns {{type: 'challenge'|'general', reason?: string}}
 */
export function classifySetupError(error) {
    const code = String(firstError(bodyOf(error)).code ?? '');
    if (!code.startsWith(SETUP_CHALLENGE_CODE_PREFIX)) {
        return { type: 'general' };
    }

    const reason = code.slice(SETUP_CHALLENGE_CODE_PREFIX.length).toLowerCase();

    return { type: 'challenge', reason: CHALLENGE_REASONS.includes(reason) ? reason : 'invalid' };
}

/**
 * Error of a code mail request (/challenge/email or the profile e-mail routes).
 * "exhausted": throttled with retry_after 0, no further mail for this challenge (log in / start again).
 *
 * @returns {{type: 'throttled'|'exhausted'|'failed'|'challenge'|'general', retryAfter?: number, reason?: string,
 *     code?: string}}
 */
export function classifyEmailSendError(error) {
    const first = firstError(bodyOf(error));
    const code = String(first.code ?? '');

    if (code === EMAIL_THROTTLED_CODE) {
        const retryAfter = Math.ceil(positiveNumber(first.meta?.retry_after));

        return retryAfter > 0 ? { type: 'throttled', retryAfter } : { type: 'exhausted' };
    }
    if (code === EMAIL_FAILED_CODE || responseOf(error)?.status === 503) {
        return { type: 'failed' };
    }
    if (code.startsWith(SETUP_CHALLENGE_CODE_PREFIX)) {
        return classifySetupError(error);
    }

    return { type: 'general', code };
}
