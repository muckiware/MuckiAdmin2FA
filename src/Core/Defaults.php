<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2026 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Core;

final class Defaults
{
    public const DEFAULT_LOGGER_CONFIG = ['muwa', 'admin2fa'];

    public const CHALLENGE_TTL_SECONDS = 300;
    public const CHALLENGE_MAX_ATTEMPTS = 5;
    public const RECOVERY_CODE_COUNT = 10;
    public const LOCKOUT_MAX_FAILURES = 10;
    public const LOCKOUT_WINDOW_SECONDS = 900;
    public const LOCKOUT_DURATION_SECONDS = 900;
    public const TOTP_PERIOD = 30;
    public const TOTP_DIGITS = 6;
    public const TOTP_WINDOW = 1;
    public const EMAIL_CODE_TTL_SECONDS = 600;
    public const EMAIL_CODE_DIGITS = 6;
    public const EMAIL_RESEND_SECONDS = 60;
    public const EMAIL_MAX_SENDS_PER_CHALLENGE = 5;
    public const EMAIL_MAX_SENDS_PER_HOUR = 10;
    public const EMAIL_SEND_WINDOW_SECONDS = 3600;
    public const TOTP_ISSUER = 'Shopware Administration';
    /** Unconfirmed setups older than this many days are removed when a new setup starts. */
    public const PENDING_METHOD_MAX_AGE_DAYS = 1;
    /** Optional display name of a method (profile), longer names are cut. */
    public const METHOD_NAME_MAX_LENGTH = 64;

    public const OAUTH_ERROR = 'mucki_2fa_required';
    public const OAUTH_ERROR_LOCKED = 'mucki_2fa_locked';
    /** Every OAuth error of this plugin starts with this prefix (rendered by TwoFactorErrorSubscriber). */
    public const OAUTH_ERROR_PREFIX = 'mucki_2fa_';
    public const RESPONSE_DEVICE = 'mucki_2fa_device';
    public const RESPONSE_RECOVERY_CODES = 'mucki_2fa_recovery_codes';
    public const DEVICE_PARAMETER = 'mucki_2fa_device';

    /**
     * Method types that can be set up in this release; others are never offered. A passkey is never offered in a
     * forced setup at login (SetupMethodOffer), only in the profile.
     */
    public const IMPLEMENTED_METHODS = ['totp', 'email', 'passkey'];

    public const PASSKEY_GRANT_TYPE = 'mucki_passkey';
    public const PASSKEY_TICKET_TTL_SECONDS = 300;
    public const PASSKEY_TIMEOUT_SECONDS = 120;
    public const PASSKEY_MAX_PER_USER = 10;
    public const PASSKEY_PENDING_TTL_SECONDS = 300;
    public const TICKET_PURPOSE_LOGIN = 'passkey_login';
    public const TICKET_PURPOSE_VERIFY = 'passkey_verify';
    public const RESPONSE_USER = 'mucki_2fa_user';

    public const PURPOSE_LOGIN = 'login';
    public const PURPOSE_SETUP = 'setup';
    public const PURPOSE_PROFILE = 'profile';
    public const GRANT_TYPE = 'mucki_2fa';

    public const TABLE_PREFIX = 'mucki_admin_2fa_';
    public const PRIVILEGE_RESET = 'mucki_admin_2fa.reset';
    public const PRIVILEGE_EXEMPT = 'mucki_admin_2fa.exempt';

    private function __construct()
    {
    }
}
