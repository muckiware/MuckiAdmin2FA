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
namespace MuckiAdmin2FA\OAuth;


use League\OAuth2\Server\Exception\OAuthServerException;
use MuckiAdmin2FA\Core\Defaults;

/**
 * OAuth error (HTTP 429, error "mucki_2fa_locked"): the user is locked after too many failed second factors.
 * Body: {error, error_description, retry_after}; TwoFactorErrorSubscriber sends retry_after also as Retry-After.
 */
final class TwoFactorLockedException extends OAuthServerException
{
    private const ERROR_CODE = 429;
    private const MESSAGE = 'Too many failed second factor attempts. Please try again later.';

    public const PAYLOAD_RETRY_AFTER = 'retry_after';

    public static function create(int $retryAfterSeconds): OAuthServerException
    {
        $exception = new self(self::MESSAGE, self::ERROR_CODE, Defaults::OAUTH_ERROR_LOCKED, 429);
        // @phpstan-ignore argument.type (league 9 documents array<string, string>, the payload is JSON)
        $exception->setPayload([
            'error' => Defaults::OAUTH_ERROR_LOCKED,
            'error_description' => self::MESSAGE,
            self::PAYLOAD_RETRY_AFTER => max(1, $retryAfterSeconds),
        ]);

        return $exception;
    }
}
