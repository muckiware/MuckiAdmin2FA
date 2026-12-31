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
 * OAuth error (HTTP 401, error "mucki_2fa_required") that carries the challenge instead of tokens.
 * Only the constructor of the base class is used (it is final in league/oauth2-server 9).
 */
final class TwoFactorRequiredException extends OAuthServerException
{
    private const ERROR_CODE = 401;
    private const MESSAGE_LOGIN = 'A second factor is required to complete the login.';
    private const MESSAGE_SETUP = 'A second factor must be set up to complete the login.';

    public static function fromDecision(LoginDecision $d): OAuthServerException
    {
        if ($d->issueToken || $d->challenge === null) {
            throw new \LogicException('A login decision that issues tokens has no challenge.');
        }

        $message = $d->setupRequired ? self::MESSAGE_SETUP : self::MESSAGE_LOGIN;
        $exception = new self($message, self::ERROR_CODE, Defaults::OAUTH_ERROR, 401);
        // @phpstan-ignore argument.type (league 9 documents array<string, string>, the payload is JSON)
        $exception->setPayload([
            'error' => Defaults::OAUTH_ERROR,
            'error_description' => $message,
            'challenge' => $d->challenge->token,
            'expires_in' => Defaults::CHALLENGE_TTL_SECONDS,
            'methods' => $d->methods,
            'preferred_method' => $d->preferredMethod,
            'setup_required' => $d->setupRequired,
            'remember_device_days' => $d->rememberDeviceDays,
        ]);

        return $exception;
    }
}
