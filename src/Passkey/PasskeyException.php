<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Passkey;


/**
 * A passkey ceremony failed. The reason is a fixed keyword; messages never carry raw WebAuthn data.
 */
final class PasskeyException extends \RuntimeException
{
    public const MALFORMED = 'malformed';
    public const TICKET = 'ticket';
    public const UNKNOWN_CREDENTIAL = 'unknown_credential';
    public const USER_MISMATCH = 'user_mismatch';
    public const SIGNATURE = 'signature';
    public const USER_VERIFICATION = 'user_verification';
    public const ORIGIN = 'origin';
    public const COUNTER = 'counter';
    public const NOT_ALLOWED = 'not_allowed';
    public const UNAVAILABLE = 'unavailable';

    private function __construct(public readonly string $reason)
    {
        parent::__construct('Passkey not accepted: ' . $reason);
    }

    public static function malformed(): self
    {
        return new self(self::MALFORMED);
    }

    public static function ticket(): self
    {
        return new self(self::TICKET);
    }

    public static function unknownCredential(): self
    {
        return new self(self::UNKNOWN_CREDENTIAL);
    }

    public static function userMismatch(): self
    {
        return new self(self::USER_MISMATCH);
    }

    public static function signature(): self
    {
        return new self(self::SIGNATURE);
    }

    public static function userVerification(): self
    {
        return new self(self::USER_VERIFICATION);
    }

    public static function origin(): self
    {
        return new self(self::ORIGIN);
    }

    public static function counter(): self
    {
        return new self(self::COUNTER);
    }

    public static function notAllowed(): self
    {
        return new self(self::NOT_ALLOWED);
    }

    public static function unavailable(): self
    {
        return new self(self::UNAVAILABLE);
    }
}
