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
namespace MuckiAdmin2FA\Management;

use Shopware\Core\Framework\ShopwareHttpException;
use Symfony\Component\HttpFoundation\Response;

/**
 * A management operation was refused. Rendered by the core in the Shopware error format.
 */
final class ManagementException extends ShopwareHttpException
{
    public const CODE_USER_VERIFICATION_REQUIRED = 'MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED';
    public const CODE_USER_REQUIRED = 'MUCKI_ADMIN_2FA__USER_REQUIRED';
    public const CODE_INVALID_INPUT = 'MUCKI_ADMIN_2FA__INVALID_INPUT';
    public const CODE_INVALID_CODE = 'MUCKI_ADMIN_2FA__INVALID_CODE';
    public const CODE_NOT_FOUND = 'MUCKI_ADMIN_2FA__NOT_FOUND';
    public const CODE_SELF_FORBIDDEN = 'MUCKI_ADMIN_2FA__SELF_FORBIDDEN';
    public const CODE_ADMIN_TARGET_FORBIDDEN = 'MUCKI_ADMIN_2FA__ADMIN_TARGET_FORBIDDEN';
    public const CODE_NO_METHOD = 'MUCKI_ADMIN_2FA__NO_METHOD';
    public const CODE_CHALLENGE_PREFIX = 'MUCKI_ADMIN_2FA__CHALLENGE_';
    public const CODE_EMAIL_THROTTLED = 'MUCKI_ADMIN_2FA__EMAIL_THROTTLED';
    public const CODE_EMAIL_FAILED = 'MUCKI_ADMIN_2FA__EMAIL_FAILED';
    public const CODE_METHOD_NOT_ALLOWED = 'MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED';
    public const CODE_PASSKEY_UNAVAILABLE = 'MUCKI_ADMIN_2FA__PASSKEY_UNAVAILABLE';
    public const CODE_PASSKEY_LIMIT = 'MUCKI_ADMIN_2FA__PASSKEY_LIMIT';
    public const CODE_PASSKEY_INVALID = 'MUCKI_ADMIN_2FA__PASSKEY_INVALID';

    /**
     * @param array<string, int|string> $meta extra members of errors[0].meta next to the core's "parameters"
     */
    private function __construct(
        private readonly int $status,
        private readonly string $errorCode,
        string $message,
        private readonly array $meta = [],
    ) {
        parent::__construct($message);
    }

    /**
     * Same shape as the core renders it; only errors with extra meta get additional members in "meta" (the core's
     * ErrorData shape does not list them, the ErrorResponseFactory renders them unchanged in 6.6 and 6.7).
     *
     * @return \Generator<array<string, mixed>>
     */
    public function getErrors(bool $withTrace = false): \Generator
    {
        $error = $this->getCommonErrorData($withTrace);
        if ($this->meta !== []) {
            $error['meta'] = array_merge($error['meta'], $this->meta);
        }

        yield $error;
    }

    public function getStatusCode(): int
    {
        return $this->status;
    }

    public function getErrorCode(): string
    {
        return $this->errorCode;
    }

    public static function userVerificationRequired(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE_USER_VERIFICATION_REQUIRED, 'A token confirmed with the password (scope user-verified) is required.');
    }

    public static function userRequired(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE_USER_REQUIRED, 'This route requires a user, not an integration.');
    }

    public static function invalidInput(string $detail): self
    {
        return new self(Response::HTTP_BAD_REQUEST, self::CODE_INVALID_INPUT, $detail);
    }

    public static function invalidCode(): self
    {
        return new self(Response::HTTP_BAD_REQUEST, self::CODE_INVALID_CODE, 'The code is not valid.');
    }

    public static function notFound(): self
    {
        return new self(Response::HTTP_NOT_FOUND, self::CODE_NOT_FOUND, 'Not found.');
    }

    public static function selfForbidden(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE_SELF_FORBIDDEN, 'This action is not allowed on your own account.');
    }

    public static function adminTargetForbidden(): self
    {
        return new self(Response::HTTP_FORBIDDEN, self::CODE_ADMIN_TARGET_FORBIDDEN, 'Only an administrator may change an administrator.');
    }

    public static function noMethod(): self
    {
        return new self(Response::HTTP_CONFLICT, self::CODE_NO_METHOD, 'No second factor is set up.');
    }

    /**
     * Only the reason code of the challenge is revealed.
     */
    public static function challengeUnusable(string $reason): self
    {
        return new self(
            Response::HTTP_UNAUTHORIZED,
            self::CODE_CHALLENGE_PREFIX . strtoupper((string) preg_replace('/[^a-z]/', '', $reason)),
            'The challenge cannot be used.'
        );
    }

    /**
     * @param int $retryAfter seconds until the next code mail may be requested; 0 = the challenge is exhausted, only
     *                        a new login helps
     */
    public static function emailThrottled(int $retryAfter): self
    {
        // No Retry-After header: the core ErrorResponseFactory only passes headers of OAuth exceptions (6.6 and 6.7).
        return new self(
            Response::HTTP_TOO_MANY_REQUESTS,
            self::CODE_EMAIL_THROTTLED,
            'No further code mail can be sent right now.',
            ['retry_after' => max(0, $retryAfter)]
        );
    }

    /**
     * Never reveals the reason (transport error, delivery disabled, ...); the mailer logs it without the address.
     */
    public static function emailFailed(): self
    {
        return new self(
            Response::HTTP_SERVICE_UNAVAILABLE,
            self::CODE_EMAIL_FAILED,
            'The code mail could not be sent.'
        );
    }

    /**
     * The operator does not allow setting up this method type (enabledMethods, allowEmailOnly).
     */
    public static function methodNotAllowed(): self
    {
        return new self(
            Response::HTTP_FORBIDDEN,
            self::CODE_METHOD_NOT_ALLOWED,
            'This method cannot be set up.'
        );
    }

    /**
     * Passkeys need a secure context: the request is not HTTPS (or has no host).
     */
    public static function passkeyUnavailable(): self
    {
        return new self(
            Response::HTTP_BAD_REQUEST,
            self::CODE_PASSKEY_UNAVAILABLE,
            'Passkeys are only available over HTTPS.'
        );
    }

    public static function passkeyLimit(int $max): self
    {
        return new self(
            Response::HTTP_BAD_REQUEST,
            self::CODE_PASSKEY_LIMIT,
            sprintf('At most %d passkeys can be registered.', $max)
        );
    }

    /**
     * The registration was not accepted. Never reveals the reason or any WebAuthn data.
     */
    public static function passkeyInvalid(): self
    {
        return new self(
            Response::HTTP_BAD_REQUEST,
            self::CODE_PASSKEY_INVALID,
            'The passkey could not be registered.'
        );
    }
}
