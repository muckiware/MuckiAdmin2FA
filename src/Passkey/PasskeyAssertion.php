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
 * Response of navigator.credentials.get(), all fields binary.
 */
final readonly class PasskeyAssertion
{
    public const CREDENTIAL_ID_MAX_BYTES = 255;

    private const REQUIRED = ['credential_id', 'client_data_json', 'authenticator_data', 'signature'];

    public function __construct(
        public string $credentialId,
        public string $clientDataJson,
        public string $authenticatorData,
        public string $signature,
        public ?string $userHandle,
    ) {
    }

    /**
     * Reads the base64url request parameters credential_id, client_data_json, authenticator_data, signature and
     * the optional user_handle.
     *
     * @param array<string, mixed> $p
     *
     * @throws PasskeyException malformed
     */
    public static function fromParameters(array $p): self
    {
        $values = [];
        foreach (self::REQUIRED as $key) {
            $values[$key] = self::decode($p[$key] ?? null);
        }
        if (strlen($values['credential_id']) > self::CREDENTIAL_ID_MAX_BYTES) {
            throw PasskeyException::malformed();
        }
        $userHandle = $p['user_handle'] ?? null;

        return new self(
            $values['credential_id'],
            $values['client_data_json'],
            $values['authenticator_data'],
            $values['signature'],
            $userHandle === null || $userHandle === '' ? null : self::decode($userHandle),
        );
    }

    private static function decode(mixed $value): string
    {
        $decoded = is_string($value) && $value !== '' ? Base64Url::decode($value) : null;
        if ($decoded === null || $decoded === '') {
            throw PasskeyException::malformed();
        }

        return $decoded;
    }
}
