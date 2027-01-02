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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\PasskeyAssertion;

/**
 * Software WebAuthn authenticator for tests: ES256 keys via OpenSSL, attestation "none", self-built clientDataJSON
 * and authenticatorData. Signature counters start at 0 and count up with every default assertion.
 */
final class SoftwareAuthenticator
{
    private const FLAG_UP = 0x01;
    private const FLAG_UV = 0x04;
    private const FLAG_AT = 0x40;

    /** @var array<string, array{key: \OpenSSLAsymmetricKey, userHandle: string, counter: int}> keyed by hex credential id */
    private array $credentials = [];

    public function __construct(private string $rpId, private readonly string $origin)
    {
    }

    /**
     * Same keys, but signs for another rp id (wrong rp id tests).
     */
    public function withRpId(string $rpId): self
    {
        $clone = clone $this;
        $clone->rpId = $rpId;

        return $clone;
    }

    /**
     * @param array{up?: bool, uv?: bool} $flags
     *
     * @return array{credentialId: string, clientDataJson: string, attestationObject: string}
     */
    public function register(string $challenge, string $userHandle, array $flags = ['up' => true, 'uv' => true]): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($key === false) {
            throw new \RuntimeException('openssl_pkey_new failed');
        }
        $credentialId = random_bytes(32);
        $this->credentials[bin2hex($credentialId)] = ['key' => $key, 'userHandle' => $userHandle, 'counter' => 0];

        $authData = hash('sha256', $this->rpId, true)
            . chr($this->flagByte($flags) | self::FLAG_AT)
            . pack('N', 0)
            . str_repeat("\x00", 16)
            . pack('n', strlen($credentialId)) . $credentialId
            . $this->coseKey($key);
        $attestationObject = Cbor::map([
            [Cbor::text('fmt'), Cbor::text('none')],
            [Cbor::text('attStmt'), Cbor::map([])],
            [Cbor::text('authData'), Cbor::bytes($authData)],
        ]);

        return [
            'credentialId' => $credentialId,
            'clientDataJson' => $this->clientData('webauthn.create', $challenge, $this->origin),
            'attestationObject' => $attestationObject,
        ];
    }

    /**
     * @param array{up?: bool, uv?: bool} $flags
     */
    public function assert(
        string $challenge,
        string $credentialId,
        array $flags = ['up' => true, 'uv' => true],
        ?int $counter = null,
        ?string $origin = null,
    ): PasskeyAssertion {
        $credential = $this->credentials[bin2hex($credentialId)] ?? throw new \RuntimeException('unknown credential');
        $counter ??= $credential['counter'] + 1;
        $this->credentials[bin2hex($credentialId)]['counter'] = $counter;

        $authData = hash('sha256', $this->rpId, true) . chr($this->flagByte($flags)) . pack('N', $counter);
        $clientDataJson = $this->clientData('webauthn.get', $challenge, $origin ?? $this->origin);
        openssl_sign($authData . hash('sha256', $clientDataJson, true), $signature, $credential['key'], OPENSSL_ALGO_SHA256);

        return new PasskeyAssertion($credentialId, $clientDataJson, $authData, (string) $signature, $credential['userHandle']);
    }

    /**
     * @param array{up?: bool, uv?: bool} $flags
     */
    private function flagByte(array $flags): int
    {
        return (($flags['up'] ?? false) ? self::FLAG_UP : 0) | (($flags['uv'] ?? false) ? self::FLAG_UV : 0);
    }

    private function clientData(string $type, string $challenge, string $origin): string
    {
        return json_encode(
            ['type' => $type, 'challenge' => Base64Url::encode($challenge), 'origin' => $origin, 'crossOrigin' => false],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
    }

    private function coseKey(\OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false) {
            throw new \RuntimeException('openssl_pkey_get_details failed');
        }

        return Cbor::map([
            [Cbor::int(1), Cbor::int(2)],   // kty: EC2
            [Cbor::int(3), Cbor::int(-7)],  // alg: ES256
            [Cbor::int(-1), Cbor::int(1)],  // crv: P-256
            [Cbor::int(-2), Cbor::bytes(str_pad($details['ec']['x'], 32, "\x00", STR_PAD_LEFT))],
            [Cbor::int(-3), Cbor::bytes(str_pad($details['ec']['y'], 32, "\x00", STR_PAD_LEFT))],
        ]);
    }
}
