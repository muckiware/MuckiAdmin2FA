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
namespace MuckiAdmin2FA\tests\Passkey;

use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\Passkey\PasskeyAssertion;
use MuckiAdmin2FA\Passkey\PasskeyException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PasskeyAssertionTest extends TestCase
{
    public function testValidBase64UrlRoundTrip(): void
    {
        $credentialId = "\x00\xff\xfe" . random_bytes(29);
        $parameters = $this->parameters(['credential_id' => Base64Url::encode($credentialId)]);

        $assertion = PasskeyAssertion::fromParameters($parameters);

        static::assertSame($credentialId, $assertion->credentialId);
        static::assertSame('{"type":"webauthn.get"}', $assertion->clientDataJson);
        static::assertSame(str_repeat("\x01", 37), $assertion->authenticatorData);
        static::assertSame("\x30\x45sig", $assertion->signature);
        static::assertSame(hex2bin('0123456789abcdef0123456789abcdef'), $assertion->userHandle);
    }

    public function testUserHandleIsOptional(): void
    {
        $parameters = $this->parameters();
        unset($parameters['user_handle']);
        static::assertNull(PasskeyAssertion::fromParameters($parameters)->userHandle);

        static::assertNull(PasskeyAssertion::fromParameters($this->parameters(['user_handle' => '']))->userHandle);
        static::assertNull(PasskeyAssertion::fromParameters($this->parameters(['user_handle' => null]))->userHandle);
    }

    public function testMissingSignatureIsMalformed(): void
    {
        $parameters = $this->parameters();
        unset($parameters['signature']);

        $this->assertMalformed($parameters);
    }

    public function testCredentialIdLongerThan255BytesIsMalformed(): void
    {
        $this->assertMalformed($this->parameters(['credential_id' => Base64Url::encode(random_bytes(256))]));
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidValues(): iterable
    {
        yield 'not base64url' => [['authenticator_data' => 'a+b/c']];
        yield 'array value' => [['client_data_json' => ['x']]];
        yield 'empty credential id' => [['credential_id' => '']];
        yield 'invalid user handle' => [['user_handle' => '***']];
    }

    /**
     * @param array<string, mixed> $override
     */
    #[DataProvider('invalidValues')]
    public function testInvalidValuesAreMalformed(array $override): void
    {
        $this->assertMalformed($this->parameters($override));
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function assertMalformed(array $parameters): void
    {
        try {
            PasskeyAssertion::fromParameters($parameters);
            static::fail('expected PasskeyException');
        } catch (PasskeyException $e) {
            static::assertSame('malformed', $e->reason);
        }
    }

    /**
     * @param array<string, mixed> $override
     *
     * @return array<string, mixed>
     */
    private function parameters(array $override = []): array
    {
        return array_merge([
            'credential_id' => Base64Url::encode('cred'),
            'client_data_json' => Base64Url::encode('{"type":"webauthn.get"}'),
            'authenticator_data' => Base64Url::encode(str_repeat("\x01", 37)),
            'signature' => Base64Url::encode("\x30\x45sig"),
            'user_handle' => Base64Url::encode((string) hex2bin('0123456789abcdef0123456789abcdef')),
        ], $override);
    }
}
