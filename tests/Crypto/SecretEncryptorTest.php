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
namespace MuckiAdmin2FA\tests\Crypto;

use MuckiAdmin2FA\Crypto\SecretDecryptionException;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use PHPUnit\Framework\TestCase;

final class SecretEncryptorTest extends TestCase
{
    public function testRoundTrip(): void
    {
        $encryptor = new SecretEncryptor('app-secret');
        static::assertSame('JBSWY3DPEHPK3PXP', $encryptor->decrypt($encryptor->encrypt('JBSWY3DPEHPK3PXP')));
    }

    public function testCiphertextDiffersPerCall(): void
    {
        $encryptor = new SecretEncryptor('app-secret');
        static::assertNotSame($encryptor->encrypt('x'), $encryptor->encrypt('x'));
    }

    public function testStoredFormatHasVersionPrefix(): void
    {
        static::assertStringStartsWith('v1:', (new SecretEncryptor('app-secret'))->encrypt('x'));
    }

    public function testDecryptWithOtherAppSecretThrows(): void
    {
        $stored = (new SecretEncryptor('app-secret'))->encrypt('x');
        $this->expectException(SecretDecryptionException::class);
        (new SecretEncryptor('other-secret'))->decrypt($stored);
    }

    public function testDecryptGarbageThrows(): void
    {
        $encryptor = new SecretEncryptor('app-secret');
        foreach (['', 'garbage', 'v1:', 'v1:!!!', 'v1:' . base64_encode('short'), 'v2:' . base64_encode(str_repeat('a', 60))] as $garbage) {
            try {
                $encryptor->decrypt($garbage);
                static::fail('Expected exception for: ' . $garbage);
            } catch (SecretDecryptionException) {
                static::assertTrue(true);
            }
        }
    }

    public function testTamperedCiphertextThrows(): void
    {
        $encryptor = new SecretEncryptor('app-secret');
        $raw = (string) base64_decode(substr($encryptor->encrypt('JBSWY3DPEHPK3PXP'), 3), true);
        $raw[strlen($raw) - 1] = chr(ord($raw[strlen($raw) - 1]) ^ 1);
        $this->expectException(SecretDecryptionException::class);
        $encryptor->decrypt('v1:' . base64_encode($raw));
    }

    public function testPayloadOfExactlyNoncePlusMacLengthIsHandled(): void
    {
        $encryptor = new SecretEncryptor('app-secret');
        static::assertSame('', $encryptor->decrypt($encryptor->encrypt('')));

        $length = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES;
        $this->expectException(SecretDecryptionException::class);
        $encryptor->decrypt('v1:' . base64_encode(str_repeat('a', $length)));
    }

    public function testEmptyAppSecretIsRejected(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SecretEncryptor('');
    }
}
