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
namespace MuckiAdmin2FA\Crypto;

/**
 * Encrypts TOTP secrets at rest (libsodium secretbox, key derived from APP_SECRET).
 * Stored format: "v1:" + base64(nonce || ciphertext).
 */
final class SecretEncryptor
{
    private const VERSION_PREFIX = 'v1:';
    private const HKDF_INFO = 'mucki_admin_2fa:v1';

    private readonly string $key;

    public function __construct(string $appSecret)
    {
        if ($appSecret === '') {
            throw new \InvalidArgumentException('APP_SECRET must not be empty.');
        }

        $this->key = hash_hkdf('sha256', $appSecret, SODIUM_CRYPTO_SECRETBOX_KEYBYTES, self::HKDF_INFO);
    }

    public function encrypt(string $plain): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return self::VERSION_PREFIX . base64_encode($nonce . sodium_crypto_secretbox($plain, $nonce, $this->key));
    }

    /**
     * @throws SecretDecryptionException
     */
    public function decrypt(string $stored): string
    {
        if (!str_starts_with($stored, self::VERSION_PREFIX)) {
            throw new SecretDecryptionException('Unknown secret format.');
        }

        $raw = base64_decode(substr($stored, strlen(self::VERSION_PREFIX)), true);
        $nonceLength = SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
        if ($raw === false || strlen($raw) <= $nonceLength + SODIUM_CRYPTO_SECRETBOX_MACBYTES - 1) {
            throw new SecretDecryptionException('Corrupt secret data.');
        }

        $plain = sodium_crypto_secretbox_open(substr($raw, $nonceLength), substr($raw, 0, $nonceLength), $this->key);
        if ($plain === false) {
            throw new SecretDecryptionException('Secret could not be decrypted.');
        }

        return $plain;
    }
}
