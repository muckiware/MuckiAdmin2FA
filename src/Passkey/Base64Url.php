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
 * Unpadded base64url (RFC 4648 §5), the encoding of binary WebAuthn fields in JSON.
 */
final class Base64Url
{
    private function __construct()
    {
    }

    public static function encode(string $binary): string
    {
        return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
    }

    /**
     * Strict: only the base64url alphabet, optional "=" padding.
     *
     * @return string|null null if $value is not valid base64url
     */
    public static function decode(string $value): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]*={0,2}$/', $value) !== 1) {
            return null;
        }
        $decoded = base64_decode(strtr(rtrim($value, '='), '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
