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
namespace MuckiAdmin2FA\Email;

/**
 * Helpers for e-mail addresses: normalising, masking for display, fingerprint for change detection.
 */
final class EmailAddress
{
    private function __construct()
    {
    }

    public static function normalise(string $email): string
    {
        return mb_strtolower(trim($email));
    }

    /**
     * First character of the local part plus "***@" plus domain; "***" if the address is malformed.
     */
    public static function mask(string $email): string
    {
        $parts = explode('@', trim($email));
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '') {
            return '***';
        }

        return mb_substr($parts[0], 0, 1) . '***@' . $parts[1];
    }

    /**
     * HMAC-SHA256 (hex) of the normalised address.
     */
    public static function fingerprint(string $email, string $secret): string
    {
        return hash_hmac('sha256', self::normalise($email), $secret);
    }
}
