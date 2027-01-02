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

use MuckiAdmin2FA\Core\Defaults;

/**
 * Generates e-mail codes and hashes them bound to their challenge (the code itself is never stored).
 */
final readonly class EmailCodeHasher
{
    public function __construct(private string $appSecret)
    {
    }

    public function generate(): string
    {
        $max = 10 ** Defaults::EMAIL_CODE_DIGITS - 1;

        return str_pad((string) random_int(0, $max), Defaults::EMAIL_CODE_DIGITS, '0', STR_PAD_LEFT);
    }

    public function hash(string $challengeId, string $code): string
    {
        $key = hash_hmac('sha256', 'mucki_admin_2fa.email_code', $this->appSecret, true);

        return hash_hmac('sha256', $challengeId . '|' . $code, $key);
    }
}
