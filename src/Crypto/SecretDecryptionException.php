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
 * Thrown when a stored secret cannot be decrypted (wrong key or corrupt data).
 */
final class SecretDecryptionException extends \RuntimeException
{
}
