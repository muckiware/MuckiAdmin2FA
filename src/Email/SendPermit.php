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
 * Outcome of a send reservation; retryAfterSeconds is 0 when allowed or when only a new login helps.
 */
final readonly class SendPermit
{
    public function __construct(
        public bool $allowed,
        public int $retryAfterSeconds,
    ) {
    }
}
