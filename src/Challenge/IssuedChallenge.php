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
namespace MuckiAdmin2FA\Challenge;

/**
 * Result of issuing a challenge. The plain token exists only here and is never stored.
 */
final readonly class IssuedChallenge
{
    public function __construct(public string $token, public \DateTimeImmutable $expiresAt)
    {
    }
}
