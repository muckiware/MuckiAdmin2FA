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
 * A challenge cannot be used. The reason is one of invalid, expired, consumed, exhausted.
 */
final class ChallengeException extends \RuntimeException
{
    public const INVALID = 'invalid';
    public const EXPIRED = 'expired';
    public const CONSUMED = 'consumed';
    public const EXHAUSTED = 'exhausted';

    public function __construct(public readonly string $reason)
    {
        parent::__construct('Challenge not usable: ' . $reason);
    }
}
