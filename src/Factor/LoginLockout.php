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
namespace MuckiAdmin2FA\Factor;

use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Persistence\UserStateStorage;
use MuckiAdmin2FA\Service\Clock;

/**
 * Brute-force protection: 10 failures within 15 minutes lock the user for 15 minutes.
 */
final readonly class LoginLockout
{
    public function __construct(private Clock $clock, private UserStateStorage $states)
    {
    }

    public function isLocked(string $userId): bool
    {
        $lockedUntil = $this->states->get($userId)->lockedUntil;

        return $lockedUntil !== null && $lockedUntil > $this->clock->now();
    }

    /**
     * Seconds until the lock ends (at least 1); the full lock duration if no end is known.
     */
    public function retryAfterSeconds(string $userId): int
    {
        $lockedUntil = $this->states->get($userId)->lockedUntil;
        $remaining = $lockedUntil === null ? 0 : $lockedUntil->getTimestamp() - $this->clock->now()->getTimestamp();

        return $remaining > 0 ? $remaining : Defaults::LOCKOUT_DURATION_SECONDS;
    }

    /**
     * @return bool true if the user is locked now
     */
    public function registerFailure(string $userId): bool
    {
        $now = $this->clock->now();
        $failures = $this->states->registerFailure($userId, $now, Defaults::LOCKOUT_WINDOW_SECONDS);
        if ($failures < Defaults::LOCKOUT_MAX_FAILURES) {
            return false;
        }

        $this->states->lockUntil($userId, $now->modify('+' . Defaults::LOCKOUT_DURATION_SECONDS . ' seconds'));

        return true;
    }

    public function reset(string $userId): void
    {
        $this->states->resetFailures($userId);
    }
}
