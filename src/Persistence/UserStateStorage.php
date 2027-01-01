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
namespace MuckiAdmin2FA\Persistence;

/**
 * Storage contract for the per-user state (seam for unit tests). The lockout and grace methods are atomic.
 */
interface UserStateStorage
{
    public function get(string $userId): UserState;

    /**
     * Counts a failed attempt atomically; restarts the counter if the window has elapsed.
     *
     * @return int the current number of failed attempts in the window
     */
    public function registerFailure(string $userId, \DateTimeImmutable $now, int $windowSeconds): int;

    /**
     * Sets preferred_method only, never touching other columns.
     */
    public function setPreferredMethod(string $userId, string $method): void;

    /**
     * Sets the service-account flag only, never touching other columns.
     */
    public function setExempt(string $userId, bool $exempt, ?string $byUserId, \DateTimeImmutable $now): void;

    public function lockUntil(string $userId, \DateTimeImmutable $until): void;

    /**
     * Sets failed_attempts = 0, the window and locked_until to NULL.
     */
    public function resetFailures(string $userId): void;

    /**
     * Sets grace_started_at only if it is still empty, never touching other columns.
     *
     * @return \DateTimeImmutable the stored grace start
     */
    public function startGraceIfMissing(string $userId, \DateTimeImmutable $now): \DateTimeImmutable;

    /**
     * Reserves one code mail for the user across all challenges: creates the row if missing, then one conditional
     * UPDATE (gap respected, EMAIL_SEND_WINDOW_SECONDS window restarted with count 1 if expired, otherwise count < $maxPerHour).
     *
     * @return bool true if reserved
     */
    public function reserveEmailSend(string $userId, \DateTimeImmutable $now, int $minGapSeconds, int $maxPerHour): bool;

    /**
     * Gives back one send of the hourly counter (failed send): decrements email_window_count (floor 0) and keeps
     * email_last_sent_at and email_window_started_at, so the failed send still counts for the gap.
     */
    public function releaseEmailSend(string $userId): void;
}
