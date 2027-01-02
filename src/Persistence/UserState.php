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
 * Per-user 2FA state (grace period, exemption, lockout).
 */
final readonly class UserState
{
    public function __construct(
        public string $userId,
        public ?\DateTimeImmutable $graceStartedAt,
        public ?string $preferredMethod,
        public bool $exempt,
        public ?string $exemptBy,
        public ?\DateTimeImmutable $exemptAt,
        public int $failedAttempts,
        public ?\DateTimeImmutable $failedWindowStartedAt,
        public ?\DateTimeImmutable $lockedUntil,
        public ?\DateTimeImmutable $emailLastSentAt = null,
        public ?\DateTimeImmutable $emailWindowStartedAt = null,
        public int $emailWindowCount = 0,
    ) {
    }

    public static function default(string $userId): self
    {
        return new self($userId, null, null, false, null, null, 0, null, null);
    }
}
