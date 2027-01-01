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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Persistence\UserStateStorage;

/**
 * In-memory UserStateStorage mirroring the SQL semantics of the atomic methods.
 */
final class InMemoryUserStateStorage implements UserStateStorage
{
    /** @var array<string, UserState> */
    public array $states = [];

    public function get(string $userId): UserState
    {
        return $this->states[$userId] ?? UserState::default($userId);
    }

    /**
     * Test helper to seed a state; deliberately not part of UserStateStorage.
     */
    public function save(UserState $state): void
    {
        $this->states[$state->userId] = $state;
    }

    public function registerFailure(string $userId, \DateTimeImmutable $now, int $windowSeconds): int
    {
        $s = $this->get($userId);
        $windowStart = $now->modify('-' . $windowSeconds . ' seconds');
        $restart = $s->failedWindowStartedAt === null || $s->failedWindowStartedAt <= $windowStart;
        $this->states[$userId] = $this->with($s, [
            'failedAttempts' => $restart ? 1 : $s->failedAttempts + 1,
            'failedWindowStartedAt' => $restart ? $now : $s->failedWindowStartedAt,
        ]);

        return $this->states[$userId]->failedAttempts;
    }

    public function setPreferredMethod(string $userId, string $method): void
    {
        $this->states[$userId] = $this->with($this->get($userId), ['preferredMethod' => $method]);
    }

    public function setExempt(string $userId, bool $exempt, ?string $byUserId, \DateTimeImmutable $now): void
    {
        $this->states[$userId] = $this->with($this->get($userId), ['exempt' => $exempt, 'exemptBy' => $byUserId, 'exemptAt' => $now]);
    }

    public function lockUntil(string $userId, \DateTimeImmutable $until): void
    {
        $this->states[$userId] = $this->with($this->get($userId), ['lockedUntil' => $until]);
    }

    public function resetFailures(string $userId): void
    {
        $this->states[$userId] = $this->with(
            $this->get($userId),
            ['failedAttempts' => 0, 'failedWindowStartedAt' => null, 'lockedUntil' => null]
        );
    }

    public function startGraceIfMissing(string $userId, \DateTimeImmutable $now): \DateTimeImmutable
    {
        $s = $this->get($userId);
        if ($s->graceStartedAt !== null) {
            return $s->graceStartedAt;
        }
        $this->states[$userId] = $this->with($s, ['graceStartedAt' => $now]);

        return $now;
    }

    /**
     * @param array<string, mixed> $changes
     */
    private function with(UserState $s, array $changes): UserState
    {
        $v = array_merge(get_object_vars($s), $changes);

        return new UserState(
            $v['userId'],
            $v['graceStartedAt'],
            $v['preferredMethod'],
            $v['exempt'],
            $v['exemptBy'],
            $v['exemptAt'],
            $v['failedAttempts'],
            $v['failedWindowStartedAt'],
            $v['lockedUntil'],
        );
    }
}
