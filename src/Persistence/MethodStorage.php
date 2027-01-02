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

use MuckiAdmin2FA\Enrolment\EnrolmentContext;

/**
 * Storage contract for second factor methods (seam for unit tests).
 */
interface MethodStorage
{
    /**
     * @return list<MethodRecord> only methods with confirmed_at set
     */
    public function listConfirmed(string $userId): array;

    /**
     * @return list<MethodRecord> only methods of the user without confirmed_at (pending setups)
     */
    public function listUnconfirmed(string $userId): array;

    public function find(string $userId, string $methodId): ?MethodRecord;

    /**
     * Sets confirmed_at together with the enrolment audit (IP, user agent, via), only if not confirmed yet.
     *
     * @return bool true only for the request that confirmed the method (atomic)
     */
    public function confirm(string $methodId, EnrolmentContext $context): bool;

    public function insert(MethodRecord $m): void;

    public function delete(string $userId, string $methodId): void;

    /**
     * Deletes the method only while it is unconfirmed and belongs to the user (single conditional DELETE, so a method
     * confirmed by a parallel request is never removed).
     *
     * @return bool true if a row was deleted
     */
    public function deleteUnconfirmed(string $userId, string $methodId): bool;

    /**
     * Removes confirmed and pending methods of the user.
     */
    public function deleteAllForUser(string $userId): void;

    /**
     * Removes the unconfirmed methods of this user that were created before $t.
     */
    public function deleteUnconfirmedForUserOlderThan(string $userId, \DateTimeImmutable $t): void;

    /**
     * @return bool true only if $step is newer than the stored last used step (atomic, replay guard)
     */
    public function markUsed(string $methodId, int $step): bool;

    /**
     * Sets the display name of the user's method (confirmed or pending).
     */
    public function rename(string $userId, string $methodId, string $name): void;

    /**
     * Empties the secret of an unconfirmed method, only while it still equals $secret (single conditional UPDATE):
     * consumes a pending passkey registration challenge exactly once.
     *
     * @return bool true only for the request that cleared it
     */
    public function clearPendingSecret(string $methodId, string $secret): bool;

    /**
     * Sets last_used_at only (methods without a time step, e.g. passkeys).
     */
    public function markUsedAt(string $methodId, \DateTimeImmutable $at): void;
}
