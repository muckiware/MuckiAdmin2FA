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
 * Storage contract for login and setup challenges (seam for unit tests).
 */
interface ChallengeStorage
{
    public function insert(ChallengeRecord $c): void;

    public function findByTokenHash(string $hash): ?ChallengeRecord;

    public function findById(string $id): ?ChallengeRecord;

    /**
     * Atomically reserves one verification attempt.
     *
     * @return bool true only if the challenge is unconsumed and had fewer than $max attempts (now incremented)
     */
    public function reserveAttempt(string $id, int $max): bool;

    /**
     * @return bool true only if the challenge was unconsumed and is now consumed
     */
    public function markConsumed(string $id): bool;

    public function setPendingMethod(string $id, string $methodId): void;

    /**
     * Deletes the unconsumed challenges of the user (login and setup).
     */
    public function deleteOpenForUser(string $userId): void;

    /**
     * Atomically reserves one code mail: unconsumed, fewer than $maxSends sent, last send at least $minGapSeconds ago.
     *
     * @return bool true if reserved (count incremented, last_sent_at set to $now)
     */
    public function reserveEmailSend(string $id, \DateTimeImmutable $now, int $minGapSeconds, int $maxSends): bool;

    /**
     * Stores the hash of the current code, replacing any previous one (a resend invalidates the old code).
     */
    public function storeEmailCode(string $id, string $hash, \DateTimeImmutable $expiresAt): void;

    public function clearEmailCode(string $id): void;

    /**
     * Single use: nulls the stored hash only if it equals $hash and has not expired.
     *
     * @return bool true only for the one request that consumed the code
     */
    public function consumeEmailCode(string $id, string $hash, \DateTimeImmutable $now): bool;

    /**
     * Gives back one send of the counter (failed send), keeping email_last_sent_at for the gap.
     */
    public function releaseEmailSend(string $id): void;

    /**
     * Exact rollback of a reservation that was not used (the user limit refused): count back by one (floor 0) and
     * email_last_sent_at back to its value before the reservation (may be null).
     */
    public function undoEmailReservation(string $id, ?\DateTimeImmutable $previousLastSentAt): void;

    /**
     * Stores the raw WebAuthn challenge (random bytes) of the running ceremony, replacing any previous one.
     */
    public function setWebauthnChallenge(string $id, string $challenge): void;

    /**
     * Newest unconsumed challenge of the user with this pending method. Expiry is NOT checked here: the caller does.
     */
    public function findOpenByPendingMethod(string $userId, string $methodId): ?ChallengeRecord;
}
