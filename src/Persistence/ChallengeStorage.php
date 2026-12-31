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
}
