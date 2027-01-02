<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\Persistence;

/**
 * Storage contract for passkey credentials (seam for unit tests).
 */
interface PasskeyStorage
{
    public function insert(PasskeyRecord $p): void;

    public function findByCredential(string $credentialId, string $rpId): ?PasskeyRecord;

    /**
     * @return list<PasskeyRecord>
     */
    public function listForUser(string $userId): array;

    public function find(string $methodId): ?PasskeyRecord;

    /**
     * Conditional on the stored sign count (replay / clone guard).
     *
     * @return bool true only if sign_count equalled $previousCount and is now $newCount
     */
    public function updateUsage(string $methodId, int $previousCount, int $newCount, \DateTimeImmutable $at): bool;
}
