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
 * Storage contract for remembered devices (seam for unit tests).
 */
interface TrustedDeviceStorage
{
    public function insert(TrustedDeviceRecord $d): void;

    public function findValid(string $userId, string $tokenHash, \DateTimeImmutable $now): ?TrustedDeviceRecord;

    public function markUsed(string $userId, string $id, \DateTimeImmutable $now): void;

    /**
     * @return list<TrustedDeviceRecord>
     */
    public function listForUser(string $userId): array;

    public function delete(string $userId, string $id): void;

    public function deleteAllForUser(string $userId): void;
}
