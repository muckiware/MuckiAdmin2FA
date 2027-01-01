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
 * Storage contract for hashed single-use recovery codes (seam for unit tests).
 */
interface RecoveryCodeStorage
{
    /**
     * @param list<string> $hashes
     */
    public function replaceAll(string $userId, array $hashes): void;

    /**
     * @return list<array{id: string, hash: string}>
     */
    public function listUnused(string $userId): array;

    /**
     * @return bool true only if the code was unused and is now marked used
     */
    public function markUsed(string $id): bool;

    public function deleteAllForUser(string $userId): void;
}
