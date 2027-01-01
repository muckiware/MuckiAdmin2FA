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

use MuckiAdmin2FA\Persistence\RecoveryCodeStorage;

/**
 * In-memory RecoveryCodeStorage (conditional markUsed).
 */
final class InMemoryRecoveryCodeStorage implements RecoveryCodeStorage
{
    /** @var list<array{id: string, hash: string, used: bool}> */
    public array $rows = [];

    public function replaceAll(string $userId, array $hashes): void
    {
        $this->rows = [];
        foreach ($hashes as $i => $hash) {
            $this->rows[] = ['id' => 'rc' . $i, 'hash' => $hash, 'used' => false];
        }
    }

    public function deleteAllForUser(string $userId): void
    {
        $this->rows = [];
    }

    public function listUnused(string $userId): array
    {
        $out = [];
        foreach ($this->rows as $row) {
            if (!$row['used']) {
                $out[] = ['id' => $row['id'], 'hash' => $row['hash']];
            }
        }

        return $out;
    }

    public function markUsed(string $id): bool
    {
        foreach ($this->rows as &$row) {
            if ($row['id'] === $id && !$row['used']) {
                $row['used'] = true;

                return true;
            }
        }

        return false;
    }
}
