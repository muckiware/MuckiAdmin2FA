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

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables as Schema;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the hashed single-use recovery codes.
 */
final class RecoveryCodeRepository implements RecoveryCodeStorage
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
    ) {
    }

    /**
     * Replaces all codes of the user (used and unused) by the given hashes, atomically.
     *
     * @param list<string> $hashes
     */
    public function replaceAll(string $userId, array $hashes): void
    {
        $this->connection->transactional(function () use ($userId, $hashes): void {
            $this->deleteAllForUser($userId);
            $createdAt = Time::toDb($this->clock->now());
            foreach ($hashes as $hash) {
                $this->connection->insert(Schema::TABLE_RECOVERY_CODE, [
                    'id' => Uuid::randomBytes(),
                    'user_id' => Uuid::fromHexToBytes($userId),
                    'hash' => $hash,
                    'created_at' => $createdAt,
                ]);
            }
        });
    }

    /**
     * @return list<array{id: string, hash: string}>
     */
    public function listUnused(string $userId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT `id`, `hash` FROM `' . Schema::TABLE_RECOVERY_CODE . '` WHERE `user_id` = :userId AND `used_at` IS NULL ORDER BY `created_at`, `id`',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return array_values(array_map(
            static fn (array $row): array => ['id' => Uuid::fromBytesToHex((string) $row['id']), 'hash' => (string) $row['hash']],
            $rows
        ));
    }

    /**
     * Marks a code as used. Conditional, so a code can be consumed only once even under concurrency.
     *
     * @return bool true only if this call flipped the code from unused to used
     */
    public function markUsed(string $id): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_RECOVERY_CODE . '` SET `used_at` = :now WHERE `id` = :id AND `used_at` IS NULL',
            ['now' => Time::toDb($this->clock->now()), 'id' => Uuid::fromHexToBytes($id)]
        );

        return (int) $affected === 1;
    }

    public function deleteAllForUser(string $userId): void
    {
        $this->connection->delete(Schema::TABLE_RECOVERY_CODE, ['user_id' => Uuid::fromHexToBytes($userId)]);
    }
}
