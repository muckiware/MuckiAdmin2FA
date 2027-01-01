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
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the remembered devices.
 */
final class TrustedDeviceRepository implements TrustedDeviceStorage
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function insert(TrustedDeviceRecord $d): void
    {
        $this->connection->insert(Schema::TABLE_TRUSTED_DEVICE, [
            'id' => Uuid::fromHexToBytes($d->id),
            'user_id' => Uuid::fromHexToBytes($d->userId),
            'token_hash' => $d->tokenHash,
            'user_agent' => $d->userAgent,
            'expires_at' => Time::toDb($d->expiresAt),
            'last_used_at' => Time::toDbOrNull($d->lastUsedAt),
            'created_at' => Time::toDb($d->createdAt),
        ]);
    }

    public function findValid(string $userId, string $tokenHash, \DateTimeImmutable $now): ?TrustedDeviceRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_TRUSTED_DEVICE . '` WHERE `user_id` = :userId AND `token_hash` = :hash AND `expires_at` > :now',
            ['userId' => Uuid::fromHexToBytes($userId), 'hash' => $tokenHash, 'now' => Time::toDb($now)]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function markUsed(string $userId, string $id, \DateTimeImmutable $now): void
    {
        $this->connection->update(
            Schema::TABLE_TRUSTED_DEVICE,
            ['last_used_at' => Time::toDb($now)],
            ['id' => Uuid::fromHexToBytes($id), 'user_id' => Uuid::fromHexToBytes($userId)]
        );
    }

    /**
     * @return list<TrustedDeviceRecord>
     */
    public function listForUser(string $userId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT * FROM `' . Schema::TABLE_TRUSTED_DEVICE . '` WHERE `user_id` = :userId ORDER BY `created_at`, `id`',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return array_values(array_map($this->hydrate(...), $rows));
    }

    public function delete(string $userId, string $id): void
    {
        $this->connection->delete(
            Schema::TABLE_TRUSTED_DEVICE,
            ['id' => Uuid::fromHexToBytes($id), 'user_id' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function deleteAllForUser(string $userId): void
    {
        $this->connection->delete(Schema::TABLE_TRUSTED_DEVICE, ['user_id' => Uuid::fromHexToBytes($userId)]);
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): TrustedDeviceRecord
    {
        return new TrustedDeviceRecord(
            Uuid::fromBytesToHex((string) $row['id']),
            Uuid::fromBytesToHex((string) $row['user_id']),
            (string) $row['token_hash'],
            $row['user_agent'] === null ? null : (string) $row['user_agent'],
            Time::fromDb((string) $row['expires_at']),
            Time::fromDbOrNull($row['last_used_at']),
            Time::fromDb((string) $row['created_at']),
        );
    }
}
