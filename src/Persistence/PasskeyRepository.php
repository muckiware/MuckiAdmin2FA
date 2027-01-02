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

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798974000Passkey as Schema;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the passkey credentials.
 */
final class PasskeyRepository implements PasskeyStorage
{
    public function __construct(private readonly Connection $connection)
    {
    }

    public function insert(PasskeyRecord $p): void
    {
        $this->connection->insert(Schema::TABLE_PASSKEY, [
            'method_id' => Uuid::fromHexToBytes($p->methodId),
            'user_id' => Uuid::fromHexToBytes($p->userId),
            'credential_id' => $p->credentialId,
            'public_key' => $p->publicKey,
            'rp_id' => $p->rpId,
            'sign_count' => $p->signCount,
            'aaguid' => $p->aaguid,
            'transports' => json_encode($p->transports, JSON_THROW_ON_ERROR),
            'created_at' => Time::toDb($p->createdAt),
            'updated_at' => Time::toDbOrNull($p->updatedAt),
        ]);
    }

    public function findByCredential(string $credentialId, string $rpId): ?PasskeyRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_PASSKEY . '` WHERE `credential_id` = :credential AND `rp_id` = :rp',
            ['credential' => $credentialId, 'rp' => $rpId]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function listForUser(string $userId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT * FROM `' . Schema::TABLE_PASSKEY . '` WHERE `user_id` = :user ORDER BY `created_at`, `method_id`',
            ['user' => Uuid::fromHexToBytes($userId)]
        );

        return array_map(fn (array $row): PasskeyRecord => $this->hydrate($row), $rows);
    }

    public function find(string $methodId): ?PasskeyRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_PASSKEY . '` WHERE `method_id` = :id',
            ['id' => Uuid::fromHexToBytes($methodId)]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function updateUsage(string $methodId, int $previousCount, int $newCount, \DateTimeImmutable $at): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_PASSKEY . '` SET `sign_count` = :new, `updated_at` = :at
             WHERE `method_id` = :id AND `sign_count` = :previous',
            ['new' => $newCount, 'at' => Time::toDb($at), 'id' => Uuid::fromHexToBytes($methodId), 'previous' => $previousCount]
        );

        return $affected === 1;
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): PasskeyRecord
    {
        /** @var list<string> $transports */
        $transports = $row['transports'] === null ? [] : json_decode((string) $row['transports'], true, 512, JSON_THROW_ON_ERROR);

        return new PasskeyRecord(
            Uuid::fromBytesToHex((string) $row['method_id']),
            Uuid::fromBytesToHex((string) $row['user_id']),
            (string) $row['credential_id'],
            (string) $row['public_key'],
            (string) $row['rp_id'],
            (int) $row['sign_count'],
            $row['aaguid'] === null ? null : (string) $row['aaguid'],
            $transports,
            Time::fromDb((string) $row['created_at']),
            Time::fromDbOrNull($row['updated_at']),
        );
    }
}
