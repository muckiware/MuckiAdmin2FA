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
 * DBAL access to the login and setup challenges.
 */
final class ChallengeRepository implements ChallengeStorage
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
    ) {
    }

    public function insert(ChallengeRecord $c): void
    {
        $this->connection->insert(Schema::TABLE_CHALLENGE, [
            'id' => Uuid::fromHexToBytes($c->id),
            'token_hash' => $c->tokenHash,
            'user_id' => Uuid::fromHexToBytes($c->userId),
            'client_id' => $c->clientId,
            'scopes' => json_encode($c->scopes, JSON_THROW_ON_ERROR),
            'purpose' => $c->purpose,
            'pending_method_id' => $c->pendingMethodId === null ? null : Uuid::fromHexToBytes($c->pendingMethodId),
            'attempts' => $c->attempts,
            'expires_at' => Time::toDb($c->expiresAt),
            'consumed_at' => Time::toDbOrNull($c->consumedAt),
            'created_at' => Time::toDb($c->createdAt),
        ]);
    }

    public function findByTokenHash(string $hash): ?ChallengeRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_CHALLENGE . '` WHERE `token_hash` = :hash',
            ['hash' => $hash]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    /**
     * Single conditional UPDATE: the attempt limit holds under concurrency.
     */
    public function reserveAttempt(string $id, int $max): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `attempts` = `attempts` + 1'
            . ' WHERE `id` = :id AND `attempts` < :max AND `consumed_at` IS NULL',
            ['id' => Uuid::fromHexToBytes($id), 'max' => $max]
        );

        return $affected === 1;
    }

    public function markConsumed(string $id): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_CHALLENGE . '` SET `consumed_at` = :now WHERE `id` = :id AND `consumed_at` IS NULL',
            ['now' => Time::toDb($this->clock->now()), 'id' => Uuid::fromHexToBytes($id)]
        );

        return $affected === 1;
    }

    public function setPendingMethod(string $id, string $methodId): void
    {
        $this->connection->update(
            Schema::TABLE_CHALLENGE,
            ['pending_method_id' => Uuid::fromHexToBytes($methodId)],
            ['id' => Uuid::fromHexToBytes($id)]
        );
    }

    public function deleteOpenForUser(string $userId): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_CHALLENGE . '` WHERE `user_id` = :userId AND `consumed_at` IS NULL',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): ChallengeRecord
    {
        /** @var list<string> $scopes */
        $scopes = json_decode((string) $row['scopes'], true, 512, JSON_THROW_ON_ERROR);

        return new ChallengeRecord(
            Uuid::fromBytesToHex((string) $row['id']),
            (string) $row['token_hash'],
            Uuid::fromBytesToHex((string) $row['user_id']),
            (string) $row['client_id'],
            $scopes,
            (string) $row['purpose'],
            $row['pending_method_id'] === null ? null : Uuid::fromBytesToHex((string) $row['pending_method_id']),
            (int) $row['attempts'],
            Time::fromDb((string) $row['expires_at']),
            Time::fromDbOrNull($row['consumed_at']),
            Time::fromDb((string) $row['created_at']),
        );
    }
}
