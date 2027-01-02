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
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables as Schema;
use MuckiAdmin2FA\Migration\Migration1798801200EnrolmentAudit as Audit;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the second factor methods of the users.
 */
final class MethodRepository implements MethodStorage
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
    ) {
    }

    /**
     * @return list<MethodRecord>
     */
    public function listConfirmed(string $userId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT * FROM `' . Schema::TABLE_METHOD . '` WHERE `user_id` = :userId AND `confirmed_at` IS NOT NULL ORDER BY `created_at`',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return array_values(array_map($this->hydrate(...), $rows));
    }

    /**
     * @return list<MethodRecord>
     */
    public function listUnconfirmed(string $userId): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT * FROM `' . Schema::TABLE_METHOD . '` WHERE `user_id` = :userId AND `confirmed_at` IS NULL'
            . ' ORDER BY `created_at`',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return array_values(array_map($this->hydrate(...), $rows));
    }

    public function find(string $userId, string $methodId): ?MethodRecord
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_METHOD . '` WHERE `id` = :id AND `user_id` = :userId',
            ['id' => Uuid::fromHexToBytes($methodId), 'userId' => Uuid::fromHexToBytes($userId)]
        );

        return $row === false ? null : $this->hydrate($row);
    }

    public function insert(MethodRecord $m): void
    {
        $this->connection->insert(Schema::TABLE_METHOD, [
            'id' => Uuid::fromHexToBytes($m->id),
            'user_id' => Uuid::fromHexToBytes($m->userId),
            'type' => $m->type,
            'name' => $m->name,
            'secret' => $m->secret,
            'confirmed_at' => Time::toDbOrNull($m->confirmedAt),
            'last_used_step' => $m->lastUsedStep,
            'last_used_at' => Time::toDbOrNull($m->lastUsedAt),
            'created_at' => Time::toDb($m->createdAt),
        ]);
    }

    public function confirm(string $methodId, EnrolmentContext $context): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_METHOD . '` SET `confirmed_at` = :now, `confirmed_ip` = :ip,'
            . ' `confirmed_user_agent` = :userAgent, `confirmed_via` = :via WHERE `id` = :id AND `confirmed_at` IS NULL',
            [
                'now' => Time::toDb($this->clock->now()),
                'ip' => $context->ip === null ? null : mb_substr($context->ip, 0, Audit::IP_MAX_LENGTH),
                'userAgent' => $context->userAgent === null ? null : mb_substr($context->userAgent, 0, EnrolmentContext::USER_AGENT_MAX_LENGTH),
                'via' => $context->via,
                'id' => Uuid::fromHexToBytes($methodId),
            ]
        );

        return $affected === 1;
    }

    public function markUsed(string $methodId, int $step): bool
    {
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_METHOD . '` SET `last_used_step` = :step, `last_used_at` = :now'
            . ' WHERE `id` = :id AND (`last_used_step` IS NULL OR `last_used_step` < :step)',
            ['step' => $step, 'now' => Time::toDb($this->clock->now()), 'id' => Uuid::fromHexToBytes($methodId)]
        );

        return $affected === 1;
    }

    public function markUsedAt(string $methodId, \DateTimeImmutable $at): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_METHOD . '` SET `last_used_at` = :at WHERE `id` = :id',
            ['at' => Time::toDb($at), 'id' => Uuid::fromHexToBytes($methodId)]
        );
    }

    public function rename(string $userId, string $methodId, string $name): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_METHOD . '` SET `name` = :name WHERE `id` = :id AND `user_id` = :userId',
            ['name' => $name, 'id' => Uuid::fromHexToBytes($methodId), 'userId' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function clearPendingSecret(string $methodId, string $secret): bool
    {
        if ($secret === '') {
            return false;
        }
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_METHOD . '` SET `secret` = \'\''
            . ' WHERE `id` = :id AND `secret` = :secret AND `confirmed_at` IS NULL',
            ['id' => Uuid::fromHexToBytes($methodId), 'secret' => $secret]
        );

        return $affected === 1;
    }

    public function delete(string $userId, string $methodId): void
    {
        $this->connection->delete(
            Schema::TABLE_METHOD,
            ['id' => Uuid::fromHexToBytes($methodId), 'user_id' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function deleteUnconfirmed(string $userId, string $methodId): bool
    {
        $affected = $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_METHOD . '`'
            . ' WHERE `id` = :id AND `user_id` = :userId AND `confirmed_at` IS NULL',
            ['id' => Uuid::fromHexToBytes($methodId), 'userId' => Uuid::fromHexToBytes($userId)]
        );

        return $affected === 1;
    }

    public function deleteAllForUser(string $userId): void
    {
        $this->connection->delete(Schema::TABLE_METHOD, ['user_id' => Uuid::fromHexToBytes($userId)]);
    }

    public function deleteUnconfirmedForUserOlderThan(string $userId, \DateTimeImmutable $t): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_METHOD . '` WHERE `user_id` = :userId AND `confirmed_at` IS NULL AND `created_at` < :t',
            ['userId' => Uuid::fromHexToBytes($userId), 't' => Time::toDb($t)]
        );
    }

    public function deleteUnconfirmedOlderThan(\DateTimeImmutable $t): void
    {
        $this->connection->executeStatement(
            'DELETE FROM `' . Schema::TABLE_METHOD . '` WHERE `confirmed_at` IS NULL AND `created_at` < :t',
            ['t' => Time::toDb($t)]
        );
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(array $row): MethodRecord
    {
        return new MethodRecord(
            Uuid::fromBytesToHex((string) $row['id']),
            Uuid::fromBytesToHex((string) $row['user_id']),
            (string) $row['type'],
            $row['name'] === null ? null : (string) $row['name'],
            (string) $row['secret'],
            Time::fromDbOrNull($row['confirmed_at']),
            $row['last_used_step'] === null ? null : (int) $row['last_used_step'],
            Time::fromDbOrNull($row['last_used_at']),
            Time::fromDb((string) $row['created_at']),
            self::nullableString($row['confirmed_ip'] ?? null),
            self::nullableString($row['confirmed_user_agent'] ?? null),
            self::nullableString($row['confirmed_via'] ?? null),
        );
    }

    private static function nullableString(mixed $value): ?string
    {
        return $value === null ? null : (string) $value;
    }
}
