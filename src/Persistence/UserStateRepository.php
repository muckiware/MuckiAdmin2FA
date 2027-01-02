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
use MuckiAdmin2FA\Core\Defaults;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables as Schema;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * DBAL access to the per-user 2FA state.
 */
final class UserStateRepository implements UserStateStorage
{
    public function __construct(
        private readonly Connection $connection,
        private readonly Clock $clock,
    ) {
    }

    /**
     * Returns the default state (nothing set) if the user has no row yet.
     */
    public function get(string $userId): UserState
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM `' . Schema::TABLE_USER_STATE . '` WHERE `user_id` = :userId',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return $row === false ? UserState::default($userId) : $this->hydrate($userId, $row);
    }

    public function registerFailure(string $userId, \DateTimeImmutable $now, int $windowSeconds): int
    {
        $table = '`' . Schema::TABLE_USER_STATE . '`';
        $restart = '(`failed_window_started_at` IS NULL OR `failed_window_started_at` <= :windowStart)';
        // MySQL evaluates the SET assignments left to right: failed_attempts must come first so that
        // both conditions read the old value of failed_window_started_at.
        $this->connection->executeStatement(
            'INSERT INTO ' . $table . ' (`user_id`, `failed_attempts`, `failed_window_started_at`, `created_at`)
             VALUES (:userId, 1, :now, :now)
             ON DUPLICATE KEY UPDATE
                `failed_attempts` = IF(' . $restart . ', 1, `failed_attempts` + 1),
                `failed_window_started_at` = IF(' . $restart . ', :now, `failed_window_started_at`),
                `updated_at` = :now',
            [
                'userId' => Uuid::fromHexToBytes($userId),
                'now' => Time::toDb($now),
                'windowStart' => Time::toDb($now->modify('-' . $windowSeconds . ' seconds')),
            ]
        );

        return (int) $this->connection->fetchOne(
            'SELECT `failed_attempts` FROM ' . $table . ' WHERE `user_id` = :userId',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );
    }

    public function setPreferredMethod(string $userId, string $method): void
    {
        $this->connection->executeStatement(
            'INSERT INTO `' . Schema::TABLE_USER_STATE . '` (`user_id`, `preferred_method`, `created_at`)
             VALUES (:userId, :method, :now)
             ON DUPLICATE KEY UPDATE `preferred_method` = VALUES(`preferred_method`), `updated_at` = VALUES(`created_at`)',
            [
                'userId' => Uuid::fromHexToBytes($userId),
                'method' => $method,
                'now' => Time::toDb($this->clock->now()),
            ]
        );
    }

    public function setExempt(string $userId, bool $exempt, ?string $byUserId, \DateTimeImmutable $now): void
    {
        $this->connection->executeStatement(
            'INSERT INTO `' . Schema::TABLE_USER_STATE . '` (`user_id`, `exempt`, `exempt_by`, `exempt_at`, `created_at`)
             VALUES (:userId, :exempt, :by, :at, :now)
             ON DUPLICATE KEY UPDATE `exempt` = VALUES(`exempt`), `exempt_by` = VALUES(`exempt_by`),
                `exempt_at` = VALUES(`exempt_at`), `updated_at` = VALUES(`created_at`)',
            [
                'userId' => Uuid::fromHexToBytes($userId),
                'exempt' => $exempt ? 1 : 0,
                'by' => $byUserId === null ? null : Uuid::fromHexToBytes($byUserId),
                'at' => Time::toDb($now),
                'now' => Time::toDb($now),
            ]
        );
    }

    public function lockUntil(string $userId, \DateTimeImmutable $until): void
    {
        $this->connection->executeStatement(
            'INSERT INTO `' . Schema::TABLE_USER_STATE . '` (`user_id`, `locked_until`, `created_at`)
             VALUES (:userId, :until, :now)
             ON DUPLICATE KEY UPDATE `locked_until` = VALUES(`locked_until`), `updated_at` = VALUES(`created_at`)',
            [
                'userId' => Uuid::fromHexToBytes($userId),
                'until' => Time::toDb($until),
                'now' => Time::toDb($this->clock->now()),
            ]
        );
    }

    public function resetFailures(string $userId): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_USER_STATE . '`
             SET `failed_attempts` = 0, `failed_window_started_at` = NULL, `locked_until` = NULL, `updated_at` = :now
             WHERE `user_id` = :userId',
            ['userId' => Uuid::fromHexToBytes($userId), 'now' => Time::toDb($this->clock->now())]
        );
    }

    public function startGraceIfMissing(string $userId, \DateTimeImmutable $now): \DateTimeImmutable
    {
        $this->connection->executeStatement(
            'INSERT INTO `' . Schema::TABLE_USER_STATE . '` (`user_id`, `grace_started_at`, `created_at`)
             VALUES (:userId, :now, :now)
             ON DUPLICATE KEY UPDATE
                `grace_started_at` = COALESCE(`grace_started_at`, VALUES(`grace_started_at`))',
            ['userId' => Uuid::fromHexToBytes($userId), 'now' => Time::toDb($now)]
        );
        $stored = $this->connection->fetchOne(
            'SELECT `grace_started_at` FROM `' . Schema::TABLE_USER_STATE . '` WHERE `user_id` = :userId',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );

        return Time::fromDbOrNull($stored) ?? $now;
    }

    public function reserveEmailSend(string $userId, \DateTimeImmutable $now, int $minGapSeconds, int $maxPerHour): bool
    {
        $this->connection->executeStatement(
            'INSERT IGNORE INTO `' . Schema::TABLE_USER_STATE . '` (`user_id`, `created_at`) VALUES (:userId, :now)',
            ['userId' => Uuid::fromHexToBytes($userId), 'now' => Time::toDb($now)]
        );
        $expired = '(`email_window_started_at` IS NULL OR `email_window_started_at` <= :windowLimit)';
        // SET assignments are evaluated left to right: the window count must be set before the window start.
        $affected = $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_USER_STATE . '` SET'
            . ' `email_window_count` = IF(' . $expired . ', 1, `email_window_count` + 1),'
            . ' `email_window_started_at` = IF(' . $expired . ', :now, `email_window_started_at`),'
            . ' `email_last_sent_at` = :now, `updated_at` = :now'
            . ' WHERE `user_id` = :userId'
            . ' AND (`email_last_sent_at` IS NULL OR `email_last_sent_at` <= :gapLimit)'
            . ' AND (' . $expired . ' OR `email_window_count` < :max)',
            [
                'userId' => Uuid::fromHexToBytes($userId),
                'now' => Time::toDb($now),
                'gapLimit' => Time::toDb($now->modify('-' . $minGapSeconds . ' seconds')),
                'windowLimit' => Time::toDb($now->modify('-' . Defaults::EMAIL_SEND_WINDOW_SECONDS . ' seconds')),
                'max' => $maxPerHour,
            ]
        );

        return $affected === 1;
    }

    public function releaseEmailSend(string $userId): void
    {
        $this->connection->executeStatement(
            'UPDATE `' . Schema::TABLE_USER_STATE . '` SET `email_window_count` = GREATEST(`email_window_count` - 1, 0)'
            . ' WHERE `user_id` = :userId',
            ['userId' => Uuid::fromHexToBytes($userId)]
        );
    }

    /**
     * @param array<string, mixed> $row
     */
    private function hydrate(string $userId, array $row): UserState
    {
        return new UserState(
            $userId,
            Time::fromDbOrNull($row['grace_started_at']),
            $row['preferred_method'] === null ? null : (string) $row['preferred_method'],
            (bool) $row['exempt'],
            $row['exempt_by'] === null ? null : Uuid::fromBytesToHex((string) $row['exempt_by']),
            Time::fromDbOrNull($row['exempt_at']),
            (int) $row['failed_attempts'],
            Time::fromDbOrNull($row['failed_window_started_at']),
            Time::fromDbOrNull($row['locked_until']),
            Time::fromDbOrNull($row['email_last_sent_at']),
            Time::fromDbOrNull($row['email_window_started_at']),
            (int) $row['email_window_count'],
        );
    }
}
