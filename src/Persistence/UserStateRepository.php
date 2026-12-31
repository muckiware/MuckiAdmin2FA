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
 * DBAL access to the per-user 2FA state.
 */
final class UserStateRepository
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

    public function save(UserState $s): void
    {
        $this->connection->executeStatement(
            'INSERT INTO `' . Schema::TABLE_USER_STATE . '`
                (`user_id`, `grace_started_at`, `preferred_method`, `exempt`, `exempt_by`, `exempt_at`,
                 `failed_attempts`, `failed_window_started_at`, `locked_until`, `created_at`)
             VALUES
                (:userId, :grace, :preferred, :exempt, :exemptBy, :exemptAt, :failed, :window, :locked, :now)
             ON DUPLICATE KEY UPDATE
                `grace_started_at` = VALUES(`grace_started_at`), `preferred_method` = VALUES(`preferred_method`),
                `exempt` = VALUES(`exempt`), `exempt_by` = VALUES(`exempt_by`), `exempt_at` = VALUES(`exempt_at`),
                `failed_attempts` = VALUES(`failed_attempts`), `failed_window_started_at` = VALUES(`failed_window_started_at`),
                `locked_until` = VALUES(`locked_until`), `updated_at` = VALUES(`created_at`)',
            [
                'userId' => Uuid::fromHexToBytes($s->userId),
                'grace' => Time::toDbOrNull($s->graceStartedAt),
                'preferred' => $s->preferredMethod,
                'exempt' => $s->exempt ? 1 : 0,
                'exemptBy' => $s->exemptBy === null ? null : Uuid::fromHexToBytes($s->exemptBy),
                'exemptAt' => Time::toDbOrNull($s->exemptAt),
                'failed' => $s->failedAttempts,
                'window' => Time::toDbOrNull($s->failedWindowStartedAt),
                'locked' => Time::toDbOrNull($s->lockedUntil),
                'now' => Time::toDb($this->clock->now()),
            ]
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
        );
    }
}
