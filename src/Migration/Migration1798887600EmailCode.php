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
namespace MuckiAdmin2FA\Migration;

use Doctrine\DBAL\Connection;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Stage 2 (e-mail code): code hash and send counters on the challenge, send limits per user on the user state.
 * Idempotent: every column is only added when it is missing.
 */
final class Migration1798887600EmailCode extends MigrationStep
{
    public const COLUMNS = [
        Migration1798714800CreateTables::TABLE_CHALLENGE => [
            'email_code_hash' => 'CHAR(64) NULL',
            'email_code_expires_at' => 'DATETIME(3) NULL',
            'email_send_count' => 'INT NOT NULL DEFAULT 0',
            'email_last_sent_at' => 'DATETIME(3) NULL',
        ],
        Migration1798714800CreateTables::TABLE_USER_STATE => [
            'email_last_sent_at' => 'DATETIME(3) NULL',
            'email_window_started_at' => 'DATETIME(3) NULL',
            'email_window_count' => 'INT NOT NULL DEFAULT 0',
        ],
    ];

    public function getCreationTimestamp(): int
    {
        return 1798887600;
    }

    public function update(Connection $connection): void
    {
        foreach (self::COLUMNS as $table => $columns) {
            foreach ($columns as $column => $definition) {
                if ($this->hasColumn($connection, $table, $column)) {
                    continue;
                }
                $connection->executeStatement('ALTER TABLE `' . $table . '` ADD COLUMN `' . $column . '` ' . $definition);
            }
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    /**
     * MigrationStep has no columnExists() helper in 6.6/6.7.
     */
    private function hasColumn(Connection $connection, string $table, string $column): bool
    {
        return $connection->fetchOne(
            'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table AND COLUMN_NAME = :column',
            ['table' => $table, 'column' => $column]
        ) !== false;
    }
}
