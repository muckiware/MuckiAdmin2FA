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
 * Security audit of the enrolment on the method row: client IP, user agent and the path (login_setup|profile).
 * Idempotent: every column is only added when it is missing.
 */
final class Migration1798801200EnrolmentAudit extends MigrationStep
{
    public const IP_MAX_LENGTH = 45;
    public const VIA_MAX_LENGTH = 16;

    private const COLUMNS = [
        'confirmed_ip' => 'VARCHAR(45) NULL AFTER `confirmed_at`',
        'confirmed_user_agent' => 'VARCHAR(255) NULL AFTER `confirmed_ip`',
        'confirmed_via' => 'VARCHAR(16) NULL AFTER `confirmed_user_agent`',
    ];

    public function getCreationTimestamp(): int
    {
        return 1798801200;
    }

    public function update(Connection $connection): void
    {
        foreach (self::COLUMNS as $column => $definition) {
            if ($this->hasColumn($connection, $column)) {
                continue;
            }
            $connection->executeStatement(
                'ALTER TABLE `' . Migration1798714800CreateTables::TABLE_METHOD . '` ADD COLUMN `' . $column . '` ' . $definition
            );
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    /**
     * MigrationStep has no columnExists() helper in 6.6/6.7.
     */
    private function hasColumn(Connection $connection, string $column): bool
    {
        return $connection->fetchOne(
            'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table AND COLUMN_NAME = :column',
            ['table' => Migration1798714800CreateTables::TABLE_METHOD, 'column' => $column]
        ) !== false;
    }
}
