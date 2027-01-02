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
namespace MuckiAdmin2FA\Migration;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Core\Defaults;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Stage 3 (passkeys): credential table, single-use ticket table and the WebAuthn challenge column.
 * Idempotent: tables use IF NOT EXISTS, the column is only added when it is missing.
 */
final class Migration1798974000Passkey extends MigrationStep
{
    public const TABLE_PASSKEY = Defaults::TABLE_PREFIX . 'passkey';
    public const TABLE_TICKET = Defaults::TABLE_PREFIX . 'passkey_ticket';

    /** Drop order: the passkey table references the method table. */
    public const TABLES = [
        self::TABLE_PASSKEY,
        self::TABLE_TICKET,
    ];

    public function getCreationTimestamp(): int
    {
        return 1798974000;
    }

    public function update(Connection $connection): void
    {
        $connection->executeStatement($this->passkeyTable());
        $connection->executeStatement($this->ticketTable());
        if (!$this->hasChallengeColumn($connection)) {
            $connection->executeStatement(
                'ALTER TABLE `' . Migration1798714800CreateTables::TABLE_CHALLENGE . '` ADD COLUMN `webauthn_challenge` VARBINARY(64) NULL'
            );
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    private function options(): string
    {
        return ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    }

    private function passkeyTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_PASSKEY . '` (
            `method_id` BINARY(16) NOT NULL,
            `user_id` BINARY(16) NOT NULL,
            `credential_id` VARBINARY(255) NOT NULL,
            `public_key` TEXT NOT NULL,
            `rp_id` VARCHAR(255) NOT NULL,
            `sign_count` BIGINT UNSIGNED NOT NULL DEFAULT 0,
            `aaguid` CHAR(32) NULL,
            `transports` JSON NULL,
            `created_at` DATETIME(3) NOT NULL,
            `updated_at` DATETIME(3) NULL,
            PRIMARY KEY (`method_id`),
            UNIQUE KEY `uniq.mucki_admin_2fa_passkey.credential_rp` (`credential_id`, `rp_id`),
            KEY `idx.mucki_admin_2fa_passkey.user_id` (`user_id`),
            CONSTRAINT `fk.mucki_admin_2fa_passkey.method_id` FOREIGN KEY (`method_id`)
                REFERENCES `' . Migration1798714800CreateTables::TABLE_METHOD . '` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
            CONSTRAINT `fk.mucki_admin_2fa_passkey.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }

    private function ticketTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_TICKET . '` (
            `ticket_hash` CHAR(64) NOT NULL,
            `expires_at` DATETIME(3) NOT NULL,
            PRIMARY KEY (`ticket_hash`),
            KEY `idx.mucki_admin_2fa_passkey_ticket.expires_at` (`expires_at`)
        )' . $this->options();
    }

    /**
     * MigrationStep has no columnExists() helper in 6.6/6.7.
     */
    private function hasChallengeColumn(Connection $connection): bool
    {
        return $connection->fetchOne(
            'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table AND COLUMN_NAME = :column',
            ['table' => Migration1798714800CreateTables::TABLE_CHALLENGE, 'column' => 'webauthn_challenge']
        ) !== false;
    }
}
