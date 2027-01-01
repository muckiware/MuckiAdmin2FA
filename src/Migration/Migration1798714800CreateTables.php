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
use MuckiAdmin2FA\Core\Defaults;
use Shopware\Core\Framework\Migration\MigrationStep;

/**
 * Creates the five tables of the plugin. All user_id columns reference user.id with ON DELETE CASCADE.
 */
final class Migration1798714800CreateTables extends MigrationStep
{
    public const TABLE_METHOD = Defaults::TABLE_PREFIX . 'method';
    public const TABLE_RECOVERY_CODE = Defaults::TABLE_PREFIX . 'recovery_code';
    public const TABLE_TRUSTED_DEVICE = Defaults::TABLE_PREFIX . 'trusted_device';
    public const TABLE_CHALLENGE = Defaults::TABLE_PREFIX . 'challenge';
    public const TABLE_USER_STATE = Defaults::TABLE_PREFIX . 'user_state';

    public const TABLES = [
        self::TABLE_METHOD,
        self::TABLE_RECOVERY_CODE,
        self::TABLE_TRUSTED_DEVICE,
        self::TABLE_CHALLENGE,
        self::TABLE_USER_STATE,
    ];

    public function getCreationTimestamp(): int
    {
        return 1798714800;
    }

    public function update(Connection $connection): void
    {
        foreach ($this->statements() as $sql) {
            $connection->executeStatement($sql);
        }
    }

    public function updateDestructive(Connection $connection): void
    {
    }

    /**
     * @return list<string>
     */
    private function statements(): array
    {
        return [
            $this->methodTable(),
            $this->recoveryCodeTable(),
            $this->trustedDeviceTable(),
            $this->challengeTable(),
            $this->userStateTable(),
        ];
    }

    private function options(): string
    {
        return ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci';
    }

    private function methodTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_METHOD . '` (
            `id` BINARY(16) NOT NULL,
            `user_id` BINARY(16) NOT NULL,
            `type` VARCHAR(32) NOT NULL,
            `name` VARCHAR(255) NULL,
            `secret` LONGTEXT NOT NULL,
            `confirmed_at` DATETIME(3) NULL,
            `last_used_step` BIGINT NULL,
            `last_used_at` DATETIME(3) NULL,
            `created_at` DATETIME(3) NOT NULL,
            PRIMARY KEY (`id`),
            KEY `idx.mucki_admin_2fa_method.user_type` (`user_id`, `type`),
            CONSTRAINT `fk.mucki_admin_2fa_method.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }

    private function recoveryCodeTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_RECOVERY_CODE . '` (
            `id` BINARY(16) NOT NULL,
            `user_id` BINARY(16) NOT NULL,
            `hash` VARCHAR(255) NOT NULL,
            `used_at` DATETIME(3) NULL,
            `created_at` DATETIME(3) NOT NULL,
            PRIMARY KEY (`id`),
            KEY `idx.mucki_admin_2fa_recovery_code.user_id` (`user_id`),
            CONSTRAINT `fk.mucki_admin_2fa_recovery_code.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }

    private function trustedDeviceTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_TRUSTED_DEVICE . '` (
            `id` BINARY(16) NOT NULL,
            `user_id` BINARY(16) NOT NULL,
            `token_hash` CHAR(64) NOT NULL,
            `user_agent` VARCHAR(255) NULL,
            `expires_at` DATETIME(3) NOT NULL,
            `last_used_at` DATETIME(3) NULL,
            `created_at` DATETIME(3) NOT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `uniq.mucki_admin_2fa_trusted_device.token_hash` (`token_hash`),
            KEY `idx.mucki_admin_2fa_trusted_device.user_id` (`user_id`),
            CONSTRAINT `fk.mucki_admin_2fa_trusted_device.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }

    private function challengeTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_CHALLENGE . '` (
            `id` BINARY(16) NOT NULL,
            `token_hash` CHAR(64) NOT NULL,
            `user_id` BINARY(16) NOT NULL,
            `client_id` VARCHAR(64) NOT NULL,
            `scopes` JSON NOT NULL,
            `purpose` VARCHAR(16) NOT NULL,
            `pending_method_id` BINARY(16) NULL,
            `attempts` INT NOT NULL DEFAULT 0,
            `expires_at` DATETIME(3) NOT NULL,
            `consumed_at` DATETIME(3) NULL,
            `created_at` DATETIME(3) NOT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `uniq.mucki_admin_2fa_challenge.token_hash` (`token_hash`),
            KEY `idx.mucki_admin_2fa_challenge.user_id` (`user_id`),
            CONSTRAINT `fk.mucki_admin_2fa_challenge.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }

    private function userStateTable(): string
    {
        return 'CREATE TABLE IF NOT EXISTS `' . self::TABLE_USER_STATE . '` (
            `user_id` BINARY(16) NOT NULL,
            `grace_started_at` DATETIME(3) NULL,
            `preferred_method` VARCHAR(32) NULL,
            `exempt` TINYINT(1) NOT NULL DEFAULT 0,
            `exempt_by` BINARY(16) NULL,
            `exempt_at` DATETIME(3) NULL,
            `failed_attempts` INT NOT NULL DEFAULT 0,
            `failed_window_started_at` DATETIME(3) NULL,
            `locked_until` DATETIME(3) NULL,
            `created_at` DATETIME(3) NOT NULL,
            `updated_at` DATETIME(3) NULL,
            PRIMARY KEY (`user_id`),
            CONSTRAINT `fk.mucki_admin_2fa_user_state.user_id` FOREIGN KEY (`user_id`)
                REFERENCES `user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
        )' . $this->options();
    }
}
