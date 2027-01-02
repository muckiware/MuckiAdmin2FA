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
namespace MuckiAdmin2FA\tests\Integration;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Migration\Migration1798714800CreateTables;
use MuckiAdmin2FA\Migration\Migration1798801200EnrolmentAudit;
use MuckiAdmin2FA\Migration\Migration1798801260EnrolmentMailTemplate;
use MuckiAdmin2FA\Migration\Migration1798887600EmailCode;
use MuckiAdmin2FA\Migration\Migration1798887660EmailMailTemplates;
use MuckiAdmin2FA\Migration\Migration1798974000Passkey;
use MuckiAdmin2FA\MuckiAdmin2FA;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Migration\MigrationCollection;
use Shopware\Core\Framework\Plugin\Context\UninstallContext;
use Shopware\Core\Framework\Test\TestCaseBase\KernelTestBehaviour;

/**
 * DDL cannot run inside the rolled-back test transaction, so this uses the kernel only and
 * recreates the tables afterwards.
 */
final class UninstallTest extends TestCase
{
    use KernelTestBehaviour;

    private const MAIL_TYPES = [
        Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE,
        Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE,
        Migration1798887660EmailMailTemplates::EMAIL_CHANGED_TYPE,
    ];

    private Connection $connection;

    protected function setUp(): void
    {
        $this->connection = $this->getContainer()->get(Connection::class);
    }

    protected function tearDown(): void
    {
        (new Migration1798714800CreateTables())->update($this->connection);
        (new Migration1798801200EnrolmentAudit())->update($this->connection);
        (new Migration1798801260EnrolmentMailTemplate())->update($this->connection);
        (new Migration1798887600EmailCode())->update($this->connection);
        (new Migration1798887660EmailMailTemplates())->update($this->connection);
        (new Migration1798974000Passkey())->update($this->connection);
    }


    public function testUninstallDropsTables(): void
    {
        $this->uninstall(false);

        foreach (Migration1798714800CreateTables::TABLES as $table) {
            static::assertFalse($this->tableExists($table), $table);
        }
        foreach (Migration1798974000Passkey::TABLES as $table) {
            static::assertFalse($this->tableExists($table), $table);
        }
        foreach (self::MAIL_TYPES as $type) {
            static::assertSame(0, $this->mailTemplateTypeCount($type), $type);
            static::assertSame(0, $this->mailTemplateCount($type), $type);
        }
    }

    public function testUninstallKeepsTablesWithKeepUserData(): void
    {
        $this->uninstall(true);

        foreach (Migration1798714800CreateTables::TABLES as $table) {
            static::assertTrue($this->tableExists($table), $table);
        }
        foreach (Migration1798974000Passkey::TABLES as $table) {
            static::assertTrue($this->tableExists($table), $table);
        }
        foreach (self::MAIL_TYPES as $type) {
            static::assertSame(1, $this->mailTemplateTypeCount($type), $type);
            static::assertSame(1, $this->mailTemplateCount($type), $type);
        }
    }

    public function testEmailMailTemplatesMigrationIsIdempotentAndKeepsEditedTemplates(): void
    {
        $migration = new Migration1798887660EmailMailTemplates();
        // DML only: rolled back, so the edited subject does not leak into other tests.
        $this->connection->beginTransaction();
        try {
            $this->assertMigrationKeepsEditedSubject($migration);
        } finally {
            $this->connection->rollBack();
        }
        static::assertSame(1798887660, $migration->getCreationTimestamp());
    }

    private function assertMigrationKeepsEditedSubject(Migration1798887660EmailMailTemplates $migration): void
    {
        $this->connection->executeStatement(
            'UPDATE `mail_template_translation`
             JOIN `mail_template` ON `mail_template`.`id` = `mail_template_translation`.`mail_template_id`
             JOIN `mail_template_type` ON `mail_template_type`.`id` = `mail_template`.`mail_template_type_id`
             SET `mail_template_translation`.`subject` = :subject WHERE `mail_template_type`.`technical_name` = :type',
            ['subject' => 'Edited by the shop owner', 'type' => Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE]
        );

        $migration->update($this->connection);
        $migration->update($this->connection);

        static::assertSame(1, $this->mailTemplateTypeCount(Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE));
        static::assertSame(1, $this->mailTemplateCount(Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE));
        static::assertSame(['Edited by the shop owner'], array_values(array_unique($this->connection->fetchFirstColumn(
            'SELECT `mail_template_translation`.`subject` FROM `mail_template_translation`
             JOIN `mail_template` ON `mail_template`.`id` = `mail_template_translation`.`mail_template_id`
             JOIN `mail_template_type` ON `mail_template_type`.`id` = `mail_template`.`mail_template_type_id`
             WHERE `mail_template_type`.`technical_name` = :type',
            ['type' => Migration1798887660EmailMailTemplates::EMAIL_CODE_TYPE]
        ))));
    }

    public function testEmailCodeMigrationIsIdempotentAndAddsColumns(): void
    {
        $migration = new Migration1798887600EmailCode();

        $migration->update($this->connection);
        $migration->update($this->connection);

        foreach (Migration1798887600EmailCode::COLUMNS as $table => $columns) {
            foreach (array_keys($columns) as $column) {
                static::assertNotFalse($this->connection->fetchOne(
                    'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :t AND COLUMN_NAME = :c',
                    ['t' => $table, 'c' => $column]
                ), $table . '.' . $column);
            }
        }
        static::assertSame(1798887600, $migration->getCreationTimestamp());
    }

    public function testPasskeyMigrationIsIdempotent(): void
    {
        $migration = new Migration1798974000Passkey();

        $migration->update($this->connection);
        $migration->update($this->connection);

        foreach (Migration1798974000Passkey::TABLES as $table) {
            static::assertTrue($this->tableExists($table), $table);
        }
        static::assertNotFalse($this->connection->fetchOne(
            'SELECT 1 FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :t AND COLUMN_NAME = :c',
            ['t' => Migration1798714800CreateTables::TABLE_CHALLENGE, 'c' => 'webauthn_challenge']
        ));
        static::assertSame(1798974000, $migration->getCreationTimestamp());
    }

    private function uninstall(bool $keepUserData): void
    {
        $plugin = new MuckiAdmin2FA(true, dirname(__DIR__, 2));
        $plugin->setContainer($this->getContainer());
        $plugin->uninstall(new UninstallContext(
            $plugin,
            Context::createDefaultContext(),
            '6.7.0.0',
            '0.1.0',
            $this->createMock(MigrationCollection::class),
            $keepUserData
        ));
    }

    private function mailTemplateTypeCount(string $type): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM mail_template_type WHERE technical_name = :name',
            ['name' => $type]
        );
    }

    private function mailTemplateCount(string $type): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM mail_template
             JOIN mail_template_type ON mail_template_type.id = mail_template.mail_template_type_id
             WHERE mail_template_type.technical_name = :name',
            ['name' => $type]
        );
    }

    private function tableExists(string $table): bool
    {
        return $this->connection->fetchOne('SHOW TABLES LIKE :t', ['t' => $table]) !== false;
    }
}
