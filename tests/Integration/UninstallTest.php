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
    }

    public function testUninstallDropsTables(): void
    {
        $this->uninstall(false);

        foreach (Migration1798714800CreateTables::TABLES as $table) {
            static::assertFalse($this->tableExists($table), $table);
        }
        static::assertSame(0, $this->mailTemplateTypeCount());
    }

    public function testUninstallKeepsTablesWithKeepUserData(): void
    {
        $this->uninstall(true);

        foreach (Migration1798714800CreateTables::TABLES as $table) {
            static::assertTrue($this->tableExists($table), $table);
        }
        static::assertSame(1, $this->mailTemplateTypeCount());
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

    private function mailTemplateTypeCount(): int
    {
        return (int) $this->connection->fetchOne(
            'SELECT COUNT(*) FROM mail_template_type WHERE technical_name = :name',
            ['name' => Migration1798801260EnrolmentMailTemplate::MAIL_TEMPLATE_TYPE]
        );
    }

    private function tableExists(string $table): bool
    {
        return $this->connection->fetchOne('SHOW TABLES LIKE :t', ['t' => $table]) !== false;
    }
}
