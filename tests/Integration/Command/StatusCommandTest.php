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
namespace MuckiAdmin2FA\tests\Integration\Command;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Command\StatusCommand;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyRepository;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Symfony\Component\Console\Tester\CommandTester;

final class StatusCommandTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use TokenEndpointTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
    }

    protected function tearDown(): void
    {
        $this->tearDownTokenEndpoint();
    }

    private function addPasskey(string $rpId): void
    {
        $id = Uuid::randomHex();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->methodRepository()->insert(new MethodRecord($id, $this->userId, 'passkey', 'Key', '', $now, null, null, $now));
        (new PasskeyRepository($this->getContainer()->get(Connection::class)))->insert(
            new PasskeyRecord($id, $this->userId, random_bytes(16), 'PEM', $rpId, 0, null, [], $now)
        );
    }

    /**
     * The CLI has no request, so no passkey is "usable" there; it still counts as configured and is listed with the
     * number of passkeys, never as invalid.
     */
    public function testShowsPasskeyCount(): void
    {
        $this->addConfirmedTotp();
        $this->addPasskey('admin.test');
        $tester = new CommandTester($this->getContainer()->get(StatusCommand::class));

        static::assertSame(0, $tester->execute(['username' => $this->username]));

        $display = $tester->getDisplay();
        static::assertStringContainsString('aktiv', $display);
        static::assertStringContainsString('totp', $display);
        static::assertStringContainsString('passkey (1)', $display);
        static::assertStringNotContainsString('passkey (ungültig)', $display);
    }

    public function testPasskeysOfSeveralHostsAreCountedAndCountAsConfigured(): void
    {
        $this->addPasskey('admin.test');
        $this->addPasskey('staging.test');
        $tester = new CommandTester($this->getContainer()->get(StatusCommand::class));

        $tester->execute(['username' => $this->username]);

        $display = $tester->getDisplay();
        static::assertStringContainsString('passkey (2)', $display);
        static::assertStringContainsString('aktiv', $display);
    }
}
