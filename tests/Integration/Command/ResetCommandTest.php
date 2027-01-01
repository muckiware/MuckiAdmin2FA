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
namespace MuckiAdmin2FA\tests\Integration\Command;

use MuckiAdmin2FA\Command\ResetCommand;
use MuckiAdmin2FA\Command\StatusCommand;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Symfony\Component\Console\Tester\CommandTester;

final class ResetCommandTest extends TestCase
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

    public function testResetByUsername(): void
    {
        $this->addConfirmedTotp();
        $tester = new CommandTester($this->getContainer()->get(ResetCommand::class));

        $exit = $tester->execute(['username' => $this->username]);

        static::assertSame(0, $exit);
        static::assertStringContainsString($this->username, $tester->getDisplay());
        static::assertStringContainsString('reset', $tester->getDisplay());
        static::assertSame([], $this->methodRepository()->listConfirmed($this->userId));
    }

    public function testUnknownUserExitCodeOne(): void
    {
        $tester = new CommandTester($this->getContainer()->get(ResetCommand::class));

        $exit = $tester->execute(['username' => 'no-such-user-' . $this->userId]);

        static::assertSame(1, $exit);
        static::assertStringContainsString('not found', $tester->getDisplay());
    }

    public function testStatusTableForOneUser(): void
    {
        $this->addConfirmedTotp();
        $tester = new CommandTester($this->getContainer()->get(StatusCommand::class));

        $exit = $tester->execute(['username' => $this->username]);

        $display = $tester->getDisplay();
        static::assertSame(0, $exit);
        foreach (['Username', 'Admin', '2FA', 'Methoden', 'Exempt', 'Frist bis'] as $header) {
            static::assertStringContainsString($header, $display);
        }
        static::assertStringContainsString($this->username, $display);
        static::assertStringContainsString('aktiv', $display);
        static::assertStringContainsString('totp', $display);
    }

    public function testStatusPrintsEmailMethodsAndMarksUnusableOnes(): void
    {
        $this->addConfirmedEmail();
        $tester = new CommandTester($this->getContainer()->get(StatusCommand::class));

        static::assertSame(0, $tester->execute(['username' => $this->username]));
        static::assertStringContainsString('email', $tester->getDisplay());
        static::assertStringContainsString('aktiv', $tester->getDisplay());
        static::assertStringNotContainsString('ungültig', $tester->getDisplay());
        static::assertStringNotContainsString($this->userEmail(), $tester->getDisplay());

        $this->methodRepository()->deleteAllForUser($this->userId);
        $this->addConfirmedEmail('old-address@example.test');
        static::assertSame(0, $tester->execute(['username' => $this->username]));
        static::assertStringContainsString('email (ungültig)', $tester->getDisplay());
        static::assertStringNotContainsString('aktiv', $tester->getDisplay());
    }

    public function testResetDeletesEmailMethods(): void
    {
        $this->addConfirmedTotp();
        $this->addConfirmedEmail();
        $this->addConfirmedEmail(null, false);
        $tester = new CommandTester($this->getContainer()->get(ResetCommand::class));

        static::assertSame(0, $tester->execute(['username' => $this->username]));

        static::assertSame([], $this->methodRepository()->listConfirmed($this->userId));
        static::assertSame([], $this->methodRepository()->listUnconfirmed($this->userId));
    }

    public function testStatusUnknownUserExitCodeOne(): void
    {
        $tester = new CommandTester($this->getContainer()->get(StatusCommand::class));

        static::assertSame(1, $tester->execute(['username' => 'no-such-user-' . $this->userId]));
    }

    public function testCommandsAreRegistered(): void
    {
        $commands = $this->getContainer()->get('console.command_loader')->getNames();

        static::assertContains('mucki:admin-2fa:reset', $commands);
        static::assertContains('mucki:admin-2fa:status', $commands);
    }
}
