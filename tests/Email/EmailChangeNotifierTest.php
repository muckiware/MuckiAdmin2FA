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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Email\EmailChangeNotifier;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryEnrolmentMailSource;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Content\Mail\Service\AbstractMailService;

final class EmailChangeNotifierTest extends TestCase
{
    private const USER = '0190a7e2c3b47a1e9d2f3c4b5a6d7e8f';
    private const OLD_EMAIL = 'Anna.Old@example.test';
    private const NEW_EMAIL = 'anna.new@example.test';

    private InMemoryEnrolmentMailSource $source;
    private RecordingLogger $logger;
    /** @var list<array{array<string, mixed>, array<string, mixed>}> */
    private array $sent = [];
    private ?\Throwable $sendFailure = null;

    protected function setUp(): void
    {
        $this->source = new InMemoryEnrolmentMailSource();
        // The recipient row already holds the NEW address (the notifier runs after the write).
        $this->source->recipients[self::USER] =
            new EnrolmentRecipient(self::NEW_EMAIL, 'Anna', 'Admin', 'anna', 'de-DE');
        $this->source->template = new EnrolmentMailTemplate('Subject', '<p>{{ username }}</p>', 'Plain', 'Tpl sender');
        $this->logger = new RecordingLogger();
    }

    public function testMailsTheOldAddressInTheUsersLocaleWithoutTheNewAddress(): void
    {
        $this->notifier()->notify(self::USER, self::OLD_EMAIL);

        static::assertCount(1, $this->sent);
        [$data, $templateData] = $this->sent[0];
        static::assertSame([self::OLD_EMAIL => 'Anna Admin'], $data['recipients']);
        static::assertSame('Subject', $data['subject']);
        static::assertSame('<p>{{ username }}</p>', $data['contentHtml']);
        static::assertSame('Plain', $data['contentPlain']);
        static::assertSame('Demo Shop', $data['senderName']);
        static::assertArrayHasKey('salesChannelId', $data, '6.6 reads the key without isset');
        static::assertNull($data['salesChannelId']);
        static::assertSame(['de-DE'], $this->source->requestedLocales);
        static::assertSame(['mucki_admin_2fa.email_changed'], $this->source->requestedTypes);

        static::assertSame([
            'eventName' => 'mucki_admin_2fa.email_changed',
            'firstName' => 'Anna',
            'lastName' => 'Admin',
            'username' => 'anna',
            'changedAtUtc' => '2027-01-01 10:30:00',
            'shopName' => 'Demo Shop',
            'sensitive' => true,
        ], $templateData);
        static::assertStringNotContainsString(self::NEW_EMAIL, (string) json_encode($this->sent[0]));
    }

    public function testLogsTheInvalidationWithoutAnyAddress(): void
    {
        $this->notifier()->notify(self::USER, self::OLD_EMAIL);

        static::assertTrue($this->logger->has(
            'info: [MuckiAdmin2FA] email_method_invalidated user=' . self::USER . ' reason=address_changed'
        ));
        $log = strtolower(implode("\n", $this->logger->lines));
        static::assertStringNotContainsString(strtolower(self::OLD_EMAIL), $log);
        static::assertStringNotContainsString(self::NEW_EMAIL, $log);
        static::assertStringNotContainsString('@', $log);
    }

    public function testFallsBackToTemplateSenderAndUsername(): void
    {
        $this->source->recipients[self::USER] = new EnrolmentRecipient(self::NEW_EMAIL, '', '', 'anna', null);

        $this->notifier('')->notify(self::USER, self::OLD_EMAIL);

        static::assertSame([self::OLD_EMAIL => 'anna'], $this->sent[0][0]['recipients']);
        static::assertSame('Tpl sender', $this->sent[0][0]['senderName']);
        static::assertSame('Tpl sender', $this->sent[0][1]['shopName']);
        static::assertSame([null], $this->source->requestedLocales);
    }

    public function testSendFailureIsSwallowedAndLoggedWithUserIdAndExceptionClassOnly(): void
    {
        $this->sendFailure = new \RuntimeException('SMTP rejected ' . self::OLD_EMAIL);

        $this->notifier()->notify(self::USER, self::OLD_EMAIL);

        static::assertTrue($this->logger->has(
            'error: [MuckiAdmin2FA] email_change_mail_failed user=' . self::USER . ' reason=RuntimeException'
        ));
        static::assertStringNotContainsString('@', implode("\n", $this->logger->lines));
    }

    public function testMailServiceReturningNullIsLogged(): void
    {
        $this->notifier(returnNull: true)->notify(self::USER, self::OLD_EMAIL);

        static::assertTrue($this->logger->has('email_change_mail_failed user=' . self::USER . ' reason=not_sent'));
    }

    public function testMissingTemplateOrUserIsLoggedAndSendsNothing(): void
    {
        $this->source->template = null;
        $this->notifier()->notify(self::USER, self::OLD_EMAIL);
        static::assertTrue($this->logger->has('email_change_mail_failed user=' . self::USER . ' reason=no_template'));

        $other = '0190a7e2c3b47a1e9d2f3c4b5a6d7e90';
        $this->notifier()->notify($other, self::OLD_EMAIL);
        static::assertTrue($this->logger->has('email_change_mail_failed user=' . $other . ' reason=no_user'));
        static::assertTrue($this->logger->has('email_method_invalidated user=' . $other));
        static::assertSame([], $this->sent);
    }

    public function testEmptyOldAddressOnlyLogs(): void
    {
        $this->notifier()->notify(self::USER, '  ');

        static::assertSame([], $this->sent);
        static::assertTrue($this->logger->has('email_method_invalidated user=' . self::USER));
        static::assertFalse($this->logger->has('email_change_mail_failed'));
    }

    private function notifier(string $shopName = 'Demo Shop', bool $returnNull = false): EmailChangeNotifier
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getShopName')->willReturn($shopName);

        $mailService = $this->createMock(AbstractMailService::class);
        $mailService->method('send')->willReturnCallback(
            function (array $data, $context, array $templateData) use ($returnNull) {
                if ($this->sendFailure !== null) {
                    throw $this->sendFailure;
                }
                $this->sent[] = [$data, $templateData];

                return $returnNull ? null : new \Symfony\Component\Mime\Email();
            }
        );
        $clock = new MutableClock(new \DateTimeImmutable('2027-01-01 10:30:00', new \DateTimeZone('UTC')));

        return new EmailChangeNotifier($this->source, $mailService, $settings, new AuditLogger($this->logger), $clock);
    }
}
