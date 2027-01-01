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
namespace MuckiAdmin2FA\tests\Enrolment;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentNotifier;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryEnrolmentMailSource;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Content\Mail\Service\AbstractMailService;
use Symfony\Component\HttpFoundation\Request;

final class EnrolmentNotifierTest extends TestCase
{
    private const USER = '0190a7e2c3b47a1e9d2f3c4b5a6d7e8f';
    private const METHOD = '0190a7e2c3b47a1e9d2f3c4b5a6d7e90';
    private const SECRET_BLOB = 'encrypted-secret-blob-must-never-leak';
    private const EMAIL = 'anna@example.test';

    private InMemoryMethodStorage $methods;
    private InMemoryEnrolmentMailSource $source;
    private RecordingLogger $logger;
    private bool $notifyEnabled = true;
    /** @var list<array{array<string, mixed>, array<string, mixed>}> */
    private array $sent = [];
    private ?\Throwable $sendFailure = null;

    protected function setUp(): void
    {
        $this->methods = new InMemoryMethodStorage([new MethodRecord(
            self::METHOD,
            self::USER,
            'totp',
            'Phone',
            self::SECRET_BLOB,
            null,
            null,
            null,
            new \DateTimeImmutable('2026-12-31 10:00:00', new \DateTimeZone('UTC')),
        )]);
        $this->source = new InMemoryEnrolmentMailSource();
        $this->source->recipients[self::USER] = new EnrolmentRecipient(self::EMAIL, 'Anna', 'Admin', 'anna', 'de-DE');
        $this->source->template = new EnrolmentMailTemplate('Subject {{ username }}', '<p>{{ ip }}</p>', 'Plain {{ ip }}', 'Template sender');
        $this->logger = new RecordingLogger();
    }

    public function testSendsMailWithAllVariablesToTheUser(): void
    {
        $this->confirm(EnrolmentContext::VIA_LOGIN_SETUP);

        $this->notifier()->notify(self::USER, self::METHOD);

        static::assertCount(1, $this->sent);
        [$data, $templateData] = $this->sent[0];
        static::assertSame([self::EMAIL => 'Anna Admin'], $data['recipients']);
        static::assertSame('Subject {{ username }}', $data['subject']);
        static::assertSame('<p>{{ ip }}</p>', $data['contentHtml']);
        static::assertSame('Plain {{ ip }}', $data['contentPlain']);
        static::assertSame('Demo Shop', $data['senderName']);
        static::assertArrayHasKey('salesChannelId', $data, '6.6 reads the key without isset');
        static::assertNull($data['salesChannelId']);

        static::assertSame('Anna', $templateData['firstName']);
        static::assertSame('Admin', $templateData['lastName']);
        static::assertSame('anna', $templateData['username']);
        static::assertSame('totp', $templateData['methodType']);
        static::assertSame('Phone', $templateData['methodName']);
        static::assertSame('203.0.113.7', $templateData['ip']);
        static::assertSame('Test-Browser/1.0', $templateData['userAgent']);
        static::assertSame('login_setup', $templateData['via']);
        static::assertTrue($templateData['sensitive'], 'keeps personal data out of the core mail error log');
        static::assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$/', $templateData['enrolledAt']);
        static::assertMatchesRegularExpression('/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $templateData['enrolledAtUtc']);
        static::assertSame('mucki_admin_2fa.method_enrolled', $templateData['eventName']);
        static::assertSame(['de-DE'], $this->source->requestedLocales);
        static::assertTrue($this->logger->has('method_enrolled user=' . self::USER . ' method=totp via=login_setup ip=203.0.113.7'));
        static::assertTrue($this->logger->has('enrolment_mail_sent user=' . self::USER));
    }

    public function testNoSecretOrEmailEndsUpInTemplateDataOrLog(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);

        $this->notifier()->notify(self::USER, self::METHOD);

        $templateData = (string) json_encode($this->sent[0][1]);
        static::assertStringNotContainsString(self::SECRET_BLOB, $templateData);
        static::assertStringNotContainsString(self::SECRET_BLOB, (string) json_encode($this->sent[0][0]));
        static::assertStringNotContainsString(self::SECRET_BLOB, implode("\n", $this->logger->lines));
        static::assertStringNotContainsString(self::EMAIL, implode("\n", $this->logger->lines));
        static::assertSame('profile', $this->sent[0][1]['via']);
    }

    public function testFallsBackToTemplateSenderAndUsernameWithoutNames(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);
        $this->source->recipients[self::USER] = new EnrolmentRecipient(self::EMAIL, '', '', 'anna', null);

        $this->notifier('')->notify(self::USER, self::METHOD);

        static::assertSame([self::EMAIL => 'anna'], $this->sent[0][0]['recipients']);
        static::assertSame('Template sender', $this->sent[0][0]['senderName']);
        static::assertSame([null], $this->source->requestedLocales);
    }

    public function testConfigOffSendsNoMailButStillLogsTheEnrolment(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);
        $this->notifyEnabled = false;

        $this->notifier()->notify(self::USER, self::METHOD);

        static::assertSame([], $this->sent);
        static::assertTrue($this->logger->has('method_enrolled user=' . self::USER));
        static::assertFalse($this->logger->has('enrolment_mail'));
    }

    public function testUserWithoutEmailIsSkippedAndLogged(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);
        $this->source->recipients[self::USER] = new EnrolmentRecipient(null, 'Anna', 'Admin', 'anna', 'de-DE');

        $this->notifier()->notify(self::USER, self::METHOD);

        static::assertSame([], $this->sent);
        static::assertTrue($this->logger->has('info: [MuckiAdmin2FA] enrolment_mail_skipped user=' . self::USER . ' reason=no_email'));
    }

    public function testMissingTemplateIsLoggedAsError(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);
        $this->source->template = null;

        $this->notifier()->notify(self::USER, self::METHOD);

        static::assertSame([], $this->sent);
        static::assertTrue($this->logger->has('error: [MuckiAdmin2FA] enrolment_mail_failed user=' . self::USER . ' reason=no_template'));
    }

    public function testSendFailureIsSwallowedAndLoggedWithoutPersonalData(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);
        $this->sendFailure = new \RuntimeException('SMTP rejected ' . self::EMAIL);

        $this->notifier()->notify(self::USER, self::METHOD);

        static::assertTrue($this->logger->has('error: [MuckiAdmin2FA] enrolment_mail_failed user=' . self::USER . ' reason=RuntimeException'));
        static::assertStringNotContainsString(self::EMAIL, implode("\n", $this->logger->lines));
    }

    public function testMailServiceReturningNullIsLogged(): void
    {
        $this->confirm(EnrolmentContext::VIA_PROFILE);

        $this->notifier(returnNull: true)->notify(self::USER, self::METHOD);

        static::assertTrue($this->logger->has('error: [MuckiAdmin2FA] enrolment_mail_failed user=' . self::USER . ' reason=not_sent'));
    }

    public function testUnknownOrUnconfirmedMethodDoesNothing(): void
    {
        $this->notifier()->notify(self::USER, self::METHOD);
        $this->notifier()->notify(self::USER, '0190a7e2c3b47a1e9d2f3c4b5a6d7eff');

        static::assertSame([], $this->sent);
        static::assertSame([], $this->logger->lines);
    }

    public function testContextFromRequestTruncatesUserAgentAndReadsClientIp(): void
    {
        $request = Request::create('/', 'POST', [], [], [], ['REMOTE_ADDR' => '198.51.100.4', 'HTTP_USER_AGENT' => str_repeat('a', 300)]);

        $context = EnrolmentContext::fromRequest($request, EnrolmentContext::VIA_PROFILE);

        static::assertSame('198.51.100.4', $context->ip);
        static::assertSame(255, mb_strlen((string) $context->userAgent));
        static::assertSame('profile', $context->via);
        $none = EnrolmentContext::fromRequest(null, EnrolmentContext::VIA_LOGIN_SETUP);
        static::assertNull($none->ip);
        static::assertNull($none->userAgent);
    }

    private function confirm(string $via): void
    {
        static::assertTrue($this->methods->confirm(self::METHOD, new EnrolmentContext($via, '203.0.113.7', 'Test-Browser/1.0')));
    }

    private function notifier(string $shopName = 'Demo Shop', bool $returnNull = false): EnrolmentNotifier
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('isEnrolmentNotificationEnabled')->willReturnCallback(fn (): bool => $this->notifyEnabled);
        $settings->method('getShopName')->willReturn($shopName);

        $mailService = $this->createMock(AbstractMailService::class);
        $mailService->method('send')->willReturnCallback(function (array $data, $context, array $templateData) use ($returnNull) {
            if ($this->sendFailure !== null) {
                throw $this->sendFailure;
            }
            $this->sent[] = [$data, $templateData];

            return $returnNull ? null : new \Symfony\Component\Mime\Email();
        });

        return new EnrolmentNotifier($this->methods, $this->source, $mailService, $settings, new AuditLogger($this->logger));
    }
}
