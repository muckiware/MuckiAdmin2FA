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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Email\CodeMailer;
use MuckiAdmin2FA\Email\EmailCodeHasher;
use MuckiAdmin2FA\Email\EmailCodeService;
use MuckiAdmin2FA\Email\SendLimiter;
use MuckiAdmin2FA\Enrolment\EnrolmentMailTemplate;
use MuckiAdmin2FA\Enrolment\EnrolmentRecipient;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryEnrolmentMailSource;
use MuckiAdmin2FA\tests\Support\InMemoryUserDirectory;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Adapter\Twig\StringTemplateRenderer;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Twig\Environment;
use Twig\Loader\ArrayLoader;

/**
 * EmailCodeService with real limiter, hasher and CodeMailer; the code is read out of the recorded mail.
 */
final class EmailCodeServiceTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const CID = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const EMAIL = 'anna@example.test';
    private const APP_SECRET = 'unit-test-app-secret-unit-test-app-secret-0123456789';

    private \DateTimeImmutable $t;
    private MutableClock $clock;
    private InMemoryChallengeStorage $challenges;
    private RecordingCodeTransport $transport;
    private RecordingLogger $logger;
    private InMemoryEnrolmentMailSource $source;
    private EmailCodeService $service;

    protected function setUp(): void
    {
        $this->t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $this->clock = new MutableClock($this->t);
        $this->challenges = new InMemoryChallengeStorage();
        $this->transport = new RecordingCodeTransport();
        $this->logger = new RecordingLogger();
        $this->source = new InMemoryEnrolmentMailSource();
        $this->source->recipients[self::USER] = new EnrolmentRecipient(self::EMAIL, 'Anna', 'Admin', 'anna', 'de-DE');
        $this->source->template = new EnrolmentMailTemplate('Code', '<p>{{ code }}</p>', 'Code {{ code }} ({{ validMinutes }})', 'S');
        $directory = new InMemoryUserDirectory();
        $directory->add(new UserInfo(self::USER, 'anna', 'Anna.Admin@Example.test', false));
        $this->service = $this->buildService($directory);
        $this->addChallenge($this->t->modify('+1 day'));
    }

    private function buildService(InMemoryUserDirectory $directory): EmailCodeService
    {
        return new EmailCodeService(
            $this->challenges,
            new SendLimiter($this->challenges, new InMemoryUserStateStorage(), $this->clock),
            new EmailCodeHasher(self::APP_SECRET),
            $this->mailer(),
            $directory,
            new AuditLogger($this->logger),
            $this->clock,
        );
    }

    private function mailer(): CodeMailer
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $key === 'core.basicInformation.email' ? 'shop@example.test' : null
        );
        $renderer = new StringTemplateRenderer(
            new Environment(new ArrayLoader()),
            sys_get_temp_dir() . '/mucki-admin-2fa-unit-twig'
        );

        return new CodeMailer(
            $this->transport,
            $this->source,
            $renderer,
            $config,
            new Settings($config),
            new AuditLogger($this->logger)
        );
    }

    private function addChallenge(\DateTimeImmutable $expiresAt): void
    {
        $this->challenges->insert(new ChallengeRecord(
            self::CID, 'th', self::USER, 'administration', ['write'], 'login', null, 0, $expiresAt, null, $this->t
        ));
    }

    private function challenge(): Challenge
    {
        $r = $this->challenges->rows[self::CID];

        return new Challenge($r->id, $r->userId, 'administration', ['write'], $r->purpose, $r->pendingMethodId, $r->expiresAt);
    }

    private function at(int $seconds): void
    {
        $this->clock->current = $this->t->modify('+' . $seconds . ' seconds');
    }

    private function lastCode(): string
    {
        $mail = $this->transport->sent[array_key_last($this->transport->sent)];
        static::assertSame(1, preg_match('/Code (\d{6}) \(/', (string) $mail->getTextBody(), $m));

        return $m[1];
    }

    public function testSendStoresOnlyTheHashAndMailsTheCode(): void
    {
        $outcome = $this->service->send($this->challenge());

        static::assertSame('sent', $outcome->status);
        static::assertSame(60, $outcome->resendIn);
        static::assertSame('A***@Example.test', $outcome->emailHint);
        $code = $this->lastCode();
        $row = $this->challenges->rows[self::CID];
        static::assertNotNull($row->emailCodeHash);
        static::assertNotSame($code, $row->emailCodeHash);
        static::assertEquals($this->t->modify('+600 seconds'), $row->emailCodeExpiresAt);
        static::assertTrue($this->logger->has('info: [MuckiAdmin2FA] email_code_sent user=' . self::USER . ' purpose=login'));
        static::assertFalse($this->logger->has($code));
        static::assertFalse($this->logger->has('example.test'));
    }

    public function testResendInvalidatesTheOldCodeAndNewCodeWorksOnce(): void
    {
        $this->service->send($this->challenge());
        $old = $this->lastCode();
        $this->at(61);
        $this->service->send($this->challenge());
        $new = $this->lastCode();
        static::assertNotSame($old, $new);

        static::assertFalse($this->service->verify($this->challenge(), $old));
        static::assertTrue($this->service->verify($this->challenge(), ' ' . $new . ' '));
        static::assertFalse($this->service->verify($this->challenge(), $new), 'single use');
    }

    public function testCodeNeverOutlivesItsChallenge(): void
    {
        $this->addChallengeShort();
        $outcome = $this->service->send($this->challenge());
        static::assertSame('sent', $outcome->status);
        static::assertEquals($this->t->modify('+300 seconds'), $this->challenges->rows[self::CID]->emailCodeExpiresAt);
        static::assertStringContainsString('(5)', (string) $this->transport->sent[0]->getTextBody());
        $code = $this->lastCode();

        $this->at(301);

        static::assertFalse($this->service->verify($this->challenge(), $code));
    }

    private function addChallengeShort(): void
    {
        $this->challenges->rows = [];
        $this->addChallenge($this->t->modify('+300 seconds'));
    }

    public function testFailedSendStoresNoHashAndRetryIsThrottled(): void
    {
        $this->transport->failure = new \RuntimeException('smtp down');

        $outcome = $this->service->send($this->challenge());

        static::assertSame('failed', $outcome->status);
        static::assertSame(60, $outcome->resendIn);
        $row = $this->challenges->rows[self::CID];
        static::assertNull($row->emailCodeHash);
        static::assertSame(0, $row->emailSendCount, 'counters given back');
        static::assertFalse($this->logger->has('email_code_sent'));

        $retry = $this->service->send($this->challenge());

        static::assertSame('throttled', $retry->status);
        static::assertEqualsWithDelta(60, $retry->resendIn, 1);
        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] email_code_throttled'));
    }

    public function testNonSixDigitInputIsRejectedWithoutTouchingStorage(): void
    {
        $storage = $this->createMock(\MuckiAdmin2FA\Persistence\ChallengeStorage::class);
        $storage->expects(static::never())->method('consumeEmailCode');
        $service = new EmailCodeService(
            $storage,
            new SendLimiter($this->challenges, new InMemoryUserStateStorage(), $this->clock),
            new EmailCodeHasher(self::APP_SECRET),
            $this->mailer(),
            new InMemoryUserDirectory(),
            new AuditLogger($this->logger),
            $this->clock,
        );

        foreach (['12a456', '12345', '1234567', '', '12 456'] as $input) {
            static::assertFalse($service->verify($this->challenge(), $input), $input);
        }
    }

    public function testExhaustedChallengeIsThrottledWithZeroResend(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            $this->at($i * 61);
            static::assertSame('sent', $this->service->send($this->challenge())->status);
        }
        $this->at(5 * 61);

        $outcome = $this->service->send($this->challenge());

        static::assertSame('throttled', $outcome->status);
        static::assertSame(0, $outcome->resendIn);
        static::assertCount(5, $this->transport->sent);
    }

    public function testHintIsMaskedAddressOrNull(): void
    {
        static::assertSame('A***@Example.test', $this->service->hint(self::USER));
        static::assertNull($this->service->hint('ffffffffffffffffffffffffffffffff'));
    }

    public function testPermitIsReleasedAndExceptionRethrownWhenStoringFails(): void
    {
        $storage = $this->createMock(\MuckiAdmin2FA\Persistence\ChallengeStorage::class);
        $storage->method('storeEmailCode')->willThrowException(new \RuntimeException('db down'));
        $service = new EmailCodeService(
            $storage,
            new SendLimiter($this->challenges, new InMemoryUserStateStorage(), $this->clock),
            new EmailCodeHasher(self::APP_SECRET),
            $this->mailer(),
            new InMemoryUserDirectory(),
            new AuditLogger($this->logger),
            $this->clock,
        );

        try {
            $service->send($this->challenge());
            static::fail('exception expected');
        } catch (\RuntimeException $e) {
            static::assertSame('db down', $e->getMessage());
        }

        static::assertSame(0, $this->challenges->rows[self::CID]->emailSendCount, 'permit released');
        static::assertSame([], $this->transport->sent);
    }
}
