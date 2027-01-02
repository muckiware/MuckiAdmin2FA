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
namespace MuckiAdmin2FA\tests\OAuth;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Factor\LoginLockout;
use MuckiAdmin2FA\OAuth\ExternalTokenRemover;
use MuckiAdmin2FA\OAuth\TokenResponseExtras;
use MuckiAdmin2FA\OAuth\TwoFactorCompletion;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\EmailCodeFixture;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryRecoveryCodeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryTrustedDeviceStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingEnrolmentNotification;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class TwoFactorCompletionTest extends TestCase
{
    private const USER = '0190a7e2c3b47a1e9d2f3c4b5a6d7e8f';

    private MutableClock $clock;
    private InMemoryChallengeStorage $challengeStorage;
    private InMemoryUserStateStorage $states;
    private InMemoryRecoveryCodeStorage $recoveryStorage;
    private InMemoryTrustedDeviceStorage $devices;
    private TokenResponseExtras $extras;
    private RecordingLogger $logger;
    private ChallengeService $challenges;
    private RecordingEnrolmentNotification $notifications;
    private InMemoryMethodStorage $methods;
    private EmailCodeFixture $email;
    private string $lastToken = '';

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->challengeStorage = new InMemoryChallengeStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->recoveryStorage = new InMemoryRecoveryCodeStorage();
        $this->devices = new InMemoryTrustedDeviceStorage();
        $this->extras = new TokenResponseExtras();
        $this->logger = new RecordingLogger();
        $this->notifications = new RecordingEnrolmentNotification();
        $this->challenges = new ChallengeService($this->challengeStorage, $this->clock, new AuditLogger($this->logger));
        $this->methods = new InMemoryMethodStorage();
        $this->email = new EmailCodeFixture($this->challengeStorage, $this->states, $this->clock, new AuditLogger($this->logger));
        $this->email->addUser(self::USER, 'anna@example.test');
    }

    /**
     * M3: a forced e-mail setup replaces the user's unusable e-mail methods (address changed, undecryptable); other
     * types and a TOTP setup leave them alone.
     */
    public function testEmailSetupRemovesTheUserUnusableEmailMethods(): void
    {
        $this->methods->insert($this->email->emailMethod('new', self::USER, 'anna@example.test'));
        $this->methods->insert($this->email->emailMethod('stale', self::USER, 'old@example.test'));
        $now = $this->clock->now();
        $this->methods->insert(new MethodRecord('broken', self::USER, 'email', null, 'v1:garbage', $now, null, null, $now));
        $this->methods->insert(new MethodRecord('totp', self::USER, 'totp', null, 'enc', $now, null, null, $now));
        $challenge = $this->challenge('setup');
        $this->challenges->attachPendingMethod($challenge, 'new');
        $challenge = $this->challenges->resolve($this->lastToken, 'administration');

        $this->completion()->complete($challenge, 'email', false);

        static::assertSame(['new', 'totp'], array_keys($this->methods->rows));
        static::assertTrue($this->logger->has('method_removed'));
    }

    public function testTotpSetupKeepsOtherMethods(): void
    {
        $this->methods->insert($this->email->emailMethod('stale', self::USER, 'old@example.test'));
        $challenge = $this->challenge('setup');

        $this->completion()->complete($challenge, 'totp', false);

        static::assertArrayHasKey('stale', $this->methods->rows);
    }

    public function testTotpLoginConsumesResetsAndBecomesPreferred(): void
    {
        $challenge = $this->challenge('login');
        $this->states->registerFailure(self::USER, $this->clock->now(), 900);

        $this->completion()->complete($challenge, 'totp', false);

        static::assertSame('totp', $this->states->get(self::USER)->preferredMethod);
        static::assertSame(0, $this->states->get(self::USER)->failedAttempts);
        static::assertSame([], $this->extras->all());
        static::assertSame([], $this->devices->rows);
        $this->expectExceptionObject(new ChallengeException(ChallengeException::CONSUMED));
        $this->challenges->consume($challenge);
    }

    public function testEmailLoginBecomesPreferred(): void
    {
        $this->states->save(new UserState(self::USER, null, 'totp', false, null, null, 0, null, null));

        $this->completion()->complete($this->challenge('login'), 'email', false);

        static::assertSame('email', $this->states->get(self::USER)->preferredMethod);
    }

    public function testRecoveryNeverBecomesPreferred(): void
    {
        $this->states->save(new UserState(self::USER, null, 'totp', false, null, null, 0, null, null));

        $this->completion()->complete($this->challenge('login'), 'recovery', false);

        static::assertSame('totp', $this->states->get(self::USER)->preferredMethod);
    }

    public function testSetupHandsOutTenRecoveryCodes(): void
    {
        $this->completion()->complete($this->challenge('setup'), 'totp', false);

        $all = $this->extras->all();
        static::assertSame(['mucki_2fa_recovery_codes'], array_keys($all));
        static::assertIsArray($all['mucki_2fa_recovery_codes']);
        static::assertCount(10, $all['mucki_2fa_recovery_codes']);
        static::assertCount(10, $this->recoveryStorage->listUnused(self::USER));
        static::assertTrue($this->logger->has('method_added user=' . self::USER . ' method=totp'));
    }

    public function testRememberDeviceHandsOutTokenWithoutLoggingIt(): void
    {
        $this->completion()->complete($this->challenge('login'), 'totp', true);

        $token = $this->extras->all()['mucki_2fa_device'] ?? null;
        static::assertIsString($token);
        static::assertCount(1, $this->devices->rows);
        static::assertTrue($this->logger->has('device_remembered user=' . self::USER));
        foreach ($this->logger->lines as $line) {
            static::assertStringNotContainsString($token, $line);
        }
    }

    public function testRememberDeviceDisabledHandsOutNothing(): void
    {
        $this->completion(0)->complete($this->challenge('login'), 'totp', true);

        static::assertSame([], $this->extras->all());
    }

    public function testLostConsumeRaceStopsBeforeAnySideEffect(): void
    {
        $challenge = $this->challenge('setup');
        $this->challenges->consume($challenge);

        try {
            $this->completion()->complete($challenge, 'totp', true);
            static::fail('expected ChallengeException');
        } catch (ChallengeException $e) {
            static::assertSame(ChallengeException::CONSUMED, $e->reason);
        }

        static::assertSame([], $this->extras->all());
        static::assertSame([], $this->devices->rows);
        static::assertNull($this->states->get(self::USER)->preferredMethod);
    }

    public function testSucceededLogsUserMethodAndIp(): void
    {
        $this->completion()->succeeded($this->challenge('login'), 'totp');

        static::assertTrue($this->logger->has('info: [MuckiAdmin2FA] factor_succeeded user=' . self::USER . ' method=totp ip=10.0.0.7'));
    }

    public function testSucceededAfterSetupNotifiesAboutThePendingMethod(): void
    {
        $challenge = $this->challenge('setup');
        $this->challenges->attachPendingMethod($challenge, 'aa');
        $challenge = $this->challenges->resolve($this->lastToken, 'administration');

        $this->completion()->succeeded($challenge, 'totp');

        static::assertSame([[self::USER, 'aa']], $this->notifications->calls);
    }

    public function testSucceededAfterLoginDoesNotNotify(): void
    {
        $this->completion()->succeeded($this->challenge('login'), 'totp');
        $this->completion()->complete($this->challenge('setup'), 'totp', false);

        static::assertSame([], $this->notifications->calls, 'only succeeded() notifies, and only for a setup challenge');
    }

    private function challenge(string $purpose): Challenge
    {
        $issued = $this->challenges->issue(self::USER, 'administration', ['write'], $purpose);
        $this->lastToken = $issued->token;

        return $this->challenges->resolve($issued->token, 'administration');
    }

    private function completion(int $rememberDays = 30): TwoFactorCompletion
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getRememberDeviceDays')->willReturn($rememberDays);
        $requestStack = new RequestStack();
        $requestStack->push(new Request([], [], [], [], [], ['REMOTE_ADDR' => '10.0.0.7', 'HTTP_USER_AGENT' => 'UnitTest']));

        return new TwoFactorCompletion(
            $this->challenges,
            new LoginLockout($this->clock, $this->states),
            $this->states,
            new RecoveryCodeService($this->recoveryStorage),
            new TrustedDeviceService($settings, $this->clock, $this->devices),
            new ExternalTokenRemover(null),
            $this->extras,
            new AuditLogger($this->logger),
            $requestStack,
            $this->notifications,
            $this->email->superseded($this->methods),
        );
    }
}
