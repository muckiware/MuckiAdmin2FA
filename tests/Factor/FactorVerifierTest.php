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
namespace MuckiAdmin2FA\tests\Factor;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Factor\FactorResult;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Factor\FactorVerifier;
use MuckiAdmin2FA\Factor\LoginLockout;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodStorage;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\tests\Support\EmailCodeFixture;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryRecoveryCodeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use MuckiAdmin2FA\Totp\TotpService;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;

final class FactorVerifierTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const SECRET = 'JBSWY3DPEHPK3PXP';
    private const SECRET_2 = 'KRSXG5CTMVRXEZLU';
    private const TS = 1_800_000_030;

    private MutableClock $clock;
    private SecretEncryptor $encryptor;
    private InMemoryChallengeStorage $challenges;
    private InMemoryMethodStorage $methods;
    private InMemoryRecoveryCodeStorage $recoveryRows;
    private InMemoryUserStateStorage $states;
    private RecordingLogger $logger;
    private ChallengeService $challengeService;
    private RecoveryCodeService $recovery;
    private FactorVerifier $verifier;
    private EmailCodeFixture $email;
    private const EMAIL = 'anna@example.test';

    protected function setUp(): void
    {
        $this->clock = new MutableClock((new \DateTimeImmutable('now', new \DateTimeZone('UTC')))->setTimestamp(self::TS));
        $this->encryptor = new SecretEncryptor('test-app-secret');
        $this->challenges = new InMemoryChallengeStorage();
        $this->methods = new InMemoryMethodStorage();
        $this->recoveryRows = new InMemoryRecoveryCodeStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->logger = new RecordingLogger();
        $audit = new AuditLogger($this->logger);
        $this->challengeService = new ChallengeService($this->challenges, $this->clock, $audit);
        $this->recovery = new RecoveryCodeService($this->recoveryRows);
        $this->email = new EmailCodeFixture($this->challenges, $this->states, $this->clock, $audit);
        $this->email->addUser(self::USER, self::EMAIL);
        $this->verifier = $this->verifierWith($this->methods);
    }

    private function verifierWith(MethodStorage $methods, RequestStack $requestStack = new RequestStack()): FactorVerifier
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $key === 'core.basicInformation.email' ? 'shop@example.test' : null
        );
        $audit = new AuditLogger($this->logger);

        return new FactorVerifier(
            $this->challengeService,
            $methods,
            $this->encryptor,
            new TotpService(),
            $this->recovery,
            new LoginLockout($this->clock, $this->states),
            $audit,
            $this->clock,
            $this->email->usableMethods($methods),
            $this->email->service($config),
            $this->email->directory,
            $requestStack,
        );
    }

    private function code(string $secret = self::SECRET, int $ts = self::TS): string
    {
        return TOTP::createFromSecret($secret)->at($ts);
    }

    private function addMethod(string $id, string $secret, bool $confirmed = true, ?int $lastStep = null, ?string $stored = null): void
    {
        $this->methods->rows[$id] = new MethodRecord(
            $id,
            self::USER,
            'totp',
            null,
            $stored ?? $this->encryptor->encrypt($secret),
            $confirmed ? $this->clock->current : null,
            $lastStep,
            null,
            $this->clock->current,
        );
    }

    private function challenge(string $purpose = 'login', ?string $pending = null): Challenge
    {
        $token = $this->challengeService->issue(self::USER, 'administration', ['write'], $purpose)->token;
        $c = $this->challengeService->resolve($token, 'administration');
        if ($pending !== null) {
            $this->challengeService->attachPendingMethod($c, $pending);
            $c = $this->challengeService->resolve($token, 'administration');
        }

        return $c;
    }

    private function attempts(Challenge $c): int
    {
        return $this->challenges->rows[$c->id]->attempts;
    }

    public function testValidTotpOkAndMarksStep(): void
    {
        $this->addMethod('aa', self::SECRET);
        $c = $this->challenge();

        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertSame(intdiv(self::TS, 30), $this->methods->rows['aa']->lastUsedStep);
        static::assertSame(1, $this->attempts($c), 'a successful try also uses one attempt');
        static::assertNull($this->challenges->rows[$c->id]->consumedAt, 'verifier must not consume the challenge');
    }

    public function testReplayOfSameStepIsInvalid(): void
    {
        $this->addMethod('aa', self::SECRET);
        $code = $this->code();
        static::assertSame(FactorResult::Ok, $this->verifier->verify($this->challenge(), 'totp', $code));

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge(), 'totp', $code));
    }

    public function testLostMarkUsedRaceIsInvalid(): void
    {
        $this->addMethod('aa', self::SECRET);
        // A parallel request already stored this step after we loaded the record.
        $racing = new class ($this->methods, intdiv(self::TS, 30)) implements MethodStorage {
            public function __construct(private readonly InMemoryMethodStorage $inner, private readonly int $step)
            {
            }

            public function listConfirmed(string $userId): array
            {
                $list = $this->inner->listConfirmed($userId);
                $this->inner->markUsed('aa', $this->step);

                return $list;
            }

            public function listUnconfirmed(string $userId): array
            {
                return $this->inner->listUnconfirmed($userId);
            }

            public function find(string $userId, string $methodId): ?MethodRecord
            {
                return $this->inner->find($userId, $methodId);
            }

            public function confirm(string $methodId, EnrolmentContext $context): bool
            {
                return $this->inner->confirm($methodId, $context);
            }

            public function markUsed(string $methodId, int $step): bool
            {
                return $this->inner->markUsed($methodId, $step);
            }

            public function markUsedAt(string $methodId, \DateTimeImmutable $at): void
            {
                $this->inner->markUsedAt($methodId, $at);
            }

            public function rename(string $userId, string $methodId, string $name): void
            {
                $this->inner->rename($userId, $methodId, $name);
            }

            public function clearPendingSecret(string $methodId, string $secret): bool
            {
                return $this->inner->clearPendingSecret($methodId, $secret);
            }

            public function insert(MethodRecord $m): void
            {
                $this->inner->insert($m);
            }

            public function delete(string $userId, string $methodId): void
            {
                $this->inner->delete($userId, $methodId);
            }

            public function deleteUnconfirmed(string $userId, string $methodId): bool
            {
                return $this->inner->deleteUnconfirmed($userId, $methodId);
            }

            public function deleteAllForUser(string $userId): void
            {
                $this->inner->deleteAllForUser($userId);
            }

            public function deleteUnconfirmedForUserOlderThan(string $userId, \DateTimeImmutable $t): void
            {
                $this->inner->deleteUnconfirmedForUserOlderThan($userId, $t);
            }
        };
        $verifier = $this->verifierWith($racing);
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $verifier->verify($c, 'totp', $this->code()));
        static::assertSame(1, $this->attempts($c));
    }

    public function testFirstMatchingMethodWinsAmongSeveral(): void
    {
        $this->addMethod('aa', self::SECRET);
        $this->addMethod('bb', self::SECRET_2);

        static::assertSame(FactorResult::Ok, $this->verifier->verify($this->challenge(), 'totp', $this->code(self::SECRET_2)));

        static::assertNull($this->methods->rows['aa']->lastUsedStep);
        static::assertNotNull($this->methods->rows['bb']->lastUsedStep);
    }

    public function testInvalidTotpCountsFailureOnChallengeAndLockout(): void
    {
        $this->addMethod('aa', self::SECRET);
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', '000000'));

        static::assertSame(1, $this->attempts($c));
        static::assertSame(1, $this->states->get(self::USER)->failedAttempts);
        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] factor_failed user=' . self::USER . ' method=totp'));
        static::assertNull($this->methods->rows['aa']->lastUsedStep);
    }

    public function testTenthFailureLocksAndLogsLockout(): void
    {
        $this->addMethod('aa', self::SECRET);
        for ($i = 0; $i < 10; ++$i) {
            $this->verifier->verify($this->challenge(), 'totp', '000000');
        }

        static::assertTrue($this->logger->has('user_locked_out user=' . self::USER));
        static::assertSame(FactorResult::Locked, $this->verifier->verify($this->challenge(), 'totp', $this->code()));
    }

    public function testLockedUserGetsLockedWithoutCheckingCode(): void
    {
        $this->addMethod('aa', self::SECRET);
        $this->states->lockUntil(self::USER, $this->clock->current->modify('+10 minutes'));
        $c = $this->challenge();

        static::assertSame(FactorResult::Locked, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertNull($this->methods->rows['aa']->lastUsedStep, 'code must not be checked');
        static::assertSame(0, $this->attempts($c), 'no failure registered on the challenge');
        static::assertSame(0, $this->states->get(self::USER)->failedAttempts, 'lock must not be extended');
        static::assertSame([], $this->logger->lines);
    }

    public function testSixthTryIsRejectedWithoutCheckingCode(): void
    {
        $this->addMethod('aa', self::SECRET);
        $c = $this->challenge();
        for ($i = 0; $i < 5; ++$i) {
            static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', '000000'));
        }

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertNull($this->methods->rows['aa']->lastUsedStep, 'correct code must not be checked');
        static::assertSame(5, $this->attempts($c));
        static::assertSame(5, $this->states->get(self::USER)->failedAttempts, 'refused try is no lockout failure');
        static::assertTrue($this->logger->has('challenge_exhausted user=' . self::USER));
    }

    public function testResolveOnExhaustedChallengeLogsExhausted(): void
    {
        $this->addMethod('aa', self::SECRET);
        $token = $this->challengeService->issue(self::USER, 'administration', ['write'], 'login')->token;
        $c = $this->challengeService->resolve($token, 'administration');
        for ($i = 0; $i < 5; ++$i) {
            $this->verifier->verify($c, 'totp', '000000');
        }
        static::assertFalse($this->logger->has('challenge_exhausted'));

        try {
            $this->challengeService->resolve($token, 'administration');
            static::fail('ChallengeException expected');
        } catch (ChallengeException $e) {
            static::assertSame('exhausted', $e->reason);
        }

        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] challenge_exhausted user=' . self::USER));
    }

    public function testUnknownMethodIsLoggedAsUnknown(): void
    {
        $this->verifier->verify($this->challenge(), 'abc123456', '000000');

        static::assertTrue($this->logger->has('factor_failed user=' . self::USER . ' method=unknown'));
        static::assertFalse($this->logger->has('abc123456'));
    }

    public function testRecoveryCodeOkLogsRecoveryUsed(): void
    {
        $codes = $this->recovery->regenerate(self::USER);
        $c = $this->challenge();

        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'recovery', $codes[0]));

        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] recovery_code_used user=' . self::USER));
        static::assertFalse($this->logger->has($codes[0]));
        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge(), 'recovery', $codes[0]));
    }

    public function testWrongRecoveryCodeIsInvalid(): void
    {
        $this->recovery->regenerate(self::USER);
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'recovery', 'aaaaa-bbbbb'));

        static::assertSame(1, $this->attempts($c));
        static::assertTrue($this->logger->has('factor_failed user=' . self::USER . ' method=recovery'));
    }

    public function testUndecryptableSecretIsInvalidAndLogsError(): void
    {
        $this->addMethod('aa', self::SECRET, true, null, 'v1:' . base64_encode(str_repeat('x', 60)));
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertTrue($this->logger->has('error: [MuckiAdmin2FA] secret_undecryptable user=' . self::USER . ' method=totp'));
        static::assertSame(1, $this->attempts($c));
    }

    public function testUndecryptableMethodDoesNotBlockOtherMethods(): void
    {
        $this->addMethod('aa', self::SECRET, true, null, 'garbage');
        $this->addMethod('bb', self::SECRET_2);

        static::assertSame(FactorResult::Ok, $this->verifier->verify($this->challenge(), 'totp', $this->code(self::SECRET_2)));

        static::assertTrue($this->logger->has('secret_undecryptable'));
    }

    public function testSetupPurposeConfirmsPendingMethod(): void
    {
        $this->addMethod('pp', self::SECRET, false);
        $c = $this->challenge('setup', 'pp');

        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertNotNull($this->methods->rows['pp']->confirmedAt);
        static::assertSame(intdiv(self::TS, 30), $this->methods->rows['pp']->lastUsedStep);
    }

    public function testLostConfirmRaceIsInvalidAndCountsForTheLockout(): void
    {
        $this->addMethod('pp', self::SECRET, false);
        $c = $this->challenge('setup', 'pp');
        $this->methods->loseNextConfirm = true;

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', $this->code()));

        static::assertSame('parallel', $this->methods->rows['pp']->confirmedVia, 'the winner\'s audit stays untouched');
        static::assertSame(1, $this->states->get(self::USER)->failedAttempts);
        static::assertSame(1, $this->attempts($c));
        static::assertTrue($this->logger->has('factor_failed user=' . self::USER . ' method=totp'));
    }

    public function testSetupConfirmationRecordsLoginSetupWithRequestData(): void
    {
        $requestStack = new RequestStack();
        $requestStack->push(Request::create('/api/oauth/token', 'POST', [], [], [], ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'SetupBrowser']));
        $verifier = $this->verifierWith($this->methods, $requestStack);
        $this->addMethod('pp', self::SECRET, false);

        static::assertSame(FactorResult::Ok, $verifier->verify($this->challenge('setup', 'pp'), 'totp', $this->code()));

        $row = $this->methods->rows['pp'];
        static::assertSame('login_setup', $row->confirmedVia);
        static::assertSame('203.0.113.9', $row->confirmedIp);
        static::assertSame('SetupBrowser', $row->confirmedUserAgent);
    }

    public function testSetupPurposeIgnoresOtherMethods(): void
    {
        $this->addMethod('aa', self::SECRET_2);
        $this->addMethod('pp', self::SECRET, false);
        $c = $this->challenge('setup', 'pp');

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'totp', $this->code(self::SECRET_2)));

        static::assertNull($this->methods->rows['pp']->confirmedAt);
        static::assertNull($this->methods->rows['aa']->lastUsedStep);
    }

    public function testSetupPurposeWithoutPendingMethodIsInvalid(): void
    {
        $this->addMethod('aa', self::SECRET);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge('setup'), 'totp', $this->code()));
    }

    public function testSetupPurposeRejectsAlreadyConfirmedPendingMethod(): void
    {
        $this->addMethod('aa', self::SECRET);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge('setup', 'aa'), 'totp', $this->code()));
    }

    public function testSetupPurposeRejectsForeignMethod(): void
    {
        $this->methods->rows['xx'] = new MethodRecord('xx', 'ffffffffffffffffffffffffffffffff', 'totp', null, $this->encryptor->encrypt(self::SECRET), null, null, null, $this->clock->current);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge('setup', 'xx'), 'totp', $this->code()));
        static::assertNull($this->methods->rows['xx']->confirmedAt);
    }

    public function testSetupPurposeWithRecoveryIsInvalid(): void
    {
        $codes = $this->recovery->regenerate(self::USER);
        $this->addMethod('pp', self::SECRET, false);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge('setup', 'pp'), 'recovery', $codes[0]));
    }

    public function testUnknownMethodInvalid(): void
    {
        $this->addMethod('aa', self::SECRET);
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'sms', $this->code()));

        static::assertSame(1, $this->attempts($c));
    }

    public function testLogsNeverContainCodes(): void
    {
        $this->addMethod('aa', self::SECRET);
        $code = '654321';
        $this->verifier->verify($this->challenge(), 'totp', $code);

        static::assertFalse($this->logger->has($code));
        static::assertFalse($this->logger->has(self::SECRET));
    }

    private function sendCode(Challenge $c): string
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $key === 'core.basicInformation.email' ? 'shop@example.test' : null
        );
        static::assertSame('sent', $this->email->service($config)->send($c)->status);
        $code = $this->email->lastCode();
        static::assertNotNull($code);

        return $code;
    }

    private function wrongCode(string $right): string
    {
        return $right === '000000' ? '111111' : '000000';
    }

    public function testRightEmailCodeIsOk(): void
    {
        $this->methods->insert($this->email->emailMethod('ee', self::USER, self::EMAIL));
        $c = $this->challenge();
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'email', $code));

        static::assertSame(1, $this->attempts($c), 'the attempt is reserved before checking');
        static::assertNull($this->challenges->rows[$c->id]->emailCodeHash, 'single use');
        static::assertNull($this->challenges->rows[$c->id]->consumedAt);
        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $code), 'no reuse');
        static::assertFalse($this->logger->has($code));
    }

    public function testWrongEmailCodeIsInvalidAndRegistersFailure(): void
    {
        $this->methods->insert($this->email->emailMethod('ee', self::USER, self::EMAIL));
        $c = $this->challenge();
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $this->wrongCode($code)));

        static::assertSame(1, $this->attempts($c));
        static::assertSame(1, $this->states->get(self::USER)->failedAttempts);
        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] factor_failed user=' . self::USER . ' method=email'));
        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'email', $code), 'a wrong try keeps the code');
    }

    public function testEmailWithoutUsableEmailMethodIsInvalid(): void
    {
        $this->addMethod('aa', self::SECRET);
        $c = $this->challenge();
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $code));

        static::assertNotNull($this->challenges->rows[$c->id]->emailCodeHash, 'the code is not even checked');
        static::assertSame(1, $this->states->get(self::USER)->failedAttempts);
    }

    public function testEmailMethodWithChangedAddressIsInvalid(): void
    {
        $this->methods->insert($this->email->emailMethod('ee', self::USER, 'old@example.test'));
        $c = $this->challenge();

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $this->sendCode($c)));
    }

    public function testEmailCodeIsRefusedWhenLocked(): void
    {
        $this->methods->insert($this->email->emailMethod('ee', self::USER, self::EMAIL));
        $c = $this->challenge();
        $code = $this->sendCode($c);
        $this->states->lockUntil(self::USER, $this->clock->current->modify('+10 minutes'));

        static::assertSame(FactorResult::Locked, $this->verifier->verify($c, 'email', $code));

        static::assertSame(0, $this->attempts($c));
        static::assertNotNull($this->challenges->rows[$c->id]->emailCodeHash);
    }

    public function testSetupPurposeConfirmsPendingEmailMethodWithLoginSetup(): void
    {
        $this->methods->insert($this->email->emailMethod('pe', self::USER, self::EMAIL, false));
        $c = $this->challenge('setup', 'pe');
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Ok, $this->verifier->verify($c, 'email', $code));

        static::assertNotNull($this->methods->rows['pe']->confirmedAt);
        static::assertSame('login_setup', $this->methods->rows['pe']->confirmedVia);
    }

    public function testSetupPurposeRejectsWrongEmailCode(): void
    {
        $this->methods->insert($this->email->emailMethod('pe', self::USER, self::EMAIL, false));
        $c = $this->challenge('setup', 'pe');
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $this->wrongCode($code)));

        static::assertNull($this->methods->rows['pe']->confirmedAt);
    }

    public function testSetupPurposeRejectsPendingEmailMethodForChangedAddress(): void
    {
        $this->methods->insert($this->email->emailMethod('pe', self::USER, 'old@example.test', false));
        $c = $this->challenge('setup', 'pe');
        $code = $this->sendCode($c);

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $code));

        static::assertNull($this->methods->rows['pe']->confirmedAt);
        static::assertNotNull($this->challenges->rows[$c->id]->emailCodeHash, 'the code is not even checked');
    }

    public function testSetupPurposeRejectsPendingTotpForEmail(): void
    {
        $this->addMethod('pp', self::SECRET, false);
        $c = $this->challenge('setup', 'pp');

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $this->sendCode($c)));

        static::assertNull($this->methods->rows['pp']->confirmedAt);
    }

    public function testSetupPurposeRejectsPendingEmailForTotp(): void
    {
        $this->methods->insert($this->email->emailMethod('pe', self::USER, self::EMAIL, false));

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($this->challenge('setup', 'pe'), 'totp', $this->code()));
        static::assertNull($this->methods->rows['pe']->confirmedAt);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function factorMethodProvider(): iterable
    {
        yield 'totp' => ['totp'];
        yield 'email' => ['email'];
        yield 'recovery' => ['recovery'];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('factorMethodProvider')]
    public function testProfilePurposeIsInvalidWithoutReservingOrTouchingAnything(string $method): void
    {
        $this->addMethod('aa', self::SECRET);
        $this->methods->insert($this->email->emailMethod('ee', self::USER, self::EMAIL));
        $codes = $this->recovery->regenerate(self::USER);
        $c = $this->challenge('profile');
        $emailCode = $this->sendCode($c);
        $code = ['totp' => $this->code(), 'email' => $emailCode, 'recovery' => $codes[0]][$method];

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, $method, $code));

        static::assertSame(0, $this->attempts($c), 'no attempt reserved');
        static::assertNull($this->methods->rows['aa']->lastUsedStep, 'TOTP step untouched');
        static::assertNotNull($this->challenges->rows[$c->id]->emailCodeHash, 'e-mail code untouched');
        static::assertSame(10, $this->recovery->remaining(self::USER), 'recovery code untouched');
        static::assertSame(0, $this->states->get(self::USER)->failedAttempts);
    }

    public function testProfilePurposeNeverVerifiesEmail(): void
    {
        $this->methods->insert($this->email->emailMethod('ee', self::USER, self::EMAIL));
        $c = $this->challenge('profile');

        static::assertSame(FactorResult::Invalid, $this->verifier->verify($c, 'email', $this->sendCode($c)));
    }
}
