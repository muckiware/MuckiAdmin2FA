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
namespace MuckiAdmin2FA\tests\Policy;

use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\EmailAddress;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Policy\Requirement;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserDirectory;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\tests\Support\InMemoryPasskeyStorage;
use Symfony\Component\HttpFoundation\RequestStack;
use PHPUnit\Framework\TestCase;

final class RequirementEvaluatorTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const SECRET = 'unit-test-app-secret-unit-test-app-secret-0123456789';

    private InMemoryUserStateStorage $states;

    protected function setUp(): void
    {
        $this->states = new InMemoryUserStateStorage();
    }

    private static function now(): \DateTimeImmutable
    {
        return new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
    }

    /**
     * @param list<string> $confirmedTypes
     * @param list<MethodType> $enabled
     */
    private function evaluator(Policy $policy, int $graceDays = 7, array $confirmedTypes = [], array $enabled = [MethodType::Totp]): RequirementEvaluator
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn($policy);
        $settings->method('getGracePeriodDays')->willReturn($graceDays);
        $settings->method('getEnabledMethods')->willReturn($enabled);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(self::now());

        $records = array_map(
            static fn (string $type): MethodRecord => new MethodRecord('m' . $type, self::USER, $type, null, 'x', self::now(), null, null, self::now()),
            $confirmedTypes
        );
        $methods = new InMemoryMethodStorage($records);

        return new RequirementEvaluator($settings, $clock, self::usable($methods), $this->states);
    }

    private static function usable(InMemoryMethodStorage $methods, ?InMemoryUserDirectory $users = null): UsableMethods
    {
        return new UsableMethods(
            $methods,
            $users ?? new InMemoryUserDirectory(),
            new SecretEncryptor(self::SECRET),
            new AuditLogger(new RecordingLogger()),
            self::SECRET,
            new InMemoryPasskeyStorage(),
            new RelyingPartyResolver(new RequestStack()),
        );
    }

    private function seedState(?\DateTimeImmutable $grace, bool $exempt = false): void
    {
        $this->states->save(new UserState(self::USER, $grace, null, $exempt, null, null, 0, null, null));
    }

    public function testOffNeverRequires(): void
    {
        static::assertSame(Requirement::NotRequired, $this->evaluator(Policy::Off, 7, ['totp'])->evaluate(self::USER));
    }

    public function testExemptNeverRequiresEvenWithMethods(): void
    {
        $this->seedState(null, true);
        static::assertSame(Requirement::NotRequired, $this->evaluator(Policy::Required, 0, ['totp'])->evaluate(self::USER));
    }

    public function testConfirmedMethodRequiresChallenge(): void
    {
        static::assertSame(Requirement::Challenge, $this->evaluator(Policy::Optional, 7, ['totp'])->evaluate(self::USER));
    }

    public function testUnconfirmedMethodDoesNotCount(): void
    {
        // MethodStorage::listConfirmed returns only confirmed rows, so an unconfirmed method is simply absent.
        static::assertSame(Requirement::GraceHint, $this->evaluator(Policy::Optional, 7, [])->evaluate(self::USER));
    }

    public function testDisabledMethodTypeStillChallenges(): void
    {
        $evaluator = $this->evaluator(Policy::Required, 0, ['webauthn'], [MethodType::Totp]);
        static::assertSame(Requirement::Challenge, $evaluator->evaluate(self::USER));
    }

    public function testOptionalWithoutMethodGivesHint(): void
    {
        static::assertSame(Requirement::GraceHint, $this->evaluator(Policy::Optional)->evaluate(self::USER));
        static::assertNull($this->states->get(self::USER)->graceStartedAt);
    }

    public function testRequiredStartsGraceOnFirstLogin(): void
    {
        static::assertSame(Requirement::GraceHint, $this->evaluator(Policy::Required, 7)->evaluate(self::USER));
        static::assertEquals(self::now(), $this->states->get(self::USER)->graceStartedAt);
    }

    public function testRequiredWithinGraceGivesHint(): void
    {
        $this->seedState(self::now()->modify('-6 days'));
        static::assertSame(Requirement::GraceHint, $this->evaluator(Policy::Required, 7)->evaluate(self::USER));
    }

    public function testRequiredAfterGraceRequiresSetup(): void
    {
        $this->seedState(self::now()->modify('-7 days'));
        static::assertSame(Requirement::SetupRequired, $this->evaluator(Policy::Required, 7)->evaluate(self::USER));
    }

    public function testGraceZeroRequiresSetupImmediately(): void
    {
        static::assertSame(Requirement::SetupRequired, $this->evaluator(Policy::Required, 0)->evaluate(self::USER));
    }

    public function testResetAfterExpiredGraceRequiresSetup(): void
    {
        $this->seedState(self::now()->modify('-30 days'));
        static::assertSame(Requirement::SetupRequired, $this->evaluator(Policy::Required, 7, [])->evaluate(self::USER));
    }

    public function testPolicyToggleDoesNotRestartGrace(): void
    {
        $started = self::now()->modify('-30 days');
        $this->seedState($started);
        $this->evaluator(Policy::Off)->evaluate(self::USER);
        $this->evaluator(Policy::Optional)->evaluate(self::USER);
        static::assertSame(Requirement::SetupRequired, $this->evaluator(Policy::Required, 7)->evaluate(self::USER));
        static::assertEquals($started, $this->states->get(self::USER)->graceStartedAt);
    }

    public function testPeekNeverStartsGrace(): void
    {
        $evaluator = $this->evaluator(Policy::Required, 7);

        static::assertSame(Requirement::GraceHint, $evaluator->peek(self::USER));
        static::assertNull($this->states->get(self::USER)->graceStartedAt);
    }

    public function testPeekMatchesEvaluateWithStartedGrace(): void
    {
        $this->seedState(self::now()->modify('-8 days'));
        static::assertSame(Requirement::SetupRequired, $this->evaluator(Policy::Required, 7)->peek(self::USER));

        $this->seedState(self::now()->modify('-2 days'));
        static::assertSame(Requirement::GraceHint, $this->evaluator(Policy::Required, 7)->peek(self::USER));
        static::assertSame(Requirement::Challenge, $this->evaluator(Policy::Required, 7, ['totp'])->peek(self::USER));
        static::assertSame(Requirement::NotRequired, $this->evaluator(Policy::Off, 7)->peek(self::USER));
    }

    public function testEmailMethodWithChangedAddressDoesNotCountAndRequiresSetup(): void
    {
        $this->seedState(self::now()->modify('-30 days'));
        $encryptor = new SecretEncryptor(self::SECRET);
        $method = new MethodRecord(
            'me', self::USER, 'email', null, $encryptor->encrypt(EmailAddress::fingerprint('old@example.test', self::SECRET)),
            self::now(), null, null, self::now()
        );
        $users = new InMemoryUserDirectory();
        $users->add(new UserInfo(self::USER, 'anna', 'new@example.test', false));
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn(Policy::Required);
        $settings->method('getGracePeriodDays')->willReturn(7);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(self::now());

        $evaluator = new RequirementEvaluator(
            $settings,
            $clock,
            self::usable(new InMemoryMethodStorage([$method]), $users),
            $this->states
        );

        static::assertSame(Requirement::SetupRequired, $evaluator->evaluate(self::USER));
    }

    /**
     * R26: after an APP_SECRET change the e-mail binding cannot be decrypted. The method still counts as configured,
     * so the login keeps the challenge (recovery code / reset) instead of offering a setup with the password alone.
     */
    public function testUndecryptableEmailMethodStillChallengesUnderRequired(): void
    {
        $this->seedState(self::now()->modify('-30 days'));
        $method = new MethodRecord('me', self::USER, 'email', null, 'v1:garbage', self::now(), null, null, self::now());
        $users = new InMemoryUserDirectory();
        $users->add(new UserInfo(self::USER, 'anna', 'anna@example.test', false));
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn(Policy::Required);
        $settings->method('getGracePeriodDays')->willReturn(7);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(self::now());

        $evaluator = new RequirementEvaluator(
            $settings,
            $clock,
            self::usable(new InMemoryMethodStorage([$method]), $users),
            $this->states
        );

        static::assertSame(Requirement::Challenge, $evaluator->evaluate(self::USER));
        static::assertSame(Requirement::Challenge, $evaluator->peek(self::USER));
    }

    public function testValidEmailMethodNotInEnabledMethodsStillChallenges(): void
    {
        $encryptor = new SecretEncryptor(self::SECRET);
        $method = new MethodRecord(
            'me', self::USER, 'email', null, $encryptor->encrypt(EmailAddress::fingerprint('anna@example.test', self::SECRET)),
            self::now(), null, null, self::now()
        );
        $users = new InMemoryUserDirectory();
        $users->add(new UserInfo(self::USER, 'anna', ' Anna@Example.test', false));
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn(Policy::Required);
        $settings->method('getGracePeriodDays')->willReturn(0);
        $settings->method('getEnabledMethods')->willReturn([MethodType::Totp]);
        $clock = $this->createMock(Clock::class);
        $clock->method('now')->willReturn(self::now());

        $evaluator = new RequirementEvaluator(
            $settings,
            $clock,
            self::usable(new InMemoryMethodStorage([$method]), $users),
            $this->states
        );

        static::assertSame(Requirement::Challenge, $evaluator->evaluate(self::USER));
    }
}
