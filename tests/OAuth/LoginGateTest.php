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
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\OAuth\LoginDecision;
use MuckiAdmin2FA\OAuth\LoginGate;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryTrustedDeviceStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserDirectory;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;

final class LoginGateTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const OTHER = 'fedcba9876543210fedcba9876543210';
    private const CLIENT = 'administration';

    private MutableClock $clock;
    private InMemoryMethodStorage $methods;
    private InMemoryUserStateStorage $states;
    private InMemoryChallengeStorage $challenges;
    private InMemoryTrustedDeviceStorage $devices;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->methods = new InMemoryMethodStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->challenges = new InMemoryChallengeStorage();
        $this->devices = new InMemoryTrustedDeviceStorage();
    }

    /**
     * @param list<MethodType> $enabled
     */
    private function settings(Policy $policy, array $enabled = [MethodType::Totp], int $graceDays = 7): Settings
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn($policy);
        $settings->method('getGracePeriodDays')->willReturn($graceDays);
        $settings->method('getRememberDeviceDays')->willReturn(30);
        $settings->method('getEnabledMethods')->willReturn($enabled);

        return $settings;
    }

    private function usableMethods(): UsableMethods
    {
        $secret = 'unit-test-app-secret-unit-test-app-secret-0123456789';

        return new UsableMethods(
            $this->methods,
            new InMemoryUserDirectory(),
            new SecretEncryptor($secret),
            new AuditLogger(new RecordingLogger()),
            $secret
        );
    }

    private function gate(Settings $settings): LoginGate
    {
        $evaluator = new RequirementEvaluator($settings, $this->clock, $this->usableMethods(), $this->states);
        $devices = new TrustedDeviceService($settings, $this->clock, $this->devices);
        $challenges = new ChallengeService($this->challenges, $this->clock, new AuditLogger(new RecordingLogger()));

        return new LoginGate($evaluator, $devices, $challenges, $settings, $this->methods, $this->states);
    }

    private function addConfirmedMethod(string $type = 'totp', string $id = 'm1'): void
    {
        $this->methods->rows[$id] = new MethodRecord($id, self::USER, $type, null, 'x', $this->clock->now(), null, null, $this->clock->now());
    }

    /**
     * @param list<string> $scopes
     */
    private function decide(LoginGate $gate, array $scopes = ['write'], ?string $device = null, ?string $bearer = null): LoginDecision
    {
        return $gate->decide(self::USER, self::CLIENT, $scopes, ['device' => $device, 'bearerUserId' => $bearer]);
    }

    private function assertLoginChallenge(LoginDecision $d): void
    {
        static::assertFalse($d->issueToken);
        static::assertNotNull($d->challenge);
        static::assertFalse($d->setupRequired);
        static::assertSame(['totp'], $d->methods);
        static::assertCount(1, $this->challenges->rows);
        static::assertSame('login', array_values($this->challenges->rows)[0]->purpose);
    }

    public function testNotRequiredIssuesToken(): void
    {
        $d = $this->decide($this->gate($this->settings(Policy::Optional)));

        static::assertTrue($d->issueToken);
        static::assertNull($d->challenge);
        static::assertFalse($d->setupRequired);
        static::assertSame([], $this->challenges->rows);
    }

    public function testPolicyOffIgnoresConfiguredMethod(): void
    {
        $this->addConfirmedMethod();

        static::assertTrue($this->decide($this->gate($this->settings(Policy::Off)))->issueToken);
        static::assertSame([], $this->challenges->rows);
    }

    public function testChallengeWhenMethodConfigured(): void
    {
        $this->addConfirmedMethod('totp', 'm1');
        $this->addConfirmedMethod('totp', 'm2');
        $this->states->save(new UserState(self::USER, null, 'totp', false, null, null, 0, null, null));

        $d = $this->decide($this->gate($this->settings(Policy::Optional)), ['write', 'admin']);

        $this->assertLoginChallenge($d);
        static::assertSame('totp', $d->preferredMethod);
        static::assertSame(30, $d->rememberDeviceDays);
        $row = array_values($this->challenges->rows)[0];
        static::assertSame(self::USER, $row->userId);
        static::assertSame(self::CLIENT, $row->clientId);
        static::assertSame(['write', 'admin'], $row->scopes);
        static::assertSame(hash('sha256', $d->challenge?->token ?? ''), $row->tokenHash);
    }

    public function testTrustedDeviceSkipsChallenge(): void
    {
        $this->addConfirmedMethod();
        $settings = $this->settings(Policy::Optional);
        $token = (new TrustedDeviceService($settings, $this->clock, $this->devices))->remember(self::USER, 'UA');

        $d = $this->decide($this->gate($settings), ['write'], $token);

        static::assertTrue($d->issueToken);
        static::assertSame([], $this->challenges->rows);
    }

    public function testUnknownDeviceStillChallenges(): void
    {
        $this->addConfirmedMethod();

        $this->assertLoginChallenge($this->decide($this->gate($this->settings(Policy::Optional)), ['write'], 'not-a-device'));
    }

    public function testUserVerifiedWithSameBearerSkips(): void
    {
        $this->addConfirmedMethod();

        $d = $this->decide($this->gate($this->settings(Policy::Required)), ['user-verified'], null, self::USER);

        static::assertTrue($d->issueToken);
        static::assertSame([], $this->challenges->rows);
    }

    public function testUserVerifiedWithoutBearerChallenges(): void
    {
        $this->addConfirmedMethod();

        $this->assertLoginChallenge($this->decide($this->gate($this->settings(Policy::Optional)), ['user-verified']));
    }

    public function testUserVerifiedWithOtherUsersBearerChallenges(): void
    {
        $this->addConfirmedMethod();

        $d = $this->decide($this->gate($this->settings(Policy::Optional)), ['user-verified'], null, self::OTHER);

        $this->assertLoginChallenge($d);
    }

    public function testSameBearerWithoutUserVerifiedScopeChallenges(): void
    {
        $this->addConfirmedMethod();

        $this->assertLoginChallenge($this->decide($this->gate($this->settings(Policy::Optional)), ['write'], null, self::USER));
    }

    public function testSetupRequiredListsEnabledMethods(): void
    {
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));
        $settings = $this->settings(Policy::Required, [MethodType::Webauthn, MethodType::Totp, MethodType::Email], 7);

        $d = $this->decide($this->gate($settings));

        static::assertFalse($d->issueToken);
        static::assertTrue($d->setupRequired);
        static::assertNotNull($d->challenge);
        static::assertSame(['totp'], $d->methods, 'only implemented methods are offered');
        static::assertNull($d->preferredMethod);
        static::assertSame('setup', array_values($this->challenges->rows)[0]->purpose);
    }

    public function testSetupFallsBackToImplementedMethodsWhenNoEnabledMethodIsImplemented(): void
    {
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));

        $d = $this->decide($this->gate($this->settings(Policy::Required, [MethodType::Email], 7)));

        static::assertTrue($d->setupRequired);
        static::assertSame(['totp'], $d->methods);
    }

    public function testTrustedDeviceNeverSkipsSetup(): void
    {
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));
        $settings = $this->settings(Policy::Required);
        $token = (new TrustedDeviceService($settings, $this->clock, $this->devices))->remember(self::USER, 'UA');

        $d = $this->decide($this->gate($settings), ['write'], $token);

        static::assertFalse($d->issueToken);
        static::assertTrue($d->setupRequired);
    }

    public function testGraceHintIssuesTokenAndStartsGrace(): void
    {
        $d = $this->decide($this->gate($this->settings(Policy::Required)));

        static::assertTrue($d->issueToken);
        static::assertNotNull($this->states->get(self::USER)->graceStartedAt);
    }
}
