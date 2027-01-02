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
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\OAuth\LoginDecision;
use MuckiAdmin2FA\OAuth\LoginGate;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\EmailCodeFixture;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryTrustedDeviceStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;
use Shopware\Core\System\SystemConfig\SystemConfigService;

final class LoginGateTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const OTHER = 'fedcba9876543210fedcba9876543210';
    private const CLIENT = 'administration';
    private const EMAIL = 'anna@example.test';

    private MutableClock $clock;
    private InMemoryMethodStorage $methods;
    private InMemoryUserStateStorage $states;
    private InMemoryChallengeStorage $challenges;
    private InMemoryTrustedDeviceStorage $devices;
    private RecordingLogger $logger;
    private EmailCodeFixture $email;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->methods = new InMemoryMethodStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->challenges = new InMemoryChallengeStorage();
        $this->devices = new InMemoryTrustedDeviceStorage();
        $this->logger = new RecordingLogger();
        $this->email = new EmailCodeFixture($this->challenges, $this->states, $this->clock, new AuditLogger($this->logger));
        $this->email->addUser(self::USER, self::EMAIL);
    }

    /**
     * @param list<MethodType> $enabled
     */
    private function settings(
        Policy $policy,
        array $enabled = [MethodType::Totp],
        int $graceDays = 7,
        bool $emailOnly = false,
    ): Settings {
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturn($policy);
        $settings->method('getGracePeriodDays')->willReturn($graceDays);
        $settings->method('getRememberDeviceDays')->willReturn(30);
        $settings->method('getEnabledMethods')->willReturn($enabled);
        $settings->method('isEmailOnlyAllowed')->willReturn($emailOnly);

        return $settings;
    }

    private function systemConfig(): SystemConfigService
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $key === 'core.basicInformation.email' ? 'shop@example.test' : null
        );

        return $config;
    }

    private function gate(Settings $settings): LoginGate
    {
        $usable = $this->email->usableMethods($this->methods);
        $evaluator = new RequirementEvaluator($settings, $this->clock, $usable, $this->states);
        $devices = new TrustedDeviceService($settings, $this->clock, $this->devices);
        $challenges = new ChallengeService($this->challenges, $this->clock, new AuditLogger($this->logger));

        return new LoginGate(
            $evaluator,
            $devices,
            $challenges,
            $settings,
            $usable,
            $this->states,
            $this->email->service($this->systemConfig()),
            new AuditLogger($this->logger),
            new SetupMethodOffer($settings),
        );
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

    private function addPasskey(string $id, string $rpId): void
    {
        $this->addConfirmedMethod('passkey', $id);
        $this->email->passkeys->insert(new PasskeyRecord($id, self::USER, 'cred-' . $id, 'PEM', $rpId, 0, null, [], $this->clock->now()));
    }

    /**
     * R12: passkeys are not offered in the login challenge yet (Task 5), but count as configured.
     */
    public function testUsablePasskeyIsNotOfferedInTheChallengeYet(): void
    {
        $this->email->httpsRequest('admin.test');
        $this->addConfirmedMethod();
        $this->addPasskey('p1', 'admin.test');

        $this->assertLoginChallenge($this->decide($this->gate($this->settings(Policy::Optional, [MethodType::Totp, MethodType::Passkey]))));
    }

    public function testOnlyPasskeyStillRequiresTheChallenge(): void
    {
        $this->email->httpsRequest('admin.test');
        $this->addPasskey('p1', 'admin.test');

        $d = $this->decide($this->gate($this->settings(Policy::Optional, [MethodType::Passkey])));

        static::assertFalse($d->issueToken);
        static::assertNotNull($d->challenge);
        static::assertSame([], $d->methods);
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
        $settings = $this->settings(Policy::Required, [MethodType::Passkey, MethodType::Totp, MethodType::Email], 7);
        // passkey is implemented now, but a forced setup never offers it; e-mail needs allowEmailOnly.

        $d = $this->decide($this->gate($settings));

        static::assertFalse($d->issueToken);
        static::assertTrue($d->setupRequired);
        static::assertNotNull($d->challenge);
        static::assertSame(['totp'], $d->methods, 'no passkey and no e-mail (allowEmailOnly off) in a forced setup');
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

    private function addEmailMethod(string $address = self::EMAIL, string $id = 'e1'): void
    {
        $this->methods->insert($this->email->emailMethod($id, self::USER, $address));
    }

    private function expireGrace(): void
    {
        $this->states->save(new UserState(self::USER, $this->clock->now()->modify('-8 days'), null, false, null, null, 0, null, null));
    }

    public function testTotpAndEmailOffersBothWithHintAndSendsNoMail(): void
    {
        $this->addConfirmedMethod('totp', 'm1');
        $this->addEmailMethod();

        $d = $this->decide($this->gate($this->settings(Policy::Optional, [MethodType::Totp, MethodType::Email])));

        static::assertFalse($d->issueToken);
        static::assertSame(['totp', 'email'], $d->methods);
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertNull($d->email, 'no automatic send when another method exists');
        static::assertSame([], $this->email->transport->sent);
    }

    public function testEmailAsOnlyMethodSendsTheCodeAutomatically(): void
    {
        $this->addEmailMethod();
        $this->states->save(new UserState(self::USER, null, 'email', false, null, null, 0, null, null));

        $d = $this->decide($this->gate($this->settings(Policy::Optional)));

        static::assertSame(['email'], $d->methods);
        static::assertSame('email', $d->preferredMethod);
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertNotNull($d->email);
        static::assertSame('sent', $d->email->status);
        static::assertSame(60, $d->email->resendIn);
        static::assertCount(1, $this->email->transport->sent);
        $row = array_values($this->challenges->rows)[0];
        static::assertSame('login', $row->purpose);
        static::assertNotNull($row->emailCodeHash, 'the code belongs to the new login challenge');
        static::assertFalse($this->logger->has((string) $this->email->lastCode()));
    }

    /**
     * Review Focus 1: a second password login within 60 s must not send a second mail.
     */
    public function testSecondLoginWithin60SecondsIsThrottled(): void
    {
        $this->addEmailMethod();
        $gate = $this->gate($this->settings(Policy::Optional));
        static::assertSame('sent', $this->decide($gate)->email?->status);

        $this->clock->current = $this->clock->current->modify('+20 seconds');
        $d = $this->decide($gate);

        static::assertNotNull($d->email);
        static::assertSame('throttled', $d->email->status);
        static::assertSame(40, $d->email->resendIn);
        static::assertGreaterThan(0, $d->email->resendIn);
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertCount(1, $this->email->transport->sent, 'no second mail');
        static::assertCount(2, $this->challenges->rows);
    }

    public function testFailedAutomaticSendIsReported(): void
    {
        $this->addEmailMethod();
        $this->email->transport->failure = new \RuntimeException('smtp down');

        $d = $this->decide($this->gate($this->settings(Policy::Optional)));

        static::assertSame('failed', $d->email?->status);
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertSame([], $this->email->transport->sent);
    }

    /**
     * A correct password never turns into a 500 because of the e-mail side.
     */
    public function testThrowingAutomaticSendStillAnswersWithTheChallenge(): void
    {
        $this->addEmailMethod();
        $this->challenges->storeEmailCodeFailure = new \RuntimeException('db gone for ' . self::EMAIL);

        $d = $this->decide($this->gate($this->settings(Policy::Optional)));

        static::assertFalse($d->issueToken);
        static::assertNotNull($d->challenge);
        static::assertSame(['email'], $d->methods);
        static::assertSame('failed', $d->email?->status);
        static::assertSame(60, $d->email?->resendIn, '0 would tell the UI to start a new login');
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertSame([], $this->email->transport->sent);
        static::assertTrue($this->logger->has(
            'error: [MuckiAdmin2FA] email_code_failed user=' . self::USER . ' reason=RuntimeException'
        ));
        static::assertFalse($this->logger->has(self::EMAIL));
        static::assertFalse($this->logger->has('db gone'));
    }

    /**
     * Review Focus 2: an e-mail method whose address changed (e.g. direct SQL) is not offered.
     */
    public function testEmailMethodWithChangedAddressIsNotOffered(): void
    {
        $this->addConfirmedMethod('totp', 'm1');
        $this->addEmailMethod('old@example.test');

        $d = $this->decide($this->gate($this->settings(Policy::Optional, [MethodType::Totp, MethodType::Email])));

        static::assertSame(['totp'], $d->methods);
        static::assertNull($d->emailHint);
        static::assertNull($d->email);
        static::assertSame([], $this->email->transport->sent);
    }

    /**
     * Review Focus 2: with only the stale e-mail method a user under policy "required" must set up again.
     */
    public function testOnlyStaleEmailMethodLeadsToSetupRequired(): void
    {
        $this->addEmailMethod('old@example.test');
        $this->expireGrace();

        $d = $this->decide($this->gate($this->settings(Policy::Required, [MethodType::Totp, MethodType::Email])));

        static::assertTrue($d->setupRequired);
        static::assertSame(['totp'], $d->methods);
        static::assertSame([], $this->email->transport->sent);
    }

    /**
     * Review Focus 5: only e-mail enabled, allowEmailOnly off → a forced setup offers TOTP.
     */
    public function testSetupWithOnlyEmailEnabledAndEmailOnlyForbiddenOffersTotp(): void
    {
        $this->expireGrace();
        $gate = $this->gate($this->settings(Policy::Required, [MethodType::Email], 7, false));

        $d = $this->decide($gate);

        static::assertTrue($d->setupRequired);
        static::assertSame(['totp'], $d->methods);
        static::assertSame(['totp'], $gate->offeredSetupMethods());
        static::assertNull($d->emailHint);
        static::assertSame([], $this->email->transport->sent, 'a setup challenge never sends automatically');
    }

    public function testSetupWithEmailOnlyAllowedOffersEmail(): void
    {
        $this->expireGrace();

        $d = $this->decide($this->gate($this->settings(Policy::Required, [MethodType::Email], 7, true)));

        static::assertTrue($d->setupRequired);
        static::assertSame(['email'], $d->methods);
        static::assertSame('a***@example.test', $d->emailHint);
        static::assertNull($d->email);
        static::assertSame([], $this->email->transport->sent);
    }

    /**
     * @param list<MethodType> $enabled
     * @param list<string> $expected
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('offeredSetupMethodsProvider')]
    public function testOfferedSetupMethods(array $enabled, bool $emailOnly, array $expected): void
    {
        static::assertSame($expected, $this->gate($this->settings(Policy::Required, $enabled, 7, $emailOnly))->offeredSetupMethods());
    }

    /**
     * @return iterable<string, array{list<MethodType>, bool, list<string>}>
     */
    public static function offeredSetupMethodsProvider(): iterable
    {
        yield 'both, email only forbidden' => [[MethodType::Totp, MethodType::Email], false, ['totp']];
        yield 'both, email only allowed' => [[MethodType::Totp, MethodType::Email], true, ['totp', 'email']];
        yield 'email first, allowed' => [[MethodType::Email, MethodType::Totp], true, ['email', 'totp']];
        yield 'passkey only: never offered in a forced setup' => [[MethodType::Passkey], true, ['totp']];
        yield 'email only, forbidden' => [[MethodType::Email], false, ['totp']];
    }
}
