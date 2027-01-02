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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Core\MethodType;
use MuckiAdmin2FA\Core\Policy;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Email\UsableMethods;
use MuckiAdmin2FA\Management\EmailEnrolment;
use MuckiAdmin2FA\Management\EnrolmentGate;
use MuckiAdmin2FA\Management\MethodConfirmation;
use MuckiAdmin2FA\Management\PasskeyEnrolment;
use MuckiAdmin2FA\Management\PendingMethods;
use MuckiAdmin2FA\Management\StatusReport;
use MuckiAdmin2FA\Management\TwoFactorManager;
use MuckiAdmin2FA\Management\UserInfo;
use MuckiAdmin2FA\Passkey\RelyingPartyResolver;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Policy\RequirementEvaluator;
use MuckiAdmin2FA\Policy\SetupMethodOffer;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\Totp\QrCodeRenderer;
use MuckiAdmin2FA\Totp\TotpService;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * TwoFactorManager, EmailEnrolment and StatusReport on in-memory storage for unit tests; settings follow the properties
 * $policy, $graceDays, $enabled and $emailOnly at call time. Code mails end up in $this->email->transport.
 */
trait ManagementTestBehaviour
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const ADMIN = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const USER_EMAIL = 'jane@example.test';

    private MutableClock $clock;
    private InMemoryMethodStorage $methods;
    private InMemoryRecoveryCodeStorage $codes;
    private InMemoryTrustedDeviceStorage $devices;
    private InMemoryChallengeStorage $challengeRows;
    private InMemoryUserStateStorage $states;
    private InMemoryUserDirectory $users;
    private RecordingLogger $logger;
    private SecretEncryptor $encryptor;
    private ChallengeService $challenges;
    private EmailCodeFixture $email;
    private RecordingEnrolmentNotification $notifications;
    private Policy $policy = Policy::Optional;
    private int $graceDays = 7;
    /** @var list<MethodType> */
    private array $enabled = [MethodType::Totp];
    private bool $emailOnly = false;
    private TwoFactorManager $manager;
    private EmailEnrolment $enrolment;
    private StatusReport $report;
    private FakePasskeyVerifier $passkeyVerifier;
    private PasskeyEnrolment $passkeyEnrolment;

    private function setUpManagement(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->methods = new InMemoryMethodStorage([], $this->clock);
        $this->notifications = new RecordingEnrolmentNotification();
        $this->codes = new InMemoryRecoveryCodeStorage();
        $this->devices = new InMemoryTrustedDeviceStorage();
        $this->challengeRows = new InMemoryChallengeStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->logger = new RecordingLogger();
        $audit = new AuditLogger($this->logger);
        $this->email = new EmailCodeFixture($this->challengeRows, $this->states, $this->clock, $audit);
        $this->users = $this->email->directory;
        $this->email->addUser(self::USER, self::USER_EMAIL);
        $this->users->add(new UserInfo(self::USER, 'jane', self::USER_EMAIL, false));
        $this->users->add(new UserInfo(self::ADMIN, 'root', null, true));
        $this->encryptor = new SecretEncryptor('unit-test-app-secret-unit-test-app-secret');
        $this->challenges = new ChallengeService($this->challengeRows, $this->clock, $audit);
        $this->passkeyVerifier = new FakePasskeyVerifier();
        $this->buildServices($audit);
    }

    private function buildServices(AuditLogger $audit): void
    {
        $settings = $this->managementSettings();
        $usable = $this->usableMethods();
        $gate = new EnrolmentGate($settings, $usable);
        $pending = new PendingMethods($this->methods, $this->challenges, $this->clock);
        $recovery = new RecoveryCodeService($this->codes);
        $confirmation = new MethodConfirmation(
            $this->methods,
            $recovery,
            $audit,
            $this->notifications,
            $usable,
            $this->email->superseded($this->methods),
        );
        $this->manager = new TwoFactorManager(
            $this->methods,
            $recovery,
            new TrustedDeviceService($settings, $this->clock, $this->devices),
            $this->challengeRows,
            $this->states,
            $this->encryptor,
            new TotpService(),
            new QrCodeRenderer(),
            $this->users,
            $audit,
            $this->clock,
            $gate,
            $pending,
            $confirmation,
            $usable,
            new SetupMethodOffer($settings),
        );
        $this->passkeyEnrolment = new PasskeyEnrolment(
            $this->methods,
            $this->email->passkeys,
            $this->passkeyVerifier,
            new RelyingPartyResolver($this->email->requests),
            $gate,
            $pending,
            $confirmation,
            $this->users,
            $this->clock,
        );
        $this->report = new StatusReport(
            $this->methods,
            $recovery,
            $this->states,
            new RequirementEvaluator($settings, $this->clock, $usable, $this->states),
            $settings,
            $this->users,
            $usable,
            $gate,
            $this->email->passkeys,
            $this->passkeyEnrolment,
        );
        $this->enrolment = new EmailEnrolment(
            $this->methods,
            $this->challenges,
            $this->challengeRows,
            $this->email->service($this->mailConfig()),
            $usable,
            $this->users,
            $gate,
            new SetupMethodOffer($settings),
            $pending,
            $confirmation,
            $audit,
            $this->clock,
        );
    }

    private function managementSettings(): Settings
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getPolicy')->willReturnCallback(fn (): Policy => $this->policy);
        $settings->method('getGracePeriodDays')->willReturnCallback(fn (): int => $this->graceDays);
        $settings->method('getRememberDeviceDays')->willReturn(30);
        $settings->method('getEnabledMethods')->willReturnCallback(fn (): array => $this->enabled);
        $settings->method('isEmailOnlyAllowed')->willReturnCallback(fn (): bool => $this->emailOnly);

        return $settings;
    }

    private function mailConfig(): SystemConfigService
    {
        $config = $this->createMock(SystemConfigService::class);
        $config->method('get')->willReturnCallback(
            static fn (string $key): mixed => $key === 'core.basicInformation.email' ? 'shop@example.test' : null
        );

        return $config;
    }

    private function usableMethods(): UsableMethods
    {
        return $this->email->usableMethods($this->methods);
    }

    /**
     * Confirmed (or pending) e-mail method bound to $address (default: the user's current address).
     */
    private function addEmailMethod(string $id, ?string $address = null, bool $confirmed = true): void
    {
        $this->methods->insert($this->email->emailMethod($id, self::USER, $address ?? self::USER_EMAIL, $confirmed));
    }

    private function changeAddress(string $address): void
    {
        $this->users->add(new UserInfo(self::USER, 'jane', $address, false));
    }

    private function pendingMethod(string $id): ?MethodRecord
    {
        $method = $this->methods->find(self::USER, $id);

        return $method !== null && $method->confirmedAt === null ? $method : null;
    }
}
