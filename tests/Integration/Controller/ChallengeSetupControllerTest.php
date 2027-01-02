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
namespace MuckiAdmin2FA\tests\Integration\Controller;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Email\TwoFactorCodeEmail;
use MuckiAdmin2FA\Persistence\ChallengeRepository;
use MuckiAdmin2FA\Persistence\RecoveryCodeRepository;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Shopware\Core\Content\MailTemplate\Service\Event\MailBeforeSentEvent;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Test\TestCaseBase\EventDispatcherBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\Mime\Email;

final class ChallengeSetupControllerTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use CodeTransportTestBehaviour;
    use EventDispatcherBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    private const NOTIFY_KEY = 'MuckiAdmin2FA.config.notifyOnEnrolment';

    private RecordingCodeTransport $transport;
    /** @var list<Email> mails through the core MailService (enrolment notice), not the code mails */
    private array $coreMails = [];
    private mixed $originalNotify = null;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $this->transport = $this->recordingCodeTransport();
        $config = $this->getContainer()->get(SystemConfigService::class);
        $this->originalNotify = $config->get(self::NOTIFY_KEY);
        $config->set(self::NOTIFY_KEY, true);
        $this->addEventListener(
            $this->getContainer()->get('event_dispatcher'),
            MailBeforeSentEvent::class,
            function (MailBeforeSentEvent $event): void {
                $this->coreMails[] = $event->getMessage();
                $event->stopPropagation();
            }
        );
    }

    protected function tearDown(): void
    {
        $this->transport->failure = null;
        $this->transport->sent = [];
        $this->getContainer()->get(SystemConfigService::class)->set(self::NOTIFY_KEY, $this->originalNotify);
        $this->tearDownTokenEndpoint();
    }

    public function testChallengeSetupRejectsLoginPurpose(): void
    {
        $this->addConfirmedTotp();
        [, $login] = $this->passwordLogin(self::PASSWORD);
        static::assertIsString($login['challenge'] ?? null);

        [$status, $data] = $this->api('POST', '/challenge/totp', null, ['challenge' => $login['challenge']]);

        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame(1, $this->countMethodRows(), 'no pending method was created');
    }

    public function testMissingOrMalformedChallengeIs400NotServerError(): void
    {
        foreach ([[], ['challenge' => ''], ['challenge' => ['a']], ['challenge' => 12], ['challenge' => 'x', 'client_id' => ['y']]] as $body) {
            [$status, $data] = $this->api('POST', '/challenge/totp', null, $body);
            static::assertLessThan(500, $status, (string) json_encode($body) . ' ' . json_encode($data));
            static::assertGreaterThanOrEqual(400, $status);
        }
        [$status] = $this->api('POST', '/challenge/totp', null, []);
        static::assertSame(400, $status);
        [$status] = $this->api('POST', '/challenge/totp', null, ['challenge' => ['a']]);
        static::assertSame(400, $status);
        [$status] = $this->api('POST', '/challenge/totp', null, ['challenge' => 'x', 'client_id' => ['y']]);
        static::assertSame(400, $status);
        [$status] = $this->api('POST', '/challenge/totp', null, ['challenge' => 'x', 'client_id' => 5]);
        static::assertSame(400, $status);
    }

    public function testUnknownChallengeIs401WithReasonCode(): void
    {
        [$status, $data] = $this->api('POST', '/challenge/totp', null, ['challenge' => 'does-not-exist']);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__CHALLENGE_INVALID', self::errorCode($data));
    }

    public function testWrongClientIdIs401(): void
    {
        $challenge = $this->setupChallenge();

        [$status] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge, 'client_id' => 'other-client']);

        static::assertSame(401, $status);
    }

    public function testSecondCallReturnsTheSamePendingMethodWithoutSpendingAnAttempt(): void
    {
        $challenge = $this->setupChallenge();

        [$status, $first, $response] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
        [, $second] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);

        static::assertSame(200, $status, (string) json_encode($first));
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        static::assertSame($first['methodId'], $second['methodId']);
        static::assertSame($first['secret'], $second['secret']);
        static::assertSame(1, $this->countMethodRows());
        static::assertSame(0, $this->challengeAttempts());
    }

    public function testChallengeSetupFlowThenMucki2faGrantIssuesToken(): void
    {
        $challenge = $this->setupChallenge();

        [$status, $setup] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertStringStartsWith('otpauth://totp/', $setup['uri']);
        static::assertStringContainsString('<svg', $setup['svg']);

        [$status, $data] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'totp',
            'code' => $this->totpNow($setup['secret']),
            'remember_device' => '0',
        ]);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertCount(10, $data['mucki_2fa_recovery_codes'] ?? []);
        static::assertCount(1, $this->methodRepository()->listConfirmed($this->userId));
    }

    public function testLoginChallengeSendsTheCodeMailWithoutSpendingAnAttempt(): void
    {
        $challenge = $this->totpAndEmailLoginChallenge();

        [$status, $data, $response] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertSame(['resend_in', 'email_hint'], array_keys($data));
        // Whole seconds: the send may cross a second boundary.
        static::assertContains($data['resend_in'], [59, 60]);
        static::assertSame(substr($this->userId, 0, 1) . '***@example.test', $data['email_hint']);
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        static::assertCount(1, $this->transport->sent);
        static::assertInstanceOf(TwoFactorCodeEmail::class, $this->transport->sent[0]);
        static::assertSame($this->userEmail(), $this->transport->sent[0]->getTo()[0]->getAddress());
        static::assertSame(0, $this->challengeAttempts());
    }

    public function testImmediateSecondSendIsThrottledWithRetryAfter(): void
    {
        $challenge = $this->totpAndEmailLoginChallenge();
        [$status] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(200, $status);

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(429, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__EMAIL_THROTTLED', self::errorCode($data));
        $retryAfter = $data['errors'][0]['meta']['retry_after'] ?? null;
        static::assertIsInt($retryAfter, (string) json_encode($data));
        static::assertGreaterThanOrEqual(59, $retryAfter);
        static::assertLessThanOrEqual(61, $retryAfter);
        static::assertCount(1, $this->transport->sent, 'no second mail');
        static::assertSame(0, $this->challengeAttempts());
    }

    /**
     * Review Focus 4 (route part): the transport throws → 503, no log_entry with the address, no valid code left.
     */
    public function testFailingTransportIs503WithoutLoggingTheAddress(): void
    {
        $challenge = $this->totpAndEmailLoginChallenge();
        $this->transport->failure = new \RuntimeException('SMTP down for ' . $this->userEmail());

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(503, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__EMAIL_FAILED', self::errorCode($data));
        static::assertStringNotContainsString($this->userId, (string) json_encode($data));
        static::assertSame([], $this->transport->sent);
        static::assertNull($this->challengeCodeHash(), 'a failed send leaves no valid code');
        static::assertSame(0, $this->logRowsContaining($this->userId), 'no log_entry with the address');
    }

    public function testLoginChallengeWithoutUsableEmailMethodIs400(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedTotp();
        [, $login] = $this->passwordLogin(self::PASSWORD);
        $body = ['challenge' => $login['challenge']];
        [$noMethodStatus, $noMethod] = $this->api('POST', '/challenge/email', null, $body);

        $this->addConfirmedEmail('old-' . $this->userEmail());
        [, $login] = $this->passwordLogin(self::PASSWORD);
        [$staleStatus, $stale] = $this->api('POST', '/challenge/email', null, ['challenge' => $login['challenge']]);

        static::assertSame(400, $noMethodStatus, (string) json_encode($noMethod));
        static::assertSame(400, $staleStatus, (string) json_encode($stale));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($noMethod));
        static::assertSame(self::errorCode($noMethod), self::errorCode($stale), 'same answer for none and unusable');
        static::assertSame($noMethod['errors'][0]['detail'] ?? null, $stale['errors'][0]['detail'] ?? null);
        static::assertSame([], $this->transport->sent);
    }

    public function testSetupChallengeEnrolsEmailViaTheMucki2faGrant(): void
    {
        $challenge = $this->emailSetupChallenge(true);

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertContains($data['resend_in'] ?? null, [59, 60]);
        $pending = $this->methodRows();
        static::assertCount(1, $pending);
        static::assertSame('email', $pending[0]['type']);
        static::assertNull($pending[0]['confirmed_at']);
        [$status] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(429, $status);
        static::assertCount(1, $this->methodRows(), 'the pending e-mail method is reused, not duplicated');

        [$status, $tokens] = $this->emailGrant($challenge, $this->mailedCode());

        static::assertSame(200, $status, (string) json_encode($tokens));
        static::assertIsString($tokens['access_token'] ?? null);
        static::assertCount(10, $tokens['mucki_2fa_recovery_codes'] ?? []);
        $confirmed = $this->methodRepository()->listConfirmed($this->userId);
        static::assertCount(1, $confirmed);
        static::assertSame('email', $confirmed[0]->type);
        static::assertCount(1, $this->coreMails, 'enrolment notice');
        static::assertSame($this->userEmail(), $this->coreMails[0]->getTo()[0]->getAddress());
    }

    /**
     * Review Focus 5 (route part): only e-mail enabled, allowEmailOnly off → TOTP offered, the route refuses.
     */
    public function testSetupChallengeWithoutEmailOnlyAllowedIs400(): void
    {
        $challenge = $this->emailSetupChallenge(false);

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
        static::assertSame([], $this->methodRows());
        static::assertSame([], $this->transport->sent);
    }

    public function testSetupChallengeForUserWithoutAddressIs400(): void
    {
        $challenge = $this->emailSetupChallenge(true);
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE `user` SET `email` = \'\' WHERE `id` = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame([], $this->methodRows());
        static::assertSame([], $this->transport->sent);
    }

    public function testSwitchingBetweenTotpAndEmailDuringSetupConfirmsTheLastChoice(): void
    {
        $challenge = $this->emailSetupChallenge(true, ['totp', 'email']);
        [$status, $totp] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
        static::assertSame(200, $status, (string) json_encode($totp));

        [$status] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(200, $status);
        [$status, $data] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'totp',
            'code' => $this->totpNow($totp['secret']),
            'remember_device' => '0',
        ]);
        self::assertInvalidGrant($status, $data);

        [$status, $tokens] = $this->emailGrant($challenge, $this->mailedCode());
        static::assertSame(200, $status, (string) json_encode($tokens));
        $confirmed = $this->methodRepository()->listConfirmed($this->userId);
        static::assertCount(1, $confirmed);
        static::assertSame('email', $confirmed[0]->type);
    }

    /**
     * The unauthenticated routes cannot be used to create method rows in a loop: replacing the pending method of a
     * setup challenge removes the replaced one, also while the e-mail send is throttled.
     */
    public function testAlternatingSetupMethodsKeepsAtMostOnePendingRow(): void
    {
        $challenge = $this->emailSetupChallenge(true, ['totp', 'email']);
        $statuses = [];
        for ($i = 0; $i < 6; ++$i) {
            [$status, $totp] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
            static::assertSame(200, $status, (string) json_encode($totp));
            [$statuses[]] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
            static::assertLessThanOrEqual(1, $this->unconfirmedRows(), 'after round ' . $i);
        }
        static::assertSame(200, $statuses[0]);
        static::assertContains(429, $statuses, 'later e-mail calls are throttled');
        [$status, $totp] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
        static::assertSame(200, $status);
        static::assertSame(1, $this->unconfirmedRows());

        [$status, $tokens] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'totp',
            'code' => $this->totpNow($totp['secret']),
            'remember_device' => '0',
        ]);

        static::assertSame(200, $status, (string) json_encode($tokens));
        $confirmed = $this->methodRepository()->listConfirmed($this->userId);
        static::assertCount(1, $confirmed);
        static::assertSame('totp', $confirmed[0]->type);
        static::assertSame(0, $this->unconfirmedRows());
    }

    /**
     * M4: with only e-mail offered (enabledMethods ["email"], allowEmailOnly) the TOTP route refuses the setup.
     */
    public function testTotpSetupIsRefusedWhenOnlyEmailIsOffered(): void
    {
        $challenge = $this->emailSetupChallenge(true);

        [$status, $data] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);

        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
        static::assertSame([], $this->methodRows());
    }

    /**
     * M3: a forced e-mail setup over an older, address-changed e-mail method leaves exactly one e-mail method.
     */
    public function testForcedEmailSetupReplacesTheAddressChangedEmailMethod(): void
    {
        $old = $this->addConfirmedEmail('old-address@example.test');
        $challenge = $this->emailSetupChallenge(true);
        [$status] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(200, $status);

        [$status, $tokens] = $this->emailGrant($challenge, $this->mailedCode());

        static::assertSame(200, $status, (string) json_encode($tokens));
        $confirmed = $this->methodRepository()->listConfirmed($this->userId);
        static::assertCount(1, $confirmed);
        static::assertSame('email', $confirmed[0]->type);
        static::assertNotSame($old, $confirmed[0]->id);
        static::assertSame(1, $this->countMethodRows());
    }

    /**
     * I1/R26: after an APP_SECRET change the e-mail binding of an e-mail-only user cannot be decrypted. The login keeps
     * the challenge (no setup with the password alone), offers no method, refuses TOTP setup and e-mail, and lets the
     * user in with a recovery code only.
     */
    public function testUndecryptableEmailOnlyUserKeepsTheChallengeAndNeedsARecoveryCode(): void
    {
        $this->enableCodeMails();
        $this->setConfig('required', 30, 0);
        $this->getContainer()->get(SystemConfigService::class)->set(self::CONFIG_PREFIX . 'allowEmailOnly', true);
        $methodId = $this->addConfirmedEmail();
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE mucki_admin_2fa_method SET secret = :secret WHERE id = :id',
            ['secret' => 'v1:not-decryptable', 'id' => Uuid::fromHexToBytes($methodId)]
        );
        $codes = $this->recoveryCodes();

        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('mucki_2fa_required', $data['error'] ?? null);
        static::assertFalse($data['setup_required'] ?? null);
        static::assertSame([], $data['methods'] ?? null);
        static::assertArrayNotHasKey('email_sent', $data);
        $challenge = $data['challenge'];
        static::assertIsString($challenge);

        [$totpStatus] = $this->api('POST', '/challenge/totp', null, ['challenge' => $challenge]);
        [$emailStatus] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);
        static::assertSame(400, $totpStatus);
        static::assertSame(400, $emailStatus);
        static::assertSame(1, $this->countMethodRows(), 'no setup row was created');
        static::assertSame([], $this->transport->sent);

        [$status, $rejected] = $this->emailGrant($challenge, '123456');
        self::assertInvalidGrant($status, $rejected);

        [$status, $tokens] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'recovery',
            'code' => $codes[0],
            'remember_device' => '0',
        ]);
        static::assertSame(200, $status, (string) json_encode($tokens));
        static::assertIsString($tokens['access_token'] ?? null);
    }

    /**
     * @return list<string>
     */
    private function recoveryCodes(): array
    {
        $connection = $this->getContainer()->get(Connection::class);

        return (new RecoveryCodeService(new RecoveryCodeRepository($connection, new Clock())))->regenerate($this->userId);
    }

    private function unconfirmedRows(): int
    {
        return count(array_filter($this->methodRows(), static fn (array $r): bool => $r['confirmed_at'] === null));
    }

    public function testConsumedChallengeIsUnusable(): void
    {
        $challenge = $this->totpAndEmailLoginChallenge();
        [$status] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'totp',
            'code' => $this->totpNow(self::TOTP_SECRET),
            'remember_device' => '0',
        ]);
        static::assertSame(200, $status);

        [$status, $data] = $this->api('POST', '/challenge/email', null, ['challenge' => $challenge]);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertStringStartsWith('MUCKI_ADMIN_2FA__CHALLENGE_', (string) self::errorCode($data));
        static::assertSame([], $this->transport->sent);
    }

    public function testProfileChallengeAndUnknownChallengeAreRefused(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $connection = $this->getContainer()->get(Connection::class);
        $repository = new ChallengeRepository($connection, new Clock());
        $service = new ChallengeService($repository, new Clock(), new AuditLogger(new NullLogger()));
        $profile = $service->issue($this->userId, 'administration', ['write'], 'profile')->token;

        [$profileStatus] = $this->api('POST', '/challenge/email', null, ['challenge' => $profile]);
        [$unknownStatus, $unknown] = $this->api('POST', '/challenge/email', null, ['challenge' => 'does-not-exist']);
        [$missingStatus] = $this->api('POST', '/challenge/email', null, ['challenge' => ['a']]);

        static::assertSame(400, $profileStatus);
        static::assertSame(401, $unknownStatus);
        static::assertSame('MUCKI_ADMIN_2FA__CHALLENGE_INVALID', self::errorCode($unknown));
        static::assertSame(400, $missingStatus);
        static::assertSame([], $this->transport->sent);
    }
    /**
     * TOTP + e-mail: the 401 sends no mail on its own, so the route is the first send.
     */
    private function totpAndEmailLoginChallenge(): string
    {
        $this->enableCodeMails();
        $this->addConfirmedTotp();
        $this->addConfirmedEmail();
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertArrayNotHasKey('email_sent', $data);
        static::assertIsString($data['challenge'] ?? null);

        return $data['challenge'];
    }

    /**
     * @param list<string> $enabled
     */
    private function emailSetupChallenge(bool $emailOnly, array $enabled = ['email']): string
    {
        $this->enableCodeMails();
        $this->setConfig('required', 30, 0);
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', $enabled);
        $config->set(self::CONFIG_PREFIX . 'allowEmailOnly', $emailOnly);
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertTrue($data['setup_required'] ?? null);
        static::assertIsString($data['challenge'] ?? null);

        return $data['challenge'];
    }

    /**
     * @return array{int, array<string, mixed>}
     */
    private function emailGrant(string $challenge, string $code): array
    {
        return $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'email',
            'code' => $code,
            'remember_device' => '0',
        ]);
    }

    private function mailedCode(): string
    {
        static::assertNotSame([], $this->transport->sent, 'a code mail must have been recorded');
        $mail = $this->transport->sent[array_key_last($this->transport->sent)];
        static::assertSame(1, preg_match('/^\s{4}(\d{6})$/m', (string) $mail->getTextBody(), $m));

        return $m[1];
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function methodRows(): array
    {
        return $this->getContainer()->get(Connection::class)->fetchAllAssociative(
            'SELECT type, confirmed_at FROM mucki_admin_2fa_method WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function challengeCodeHash(): ?string
    {
        $hash = $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT email_code_hash FROM mucki_admin_2fa_challenge WHERE user_id = :id'
            . ' ORDER BY created_at DESC LIMIT 1',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );

        return is_string($hash) ? $hash : null;
    }

    private function logRowsContaining(string $needle): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM `log_entry`'
            . ' WHERE `message` LIKE :needle OR `context` LIKE :needle OR `extra` LIKE :needle',
            ['needle' => '%' . $needle . '%']
        );
    }

    private function setupChallenge(): string
    {
        $this->setConfig('required', 30, 0);
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertTrue($data['setup_required'] ?? null);
        static::assertIsString($data['challenge'] ?? null);

        return $data['challenge'];
    }

    private function countMethodRows(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM mucki_admin_2fa_method WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function challengeAttempts(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT MAX(attempts) FROM mucki_admin_2fa_challenge WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }
}
