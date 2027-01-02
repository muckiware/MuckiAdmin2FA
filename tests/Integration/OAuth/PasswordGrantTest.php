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
namespace MuckiAdmin2FA\tests\Integration\OAuth;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\RateLimiter\DisableRateLimiterCompilerPass;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Drives POST /api/oauth/token (grant_type=password) through the kernel with the plugin active.
 */
final class PasswordGrantTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use CodeTransportTestBehaviour;
    use TokenEndpointTestBehaviour;

    private RecordingCodeTransport $transport;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $this->transport = $this->recordingCodeTransport();
    }

    protected function tearDown(): void
    {
        $this->transport->failure = null;
        $this->transport->sent = [];
        $this->tearDownTokenEndpoint();
    }

    public function testUserWithoutTwoFactorGetsTokenAsBefore(): void
    {
        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertIsString($data['refresh_token'] ?? null);
    }

    public function testUserWithTotpGets401WithChallenge(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('mucki_2fa_required', $data['error'] ?? null);
        static::assertSame('A second factor is required to complete the login.', $data['error_description'] ?? null);
        // Rendered by TwoFactorErrorSubscriber on 6.6 and 6.7 alike: OAuth members only, no core `errors`.
        static::assertSame(
            ['error', 'error_description', 'challenge', 'expires_in', 'methods', 'preferred_method', 'setup_required', 'remember_device_days', 'email_hint'],
            array_keys($data)
        );
        static::assertNull($data['email_hint']);
        static::assertIsString($data['challenge'] ?? null);
        static::assertNotSame('', $data['challenge']);
        static::assertSame(['totp'], $data['methods'] ?? null);
        static::assertSame(300, $data['expires_in'] ?? null);
        static::assertSame(30, $data['remember_device_days'] ?? null);
        static::assertFalse($data['setup_required'] ?? null);
        static::assertArrayNotHasKey('access_token', $data);
        static::assertArrayNotHasKey('refresh_token', $data);
        static::assertSame(1, $this->countChallenges());
    }

    public function testWrongPasswordStillInvalidGrant(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->passwordLogin('wrong-password');

        self::assertInvalidGrant($status, $data, '6');
        static::assertArrayNotHasKey('challenge', $data);
        static::assertSame(0, $this->countChallenges());
    }

    public function testClientCredentialsUnaffected(): void
    {
        $this->addConfirmedTotp();

        $browser = $this->getBrowserAuthenticatedWithIntegration();

        static::assertSame(200, $browser->getResponse()->getStatusCode());
        static::assertStringStartsWith('Bearer ', (string) $browser->getServerParameter('HTTP_Authorization'));
    }

    public function testExemptUserWithTotpGetsToken(): void
    {
        $this->addConfirmedTotp();
        (new UserStateRepository($this->getContainer()->get(Connection::class), new Clock()))->setExempt(
            $this->userId,
            true,
            null,
            new \DateTimeImmutable()
        );

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertSame(0, $this->countChallenges());
    }

    public function testPolicyOffIgnoresConfiguredTotp(): void
    {
        $this->addConfirmedTotp();
        $this->setConfig('off', 30);

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
    }

    public function testRepeatedChallengeLoginsAreNotThrottled(): void
    {
        $this->addConfirmedTotp();
        // The test kernel wraps every limiter in NoLimitRateLimiterFactory; switch the real limiter on.
        $this->getContainer()->get('cache.rate_limiter')->clear();
        DisableRateLimiterCompilerPass::disableNoLimit();

        for ($i = 1; $i <= 12; ++$i) {
            [$status, $data] = $this->passwordLogin(self::PASSWORD);

            static::assertSame(401, $status, 'request ' . $i . ': ' . json_encode($data));
            static::assertSame('mucki_2fa_required', $data['error'] ?? null);
        }
    }

    public function testUserVerifiedWithOwnBearerSkipsChallenge(): void
    {
        [, $first] = $this->passwordLogin(self::PASSWORD);
        static::assertIsString($first['access_token'] ?? null);
        $this->addConfirmedTotp();

        [$status, $data] = $this->passwordLogin(self::PASSWORD, ['scope' => 'user-verified'], $first['access_token']);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertSame(0, $this->countChallenges());
    }

    public function testUserVerifiedWithoutBearerChallenges(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->passwordLogin(self::PASSWORD, ['scope' => 'user-verified']);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('mucki_2fa_required', $data['error'] ?? null);
    }

    public function testUserVerifiedWithInvalidBearerChallenges(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->passwordLogin(self::PASSWORD, ['scope' => 'user-verified'], 'not-a-jwt');

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('mucki_2fa_required', $data['error'] ?? null);
    }

    public function testEmailOnlyUserGetsTheCodeMailWithThe401(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertSame('mucki_2fa_required', $data['error'] ?? null);
        static::assertSame(
            ['error', 'error_description', 'challenge', 'expires_in', 'methods', 'preferred_method', 'setup_required',
                'remember_device_days', 'email_hint', 'email_sent', 'email_resend_in'],
            array_keys($data)
        );
        static::assertSame(['email'], $data['methods']);
        static::assertSame(substr($this->userId, 0, 1) . '***@example.test', $data['email_hint']);
        static::assertTrue($data['email_sent']);
        // Whole seconds: the send may cross a second boundary.
        static::assertContains($data['email_resend_in'], [59, 60]);
        static::assertCount(1, $this->transport->sent);
        static::assertSame($this->userEmail(), $this->transport->sent[0]->getTo()[0]->getAddress());
        static::assertNotNull($this->challengeCodeHash());
    }

    /**
     * Review Focus 1: a second password login within 60 s sends no second mail.
     */
    public function testSecondLoginWithin60SecondsIsThrottled(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        [, $first] = $this->passwordLogin(self::PASSWORD);
        static::assertTrue($first['email_sent'] ?? null, (string) json_encode($first));

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertFalse($data['email_sent'] ?? null);
        static::assertSame('throttled', $data['email_error'] ?? null);
        static::assertIsInt($data['email_resend_in'] ?? null);
        static::assertGreaterThan(0, $data['email_resend_in']);
        static::assertLessThanOrEqual(60, $data['email_resend_in']);
        static::assertCount(1, $this->transport->sent, 'no second mail');
    }

    /**
     * Review Focus 4 (login part): the transport throws → send_failed, and nothing with the address lands in
     * log_entry.
     */
    public function testFailingTransportReportsSendFailedWithoutLoggingTheAddress(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $this->transport->failure = new \RuntimeException('SMTP down for ' . $this->userEmail());

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertFalse($data['email_sent'] ?? null);
        static::assertSame('send_failed', $data['email_error'] ?? null);
        static::assertIsInt($data['email_resend_in'] ?? null);
        static::assertSame([], $this->transport->sent);
        static::assertNull($this->challengeCodeHash(), 'a failed send leaves no valid code');
        static::assertSame(0, $this->logRowsContaining($this->userId), 'no log_entry with the address');
    }

    public function testTotpAndEmailUserGetsTheHintButNoMail(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedTotp();
        $this->addConfirmedEmail();

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        // Order follows created_at; both methods are inserted within the same millisecond here.
        static::assertEqualsCanonicalizing(['totp', 'email'], $data['methods'] ?? null);
        static::assertSame(substr($this->userId, 0, 1) . '***@example.test', $data['email_hint'] ?? null);
        static::assertArrayNotHasKey('email_sent', $data);
        static::assertArrayNotHasKey('email_error', $data);
        static::assertSame([], $this->transport->sent);
    }

    /**
     * Review Focus 2: an address change by direct SQL (no DAL event) makes the e-mail method unusable.
     */
    public function testAddressChangedBySqlLeadsToSetupRequired(): void
    {
        $this->enableCodeMails();
        $this->setConfig('required', 30, 0);
        $this->addConfirmedEmail();
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE `user` SET `email` = :email WHERE `id` = :id',
            ['email' => 'changed-' . $this->userEmail(), 'id' => Uuid::fromHexToBytes($this->userId)]
        );

        [$status, $data] = $this->passwordLogin(self::PASSWORD);

        static::assertSame(401, $status, (string) json_encode($data));
        static::assertTrue($data['setup_required'] ?? null);
        static::assertSame(['totp'], $data['methods'] ?? null);
        static::assertSame([], $this->transport->sent);
    }

    /**
     * Review Focus 5: only e-mail enabled and allowEmailOnly off → the forced setup offers TOTP.
     */
    public function testSetupWithOnlyEmailEnabledOffersTotpUnlessEmailOnlyIsAllowed(): void
    {
        $this->setConfig('required', 30, 0);
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', ['email']);
        $config->set(self::CONFIG_PREFIX . 'allowEmailOnly', false);

        [, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertTrue($data['setup_required'] ?? null, (string) json_encode($data));
        static::assertSame(['totp'], $data['methods'] ?? null);

        $config->set(self::CONFIG_PREFIX . 'allowEmailOnly', true);
        [, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(['email'], $data['methods'] ?? null, (string) json_encode($data));
        static::assertArrayNotHasKey('email_sent', $data, 'a setup challenge never sends automatically');
        static::assertSame([], $this->transport->sent);
    }

    private function challengeCodeHash(): ?string
    {
        $hash = $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT email_code_hash FROM mucki_admin_2fa_challenge WHERE user_id = :id ORDER BY created_at DESC LIMIT 1',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );

        return is_string($hash) ? $hash : null;
    }

    private function logRowsContaining(string $needle): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM `log_entry` WHERE `message` LIKE :needle OR `context` LIKE :needle OR `extra` LIKE :needle',
            ['needle' => '%' . $needle . '%']
        );
    }
}
