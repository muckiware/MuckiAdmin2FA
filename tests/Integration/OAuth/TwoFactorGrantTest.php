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
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Persistence\ChallengeRepository;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\RecoveryCodeRepository;
use MuckiAdmin2FA\Persistence\Time;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use OTPHP\TOTP;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Drives the two-step login: grant_type=password (401 + challenge), then grant_type=mucki_2fa.
 */
final class TwoFactorGrantTest extends TestCase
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

    public function testValidTotpIssuesTokensWithWriteScope(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->secondFactor($this->challenge(), 'totp', $this->currentTotp());

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertIsString($data['refresh_token'] ?? null);
        static::assertArrayNotHasKey('mucki_2fa_device', $data);
        static::assertArrayNotHasKey('mucki_2fa_recovery_codes', $data);
        static::assertContains('write', $this->tokenScopes($data['access_token']));
        static::assertSame(200, $this->apiRequest($data['access_token'], 'POST', '/api/search/product', ['limit' => 1]));
        static::assertSame(204, $this->apiRequest($data['access_token'], 'POST', '/api/tax', [
            'id' => Uuid::randomHex(),
            'name' => 'Mucki 2FA write test',
            'taxRate' => 7.5,
        ]));
        static::assertSame('totp', $this->userStates()->get($this->userId)->preferredMethod);
    }

    public function testRefreshTokenFromTwoFactorLoginWorks(): void
    {
        $this->addConfirmedTotp();
        [, $first] = $this->secondFactor($this->challenge(), 'totp', $this->currentTotp());
        static::assertIsString($first['refresh_token'] ?? null, (string) json_encode($first));

        [$status, $data] = $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'refresh_token',
            'refresh_token' => $first['refresh_token'],
        ]);

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertContains('write', $this->tokenScopes($data['access_token']));
    }

    public function testWrongCodeIsInvalidGrantAndFifthFailureKillsChallenge(): void
    {
        $this->addConfirmedTotp();
        $challenge = $this->challenge();

        for ($i = 1; $i <= 5; ++$i) {
            [$status, $data] = $this->secondFactor($challenge, 'totp', $this->wrongTotp());
            self::assertInvalidGrant($status, $data);
        }
        static::assertSame(5, $this->challengeAttempts());

        // A correct code no longer helps: the challenge is used up.
        [$status, $data] = $this->secondFactor($challenge, 'totp', $this->currentTotp());
        self::assertInvalidGrant($status, $data);
        static::assertSame(5, $this->userStates()->get($this->userId)->failedAttempts);
    }

    public function testChallengeCannotBeReused(): void
    {
        $this->addConfirmedTotp();
        $codes = $this->recoveryCodes();
        $challenge = $this->challenge();
        [$status] = $this->secondFactor($challenge, 'totp', $this->currentTotp());
        static::assertSame(200, $status);

        [$status, $data] = $this->secondFactor($challenge, 'recovery', $codes[0]);

        self::assertInvalidGrant($status, $data);
        static::assertSame(10, $this->recoveryService()->remaining($this->userId), 'a consumed challenge must not burn a code');
    }

    public function testExpiredChallengeRejected(): void
    {
        $this->addConfirmedTotp();
        $challenge = $this->challenge();
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE mucki_admin_2fa_challenge SET expires_at = :past WHERE user_id = :id',
            [
                'past' => Time::toDb(new \DateTimeImmutable('-1 second', new \DateTimeZone('UTC'))),
                'id' => Uuid::fromHexToBytes($this->userId),
            ]
        );

        [$status, $data] = $this->secondFactor($challenge, 'totp', $this->currentTotp());

        self::assertInvalidGrant($status, $data);
        static::assertSame(0, $this->challengeAttempts());
    }

    public function testRecoveryCodeLoginWorksAndIsSingleUse(): void
    {
        $this->addConfirmedTotp();
        $codes = $this->recoveryCodes();

        [$status, $data] = $this->secondFactor($this->challenge(), 'recovery', strtoupper($codes[3]));
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertSame(9, $this->recoveryService()->remaining($this->userId));
        static::assertNull($this->userStates()->get($this->userId)->preferredMethod, 'recovery never becomes preferred');

        [$status, $data] = $this->secondFactor($this->challenge(), 'recovery', $codes[3]);
        self::assertInvalidGrant($status, $data);
    }

    public function testUndecryptableTotpFallsBackToRecovery(): void
    {
        $this->addConfirmedTotp(new SecretEncryptor('a-completely-different-app-secret-than-the-test-kernel-uses-42'));
        $codes = $this->recoveryCodes();

        [$status, $data] = $this->secondFactor($this->challenge(), 'totp', $this->currentTotp());
        self::assertInvalidGrant($status, $data);

        [$status, $data] = $this->secondFactor($this->challenge(), 'recovery', $codes[0]);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
    }

    public function testRememberDeviceReturnsTokenAndNextPasswordLoginSkipsChallenge(): void
    {
        $this->addConfirmedTotp();

        [$status, $data] = $this->secondFactor($this->challenge(), 'totp', $this->currentTotp(), '1');
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['mucki_2fa_device'] ?? null);
        static::assertNotSame('', $data['mucki_2fa_device']);

        [$status, $next] = $this->passwordLogin(self::PASSWORD, ['mucki_2fa_device' => $data['mucki_2fa_device']]);
        static::assertSame(200, $status, (string) json_encode($next));
        static::assertIsString($next['access_token'] ?? null);
        static::assertArrayNotHasKey('mucki_2fa_device', $next, 'extras must not leak into the next response');
    }

    public function testDisablingRememberDeviceRevokesExistingDeviceTokens(): void
    {
        $this->addConfirmedTotp();
        [$status, $data] = $this->secondFactor($this->challenge(), 'totp', $this->currentTotp(), '1');
        static::assertSame(200, $status, (string) json_encode($data));
        $device = $data['mucki_2fa_device'] ?? null;
        static::assertIsString($device);

        $this->setConfig('optional', 0);

        [$status, $next] = $this->passwordLogin(self::PASSWORD, ['mucki_2fa_device' => $device]);
        static::assertSame(401, $status, (string) json_encode($next));
        static::assertSame('mucki_2fa_required', $next['error'] ?? null);
        static::assertArrayNotHasKey('access_token', $next);
    }

    public function testSetupPurposeReturnsRecoveryCodes(): void
    {
        $this->setConfig('required', 30, 0);
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertTrue($data['setup_required'] ?? null);
        static::assertIsString($data['challenge'] ?? null);
        $this->attachPendingTotp();

        [$status, $data] = $this->secondFactor($data['challenge'], 'totp', $this->currentTotp());

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertIsArray($data['mucki_2fa_recovery_codes'] ?? null);
        static::assertCount(10, $data['mucki_2fa_recovery_codes']);
        static::assertSame(10, $this->recoveryService()->remaining($this->userId));
        static::assertCount(1, $this->methodRepository()->listConfirmed($this->userId));
    }

    public function testLockedUserGets429(): void
    {
        $this->addConfirmedTotp();
        $challenge = $this->challenge();
        $this->userStates()->lockUntil($this->userId, new \DateTimeImmutable('+10 minutes', new \DateTimeZone('UTC')));

        $response = $this->tokenResponse([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => 'totp',
            'code' => $this->currentTotp(),
            'remember_device' => '0',
        ]);
        $data = json_decode((string) $response->getContent(), true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($data);

        static::assertSame(429, $response->getStatusCode(), (string) json_encode($data));
        static::assertSame('mucki_2fa_locked', $data['error'] ?? null);
        static::assertIsString($data['error_description'] ?? null);
        static::assertIsInt($data['retry_after'] ?? null);
        static::assertGreaterThan(590, $data['retry_after']);
        static::assertLessThanOrEqual(600, $data['retry_after']);
        static::assertSame((string) $data['retry_after'], $response->headers->get('Retry-After'));
        static::assertArrayNotHasKey('access_token', $data);
    }

    public function testEmailLoginWithCodeFromTheMailIssuesTokensWithWriteScope(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $challenge = $this->challenge();

        [$status, $data] = $this->secondFactor($challenge, 'email', $this->mailedCode());

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertIsString($data['access_token'] ?? null);
        static::assertIsString($data['refresh_token'] ?? null);
        static::assertContains('write', $this->tokenScopes($data['access_token']));
        static::assertSame(204, $this->apiRequest($data['access_token'], 'POST', '/api/tax', [
            'id' => Uuid::randomHex(),
            'name' => 'Mucki 2FA e-mail write test',
            'taxRate' => 7.5,
        ]));
        static::assertSame('email', $this->userStates()->get($this->userId)->preferredMethod);
    }

    public function testEmailCodeCannotBeReused(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $challenge = $this->challenge();
        $code = $this->mailedCode();
        [$status] = $this->secondFactor($challenge, 'email', $code);
        static::assertSame(200, $status);

        [$status, $data] = $this->secondFactor($challenge, 'email', $code);

        self::assertInvalidGrant($status, $data);
    }

    public function testWrongEmailCodeIsInvalidGrantAndCounts(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $challenge = $this->challenge();
        $code = $this->mailedCode();

        [$status, $data] = $this->secondFactor($challenge, 'email', $code === '000000' ? '111111' : '000000');

        self::assertInvalidGrant($status, $data);
        static::assertSame(1, $this->challengeAttempts());
        static::assertSame(1, $this->userStates()->get($this->userId)->failedAttempts);
        [$status, $data] = $this->secondFactor($challenge, 'email', $code);
        static::assertSame(200, $status, (string) json_encode($data));
    }

    public function testRecoveryCodeStillWorksWhenTheAutomaticCodeMailFailed(): void
    {
        $this->enableCodeMails();
        $this->addConfirmedEmail();
        $codes = $this->recoveryCodes();
        $this->transport->failure = new \RuntimeException('SMTP down');
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertFalse($data['email_sent'] ?? null);
        static::assertSame('send_failed', $data['email_error'] ?? null);
        static::assertIsString($data['challenge'] ?? null);

        [$status, $tokens] = $this->secondFactor($data['challenge'], 'recovery', $codes[0]);

        static::assertSame(200, $status, (string) json_encode($tokens));
        static::assertIsString($tokens['access_token'] ?? null);
        static::assertContains('write', $this->tokenScopes($tokens['access_token']));
        static::assertSame(9, $this->recoveryService()->remaining($this->userId));
    }

    public function testProfileChallengeIsInvalidGrantWithoutReservingAnAttempt(): void
    {
        $this->addConfirmedTotp();
        $connection = $this->getContainer()->get(Connection::class);
        $service = new ChallengeService(new ChallengeRepository($connection, new Clock()), new Clock(), new AuditLogger(new NullLogger()));
        $token = $service->issue($this->userId, 'administration', ['write'], 'profile')->token;

        [$status, $data] = $this->secondFactor($token, 'totp', $this->currentTotp());

        self::assertInvalidGrant($status, $data);
        static::assertSame(0, $this->challengeAttempts());
        static::assertSame(0, $this->userStates()->get($this->userId)->failedAttempts);
    }

    private function mailedCode(): string
    {
        static::assertNotSame([], $this->transport->sent, 'a code mail must have been recorded');
        $mail = $this->transport->sent[array_key_last($this->transport->sent)];
        static::assertSame(1, preg_match('/^\s{4}(\d{6})$/m', (string) $mail->getTextBody(), $m));

        return $m[1];
    }

    private function challenge(): string
    {
        [$status, $data] = $this->passwordLogin(self::PASSWORD);
        static::assertSame(401, $status, (string) json_encode($data));
        static::assertIsString($data['challenge'] ?? null);

        return $data['challenge'];
    }

    /**
     * @return array{int, array<string, mixed>}
     */
    private function secondFactor(string $challenge, string $method, string $code, string $rememberDevice = '0'): array
    {
        return $this->tokenRequest([
            'client_id' => 'administration',
            'grant_type' => 'mucki_2fa',
            'challenge' => $challenge,
            'method' => $method,
            'code' => $code,
            'remember_device' => $rememberDevice,
        ]);
    }

    private function currentTotp(): string
    {
        return TOTP::createFromSecret(self::TOTP_SECRET)->now();
    }

    /**
     * A well-formed code that matches none of the accepted time steps.
     */
    private function wrongTotp(): string
    {
        $totp = TOTP::createFromSecret(self::TOTP_SECRET);
        $now = time();
        $valid = [$totp->at($now - 30), $totp->at($now), $totp->at($now + 30)];
        $code = 0;
        while (in_array(sprintf('%06d', $code), $valid, true)) {
            ++$code;
        }

        return sprintf('%06d', $code);
    }

    /**
     * @return list<string>
     */
    private function recoveryCodes(): array
    {
        return $this->recoveryService()->regenerate($this->userId);
    }

    private function recoveryService(): RecoveryCodeService
    {
        return new RecoveryCodeService(new RecoveryCodeRepository($this->getContainer()->get(Connection::class), new Clock()));
    }

    private function userStates(): UserStateRepository
    {
        return new UserStateRepository($this->getContainer()->get(Connection::class), new Clock());
    }

    /**
     * Stands in for the setup route of a later task: an unconfirmed TOTP method attached to the challenge.
     */
    private function attachPendingTotp(): void
    {
        $id = Uuid::randomHex();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->methodRepository()->insert(new MethodRecord(
            $id,
            $this->userId,
            'totp',
            'Phone',
            $this->encryptor()->encrypt(self::TOTP_SECRET),
            null,
            null,
            null,
            $now
        ));
        $this->getContainer()->get(Connection::class)->executeStatement(
            'UPDATE mucki_admin_2fa_challenge SET pending_method_id = :method WHERE user_id = :id',
            ['method' => Uuid::fromHexToBytes($id), 'id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function challengeAttempts(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT MAX(attempts) FROM mucki_admin_2fa_challenge WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    /**
     * @return list<string>
     */
    private function tokenScopes(string $jwt): array
    {
        $parts = explode('.', $jwt);
        static::assertCount(3, $parts);
        $claims = json_decode((string) base64_decode(strtr($parts[1], '-_', '+/'), true), true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($claims);
        $scopes = $claims['scopes'] ?? [];
        static::assertIsArray($scopes);

        return array_values(array_map('strval', $scopes));
    }

    /**
     * @param array<string, mixed> $body
     */
    private function apiRequest(string $accessToken, string $method, string $uri, array $body): int
    {
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', 'Bearer ' . $accessToken);
        $browser->request($method, $uri, [], [], ['CONTENT_TYPE' => 'application/json'], (string) json_encode($body));

        return $browser->getResponse()->getStatusCode();
    }
}
