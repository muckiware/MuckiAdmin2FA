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
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodRepository;
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Service\Clock;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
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

    private const PASSWORD = 'Test-Password-123!';
    private const CONFIG_PREFIX = 'MuckiAdmin2FA.config.';
    private const CONFIG_KEYS = ['policy', 'gracePeriodDays', 'rememberDeviceDays', 'enabledMethods'];

    /** @var array<string, mixed> */
    private array $originalConfig = [];
    private string $username;
    private string $userId;

    protected function setUp(): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach (self::CONFIG_KEYS as $key) {
            $this->originalConfig[$key] = $config->get(self::CONFIG_PREFIX . $key);
        }
        $this->setConfig('optional', 30);
        $this->userId = $this->createAdminUser();
    }

    protected function tearDown(): void
    {
        DisableRateLimiterCompilerPass::enableNoLimit();
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach ($this->originalConfig as $key => $value) {
            $config->set(self::CONFIG_PREFIX . $key, $value);
        }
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

        static::assertContains($status, [400, 401], (string) json_encode($data));
        static::assertSame('invalid_grant', $data['error'] ?? null);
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
        (new UserStateRepository($this->getContainer()->get(Connection::class), new Clock()))->save(
            new UserState($this->userId, null, null, true, null, new \DateTimeImmutable(), 0, null, null)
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

    /**
     * @param array<string, string> $extra
     *
     * @return array{int, array<string, mixed>}
     */
    private function passwordLogin(string $password, array $extra = [], ?string $bearer = null): array
    {
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', $bearer === null ? '' : 'Bearer ' . $bearer);
        $payload = array_merge([
            'client_id' => 'administration',
            'grant_type' => 'password',
            'scopes' => 'write',
            'username' => $this->username,
            'password' => $password,
        ], $extra);
        $browser->request('POST', '/api/oauth/token', $payload);
        $response = $browser->getResponse();
        $data = json_decode((string) $response->getContent(), true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($data);

        return [$response->getStatusCode(), $data];
    }

    private function setConfig(string $policy, int $rememberDays): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'policy', $policy);
        $config->set(self::CONFIG_PREFIX . 'gracePeriodDays', 7);
        $config->set(self::CONFIG_PREFIX . 'rememberDeviceDays', $rememberDays);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', ['totp']);
    }

    private function addConfirmedTotp(): void
    {
        $secret = $this->encryptor()->encrypt('JBSWY3DPEHPK3PXP');
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        (new MethodRepository($this->getContainer()->get(Connection::class), new Clock()))->insert(
            new MethodRecord(Uuid::randomHex(), $this->userId, 'totp', 'Phone', $secret, $now, null, null, $now)
        );
    }

    /**
     * The encryptor is only consumed by FactorVerifier, which nothing references before the mucki_2fa
     * grant exists, so the compiled container may have removed it; fall back to the same APP_SECRET.
     */
    private function encryptor(): SecretEncryptor
    {
        $container = $this->getContainer();
        if ($container->has(SecretEncryptor::class)) {
            return $container->get(SecretEncryptor::class);
        }

        return new SecretEncryptor((string) ($_SERVER['APP_SECRET'] ?? $_ENV['APP_SECRET'] ?? getenv('APP_SECRET')));
    }

    private function countChallenges(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM mucki_admin_2fa_challenge WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    private function createAdminUser(): string
    {
        $id = Uuid::randomHex();
        $this->username = 'mucki2fa_' . $id;
        $connection = $this->getContainer()->get(Connection::class);
        $localeId = Uuid::fromBytesToHex((string) $connection->fetchOne('SELECT id FROM locale LIMIT 1'));
        $this->getContainer()->get('user.repository')->create([[
            'id' => $id,
            'username' => $this->username,
            'password' => self::PASSWORD,
            'firstName' => 'Test',
            'lastName' => 'User',
            'email' => $id . '@example.test',
            'localeId' => $localeId,
            'admin' => true,
        ]], Context::createDefaultContext());

        return $id;
    }
}
