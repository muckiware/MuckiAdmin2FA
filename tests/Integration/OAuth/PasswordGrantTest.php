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
use MuckiAdmin2FA\Persistence\UserState;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Service\Clock;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\RateLimiter\DisableRateLimiterCompilerPass;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;

/**
 * Drives POST /api/oauth/token (grant_type=password) through the kernel with the plugin active.
 */
final class PasswordGrantTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use TokenEndpointTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
    }

    protected function tearDown(): void
    {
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
            ['error', 'error_description', 'challenge', 'expires_in', 'methods', 'preferred_method', 'setup_required', 'remember_device_days'],
            array_keys($data)
        );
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
}
