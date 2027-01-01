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
namespace MuckiAdmin2FA\tests\Integration\Support;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Email\EmailAddress;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodRepository;
use MuckiAdmin2FA\Service\Clock;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\Test\RateLimiter\DisableRateLimiterCompilerPass;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\HttpFoundation\Response;

/**
 * Shared fixtures for tests that drive POST /api/oauth/token through the kernel.
 * The using class must also use AdminFunctionalTestBehaviour.
 */
trait TokenEndpointTestBehaviour
{
    private const PASSWORD = 'Test-Password-123!';
    private const TOTP_SECRET = 'JBSWY3DPEHPK3PXP';
    private const CONFIG_PREFIX = 'MuckiAdmin2FA.config.';
    private const CONFIG_KEYS = ['policy', 'gracePeriodDays', 'rememberDeviceDays', 'enabledMethods', 'allowEmailOnly'];
    /** Core settings the code mail depends on; set by enableCodeMails(), restored in tearDownTokenEndpoint(). */
    private const MAIL_CONFIG = [
        'core.basicInformation.email' => 'shop-owner@example.test',
        'core.mailerSettings.disableDelivery' => false,
        'core.staging' => false,
    ];

    /** @var array<string, mixed> */
    private array $originalConfig = [];
    /** @var array<string, mixed> */
    private array $originalMailConfig = [];
    private string $username;
    private string $userId;

    private function setUpTokenEndpoint(): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach (self::CONFIG_KEYS as $key) {
            $this->originalConfig[$key] = $config->get(self::CONFIG_PREFIX . $key);
        }
        $this->setConfig('optional', 30);
        $this->userId = $this->createAdminUser();
    }

    private function tearDownTokenEndpoint(): void
    {
        DisableRateLimiterCompilerPass::enableNoLimit();
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach ($this->originalConfig as $key => $value) {
            $config->set(self::CONFIG_PREFIX . $key, $value);
        }
        foreach ($this->originalMailConfig as $key => $value) {
            $config->set($key, $value);
        }
    }

    /**
     * Lets CodeMailer hand code mails to the (recording) transport: sender set, delivery not disabled.
     */
    private function enableCodeMails(): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        foreach (self::MAIL_CONFIG as $key => $value) {
            $this->originalMailConfig[$key] ??= $config->get($key);
            $config->set($key, $value);
        }
    }

    private function userEmail(): string
    {
        return $this->userId . '@example.test';
    }

    /**
     * Confirmed e-mail method bound to the user's current address (or $address), stored like the real setup.
     */
    private function addConfirmedEmail(?string $address = null, bool $confirmed = true): string
    {
        $id = Uuid::randomHex();
        $secret = $this->encryptor()->encrypt(EmailAddress::fingerprint($address ?? $this->userEmail(), $this->appSecret()));
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->methodRepository()->insert(
            new MethodRecord($id, $this->userId, 'email', null, $secret, $confirmed ? $now : null, null, null, $now)
        );

        return $id;
    }

    private function appSecret(): string
    {
        return (string) ($_SERVER['APP_SECRET'] ?? $_ENV['APP_SECRET'] ?? getenv('APP_SECRET'));
    }

    /**
     * @param array<string, string> $extra
     *
     * @return array{int, array<string, mixed>}
     */
    private function passwordLogin(string $password, array $extra = [], ?string $bearer = null): array
    {
        return $this->tokenRequest(array_merge([
            'client_id' => 'administration',
            'grant_type' => 'password',
            'scopes' => 'write',
            'username' => $this->username,
            'password' => $password,
        ], $extra), $bearer);
    }

    /**
     * @param array<string, string> $payload
     *
     * @return array{int, array<string, mixed>}
     */
    private function tokenRequest(array $payload, ?string $bearer = null): array
    {
        $response = $this->tokenResponse($payload, $bearer);
        $data = json_decode((string) $response->getContent(), true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($data);

        return [$response->getStatusCode(), $data];
    }

    /**
     * @param array<string, string> $payload
     */
    private function tokenResponse(array $payload, ?string $bearer = null): Response
    {
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', $bearer === null ? '' : 'Bearer ' . $bearer);
        // The test browser sends CONTENT_TYPE application/json. The 6.6 PSR bridge then parses only the raw
        // body (form parameters alone end in "unsupported grant type"), 6.7 falls back to the form. So send
        // the payload as JSON body as well, like the core test helpers and the administration do.
        $browser->request('POST', '/api/oauth/token', $payload, [], [], (string) json_encode($payload, \JSON_THROW_ON_ERROR));

        return $browser->getResponse();
    }

    /**
     * Core-rendered OAuth error, independent of the Shopware version: 6.7 adds the OAuth members
     * (`error`) next to `errors`, 6.6 only renders `errors` with the league error code
     * (10 = invalidGrant, 6 = invalidCredentials).
     *
     * @param array<string, mixed> $data
     */
    private static function assertInvalidGrant(int $status, array $data, string $leagueCode = '10'): void
    {
        $context = (string) json_encode($data);
        static::assertSame(400, $status, $context);
        $errors = $data['errors'] ?? null;
        $code = is_array($errors) && is_array($errors[0] ?? null) ? ($errors[0]['code'] ?? null) : null;
        static::assertTrue(($data['error'] ?? null) === 'invalid_grant' || $code === $leagueCode, $context);
        static::assertArrayNotHasKey('access_token', $data, $context);
    }

    private function setConfig(string $policy, int $rememberDays, int $graceDays = 7): void
    {
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'policy', $policy);
        $config->set(self::CONFIG_PREFIX . 'gracePeriodDays', $graceDays);
        $config->set(self::CONFIG_PREFIX . 'rememberDeviceDays', $rememberDays);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', ['totp']);
    }

    private function addConfirmedTotp(?SecretEncryptor $encryptor = null): string
    {
        $id = Uuid::randomHex();
        $secret = ($encryptor ?? $this->encryptor())->encrypt(self::TOTP_SECRET);
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $this->methodRepository()->insert(
            new MethodRecord($id, $this->userId, 'totp', 'Phone', $secret, $now, null, null, $now)
        );

        return $id;
    }

    private function methodRepository(): MethodRepository
    {
        return new MethodRepository($this->getContainer()->get(Connection::class), new Clock());
    }

    private function encryptor(): SecretEncryptor
    {
        $container = $this->getContainer();
        if ($container->has(SecretEncryptor::class)) {
            return $container->get(SecretEncryptor::class);
        }

        return new SecretEncryptor($this->appSecret());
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
            'email' => $id . '@example.test', // userEmail()
            'localeId' => $localeId,
            'admin' => true,
        ]], Context::createDefaultContext());

        return $id;
    }
}
