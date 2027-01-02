<?php declare(strict_types=1);
/**
 * MuckiAdmin2FA
 *
 * @category   SW6 Plugin
 * @package    MuckiAdmin2FA
 * @copyright  Copyright (c) 2027 by Muckiware
 * @license    MIT
 * @author     Muckiware
 *
 */
namespace MuckiAdmin2FA\tests\Integration\Controller;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Management\TwoFactorManager;
use MuckiAdmin2FA\Passkey\Base64Url;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use MuckiAdmin2FA\tests\Support\SoftwareAuthenticator;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;

/**
 * Passkey registration and management in the profile over HTTPS with a software authenticator and the real
 * lbuchs/webauthn verifier.
 */
final class SelfServicePasskeyTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use CodeTransportTestBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    private const HOST = 'admin.test';

    private SoftwareAuthenticator $device;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $this->recordingCodeTransport();
        $this->getContainer()->get(SystemConfigService::class)
            ->set(self::CONFIG_PREFIX . 'enabledMethods', ['totp', 'passkey']);
        $this->device = new SoftwareAuthenticator(self::HOST, 'https://' . self::HOST);
    }

    protected function tearDown(): void
    {
        $this->tearDownTokenEndpoint();
    }

    /**
     * @param array<string, mixed>|null $body
     *
     * @return array{int, array<string, mixed>}
     */
    private function call(string $method, string $path, ?string $token, ?array $body = null, bool $https = true): array
    {
        $browser = $this->getBrowser(false);
        $browser->setServerParameter('HTTP_Authorization', $token === null ? '' : 'Bearer ' . $token);
        $server = ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json', 'HTTP_HOST' => self::HOST];
        if ($https) {
            $server['HTTPS'] = 'on';
        }
        $browser->request($method, self::BASE . $path, [], [], $server, $body === null ? null : (string) json_encode($body));
        $content = (string) $browser->getResponse()->getContent();
        $data = $content === '' ? [] : json_decode($content, true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($data);

        return [$browser->getResponse()->getStatusCode(), $data];
    }

    /**
     * @return array{string, array<string, mixed>} method id and the confirm response
     */
    private function registerPasskey(string $token, string $name = 'Laptop'): array
    {
        [$status, $start] = $this->call('POST', '/me/passkey', $token);
        static::assertSame(200, $status, (string) json_encode($start));
        static::assertSame(self::HOST, $start['publicKey']['rp']['id'] ?? null);
        $challenge = Base64Url::decode((string) ($start['publicKey']['challenge'] ?? ''));
        static::assertIsString($challenge);
        $userHandle = Base64Url::decode((string) ($start['publicKey']['user']['id'] ?? ''));
        static::assertSame(Uuid::fromHexToBytes($this->userId), $userHandle);

        $registration = $this->device->register($challenge, $userHandle);
        [$status, $confirmed] = $this->call('POST', '/me/passkey/' . $start['id'] . '/confirm', $token, [
            'name' => $name,
            'client_data_json' => Base64Url::encode($registration['clientDataJson']),
            'attestation_object' => Base64Url::encode($registration['attestationObject']),
            'transports' => ['internal'],
        ]);
        static::assertSame(200, $status, (string) json_encode($confirmed));

        return [(string) $start['id'], $confirmed];
    }

    private function countPasskeyRows(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM mucki_admin_2fa_passkey WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }

    public function testRegisterThenMeListsTheUsablePasskey(): void
    {
        $token = $this->accessToken(true);

        [$methodId, $confirmed] = $this->registerPasskey($token);

        static::assertCount(10, $confirmed['recoveryCodes'], 'first method gets recovery codes');
        [$status, $me] = $this->call('GET', '/me', $token);
        static::assertSame(200, $status);
        static::assertTrue($me['configured']);
        static::assertTrue($me['passkeySetupAllowed']);
        static::assertCount(1, $me['methods']);
        $method = $me['methods'][0];
        static::assertSame($methodId, $method['id']);
        static::assertSame('passkey', $method['type']);
        static::assertSame('Laptop', $method['name']);
        static::assertSame(self::HOST, $method['rpId']);
        static::assertTrue($method['usable']);
        static::assertSame(1, $this->countPasskeyRows());
        static::assertSame('', $this->methodRepository()->find($this->userId, $methodId)?->secret);
    }

    public function testRoutesRequireUserVerifiedToken(): void
    {
        $token = $this->accessToken();
        $id = Uuid::randomHex();

        foreach ([['POST', '/me/passkey'], ['POST', '/me/passkey/' . $id . '/confirm'], ['PATCH', '/me/passkey/' . $id]] as [$method, $path]) {
            [$status, $data] = $this->call($method, $path, $token, ['name' => 'X']);
            static::assertSame(403, $status, $method . ' ' . $path);
            static::assertSame('MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED', self::errorCode($data));
        }
    }

    public function testPlainHttpIsUnavailable(): void
    {
        [$status, $data] = $this->call('POST', '/me/passkey', $this->accessToken(true), null, false);

        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__PASSKEY_UNAVAILABLE', self::errorCode($data));
        [, $me] = $this->call('GET', '/me', $this->accessToken(), null, false);
        static::assertFalse($me['passkeySetupAllowed']);
    }

    public function testGateOffRefusesStart(): void
    {
        $this->getContainer()->get(SystemConfigService::class)->set(self::CONFIG_PREFIX . 'enabledMethods', ['totp']);

        [$status, $data] = $this->call('POST', '/me/passkey', $this->accessToken(true));

        static::assertSame(403, $status);
        static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', self::errorCode($data));
    }

    public function testRename(): void
    {
        $token = $this->accessToken(true);
        [$methodId] = $this->registerPasskey($token);

        [$status] = $this->call('PATCH', '/me/passkey/' . $methodId, $token, ['name' => 'Office key']);
        static::assertSame(204, $status);
        static::assertSame('Office key', $this->methodRepository()->find($this->userId, $methodId)?->name);

        [$status, $data] = $this->call('PATCH', '/me/passkey/' . $methodId, $token, ['name' => str_repeat('a', 65)]);
        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
    }

    public function testInvalidAttestationIsRefused(): void
    {
        $token = $this->accessToken(true);
        [, $start] = $this->call('POST', '/me/passkey', $token);
        $registration = $this->device->withRpId('evil.test')->register(
            (string) Base64Url::decode((string) $start['publicKey']['challenge']),
            Uuid::fromHexToBytes($this->userId)
        );

        [$status, $data] = $this->call('POST', '/me/passkey/' . $start['id'] . '/confirm', $token, [
            'name' => 'Laptop',
            'client_data_json' => Base64Url::encode($registration['clientDataJson']),
            'attestation_object' => Base64Url::encode($registration['attestationObject']),
        ]);

        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__PASSKEY_INVALID', self::errorCode($data));
        static::assertSame(0, $this->countPasskeyRows());
    }

    public function testDeleteViaMethodsRemovesThePasskeyRow(): void
    {
        $token = $this->accessToken(true);
        [$methodId] = $this->registerPasskey($token);

        [$status] = $this->call('DELETE', '/me/methods/' . $methodId, $token);

        static::assertSame(204, $status);
        static::assertSame(0, $this->countPasskeyRows());
        [, $me] = $this->call('GET', '/me', $token);
        static::assertFalse($me['configured']);
        static::assertSame(0, $me['recoveryRemaining'], 'last method removed: recovery codes wiped');
    }

    public function testResetRemovesPasskeys(): void
    {
        $token = $this->accessToken(true);
        $this->registerPasskey($token);
        $this->registerPasskey($token, 'Phone');
        static::assertSame(2, $this->countPasskeyRows());

        $this->getContainer()->get(TwoFactorManager::class)->reset($this->userId, TwoFactorManager::ACTOR_CLI);

        static::assertSame(0, $this->countPasskeyRows());
    }
}
