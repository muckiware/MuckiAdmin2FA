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
use MuckiAdmin2FA\Persistence\TrustedDeviceRecord;
use MuckiAdmin2FA\Persistence\TrustedDeviceRepository;
use MuckiAdmin2FA\tests\Integration\Support\CodeTransportTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use MuckiAdmin2FA\tests\Support\RecordingCodeTransport;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;
use Shopware\Core\System\SystemConfig\SystemConfigService;

final class SelfServiceControllerTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use CodeTransportTestBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    private RecordingCodeTransport $transport;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
        $this->transport = $this->recordingCodeTransport();
    }

    protected function tearDown(): void
    {
        $this->tearDownTokenEndpoint();
    }

    public function testMeRequiresLogin(): void
    {
        [$status] = $this->api('GET', '/me', null);

        static::assertSame(401, $status);
    }

    public function testMeReturnsStatusWithNormalToken(): void
    {
        [$status, $data] = $this->api('GET', '/me', $this->accessToken());

        static::assertSame(200, $status, (string) json_encode($data));
        static::assertSame('optional', $data['policy']);
        static::assertFalse($data['configured']);
        static::assertSame([], $data['methods']);
        static::assertSame(0, $data['recoveryRemaining']);
        static::assertFalse($data['setupRequired']);
    }

    public function testTotpSetupRequiresUserVerifiedScope(): void
    {
        $token = $this->accessToken();

        foreach ([
            ['POST', '/me/totp'],
            ['POST', '/me/totp/' . Uuid::randomHex() . '/confirm'],
            ['DELETE', '/me/methods/' . Uuid::randomHex()],
            ['POST', '/me/recovery-codes'],
            ['POST', '/me/email'],
            ['POST', '/me/email/' . Uuid::randomHex() . '/resend'],
            ['POST', '/me/email/' . Uuid::randomHex() . '/confirm'],
        ] as [$method, $path]) {
            [$status, $data] = $this->api($method, $path, $token, $method === 'POST' ? ['code' => '123456'] : null);
            static::assertSame(403, $status, $method . ' ' . $path . ' ' . json_encode($data));
            static::assertSame('MUCKI_ADMIN_2FA__USER_VERIFICATION_REQUIRED', self::errorCode($data));
        }
        static::assertSame(0, $this->countMethods());
        static::assertContains('user-verified', $this->scopesOf($this->accessToken(true)));
    }

    public function testFullSelfServiceSetupFlow(): void
    {
        $token = $this->accessToken(true);

        [$status, $setup, $response] = $this->api('POST', '/me/totp', $token);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        static::assertStringStartsWith('otpauth://totp/', $setup['uri']);
        static::assertStringContainsString(rawurlencode($this->username), $setup['uri']);
        static::assertStringContainsString('<svg', $setup['svg']);
        static::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $setup['methodId']);

        [$status, $data] = $this->api('POST', '/me/totp/' . $setup['methodId'] . '/confirm', $token, ['code' => '000000']);
        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_CODE', self::errorCode($data));

        [$status, $data] = $this->api('POST', '/me/totp/' . $setup['methodId'] . '/confirm', $token, []);
        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
        [$status, $data] = $this->api('POST', '/me/totp/' . $setup['methodId'] . '/confirm', $token, ['code' => 123456]);
        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
        static::assertStringContainsString('string', (string) json_encode($data));

        [$status, $confirmed, $response] = $this->api('POST', '/me/totp/' . $setup['methodId'] . '/confirm', $token, ['code' => $this->totpNow($setup['secret'])]);
        static::assertSame(200, $status, (string) json_encode($confirmed));
        static::assertCount(10, $confirmed['recoveryCodes']);
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        [, $me] = $this->api('GET', '/me', $token);
        static::assertTrue($me['configured']);
        static::assertCount(1, $me['methods']);
        static::assertSame($setup['methodId'], $me['methods'][0]['id']);
        static::assertSame(10, $me['recoveryRemaining']);
        static::assertArrayNotHasKey('secret', $me['methods'][0]);

        [$status, $regenerated, $response] = $this->api('POST', '/me/recovery-codes', $token);
        static::assertSame(200, $status, (string) json_encode($regenerated));
        static::assertCount(10, $regenerated['recoveryCodes']);
        static::assertNotSame($confirmed['recoveryCodes'], $regenerated['recoveryCodes']);
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        [$status] = $this->api('DELETE', '/me/methods/' . $setup['methodId'], $token);
        static::assertSame(204, $status);
        [, $me] = $this->api('GET', '/me', $token);
        static::assertFalse($me['configured']);
        static::assertSame(0, $me['recoveryRemaining']);
        [$status] = $this->api('POST', '/me/recovery-codes', $token);
        static::assertSame(409, $status);
    }

    public function testTotpSetupStoresOptionalNameAndRejectsNonString(): void
    {
        $token = $this->accessToken(true);

        [$status, $setup] = $this->api('POST', '/me/totp', $token, ['name' => '  Work phone ']);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertSame('Work phone', $this->methodName($setup['methodId']));

        [$status, $setup] = $this->api('POST', '/me/totp', $token, ['name' => null]);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertNull($this->methodName($setup['methodId']));

        [$status, $data] = $this->api('POST', '/me/totp', $token, ['name' => ['x']]);
        static::assertSame(400, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
    }

    public function testRemoveUnknownOrMalformedMethodIdIs404(): void
    {
        $token = $this->accessToken(true);

        foreach ([Uuid::randomHex(), 'not-an-id'] as $id) {
            [$status] = $this->api('DELETE', '/me/methods/' . $id, $token);
            static::assertSame(404, $status, $id);
        }
    }

    public function testDevicesAreListedWithoutHashAndOnlyOwnOnesRevoked(): void
    {
        $token = $this->accessToken();
        $other = $this->createUserWithToken(false);
        $own = Uuid::randomHex();
        $foreign = Uuid::randomHex();
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $repository = new TrustedDeviceRepository($this->getContainer()->get(Connection::class));
        $repository->insert(new TrustedDeviceRecord($own, $this->userId, hash('sha256', 'own-token'), 'Firefox', $now->modify('+3 days'), null, $now));
        $repository->insert(new TrustedDeviceRecord($foreign, $other['id'], hash('sha256', 'foreign-token'), 'Chrome', $now->modify('+3 days'), null, $now));

        [$status, $data] = $this->api('GET', '/me/devices', $token);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertCount(1, $data['devices']);
        static::assertSame($own, $data['devices'][0]['id']);
        static::assertSame('Firefox', $data['devices'][0]['name']);
        static::assertNotNull($data['devices'][0]['createdAt']);
        static::assertNotNull($data['devices'][0]['expiresAt']);
        static::assertStringNotContainsString(hash('sha256', 'own-token'), (string) json_encode($data));

        [$status] = $this->api('DELETE', '/me/devices/' . $foreign, $token);
        static::assertSame(404, $status);
        static::assertCount(1, $repository->listForUser($other['id']));

        [$status] = $this->api('DELETE', '/me/devices/' . $own, $token);
        static::assertSame(204, $status);
        static::assertSame([], $repository->listForUser($this->userId));
    }

    public function testEmailSetupWithWrongCodesExhaustsTheChallenge(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(true);

        [$status, $setup, $response] = $this->api('POST', '/me/email', $token);
        static::assertSame(200, $status, (string) json_encode($setup));
        static::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));
        static::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $setup['methodId']);
        static::assertSame(substr($this->userEmail(), 0, 1) . '***@example.test', $setup['emailHint']);
        static::assertContains($setup['resendIn'], [59, 60]);
        $code = $this->mailedCode();
        $wrong = $code === '000000' ? '111111' : '000000';
        $confirm = '/me/email/' . $setup['methodId'] . '/confirm';

        [$status, $data] = $this->api('POST', $confirm, $token, []);
        static::assertSame(400, $status);
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_INPUT', self::errorCode($data));
        for ($i = 0; $i < 5; ++$i) {
            [$status, $data] = $this->api('POST', $confirm, $token, ['code' => $wrong]);
            static::assertSame(400, $status, (string) json_encode($data));
            static::assertSame('MUCKI_ADMIN_2FA__INVALID_CODE', self::errorCode($data));
        }
        [$status, $data] = $this->api('POST', $confirm, $token, ['code' => $code]);
        static::assertSame(400, $status, 'the challenge is exhausted: ' . json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__INVALID_CODE', self::errorCode($data));

        [, $me] = $this->api('GET', '/me', $token);
        static::assertSame([], $me['methods']);
        static::assertFalse($me['configured']);
    }

    public function testImmediateResendIsThrottledAndUnknownMethodIs404(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(true);
        [, $setup] = $this->api('POST', '/me/email', $token);

        [$status, $data] = $this->api('POST', '/me/email/' . $setup['methodId'] . '/resend', $token);
        static::assertSame(429, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__EMAIL_THROTTLED', self::errorCode($data));
        static::assertContains($data['errors'][0]['meta']['retry_after'] ?? null, [59, 60]);

        [$status] = $this->api('POST', '/me/email/' . Uuid::randomHex() . '/resend', $token);
        static::assertSame(404, $status);
        [$status] = $this->api('POST', '/me/email/not-an-id/confirm', $token, ['code' => '123456']);
        static::assertSame(404, $status);
        static::assertCount(1, $this->transport->sent);
    }

    public function testEmailSetupOperatorGate(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(true, ['totp']);

        [$status, $data] = $this->api('POST', '/me/email', $token);
        static::assertSame(403, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', self::errorCode($data));

        $this->enableEmail(false);
        [$status, $data] = $this->api('POST', '/me/email', $token);
        static::assertSame(403, $status, 'no other method and allowEmailOnly off: ' . json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', self::errorCode($data));
        static::assertSame(0, $this->countMethods());
        static::assertSame([], $this->transport->sent);

        $this->addConfirmedTotp();
        [$status, $data] = $this->api('POST', '/me/email', $token);
        static::assertSame(200, $status, (string) json_encode($data));
        [$status, $data] = $this->api('POST', '/me/email/' . $data['methodId'] . '/confirm', $token, ['code' => $this->mailedCode()]);
        static::assertSame(200, $status, (string) json_encode($data));
        static::assertSame([], $data['recoveryCodes'], 'not the first method');
    }

    public function testTotpSetupIsRefusedWhenOnlyEmailIsEnabled(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(true, ['email']);

        [$status, $data] = $this->api('POST', '/me/totp', $token);

        static::assertSame(403, $status, (string) json_encode($data));
        static::assertSame('MUCKI_ADMIN_2FA__METHOD_NOT_ALLOWED', self::errorCode($data));
        static::assertSame(0, $this->countMethods());
    }

    public function testStatusShowsAnUnusableEmailMethodAndReConfirmReplacesIt(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(true);
        $old = $this->addConfirmedEmail('old-address@example.test');

        [, $me] = $this->api('GET', '/me', $token);
        static::assertFalse($me['configured']);
        static::assertCount(1, $me['methods']);
        static::assertSame('email', $me['methods'][0]['type']);
        static::assertFalse($me['methods'][0]['usable']);
        static::assertTrue($me['emailSetupAllowed']);

        [$status, $setup] = $this->api('POST', '/me/email', $token);
        static::assertSame(200, $status, (string) json_encode($setup));
        [$status, $confirmed] = $this->api('POST', '/me/email/' . $setup['methodId'] . '/confirm', $token, ['code' => $this->mailedCode()]);
        static::assertSame(200, $status, (string) json_encode($confirmed));
        static::assertCount(10, $confirmed['recoveryCodes']);

        [, $me] = $this->api('GET', '/me', $token);
        static::assertTrue($me['configured']);
        static::assertSame([$setup['methodId']], array_column($me['methods'], 'id'));
        static::assertNotSame($old, $setup['methodId']);
        static::assertTrue($me['methods'][0]['usable']);
        static::assertSame($setup['emailHint'], $me['methods'][0]['emailHint']);
        static::assertFalse($me['emailSetupAllowed']);
    }

    public function testRemovingTotpSoThatOnlyEmailRemainsIsAllowedWithoutEmailOnly(): void
    {
        $token = $this->accessToken(true);
        $this->enableEmail(false);
        $totp = $this->addConfirmedTotp();
        $this->addConfirmedEmail();

        [$status] = $this->api('DELETE', '/me/methods/' . $totp, $token);

        static::assertSame(204, $status);
        [, $me] = $this->api('GET', '/me', $token);
        static::assertTrue($me['configured']);
        static::assertSame(['email'], array_column($me['methods'], 'type'));
    }

    /**
     * @param list<string> $enabled
     */
    private function enableEmail(bool $emailOnly, array $enabled = ['totp', 'email']): void
    {
        $this->enableCodeMails();
        $config = $this->getContainer()->get(SystemConfigService::class);
        $config->set(self::CONFIG_PREFIX . 'enabledMethods', $enabled);
        $config->set(self::CONFIG_PREFIX . 'allowEmailOnly', $emailOnly);
    }

    private function mailedCode(): string
    {
        static::assertNotSame([], $this->transport->sent, 'a code mail must have been recorded');
        $mail = $this->transport->sent[array_key_last($this->transport->sent)];
        static::assertSame(1, preg_match('/^\s{4}(\d{6})$/m', (string) $mail->getTextBody(), $m));

        return $m[1];
    }

    /**
     * @return list<string>
     */
    private function scopesOf(string $jwt): array
    {
        $claims = json_decode((string) base64_decode(strtr(explode('.', $jwt)[1], '-_', '+/'), true), true, 512, \JSON_THROW_ON_ERROR);
        static::assertIsArray($claims);

        return array_values(array_map('strval', (array) ($claims['scopes'] ?? [])));
    }

    private function methodName(string $methodId): ?string
    {
        $name = $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT name FROM mucki_admin_2fa_method WHERE id = :id',
            ['id' => Uuid::fromHexToBytes($methodId)]
        );

        return $name === null || $name === false ? null : (string) $name;
    }

    private function countMethods(): int
    {
        return (int) $this->getContainer()->get(Connection::class)->fetchOne(
            'SELECT COUNT(*) FROM mucki_admin_2fa_method WHERE user_id = :id',
            ['id' => Uuid::fromHexToBytes($this->userId)]
        );
    }
}
