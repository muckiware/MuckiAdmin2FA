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
use MuckiAdmin2FA\tests\Integration\Support\ManagementApiTestBehaviour;
use MuckiAdmin2FA\tests\Integration\Support\TokenEndpointTestBehaviour;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Test\TestCaseBase\AdminFunctionalTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;

final class ChallengeSetupControllerTest extends TestCase
{
    use AdminFunctionalTestBehaviour;
    use ManagementApiTestBehaviour;
    use TokenEndpointTestBehaviour;

    protected function setUp(): void
    {
        $this->setUpTokenEndpoint();
    }

    protected function tearDown(): void
    {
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
