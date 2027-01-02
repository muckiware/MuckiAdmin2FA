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
namespace MuckiAdmin2FA\tests\OAuth;

use League\OAuth2\Server\Entities\ClientEntityInterface;
use League\OAuth2\Server\Entities\ScopeEntityInterface;
use League\OAuth2\Server\Exception\OAuthServerException;
use League\OAuth2\Server\Repositories\AccessTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ClientRepositoryInterface;
use League\OAuth2\Server\Repositories\RefreshTokenRepositoryInterface;
use League\OAuth2\Server\Repositories\ScopeRepositoryInterface;
use League\OAuth2\Server\ResponseTypes\ResponseTypeInterface;
use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\Crypto\SecretEncryptor;
use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Factor\FactorVerifier;
use MuckiAdmin2FA\Factor\LoginLockout;
use MuckiAdmin2FA\OAuth\ExternalTokenRemover;
use MuckiAdmin2FA\OAuth\TokenResponseExtras;
use MuckiAdmin2FA\OAuth\TwoFactorCompletion;
use MuckiAdmin2FA\OAuth\TwoFactorGrant;
use MuckiAdmin2FA\Recovery\RecoveryCodeService;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\EmailCodeFixture;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryMethodStorage;
use MuckiAdmin2FA\tests\Support\InMemoryRecoveryCodeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryTrustedDeviceStorage;
use MuckiAdmin2FA\tests\Support\RecordingEnrolmentNotification;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use MuckiAdmin2FA\Totp\TotpService;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Shopware\Core\System\SystemConfig\SystemConfigService;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * The grant with real plugin services on in-memory storage and stubbed League repositories.
 */
final class TwoFactorGrantUnitTest extends TestCase
{
    private const USER = '0190a7e2c3b47a1e9d2f3c4b5a6d7e8f';

    private MutableClock $clock;
    private InMemoryChallengeStorage $challengeStorage;
    private InMemoryUserStateStorage $states;
    private RecoveryCodeService $recovery;
    private ChallengeService $challenges;
    private LoginLockout $lockout;
    private AuditLogger $audit;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->challengeStorage = new InMemoryChallengeStorage();
        $this->states = new InMemoryUserStateStorage();
        $this->recovery = new RecoveryCodeService(new InMemoryRecoveryCodeStorage());
        $this->audit = new AuditLogger(new RecordingLogger());
        $this->challenges = new ChallengeService($this->challengeStorage, $this->clock, $this->audit);
        $this->lockout = new LoginLockout($this->clock, $this->states);
    }

    public function testScopeFailureConsumesNoFactor(): void
    {
        $token = $this->challenges->issue(self::USER, 'administration', ['write'], 'login')->token;
        $codes = $this->recovery->regenerate(self::USER);
        $grant = $this->grant(static function (): never {
            throw OAuthServerException::serverError('scope storage unavailable');
        });

        try {
            $grant->respondToAccessTokenRequest($this->request($token, $codes[0]), $this->createMock(ResponseTypeInterface::class), new \DateInterval('PT10M'));
            static::fail('expected OAuthServerException');
        } catch (OAuthServerException $e) {
            static::assertSame('server_error', $e->getErrorType());
        }

        static::assertSame(10, $this->recovery->remaining(self::USER), 'the recovery code must stay unused');
        $row = array_values($this->challengeStorage->rows)[0];
        static::assertSame(0, $row->attempts, 'no attempt reserved');
        static::assertNull($row->consumedAt);
    }

    public function testProfileChallengeIsRejectedBeforeAnyFactorCheck(): void
    {
        $token = $this->challenges->issue(self::USER, 'administration', ['write'], 'profile')->token;
        $codes = $this->recovery->regenerate(self::USER);

        try {
            $this->grant(static fn (array $scopes): array => $scopes)->respondToAccessTokenRequest(
                $this->request($token, $codes[0]),
                $this->createMock(ResponseTypeInterface::class),
                new \DateInterval('PT10M')
            );
            static::fail('expected OAuthServerException');
        } catch (OAuthServerException $e) {
            static::assertSame('invalid_grant', $e->getErrorType());
        }

        static::assertSame(10, $this->recovery->remaining(self::USER), 'the recovery code must stay unused');
        $row = array_values($this->challengeStorage->rows)[0];
        static::assertSame(0, $row->attempts, 'no attempt reserved');
        static::assertNull($row->consumedAt);
    }

    public function testLockedCarriesSecondsUntilTheLockEnds(): void
    {
        $token = $this->challenges->issue(self::USER, 'administration', ['write'], 'login')->token;
        $this->states->lockUntil(self::USER, $this->clock->now()->modify('+300 seconds'));

        $payload = $this->lockedPayload($token);

        static::assertSame('mucki_2fa_locked', $payload['error'] ?? null);
        static::assertSame(300, $payload['retry_after'] ?? null);
    }

    /**
     * @return array<string, mixed>
     */
    private function lockedPayload(string $token): array
    {
        try {
            $this->grant(static fn (array $scopes): array => $scopes)
                ->respondToAccessTokenRequest($this->request($token, '123456'), $this->createMock(ResponseTypeInterface::class), new \DateInterval('PT10M'));
        } catch (OAuthServerException $e) {
            static::assertSame(429, $e->getHttpStatusCode());

            return $e->getPayload();
        }
        static::fail('expected OAuthServerException');
    }

    private function request(string $challenge, string $code): ServerRequest
    {
        return (new ServerRequest('POST', '/api/oauth/token'))->withParsedBody([
            'grant_type' => 'mucki_2fa',
            'client_id' => 'administration',
            'challenge' => $challenge,
            'method' => 'recovery',
            'code' => $code,
        ]);
    }

    /**
     * @param \Closure(array<ScopeEntityInterface>): array<ScopeEntityInterface> $finalizeScopes
     */
    private function grant(\Closure $finalizeScopes): TwoFactorGrant
    {
        $grant = new TwoFactorGrant(
            $this->createMock(RefreshTokenRepositoryInterface::class),
            $this->challenges,
            $this->verifier(),
            $this->completion(),
            $this->lockout,
        );

        $clients = $this->createMock(ClientRepositoryInterface::class);
        $clients->method('validateClient')->willReturn(true);
        $client = $this->createMock(ClientEntityInterface::class);
        $client->method('getIdentifier')->willReturn('administration');
        $clients->method('getClientEntity')->willReturn($client);
        $grant->setClientRepository($clients);

        $scopes = $this->createMock(ScopeRepositoryInterface::class);
        $scopes->method('getScopeEntityByIdentifier')->willReturn($this->createMock(ScopeEntityInterface::class));
        $scopes->method('finalizeScopes')->willReturnCallback($finalizeScopes);
        $grant->setScopeRepository($scopes);
        $grant->setAccessTokenRepository($this->createMock(AccessTokenRepositoryInterface::class));

        return $grant;
    }

    private function verifier(): FactorVerifier
    {
        $methods = new InMemoryMethodStorage();
        $email = new EmailCodeFixture($this->challengeStorage, $this->states, $this->clock, $this->audit);

        return new FactorVerifier(
            $this->challenges,
            $methods,
            new SecretEncryptor('unit-test-app-secret'),
            new TotpService(),
            $this->recovery,
            $this->lockout,
            $this->audit,
            $this->clock,
            $email->usableMethods($methods),
            $email->service($this->createMock(SystemConfigService::class)),
            $email->directory,
        );
    }

    private function completion(): TwoFactorCompletion
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getRememberDeviceDays')->willReturn(30);

        return new TwoFactorCompletion(
            $this->challenges,
            $this->lockout,
            $this->states,
            $this->recovery,
            new TrustedDeviceService($settings, $this->clock, new InMemoryTrustedDeviceStorage()),
            new ExternalTokenRemover(null),
            new TokenResponseExtras(),
            $this->audit,
            new RequestStack(),
            new RecordingEnrolmentNotification(),
            (new EmailCodeFixture($this->challengeStorage, $this->states, $this->clock, $this->audit))
                ->superseded(new InMemoryMethodStorage()),
        );
    }
}
