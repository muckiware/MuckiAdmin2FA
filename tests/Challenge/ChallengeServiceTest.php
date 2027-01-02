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
namespace MuckiAdmin2FA\tests\Challenge;

use MuckiAdmin2FA\Audit\AuditLogger;
use MuckiAdmin2FA\Challenge\Challenge;
use MuckiAdmin2FA\Challenge\ChallengeException;
use MuckiAdmin2FA\Challenge\ChallengeService;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use MuckiAdmin2FA\tests\Support\RecordingLogger;
use PHPUnit\Framework\TestCase;

final class ChallengeServiceTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';

    private MutableClock $clock;
    private InMemoryChallengeStorage $storage;
    private RecordingLogger $logger;
    private ChallengeService $service;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->storage = new InMemoryChallengeStorage();
        $this->logger = new RecordingLogger();
        $this->service = new ChallengeService($this->storage, $this->clock, new AuditLogger($this->logger));
    }

    private function assertReason(string $reason, callable $call): void
    {
        try {
            $call();
        } catch (ChallengeException $e) {
            static::assertSame($reason, $e->reason);

            return;
        }
        static::fail('ChallengeException ' . $reason . ' expected');
    }

    private function issue(string $client = 'administration'): string
    {
        return $this->service->issue(self::USER, $client, ['write', 'admin'], 'login')->token;
    }

    public function testIssueStoresOnlyHash(): void
    {
        $issued = $this->service->issue(self::USER, 'administration', ['write'], 'login');

        static::assertCount(1, $this->storage->rows);
        $row = array_values($this->storage->rows)[0];
        static::assertSame(hash('sha256', $issued->token), $row->tokenHash);
        static::assertNotSame($issued->token, $row->tokenHash);
        static::assertSame(self::USER, $row->userId);
        static::assertSame(['write'], $row->scopes);
        static::assertSame('login', $row->purpose);
        static::assertSame(0, $row->attempts);
        static::assertEquals($this->clock->current->modify('+300 seconds'), $issued->expiresAt);
        static::assertEquals($issued->expiresAt, $row->expiresAt);
    }

    public function testIssueUsesGivenTtl(): void
    {
        $issued = $this->service->issue(self::USER, 'administration', ['write'], 'profile', 600);

        static::assertEquals($this->clock->current->modify('+600 seconds'), $issued->expiresAt);
        static::assertEquals($issued->expiresAt, array_values($this->storage->rows)[0]->expiresAt);
        static::assertSame('profile', array_values($this->storage->rows)[0]->purpose);
    }

    public function testResolveExposesExpiresAt(): void
    {
        $issued = $this->service->issue(self::USER, 'administration', ['write'], 'login');

        $c = $this->service->resolve($issued->token, 'administration');

        static::assertEquals($issued->expiresAt, $c->expiresAt);
    }

    public function testTokenIsUrlSafe(): void
    {
        $tokens = [];
        for ($i = 0; $i < 20; ++$i) {
            $token = $this->issue();
            static::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/D', $token);
            $tokens[$token] = true;
        }
        static::assertCount(20, $tokens);
    }

    public function testResolveReturnsChallenge(): void
    {
        $token = $this->issue();

        $c = $this->service->resolve($token, 'administration');

        static::assertInstanceOf(Challenge::class, $c);
        static::assertSame(self::USER, $c->userId);
        static::assertSame('administration', $c->clientId);
        static::assertSame(['write', 'admin'], $c->scopes);
        static::assertSame('login', $c->purpose);
        static::assertNull($c->pendingMethodId);
    }

    public function testResolveExposesWebauthnChallenge(): void
    {
        $token = $this->issue();
        static::assertNull($this->service->resolve($token, 'administration')->webauthnChallenge);

        $id = $this->service->resolve($token, 'administration')->id;
        $this->storage->setWebauthnChallenge($id, 'raw-bytes');

        static::assertSame('raw-bytes', $this->service->resolve($token, 'administration')->webauthnChallenge);
    }

    public function testResolveRejectsUnknownToken(): void
    {
        $this->assertReason('invalid', fn () => $this->service->resolve('nope', 'administration'));
    }

    public function testResolveRejectsExpired(): void
    {
        $token = $this->issue();
        $this->clock->current = $this->clock->current->modify('+300 seconds');

        $this->assertReason('expired', fn () => $this->service->resolve($token, 'administration'));
    }

    public function testResolveAcceptsLastSecondBeforeExpiry(): void
    {
        $token = $this->issue();
        $this->clock->current = $this->clock->current->modify('+299 seconds');

        static::assertSame(self::USER, $this->service->resolve($token, 'administration')->userId);
    }

    public function testResolveRejectsConsumed(): void
    {
        $token = $this->issue();
        $this->service->consume($this->service->resolve($token, 'administration'));

        $this->assertReason('consumed', fn () => $this->service->resolve($token, 'administration'));
    }

    public function testResolveRejectsOtherClient(): void
    {
        $token = $this->issue('administration');

        $this->assertReason('invalid', fn () => $this->service->resolve($token, 'other-client'));
    }

    public function testOtherClientIsCheckedBeforeConsumedState(): void
    {
        $token = $this->issue('administration');
        $this->service->consume($this->service->resolve($token, 'administration'));

        $this->assertReason('invalid', fn () => $this->service->resolve($token, 'other-client'));
    }

    public function testSixthReserveIsExhausted(): void
    {
        $token = $this->issue();
        $c = $this->service->resolve($token, 'administration');
        for ($i = 0; $i < 5; ++$i) {
            $this->service->reserveAttempt($c);
        }
        static::assertFalse($this->logger->has('challenge_exhausted'));

        $this->assertReason('exhausted', fn () => $this->service->reserveAttempt($c));

        static::assertTrue($this->logger->has('warning: [MuckiAdmin2FA] challenge_exhausted user=' . self::USER));
        $this->assertReason('exhausted', fn () => $this->service->resolve($token, 'administration'));
    }

    public function testReserveAfterConsumeIsExhausted(): void
    {
        $c = $this->service->resolve($this->issue(), 'administration');
        $this->service->consume($c);

        $this->assertReason('exhausted', fn () => $this->service->reserveAttempt($c));
    }

    public function testConsumeThrowsWhenAlreadyConsumed(): void
    {
        $c = $this->service->resolve($this->issue(), 'administration');
        $this->service->consume($c);

        $this->assertReason('consumed', fn () => $this->service->consume($c));
    }

    public function testAttachPendingMethodIsVisibleOnResolve(): void
    {
        $token = $this->issue();
        $c = $this->service->resolve($token, 'administration');

        $this->service->attachPendingMethod($c, 'fedcba9876543210fedcba9876543210');

        static::assertSame('fedcba9876543210fedcba9876543210', $this->service->resolve($token, 'administration')->pendingMethodId);
    }
}
