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
namespace MuckiAdmin2FA\tests\Integration\Persistence;

use Doctrine\DBAL\Connection;
use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Persistence\ChallengeRepository;
use MuckiAdmin2FA\Enrolment\EnrolmentContext;
use MuckiAdmin2FA\Persistence\MethodRecord;
use MuckiAdmin2FA\Persistence\MethodRepository;
use MuckiAdmin2FA\Persistence\RecoveryCodeRepository;
use MuckiAdmin2FA\Persistence\TrustedDeviceRecord;
use MuckiAdmin2FA\Persistence\TrustedDeviceRepository;
use MuckiAdmin2FA\Persistence\UserStateRepository;
use MuckiAdmin2FA\Service\Clock;
use PHPUnit\Framework\TestCase;
use Shopware\Core\Framework\Context;
use Shopware\Core\Framework\DataAbstractionLayer\EntityRepository;
use Shopware\Core\Framework\Test\TestCaseBase\IntegrationTestBehaviour;
use Shopware\Core\Framework\Uuid\Uuid;

/**
 * Round trips of the DBAL repositories against the test database.
 */
final class RepositoriesTest extends TestCase
{
    use IntegrationTestBehaviour;

    private Connection $connection;
    private string $userId;

    protected function setUp(): void
    {
        $this->connection = $this->getContainer()->get(Connection::class);
        $this->userId = $this->createAdminUser();
    }

    public function testMethodRoundTripAndCascadeOnUserDelete(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $methodId = Uuid::randomHex();
        $createdAt = new \DateTimeImmutable('2026-01-02 03:04:05.123', new \DateTimeZone('UTC'));
        $repository->insert(new MethodRecord($methodId, $this->userId, 'totp', 'Phone', 'enc-blob', null, null, null, $createdAt));

        static::assertSame([], $repository->listConfirmed($this->userId));
        $found = $repository->find($this->userId, $methodId);
        static::assertNotNull($found);
        static::assertSame('enc-blob', $found->secret);
        static::assertSame('Phone', $found->name);
        static::assertNull($found->confirmedAt);
        static::assertSame('2026-01-02 03:04:05.123', $found->createdAt->format('Y-m-d H:i:s.v'));

        static::assertTrue($repository->confirm($methodId, new EnrolmentContext('profile', '2001:db8::1', 'Browser/1.0')));
        static::assertFalse($repository->confirm($methodId, new EnrolmentContext('login_setup', '198.51.100.9', null)), 'second confirm loses');
        $repository->markUsed($methodId, 12345);
        $confirmed = $repository->listConfirmed($this->userId);
        static::assertCount(1, $confirmed);
        static::assertSame($methodId, $confirmed[0]->id);
        static::assertSame(12345, $confirmed[0]->lastUsedStep);
        static::assertNotNull($confirmed[0]->lastUsedAt);
        static::assertSame('profile', $confirmed[0]->confirmedVia);
        static::assertSame('2001:db8::1', $confirmed[0]->confirmedIp);
        static::assertSame('Browser/1.0', $confirmed[0]->confirmedUserAgent);
        static::assertNull($repository->find(Uuid::randomHex(), $methodId));

        $this->userRepository()->delete([['id' => $this->userId]], Context::createDefaultContext());

        static::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM mucki_admin_2fa_method'));
    }

    public function testDeleteUnconfirmedOlderThan(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $old = new \DateTimeImmutable('2020-01-01 00:00:00', new \DateTimeZone('UTC'));
        $oldId = Uuid::randomHex();
        $repository->insert(new MethodRecord($oldId, $this->userId, 'totp', null, 'x', null, null, null, $old));
        $repository->deleteUnconfirmedOlderThan(new \DateTimeImmutable('2021-01-01', new \DateTimeZone('UTC')));

        static::assertNull($repository->find($this->userId, $oldId));
    }

    public function testUserStateDefaultWithoutRow(): void
    {
        $state = (new UserStateRepository($this->connection, new Clock()))->get($this->userId);

        static::assertSame($this->userId, $state->userId);
        static::assertNull($state->graceStartedAt);
        static::assertNull($state->preferredMethod);
        static::assertFalse($state->exempt);
        static::assertNull($state->exemptBy);
        static::assertSame(0, $state->failedAttempts);
        static::assertNull($state->lockedUntil);
    }

    public function testUserStateAtomicSettersKeepOtherColumns(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $utc = new \DateTimeZone('UTC');
        $grace = new \DateTimeImmutable('2026-03-01 10:00:00.500', $utc);
        $locked = new \DateTimeImmutable('2026-03-01 11:00:00', $utc);

        static::assertEquals($grace, $repository->startGraceIfMissing($this->userId, $grace));
        $repository->setPreferredMethod($this->userId, 'totp');
        $repository->setExempt($this->userId, true, $this->userId, $grace);
        $repository->lockUntil($this->userId, $locked);

        $state = $repository->get($this->userId);
        static::assertTrue($state->exempt);
        static::assertSame($this->userId, $state->exemptBy);
        static::assertSame('totp', $state->preferredMethod);
        static::assertSame('2026-03-01 10:00:00.500', $state->graceStartedAt?->format('Y-m-d H:i:s.v'));
        static::assertSame('2026-03-01 11:00:00.000', $state->lockedUntil?->format('Y-m-d H:i:s.v'));
        static::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM mucki_admin_2fa_user_state'));
    }

    public function testRegisterFailureCountsWithinWindowAndRestartsAfter(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $t0 = new \DateTimeImmutable('2026-06-15 12:00:00.000', new \DateTimeZone('UTC'));

        static::assertSame(1, $repository->registerFailure($this->userId, $t0, 900));
        static::assertSame(2, $repository->registerFailure($this->userId, $t0->modify('+10 minutes'), 900));
        static::assertSame(3, $repository->registerFailure($this->userId, $t0->modify('+14 minutes'), 900));
        $state = $repository->get($this->userId);
        static::assertSame(3, $state->failedAttempts);
        static::assertEquals($t0, $state->failedWindowStartedAt);

        $t1 = $t0->modify('+15 minutes');
        static::assertSame(1, $repository->registerFailure($this->userId, $t1, 900));
        static::assertEquals($t1, $repository->get($this->userId)->failedWindowStartedAt);
        static::assertSame(2, $repository->registerFailure($this->userId, $t1->modify('+1 minute'), 900));
    }

    public function testResetFailuresClearsLock(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('2026-06-15 12:00:00.000', new \DateTimeZone('UTC'));
        $repository->registerFailure($this->userId, $now, 900);
        $repository->lockUntil($this->userId, $now->modify('+15 minutes'));
        static::assertEquals($now->modify('+15 minutes'), $repository->get($this->userId)->lockedUntil);

        $repository->resetFailures($this->userId);
        $state = $repository->get($this->userId);
        static::assertSame(0, $state->failedAttempts);
        static::assertNull($state->failedWindowStartedAt);
        static::assertNull($state->lockedUntil);
    }

    public function testStartGraceIfMissingKeepsFirstValueAndOtherColumns(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $first = new \DateTimeImmutable('2026-06-01 08:00:00.000', new \DateTimeZone('UTC'));
        $now = new \DateTimeImmutable('2026-06-15 12:00:00.000', new \DateTimeZone('UTC'));
        $repository->registerFailure($this->userId, $now, 900);

        static::assertEquals($first, $repository->startGraceIfMissing($this->userId, $first));
        static::assertEquals($first, $repository->startGraceIfMissing($this->userId, $now));
        static::assertSame(1, $repository->get($this->userId)->failedAttempts);
    }

    public function testSetPreferredMethodKeepsOtherColumns(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $repository->setPreferredMethod($this->userId, 'totp');
        static::assertSame('totp', $repository->get($this->userId)->preferredMethod);

        $repository->registerFailure($this->userId, new \DateTimeImmutable('now', new \DateTimeZone('UTC')), 900);
        $repository->setPreferredMethod($this->userId, 'webauthn');

        $state = $repository->get($this->userId);
        static::assertSame('webauthn', $state->preferredMethod);
        static::assertSame(1, $state->failedAttempts);
    }

    public function testChallengeAttemptsAreReserved(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        $id = Uuid::randomHex();
        $hash = hash('sha256', 'token');
        $expires = new \DateTimeImmutable('+5 minutes', new \DateTimeZone('UTC'));
        $repository->insert(new ChallengeRecord($id, $hash, $this->userId, 'administration', ['write', 'admin'], 'login', null, 0, $expires, null, new \DateTimeImmutable('now', new \DateTimeZone('UTC'))));

        static::assertTrue($repository->reserveAttempt($id, 5));
        static::assertTrue($repository->reserveAttempt($id, 5));

        $found = $repository->findByTokenHash($hash);
        static::assertNotNull($found);
        static::assertSame(2, $found->attempts);
        static::assertSame(['write', 'admin'], $found->scopes);
        static::assertSame('login', $found->purpose);
        static::assertNull($found->consumedAt);

        static::assertTrue($repository->markConsumed($id));
        $methodId = Uuid::randomHex();
        $repository->setPendingMethod($id, $methodId);
        $found = $repository->findByTokenHash($hash);
        static::assertNotNull($found?->consumedAt);
        static::assertSame($methodId, $found->pendingMethodId);
        static::assertNull($repository->findByTokenHash(hash('sha256', 'other')));
    }

    public function testReserveAttemptStopsAtMax(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $id = Uuid::randomHex();
        $repository->insert(new ChallengeRecord($id, hash('sha256', 'max'), $this->userId, 'administration', ['write'], 'login', null, 0, $now->modify('+5 minutes'), null, $now));

        for ($i = 0; $i < 5; ++$i) {
            static::assertTrue($repository->reserveAttempt($id, 5));
        }
        static::assertFalse($repository->reserveAttempt($id, 5));
        static::assertSame(5, $repository->findByTokenHash(hash('sha256', 'max'))?->attempts);

        $consumed = Uuid::randomHex();
        $repository->insert(new ChallengeRecord($consumed, hash('sha256', 'cons'), $this->userId, 'administration', ['write'], 'login', null, 0, $now->modify('+5 minutes'), null, $now));
        $repository->markConsumed($consumed);
        static::assertFalse($repository->reserveAttempt($consumed, 5));
    }

    public function testChallengeMarkConsumedIsConditional(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        $id = Uuid::randomHex();
        $expires = new \DateTimeImmutable('+5 minutes', new \DateTimeZone('UTC'));
        $repository->insert(new ChallengeRecord($id, hash('sha256', 'once'), $this->userId, 'administration', ['write'], 'login', null, 0, $expires, null, new \DateTimeImmutable('now', new \DateTimeZone('UTC'))));

        static::assertTrue($repository->markConsumed($id));
        static::assertFalse($repository->markConsumed($id));
    }

    public function testMethodMarkUsedRejectsOlderOrEqualStep(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $methodId = Uuid::randomHex();
        $repository->insert(new MethodRecord($methodId, $this->userId, 'totp', null, 'enc-blob', null, null, null, new \DateTimeImmutable('now', new \DateTimeZone('UTC'))));

        static::assertTrue($repository->markUsed($methodId, 100));
        static::assertFalse($repository->markUsed($methodId, 100));
        static::assertFalse($repository->markUsed($methodId, 99));
        static::assertTrue($repository->markUsed($methodId, 101));
        static::assertSame(101, $repository->find($this->userId, $methodId)?->lastUsedStep);
    }

    public function testTrustedDeviceFindValidIgnoresExpired(): void
    {
        $repository = new TrustedDeviceRepository($this->connection);
        $utc = new \DateTimeZone('UTC');
        $now = new \DateTimeImmutable('2026-05-01 12:00:00', $utc);
        $validId = Uuid::randomHex();
        $expiredId = Uuid::randomHex();
        $repository->insert(new TrustedDeviceRecord($validId, $this->userId, hash('sha256', 'a'), 'UA', $now->modify('+1 day'), null, $now));
        $repository->insert(new TrustedDeviceRecord($expiredId, $this->userId, hash('sha256', 'b'), null, $now->modify('-1 second'), null, $now));

        static::assertSame($validId, $repository->findValid($this->userId, hash('sha256', 'a'), $now)?->id);
        static::assertNull($repository->findValid($this->userId, hash('sha256', 'b'), $now));
        static::assertNull($repository->findValid(Uuid::randomHex(), hash('sha256', 'a'), $now));
        static::assertCount(2, $repository->listForUser($this->userId));

        $repository->markUsed($this->userId, $validId, $now->modify('+1 hour'));
        $used = array_values(array_filter($repository->listForUser($this->userId), static fn (TrustedDeviceRecord $d): bool => $d->id === $validId));
        static::assertEquals($now->modify('+1 hour'), $used[0]->lastUsedAt);

        $repository->delete($this->userId, $validId);
        static::assertCount(1, $repository->listForUser($this->userId));
        $repository->deleteAllForUser($this->userId);
        static::assertSame([], $repository->listForUser($this->userId));
    }

    public function testRecoveryReplaceAllRemovesOld(): void
    {
        $repository = new RecoveryCodeRepository($this->connection, new Clock());
        $repository->replaceAll($this->userId, ['h1', 'h2']);
        $repository->replaceAll($this->userId, ['h3', 'h4', 'h5']);

        $unused = $repository->listUnused($this->userId);
        $hashes = array_column($unused, 'hash');
        sort($hashes);
        static::assertSame(['h3', 'h4', 'h5'], $hashes);

        $repository->markUsed($unused[0]['id']);
        static::assertCount(2, $repository->listUnused($this->userId));
        $repository->deleteAllForUser($this->userId);
        static::assertSame([], $repository->listUnused($this->userId));
    }

    public function testRecoveryMarkUsedIsConditional(): void
    {
        $repository = new RecoveryCodeRepository($this->connection, new Clock());
        $repository->replaceAll($this->userId, ['h1']);
        $id = $repository->listUnused($this->userId)[0]['id'];

        static::assertTrue($repository->markUsed($id));
        static::assertFalse($repository->markUsed($id));
    }

    private function userRepository(): EntityRepository
    {
        /** @var EntityRepository $repository */
        $repository = $this->getContainer()->get('user.repository');

        return $repository;
    }

    private function createAdminUser(): string
    {
        $id = Uuid::randomHex();
        $localeId = Uuid::fromBytesToHex((string) $this->connection->fetchOne('SELECT id FROM locale LIMIT 1'));
        $this->userRepository()->create([[
            'id' => $id,
            'username' => 'mucki2fa_' . $id,
            'password' => 'Test-Password-123!',
            'firstName' => 'Test',
            'lastName' => 'User',
            'email' => $id . '@example.test',
            'localeId' => $localeId,
            'admin' => true,
        ]], Context::createDefaultContext());

        return $id;
    }
}
