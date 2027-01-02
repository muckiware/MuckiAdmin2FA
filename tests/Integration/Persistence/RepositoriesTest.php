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
use MuckiAdmin2FA\Persistence\PasskeyRecord;
use MuckiAdmin2FA\Persistence\PasskeyRepository;
use MuckiAdmin2FA\Persistence\UsedTicketRepository;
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

    public function testMethodDeleteUnconfirmedOnlyRemovesOwnPendingMethods(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $pending = Uuid::randomHex();
        $confirmed = Uuid::randomHex();
        $repository->insert(new MethodRecord($pending, $this->userId, 'email', null, 'enc', null, null, null, $now));
        $repository->insert(new MethodRecord($confirmed, $this->userId, 'totp', null, 'enc', $now, null, null, $now));

        static::assertFalse($repository->deleteUnconfirmed($this->userId, $confirmed), 'confirmed stays');
        static::assertFalse($repository->deleteUnconfirmed(Uuid::randomHex(), $pending), 'foreign user');
        static::assertFalse($repository->deleteUnconfirmed($this->userId, Uuid::randomHex()));
        static::assertTrue($repository->deleteUnconfirmed($this->userId, $pending));
        static::assertFalse($repository->deleteUnconfirmed($this->userId, $pending), 'already gone');
        static::assertNull($repository->find($this->userId, $pending));
        static::assertNotNull($repository->find($this->userId, $confirmed));
    }

    public function testMethodRenameOnlyForOwnMethod(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $id = Uuid::randomHex();
        $repository->insert(new MethodRecord($id, $this->userId, 'passkey', 'Old', '', $now, null, null, $now));

        $repository->rename(Uuid::randomHex(), $id, 'Foreign');
        static::assertSame('Old', $repository->find($this->userId, $id)?->name);
        $repository->rename($this->userId, $id, 'New');
        static::assertSame('New', $repository->find($this->userId, $id)?->name);
    }

    public function testClearPendingSecretIsSingleUseAndOnlyForPendingMethods(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $pending = Uuid::randomHex();
        $confirmed = Uuid::randomHex();
        $repository->insert(new MethodRecord($pending, $this->userId, 'passkey', null, 'challenge-a', null, null, null, $now));
        $repository->insert(new MethodRecord($confirmed, $this->userId, 'passkey', null, 'challenge-b', $now, null, null, $now));

        static::assertFalse($repository->clearPendingSecret($pending, 'other'), 'secret must match');
        static::assertFalse($repository->clearPendingSecret($confirmed, 'challenge-b'), 'confirmed stays');
        static::assertTrue($repository->clearPendingSecret($pending, 'challenge-a'));
        static::assertFalse($repository->clearPendingSecret($pending, 'challenge-a'), 'single use');
        static::assertFalse($repository->clearPendingSecret($pending, ''));
        static::assertSame('', $repository->find($this->userId, $pending)?->secret);
    }

    public function testListUnconfirmedReturnsOnlyOwnPendingMethods(): void
    {
        $repository = new MethodRepository($this->connection, new Clock());
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $pending = Uuid::randomHex();
        $repository->insert(new MethodRecord($pending, $this->userId, 'email', null, 'enc', null, null, null, $now));
        $repository->insert(new MethodRecord(Uuid::randomHex(), $this->userId, 'totp', null, 'enc', $now, null, null, $now));

        static::assertSame([$pending], array_map(static fn (MethodRecord $m): string => $m->id, $repository->listUnconfirmed($this->userId)));
        static::assertSame([], $repository->listUnconfirmed(Uuid::randomHex()));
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

    public function testReserveEmailSendRespectsGapAndMax(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id, $hash] = $this->insertChallenge($repository, 'gap');
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));

        for ($i = 0; $i < 5; ++$i) {
            static::assertTrue($repository->reserveEmailSend($id, $t->modify('+' . ($i * 60) . ' seconds'), 60, 5), 'reservation ' . $i);
        }
        static::assertFalse($repository->reserveEmailSend($id, $t->modify('+600 seconds'), 60, 5), 'sixth exceeds max');
        $found = $repository->findByTokenHash($hash);
        static::assertSame(5, $found?->emailSendCount);
        static::assertEquals($t->modify('+240 seconds'), $found->emailLastSentAt);

        [$id2] = $this->insertChallenge($repository, 'gap2');
        static::assertTrue($repository->reserveEmailSend($id2, $t, 60, 5));
        static::assertFalse($repository->reserveEmailSend($id2, $t->modify('+59 seconds'), 60, 5), 'gap not respected');
        static::assertTrue($repository->reserveEmailSend($id2, $t->modify('+60 seconds'), 60, 5));

        [$consumed] = $this->insertChallenge($repository, 'gapcons');
        $repository->markConsumed($consumed);
        static::assertFalse($repository->reserveEmailSend($consumed, $t, 60, 5));
    }

    public function testConsumeEmailCodeIsSingleUseAndExpires(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id, $hash] = $this->insertChallenge($repository, 'code');
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $codeHash = hash('sha256', 'code');
        $repository->storeEmailCode($id, $codeHash, $t->modify('+600 seconds'));

        $found = $repository->findByTokenHash($hash);
        static::assertSame($codeHash, $found?->emailCodeHash);
        static::assertEquals($t->modify('+600 seconds'), $found->emailCodeExpiresAt);

        static::assertFalse($repository->consumeEmailCode($id, hash('sha256', 'wrong'), $t));
        static::assertTrue($repository->consumeEmailCode($id, $codeHash, $t->modify('+599 seconds')));
        static::assertFalse($repository->consumeEmailCode($id, $codeHash, $t->modify('+599 seconds')), 'single use');
        static::assertNull($repository->findByTokenHash($hash)?->emailCodeHash);

        $repository->storeEmailCode($id, $codeHash, $t->modify('+600 seconds'));
        static::assertFalse($repository->consumeEmailCode($id, $codeHash, $t->modify('+600 seconds')), 'expired');
    }

    public function testClearAndReleaseEmailSend(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id, $hash] = $this->insertChallenge($repository, 'clear');
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $repository->reserveEmailSend($id, $t, 60, 5);
        $repository->storeEmailCode($id, 'h', $t->modify('+600 seconds'));

        $repository->clearEmailCode($id);
        $repository->releaseEmailSend($id);
        $found = $repository->findByTokenHash($hash);
        static::assertNull($found?->emailCodeHash);
        static::assertNull($found->emailCodeExpiresAt);
        static::assertSame(0, $found->emailSendCount);
        static::assertEquals($t, $found->emailLastSentAt, 'gap is kept');

        $repository->releaseEmailSend($id);
        static::assertSame(0, $repository->findByTokenHash($hash)?->emailSendCount, 'never below zero');
    }

    public function testFindOpenByPendingMethodIgnoresConsumed(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id] = $this->insertChallenge($repository, 'pending');
        $methodId = Uuid::randomHex();
        static::assertNull($repository->findOpenByPendingMethod($this->userId, $methodId));

        $repository->setPendingMethod($id, $methodId);
        static::assertSame($id, $repository->findOpenByPendingMethod($this->userId, $methodId)?->id);
        static::assertNull($repository->findOpenByPendingMethod(Uuid::randomHex(), $methodId), 'other user');

        $repository->markConsumed($id);
        static::assertNull($repository->findOpenByPendingMethod($this->userId, $methodId));
    }

    public function testFindByIdReturnsRecordWithEmailCounters(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id] = $this->insertChallenge($repository, 'byid');
        static::assertNull($repository->findById(Uuid::randomHex()));

        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $repository->reserveEmailSend($id, $t, 60, 5);

        $found = $repository->findById($id);
        static::assertSame($id, $found?->id);
        static::assertSame(1, $found->emailSendCount);
        static::assertEquals($t, $found->emailLastSentAt);
    }

    public function testUndoEmailReservationRestoresCountAndLastSentAt(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id] = $this->insertChallenge($repository, 'undo');
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $repository->reserveEmailSend($id, $t, 60, 5);
        $repository->reserveEmailSend($id, $t->modify('+60 seconds'), 60, 5);

        $repository->undoEmailReservation($id, $t);
        $found = $repository->findById($id);
        static::assertSame(1, $found?->emailSendCount);
        static::assertEquals($t, $found->emailLastSentAt);

        $repository->undoEmailReservation($id, null);
        $found = $repository->findById($id);
        static::assertSame(0, $found?->emailSendCount);
        static::assertNull($found->emailLastSentAt);

        $repository->undoEmailReservation($id, null);
        static::assertSame(0, $repository->findById($id)?->emailSendCount, 'floor 0');
    }

    public function testUserReserveEmailSendSlidingHour(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));

        for ($i = 0; $i < 10; ++$i) {
            static::assertTrue($repository->reserveEmailSend($this->userId, $t->modify('+' . ($i * 61) . ' seconds'), 60, 10), 'reservation ' . $i);
        }
        $state = $repository->get($this->userId);
        static::assertSame(10, $state->emailWindowCount);
        static::assertEquals($t, $state->emailWindowStartedAt);
        static::assertEquals($t->modify('+549 seconds'), $state->emailLastSentAt);

        static::assertFalse($repository->reserveEmailSend($this->userId, $t->modify('+610 seconds'), 60, 10), 'eleventh');
        static::assertFalse($repository->reserveEmailSend($this->userId, $t->modify('+3599 seconds'), 60, 10));
        static::assertTrue($repository->reserveEmailSend($this->userId, $t->modify('+3600 seconds'), 60, 10), 'window expired');
        $state = $repository->get($this->userId);
        static::assertSame(1, $state->emailWindowCount);
        static::assertEquals($t->modify('+3600 seconds'), $state->emailWindowStartedAt);
        static::assertFalse($repository->reserveEmailSend($this->userId, $t->modify('+3630 seconds'), 60, 10), '30 s after the last');
    }

    public function testUserReleaseEmailSendKeepsGapAndRestoresBudget(): void
    {
        $repository = new UserStateRepository($this->connection, new Clock());
        $t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $repository->releaseEmailSend($this->userId);
        static::assertSame(0, $repository->get($this->userId)->emailWindowCount, 'no row: no-op');

        static::assertTrue($repository->reserveEmailSend($this->userId, $t, 60, 10));
        $repository->releaseEmailSend($this->userId);

        $state = $repository->get($this->userId);
        static::assertSame(0, $state->emailWindowCount);
        static::assertEquals($t, $state->emailLastSentAt);
        static::assertEquals($t, $state->emailWindowStartedAt);
        static::assertFalse($repository->reserveEmailSend($this->userId, $t->modify('+30 seconds'), 60, 10));
        static::assertTrue($repository->reserveEmailSend($this->userId, $t->modify('+60 seconds'), 60, 10));

        $repository->releaseEmailSend($this->userId);
        $repository->releaseEmailSend($this->userId);
        static::assertSame(0, $repository->get($this->userId)->emailWindowCount, 'floor 0');
    }

    public function testPasskeyInsertFindAndListForUser(): void
    {
        $repository = new PasskeyRepository($this->connection);
        $record = $this->insertPasskey($repository, "\x01\x02cred", 'example.test', ['internal', 'hybrid']);

        $found = $repository->findByCredential("\x01\x02cred", 'example.test');
        static::assertNotNull($found);
        static::assertSame($record->methodId, $found->methodId);
        static::assertSame($this->userId, $found->userId);
        static::assertSame("\x01\x02cred", $found->credentialId);
        static::assertSame('PEM-KEY', $found->publicKey);
        static::assertSame(0, $found->signCount);
        static::assertSame(str_repeat('ab', 16), $found->aaguid);
        static::assertSame(['internal', 'hybrid'], $found->transports);
        static::assertNull($found->updatedAt);
        static::assertSame('2026-01-02 03:04:05.123', $found->createdAt->format('Y-m-d H:i:s.v'));
        static::assertEquals($found, $repository->find($record->methodId));
        static::assertNull($repository->find(Uuid::randomHex()));
        static::assertNull($repository->findByCredential("\x01\x02cred", 'other.test'));
        static::assertCount(1, $repository->listForUser($this->userId));
        static::assertSame([], $repository->listForUser(Uuid::randomHex()));
    }

    public function testPasskeyCredentialUniquePerRpId(): void
    {
        $repository = new PasskeyRepository($this->connection);
        $this->insertPasskey($repository, 'same-cred', 'a.test');
        $this->insertPasskey($repository, 'same-cred', 'b.test');

        static::assertCount(2, $repository->listForUser($this->userId));
        $this->expectException(\Doctrine\DBAL\Exception\UniqueConstraintViolationException::class);
        $this->insertPasskey($repository, 'same-cred', 'a.test');
    }

    public function testPasskeyUpdateUsageIsConditional(): void
    {
        $repository = new PasskeyRepository($this->connection);
        $record = $this->insertPasskey($repository, 'cred-usage', 'example.test');
        $at = new \DateTimeImmutable('2026-02-03 04:05:06.789', new \DateTimeZone('UTC'));

        static::assertFalse($repository->updateUsage($record->methodId, 5, 6, $at), 'mismatching previous count');
        $unchanged = $repository->find($record->methodId);
        static::assertNotNull($unchanged);
        static::assertSame(0, $unchanged->signCount);
        static::assertNull($unchanged->updatedAt);

        static::assertTrue($repository->updateUsage($record->methodId, 0, 7, $at));
        static::assertFalse($repository->updateUsage($record->methodId, 0, 8, $at), 'replay loses');
        $updated = $repository->find($record->methodId);
        static::assertNotNull($updated);
        static::assertSame(7, $updated->signCount);
        static::assertSame('2026-02-03 04:05:06.789', $updated->updatedAt?->format('Y-m-d H:i:s.v'));
    }

    public function testPasskeyRowsVanishWithMethodAndUser(): void
    {
        $repository = new PasskeyRepository($this->connection);
        $first = $this->insertPasskey($repository, 'cred-1', 'example.test');
        $this->insertPasskey($repository, 'cred-2', 'example.test');

        $this->connection->delete('mucki_admin_2fa_method', ['id' => Uuid::fromHexToBytes($first->methodId)]);
        static::assertNull($repository->find($first->methodId));
        static::assertCount(1, $repository->listForUser($this->userId));

        $this->userRepository()->delete([['id' => $this->userId]], Context::createDefaultContext());
        static::assertSame(0, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM mucki_admin_2fa_passkey'));
    }

    public function testUsedTicketConsumeOnceAndPurgesExpired(): void
    {
        $repository = new UsedTicketRepository($this->connection);
        $utc = new \DateTimeZone('UTC');
        $now = new \DateTimeImmutable('2026-05-01 10:00:00', $utc);
        $hash = hash('sha256', 'ticket');

        static::assertTrue($repository->consume($hash, $now->modify('+5 minutes'), $now));
        static::assertFalse($repository->consume($hash, $now->modify('+5 minutes'), $now), 'second use');

        $later = $now->modify('+6 minutes');
        static::assertTrue($repository->consume(hash('sha256', 'other'), $later->modify('+5 minutes'), $later));
        static::assertSame(1, (int) $this->connection->fetchOne('SELECT COUNT(*) FROM mucki_admin_2fa_passkey_ticket'), 'expired row purged');
        static::assertTrue($repository->consume($hash, $later->modify('+5 minutes'), $later), 'purged hash is usable again');
    }

    public function testSetWebauthnChallenge(): void
    {
        $repository = new ChallengeRepository($this->connection, new Clock());
        [$id] = $this->insertChallenge($repository, 'webauthn');
        static::assertNull($repository->findById($id)?->webauthnChallenge);

        $challenge = random_bytes(32);
        $repository->setWebauthnChallenge($id, $challenge);

        static::assertSame($challenge, $repository->findById($id)?->webauthnChallenge);
        static::assertSame($challenge, $repository->findByTokenHash(hash('sha256', 'webauthn'))?->webauthnChallenge);
    }

    /**
     * @param list<string> $transports
     */
    private function insertPasskey(PasskeyRepository $repository, string $credentialId, string $rpId, array $transports = []): PasskeyRecord
    {
        $methodId = Uuid::randomHex();
        $createdAt = new \DateTimeImmutable('2026-01-02 03:04:05.123', new \DateTimeZone('UTC'));
        (new MethodRepository($this->connection, new Clock()))->insert(new MethodRecord($methodId, $this->userId, 'passkey', 'Key', 'x', null, null, null, $createdAt));
        $record = new PasskeyRecord($methodId, $this->userId, $credentialId, 'PEM-KEY', $rpId, 0, str_repeat('ab', 16), $transports, $createdAt);
        $repository->insert($record);

        return $record;
    }

    /**
     * @return array{0: string, 1: string} challenge id and token hash
     */
    private function insertChallenge(ChallengeRepository $repository, string $token): array
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $id = Uuid::randomHex();
        $hash = hash('sha256', $token);
        $repository->insert(new ChallengeRecord($id, $hash, $this->userId, 'administration', ['write'], 'login', null, 0, $now->modify('+5 minutes'), null, $now));

        return [$id, $hash];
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
