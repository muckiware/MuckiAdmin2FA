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
namespace MuckiAdmin2FA\tests\Support;

use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\Persistence\MethodRecord;
use PHPUnit\Framework\TestCase;

/**
 * The in-memory fakes must behave like the SQL repositories (scenarios mirror RepositoriesTest).
 */
final class InMemoryEmailStorageParityTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const CHALLENGE = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';

    private \DateTimeImmutable $t;
    private InMemoryChallengeStorage $challenges;
    private InMemoryUserStateStorage $users;

    protected function setUp(): void
    {
        $this->t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $this->challenges = new InMemoryChallengeStorage();
        $this->users = new InMemoryUserStateStorage();
        $this->challenges->insert(new ChallengeRecord(
            self::CHALLENGE, 'th', self::USER, 'administration', ['write'], 'login', null, 0,
            $this->t->modify('+5 minutes'), null, $this->t
        ));
    }

    public function testFindByIdReturnsRecordOrNull(): void
    {
        $this->challenges->reserveEmailSend(self::CHALLENGE, $this->t, 60, 5);

        $found = $this->challenges->findById(self::CHALLENGE);
        static::assertSame(self::CHALLENGE, $found?->id);
        static::assertSame(1, $found->emailSendCount);
        static::assertEquals($this->t, $found->emailLastSentAt);
        static::assertNull($this->challenges->findById('unknown'));
    }

    public function testChallengeReserveGapAndMax(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            static::assertTrue($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t->modify('+' . ($i * 60) . ' seconds'), 60, 5));
        }
        static::assertFalse($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t->modify('+600 seconds'), 60, 5));
        static::assertSame(5, $this->challenges->rows[self::CHALLENGE]->emailSendCount);
    }

    public function testChallengeGapBoundary(): void
    {
        static::assertTrue($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t, 60, 5));
        static::assertFalse($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t->modify('+59 seconds'), 60, 5));
        static::assertTrue($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t->modify('+60 seconds'), 60, 5));
    }

    public function testConsumedChallengeAndUnknownIdRefuse(): void
    {
        $this->challenges->markConsumed(self::CHALLENGE);
        static::assertFalse($this->challenges->reserveEmailSend(self::CHALLENGE, $this->t, 60, 5));
        static::assertFalse($this->challenges->reserveEmailSend('unknown', $this->t, 60, 5));
        static::assertFalse($this->challenges->consumeEmailCode('unknown', 'h', $this->t));
        $this->challenges->storeEmailCode('unknown', 'h', $this->t);
        $this->challenges->clearEmailCode('unknown');
        $this->challenges->releaseEmailSend('unknown');
        static::assertCount(1, $this->challenges->rows);
    }

    public function testConsumeEmailCodeSingleUseAndExpiryBoundary(): void
    {
        $this->challenges->storeEmailCode(self::CHALLENGE, 'right', $this->t->modify('+600 seconds'));

        static::assertFalse($this->challenges->consumeEmailCode(self::CHALLENGE, 'wrong', $this->t));
        static::assertTrue($this->challenges->consumeEmailCode(self::CHALLENGE, 'right', $this->t->modify('+599 seconds')));
        static::assertFalse($this->challenges->consumeEmailCode(self::CHALLENGE, 'right', $this->t->modify('+599 seconds')));

        $this->challenges->storeEmailCode(self::CHALLENGE, 'right', $this->t->modify('+600 seconds'));
        static::assertFalse($this->challenges->consumeEmailCode(self::CHALLENGE, 'right', $this->t->modify('+600 seconds')));
    }

    public function testChallengeReleaseFloorKeepsGap(): void
    {
        $this->challenges->reserveEmailSend(self::CHALLENGE, $this->t, 60, 5);
        $this->challenges->storeEmailCode(self::CHALLENGE, 'h', $this->t->modify('+600 seconds'));
        $this->challenges->clearEmailCode(self::CHALLENGE);
        $this->challenges->releaseEmailSend(self::CHALLENGE);
        $this->challenges->releaseEmailSend(self::CHALLENGE);

        $r = $this->challenges->rows[self::CHALLENGE];
        static::assertSame(0, $r->emailSendCount);
        static::assertNull($r->emailCodeHash);
        static::assertEquals($this->t, $r->emailLastSentAt);
    }

    public function testUndoEmailReservationRestoresCountAndLastSentAt(): void
    {
        $this->challenges->reserveEmailSend(self::CHALLENGE, $this->t, 60, 5);
        $this->challenges->reserveEmailSend(self::CHALLENGE, $this->t->modify('+60 seconds'), 60, 5);

        $this->challenges->undoEmailReservation(self::CHALLENGE, $this->t);
        $r = $this->challenges->rows[self::CHALLENGE];
        static::assertSame(1, $r->emailSendCount);
        static::assertEquals($this->t, $r->emailLastSentAt);

        $this->challenges->undoEmailReservation(self::CHALLENGE, null);
        $r = $this->challenges->rows[self::CHALLENGE];
        static::assertSame(0, $r->emailSendCount);
        static::assertNull($r->emailLastSentAt);

        $this->challenges->undoEmailReservation(self::CHALLENGE, null);
        static::assertSame(0, $this->challenges->rows[self::CHALLENGE]->emailSendCount, 'floor 0');
        $this->challenges->undoEmailReservation('unknown', null);
        static::assertCount(1, $this->challenges->rows);
    }

    public function testUserSlidingWindow(): void
    {
        for ($i = 0; $i < 10; ++$i) {
            static::assertTrue($this->users->reserveEmailSend(self::USER, $this->t->modify('+' . ($i * 61) . ' seconds'), 60, 10));
        }
        static::assertFalse($this->users->reserveEmailSend(self::USER, $this->t->modify('+610 seconds'), 60, 10));
        static::assertFalse($this->users->reserveEmailSend(self::USER, $this->t->modify('+3599 seconds'), 60, 10));
        static::assertTrue($this->users->reserveEmailSend(self::USER, $this->t->modify('+3600 seconds'), 60, 10));

        $s = $this->users->get(self::USER);
        static::assertSame(1, $s->emailWindowCount);
        static::assertEquals($this->t->modify('+3600 seconds'), $s->emailWindowStartedAt);
        static::assertFalse($this->users->reserveEmailSend(self::USER, $this->t->modify('+3630 seconds'), 60, 10));
    }

    public function testUserReleaseKeepsGapAndFloorsAtZero(): void
    {
        $this->users->releaseEmailSend(self::USER);
        static::assertSame(0, $this->users->get(self::USER)->emailWindowCount);

        static::assertTrue($this->users->reserveEmailSend(self::USER, $this->t, 60, 10));
        $this->users->releaseEmailSend(self::USER);
        $s = $this->users->get(self::USER);
        static::assertSame(0, $s->emailWindowCount);
        static::assertEquals($this->t, $s->emailLastSentAt);
        static::assertEquals($this->t, $s->emailWindowStartedAt);
        static::assertFalse($this->users->reserveEmailSend(self::USER, $this->t->modify('+30 seconds'), 60, 10));
        static::assertTrue($this->users->reserveEmailSend(self::USER, $this->t->modify('+60 seconds'), 60, 10));

        $this->users->releaseEmailSend(self::USER);
        $this->users->releaseEmailSend(self::USER);
        static::assertSame(0, $this->users->get(self::USER)->emailWindowCount);
    }

    /**
     * Mirrors RepositoriesTest::testMethodDeleteUnconfirmedOnlyRemovesOwnPendingMethods.
     */
    public function testMethodDeleteUnconfirmedOnlyRemovesOwnPendingMethods(): void
    {
        $other = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
        $methods = new InMemoryMethodStorage([
            new MethodRecord('m1', self::USER, 'email', null, 'enc', null, null, null, $this->t),
            new MethodRecord('m2', self::USER, 'totp', null, 'enc', $this->t, null, null, $this->t),
        ]);

        static::assertFalse($methods->deleteUnconfirmed(self::USER, 'm2'), 'confirmed stays');
        static::assertFalse($methods->deleteUnconfirmed($other, 'm1'), 'foreign user');
        static::assertFalse($methods->deleteUnconfirmed(self::USER, 'unknown'));
        static::assertTrue($methods->deleteUnconfirmed(self::USER, 'm1'));
        static::assertFalse($methods->deleteUnconfirmed(self::USER, 'm1'), 'already gone');
        static::assertSame(['m2'], array_keys($methods->rows));
    }

    /**
     * Mirrors RepositoriesTest::testListUnconfirmedReturnsOnlyOwnPendingMethods.
     */
    public function testListUnconfirmedReturnsOnlyOwnPendingMethods(): void
    {
        $methods = new InMemoryMethodStorage([
            new MethodRecord('m1', self::USER, 'email', null, 'enc', null, null, null, $this->t),
            new MethodRecord('m2', self::USER, 'totp', null, 'enc', $this->t, null, null, $this->t),
        ]);

        static::assertSame(['m1'], array_map(static fn (MethodRecord $m): string => $m->id, $methods->listUnconfirmed(self::USER)));
        static::assertSame([], $methods->listUnconfirmed('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'));
    }
}
