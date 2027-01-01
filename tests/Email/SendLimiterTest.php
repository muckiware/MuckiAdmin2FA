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
namespace MuckiAdmin2FA\tests\Email;

use MuckiAdmin2FA\Email\SendLimiter;
use MuckiAdmin2FA\Persistence\ChallengeRecord;
use MuckiAdmin2FA\tests\Support\InMemoryChallengeStorage;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use PHPUnit\Framework\TestCase;

final class SendLimiterTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const C1 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    private const C2 = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';

    private \DateTimeImmutable $t;
    private MutableClock $clock;
    private InMemoryChallengeStorage $challenges;
    private InMemoryUserStateStorage $users;
    private SendLimiter $limiter;

    protected function setUp(): void
    {
        $this->t = new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC'));
        $this->clock = new MutableClock($this->t);
        $this->challenges = new InMemoryChallengeStorage();
        $this->users = new InMemoryUserStateStorage();
        $this->limiter = new SendLimiter($this->challenges, $this->users, $this->clock);
        $this->addChallenge(self::C1);
    }

    private function addChallenge(string $id): void
    {
        $this->challenges->insert(new ChallengeRecord(
            $id, 'th' . $id, self::USER, 'administration', ['write'], 'login', null, 0,
            $this->t->modify('+1 day'), null, $this->t
        ));
    }

    private function at(int $seconds): void
    {
        $this->clock->current = $this->t->modify('+' . $seconds . ' seconds');
    }

    public function testFirstReserveIsAllowed(): void
    {
        $permit = $this->limiter->reserve(self::C1, self::USER);

        static::assertTrue($permit->allowed);
        static::assertSame(0, $permit->retryAfterSeconds);
        static::assertSame(1, $this->challenges->rows[self::C1]->emailSendCount);
        static::assertSame(1, $this->users->get(self::USER)->emailWindowCount);
    }

    public function testSecondReserveWithinGapIsDeniedWithRemainingSeconds(): void
    {
        $this->limiter->reserve(self::C1, self::USER);
        $this->at(30);

        $permit = $this->limiter->reserve(self::C1, self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(30, $permit->retryAfterSeconds);
        static::assertSame(30, $this->limiter->resendIn(self::C1, self::USER));
        static::assertSame(1, $this->challenges->rows[self::C1]->emailSendCount);
    }

    public function testReserveAfterGapIsAllowedAndResendInIsZero(): void
    {
        $this->limiter->reserve(self::C1, self::USER);
        $this->at(60);
        static::assertSame(0, $this->limiter->resendIn(self::C1, self::USER));

        static::assertTrue($this->limiter->reserve(self::C1, self::USER)->allowed);
    }

    public function testFivePerChallengeThenExhaustedWithoutRetry(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            $this->at($i * 61);
            static::assertTrue($this->limiter->reserve(self::C1, self::USER)->allowed, 'send ' . $i);
        }
        $this->at(5 * 61);

        $permit = $this->limiter->reserve(self::C1, self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(0, $permit->retryAfterSeconds);
        static::assertSame(0, $this->limiter->resendIn(self::C1, self::USER));
        static::assertSame(5, $this->users->get(self::USER)->emailWindowCount, 'user counter not charged');
    }

    public function testUserGapAppliesAcrossChallenges(): void
    {
        $this->addChallenge(self::C2);
        $this->limiter->reserve(self::C1, self::USER);
        $this->at(10);

        $permit = $this->limiter->reserve(self::C2, self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(50, $permit->retryAfterSeconds);
        static::assertSame(0, $this->challenges->rows[self::C2]->emailSendCount, 'challenge reservation rolled back');
        static::assertSame(1, $this->users->get(self::USER)->emailWindowCount);
        static::assertNull($this->challenges->rows[self::C2]->emailLastSentAt, 'rollback is exact');

        $this->at(60);
        static::assertTrue($this->limiter->reserve(self::C2, self::USER)->allowed, 'hint of 50 s was right');
    }

    public function testExhaustedChallengeWithActiveUserWaitStillSaysNewLogin(): void
    {
        for ($i = 0; $i < 5; ++$i) {
            $this->at($i * 61);
            $this->limiter->reserve(self::C1, self::USER);
        }
        $this->at(4 * 61 + 10);

        $permit = $this->limiter->reserve(self::C1, self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(0, $permit->retryAfterSeconds);
        static::assertSame(0, $this->limiter->resendIn(self::C1, self::USER));
    }

    public function testTenPerHourAcrossChallengesThenRetryUntilWindowEnd(): void
    {
        for ($i = 0; $i < 10; ++$i) {
            $id = sprintf('%032x', $i + 1);
            $this->addChallenge($id);
            $this->at($i * 61);
            static::assertTrue($this->limiter->reserve($id, self::USER)->allowed, 'send ' . $i);
        }
        $this->addChallenge(self::C2);
        $this->at(700);

        $permit = $this->limiter->reserve(self::C2, self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(3600 - 700, $permit->retryAfterSeconds);
        static::assertSame(3600 - 700, $this->limiter->resendIn(self::C2, self::USER));
        $this->at(3600);
        static::assertTrue($this->limiter->reserve(self::C2, self::USER)->allowed, 'new window');
    }

    public function testReleaseRestoresCountersButKeepsGap(): void
    {
        $this->limiter->reserve(self::C1, self::USER);
        $this->limiter->release(self::C1, self::USER);

        static::assertSame(0, $this->challenges->rows[self::C1]->emailSendCount);
        static::assertSame(0, $this->users->get(self::USER)->emailWindowCount);

        $this->at(30);
        $permit = $this->limiter->reserve(self::C1, self::USER);
        static::assertFalse($permit->allowed);
        static::assertSame(30, $permit->retryAfterSeconds);

        $this->at(60);
        static::assertTrue($this->limiter->reserve(self::C1, self::USER)->allowed);
    }

    public function testUnknownChallengeIsDeniedWithoutRetry(): void
    {
        $permit = $this->limiter->reserve('cccccccccccccccccccccccccccccccc', self::USER);

        static::assertFalse($permit->allowed);
        static::assertSame(0, $permit->retryAfterSeconds);
        static::assertSame(0, $this->limiter->resendIn('cccccccccccccccccccccccccccccccc', self::USER));
    }
}
