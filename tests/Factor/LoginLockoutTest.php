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
namespace MuckiAdmin2FA\tests\Factor;

use MuckiAdmin2FA\Factor\LoginLockout;
use MuckiAdmin2FA\tests\Support\InMemoryUserStateStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use PHPUnit\Framework\TestCase;

final class LoginLockoutTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';

    private MutableClock $clock;
    private InMemoryUserStateStorage $states;
    private LoginLockout $lockout;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->states = new InMemoryUserStateStorage();
        $this->lockout = new LoginLockout($this->clock, $this->states);
    }

    private function failTimes(int $times): bool
    {
        $locked = false;
        for ($i = 0; $i < $times; ++$i) {
            $locked = $this->lockout->registerFailure(self::USER);
        }

        return $locked;
    }

    public function testRetryAfterSecondsUntilLockEndsWithFallback(): void
    {
        static::assertSame(900, $this->lockout->retryAfterSeconds(self::USER), 'no lock known: full duration');

        $this->states->lockUntil(self::USER, $this->clock->now()->modify('+125 seconds'));
        static::assertSame(125, $this->lockout->retryAfterSeconds(self::USER));

        $this->clock->current = $this->clock->current->modify('+200 seconds');
        static::assertSame(900, $this->lockout->retryAfterSeconds(self::USER), 'lock already over: full duration');
    }

    public function testLocksAfterTenFailuresInWindow(): void
    {
        static::assertFalse($this->failTimes(9));
        static::assertFalse($this->lockout->isLocked(self::USER));
        static::assertTrue($this->lockout->registerFailure(self::USER));
        static::assertTrue($this->lockout->isLocked(self::USER));
        static::assertEquals($this->clock->current->modify('+15 minutes'), $this->states->get(self::USER)->lockedUntil);
    }

    public function testWindowResetsAfterFifteenMinutes(): void
    {
        $this->failTimes(9);
        $this->clock->current = $this->clock->current->modify('+15 minutes');
        static::assertFalse($this->failTimes(9));
        static::assertFalse($this->lockout->isLocked(self::USER));
        static::assertTrue($this->lockout->registerFailure(self::USER));
    }

    public function testResetClearsCounter(): void
    {
        $this->failTimes(10);
        $this->lockout->reset(self::USER);
        static::assertFalse($this->lockout->isLocked(self::USER));
        static::assertFalse($this->failTimes(9));
    }

    public function testLockExpires(): void
    {
        $this->failTimes(10);
        $this->clock->current = $this->clock->current->modify('+14 minutes 59 seconds');
        static::assertTrue($this->lockout->isLocked(self::USER));
        $this->clock->current = $this->clock->current->modify('+1 second');
        static::assertFalse($this->lockout->isLocked(self::USER));
    }
}
