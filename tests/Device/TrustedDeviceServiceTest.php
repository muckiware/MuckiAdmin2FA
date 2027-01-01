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
namespace MuckiAdmin2FA\tests\Device;

use MuckiAdmin2FA\Device\TrustedDeviceService;
use MuckiAdmin2FA\Service\Settings;
use MuckiAdmin2FA\tests\Support\InMemoryTrustedDeviceStorage;
use MuckiAdmin2FA\tests\Support\MutableClock;
use PHPUnit\Framework\TestCase;

final class TrustedDeviceServiceTest extends TestCase
{
    private const USER = '0123456789abcdef0123456789abcdef';
    private const OTHER = 'fedcba9876543210fedcba9876543210';

    private MutableClock $clock;
    private InMemoryTrustedDeviceStorage $storage;

    protected function setUp(): void
    {
        $this->clock = new MutableClock(new \DateTimeImmutable('2026-06-15 12:00:00', new \DateTimeZone('UTC')));
        $this->storage = new InMemoryTrustedDeviceStorage();
    }

    private function service(int $days = 30): TrustedDeviceService
    {
        $settings = $this->createMock(Settings::class);
        $settings->method('getRememberDeviceDays')->willReturn($days);

        return new TrustedDeviceService($settings, $this->clock, $this->storage);
    }

    public function testRememberDisabledWhenZeroDays(): void
    {
        static::assertNull($this->service(0)->remember(self::USER, 'UA'));
        static::assertSame([], $this->storage->rows);
    }

    public function testTokenIsTrustedUntilExpiry(): void
    {
        $service = $this->service(30);
        $token = $service->remember(self::USER, 'UA');
        static::assertNotNull($token);
        static::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/', $token);
        static::assertTrue($service->isTrusted(self::USER, $token));
        static::assertFalse($service->isTrusted(self::USER, $token . 'x'));

        $this->clock->current = $this->clock->current->modify('+29 days');
        static::assertTrue($service->isTrusted(self::USER, $token));
        $this->clock->current = $this->clock->current->modify('+2 days');
        static::assertFalse($service->isTrusted(self::USER, $token));
    }

    public function testTrustedDeviceRecordsLastUse(): void
    {
        $service = $this->service(30);
        $token = $service->remember(self::USER, 'UA');
        static::assertNull($service->list(self::USER)[0]->lastUsedAt);

        $this->clock->current = $this->clock->current->modify('+2 days');
        static::assertTrue($service->isTrusted(self::USER, $token));
        static::assertEquals($this->clock->current, $service->list(self::USER)[0]->lastUsedAt);

        static::assertFalse($service->isTrusted(self::USER, 'unknown-token'));
        static::assertEquals($this->clock->current, $service->list(self::USER)[0]->lastUsedAt);
    }

    public function testTokenOfOtherUserNotTrusted(): void
    {
        $service = $this->service();
        $token = $service->remember(self::USER, 'UA');
        static::assertNotNull($token);
        static::assertFalse($service->isTrusted(self::OTHER, $token));
    }

    public function testOnlyHashIsStored(): void
    {
        $token = $this->service()->remember(self::USER, 'UA');
        static::assertNotNull($token);
        static::assertCount(1, $this->storage->rows);
        static::assertSame(hash('sha256', $token), $this->storage->rows[0]->tokenHash);
        static::assertNotSame($token, $this->storage->rows[0]->tokenHash);
        static::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $this->storage->rows[0]->tokenHash);
    }

    public function testLongUserAgentIsTruncated(): void
    {
        $this->service()->remember(self::USER, str_repeat('ä', 400));
        static::assertSame(str_repeat('ä', 255), $this->storage->rows[0]->userAgent);
    }

    public function testNullOrEmptyTokenIsNotTrustedWithoutStorageAccess(): void
    {
        $service = $this->service();
        static::assertFalse($service->isTrusted(self::USER, null));
        static::assertFalse($service->isTrusted(self::USER, ''));
        static::assertSame(0, $this->storage->calls);
    }

    public function testRevokeAndList(): void
    {
        $service = $this->service();
        $service->remember(self::USER, 'A');
        $service->remember(self::USER, 'B');
        $list = $service->list(self::USER);
        static::assertCount(2, $list);
        $service->revoke(self::USER, $list[0]->id);
        static::assertCount(1, $service->list(self::USER));
    }

    public function testRevokeAll(): void
    {
        $service = $this->service();
        $token = $service->remember(self::USER, 'A');
        $otherToken = $service->remember(self::OTHER, 'B');
        $service->revokeAll(self::USER);
        static::assertFalse($service->isTrusted(self::USER, $token));
        static::assertTrue($service->isTrusted(self::OTHER, $otherToken));
    }

    public function testDisabledSettingRevokesExistingTrust(): void
    {
        $token = $this->service(30)->remember(self::USER, 'UA');
        static::assertNotNull($token);

        static::assertFalse($this->service(0)->isTrusted(self::USER, $token));
        static::assertNull($this->storage->rows[0]->lastUsedAt);
    }

    public function testShortenedSettingAppliesToExistingTokens(): void
    {
        $token = $this->service(30)->remember(self::USER, 'UA');
        static::assertNotNull($token);

        $this->clock->current = $this->clock->current->modify('+10 days');
        static::assertFalse($this->service(7)->isTrusted(self::USER, $token));
        static::assertTrue($this->service(30)->isTrusted(self::USER, $token));
        static::assertTrue($this->service(11)->isTrusted(self::USER, $token));
    }
}
